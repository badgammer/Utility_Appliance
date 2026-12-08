"""
The collector runtime: the loop that keeps the database current. The daemon (daemon.py) runs it forever; the console's
`poll` command runs it once; the tests drive it tick by tick with a fake transport and a fake clock.

THREADS
  main        owns the database connection. Every tick it records finished results, asks the scheduler what is due, and
              hands tasks to the lane workers. All writes to the database happen here, in one transaction per result.
  lane worker one thread per (node, lane): it takes tasks for that node and lane and calls the transport. Network waits
              happen here, so a slow or dead node holds up only its own lane.
  mailer      one thread with its own connection that sends the emails the alert table says are owed, so a slow mail
              server never delays a poll.

A RESULT is recorded in ONE transaction together with the bookkeeping for it (node reachability, collector timing). If
the data is refused (ingest.IngestWarning) the data part is rolled back to a savepoint and the run is recorded as a
failure; the previous data stays.
"""
import itertools
import logging
import queue
import sqlite3
import threading
import time
from dataclasses import dataclass

from uapp.plugins.hyperv_dashboard import alerts, config, history, ingest, localscan, queries
from uapp.plugins.hyperv_dashboard import db as hvdb
from uapp.plugins.hyperv_dashboard.model import COLLECTORS, is_address, short_name
from uapp.plugins.hyperv_dashboard.scheduler import Scheduler, Task, Topology
from uapp.plugins.hyperv_dashboard.transport import TransportError

log = logging.getLogger("hyperv-dashboard")

TOPOLOGY_EVERY = 2.0
ALERTS_EVERY = 15.0
SWEEP_EVERY = 60.0
ROLLUP_EVERY = 300.0
PRUNE_EVERY = 3600.0
MAIL_EVERY = 15.0


def intervals_of(cfg: dict) -> dict:
    return {k: cfg[k] for k in ("fast_interval", "cluster_interval", "storage_interval", "inventory_interval", "vhd_interval")}


@dataclass
class Result:
    task: Task
    ok: bool
    env: dict = None
    error: TransportError = None
    ms: int = 0


class LaneWorker(threading.Thread):
    """Runs the tasks of one (node, lane), one at a time, in priority order."""

    def __init__(self, runtime, node: str, lane: str):
        super().__init__(daemon=True, name=f"hv-{lane}-{short_name(node)}")
        self.runtime, self.node, self.lane = runtime, node, lane
        self.q = queue.PriorityQueue()
        self.retired = False
        self.busy = False
        self._seq = itertools.count()

    def submit(self, task: Task) -> None:
        self.q.put((task.priority, next(self._seq), task))

    def run(self) -> None:
        while not self.runtime.stop_event.is_set() and not self.retired:
            try:
                _p, _n, task = self.q.get(timeout=0.5)
            except queue.Empty:
                continue
            self.busy = True
            try:
                self.runtime.results.put(self.runtime.execute(task))
            finally:
                self.busy = False


class Runtime:
    def __init__(self, ctx, conn, cfg: dict, transport_factory, notify=None, enabled=None, clock=time.time):
        self.ctx, self.conn, self.cfg = ctx, conn, cfg
        self._transport_factory = transport_factory
        self.transport = None
        self._sig = None
        self.notify = notify
        self.enabled = enabled or (lambda event: False)
        self.clock = clock
        self.sched = Scheduler(intervals_of(cfg))
        self.metrics = ingest.Metrics()
        self.results = queue.Queue()
        self.workers = {}
        self.stop_event = threading.Event()
        self.topo = Topology(nodes=list(cfg["nodes"]))
        self._due = {"topo": 0.0, "alerts": 0.0, "sweep": 0.0, "rollup": 0.0, "prune": 0.0}
        self.counters = {"ok": 0, "failed": 0, "started": clock()}
        self._mailer = None
        self.reload(cfg)

    # ------------------------------------------------------------------ settings
    def reload(self, cfg: dict) -> None:
        """Apply new settings without restarting: new intervals, a changed node list, changed connection details."""
        old_nodes = set(self.cfg["nodes"]) if self.cfg else set()
        self.cfg = cfg
        self.sched.set_intervals(intervals_of(cfg))
        sig = config.connection_signature(cfg)
        if self.transport is None or sig != self._sig:
            if self.transport is not None:
                self.transport.close()
            self.transport = self._transport_factory(self.ctx, cfg)
            self._sig = sig
        gone = old_nodes - set(cfg["nodes"])
        if gone:
            for (node, lane), w in list(self.workers.items()):
                if node in gone:
                    w.retired = True
                    del self.workers[(node, lane)]
            ingest.forget_nodes(self.conn, cfg["nodes"])

    # ------------------------------------------------------------------ one call
    def execute(self, task: Task) -> Result:
        """Run one task against the transport. Called on a lane worker (or inline). Never raises."""
        t0 = time.monotonic()
        try:
            env = self.transport.invoke(task.node, task.collector, task.args)
            return Result(task, True, env=env, ms=int((time.monotonic() - t0) * 1000))
        except TransportError as exc:
            return Result(task, False, error=exc, ms=int((time.monotonic() - t0) * 1000))
        except ValueError as exc:
            return Result(task, False, error=TransportError("protocol", str(exc)), ms=0)
        except Exception as exc:  # noqa: BLE001 - a bug in a transport must not kill a worker thread
            log.exception("unexpected error running %s on %s", task.collector, task.node)
            return Result(task, False, error=TransportError("protocol", f"Unexpected error: {type(exc).__name__}: {exc}"),
                          ms=int((time.monotonic() - t0) * 1000))

    # ------------------------------------------------------------------ recording a result
    def record(self, res: Result, now: int = None) -> None:
        now = int(self.clock()) if now is None else now
        t, lane = res.task, COLLECTORS[res.task.collector].lane
        ok, was_down = res.ok, self._node_was_down(t.node)
        try:
            self.conn.execute("BEGIN IMMEDIATE")
            try:
                if res.ok:
                    self.conn.execute("SAVEPOINT data")
                    try:
                        info = ingest.apply(self.conn, self.metrics, res.env, t.node, now, cluster_id=t.cluster_id, csv=t.csv)
                        self.conn.execute("RELEASE data")
                    except Exception as warn:  # noqa: BLE001 - refused data (IngestWarning) or a report we could not store: keep the old data
                        if not isinstance(warn, ingest.IngestWarning):
                            log.exception("could not store the %s report from %s", t.collector, t.node)
                            warn = f"Could not store the {t.collector} report: {type(warn).__name__}: {warn}"
                        self.conn.execute("ROLLBACK TO data")
                        self.conn.execute("RELEASE data")
                        ok = False
                        ingest.record_failure(self.conn, t.node, t.collector, t.target, now, res.ms, "data", str(warn), False, lane)
                    else:
                        ingest.record_success(self.conn, t.node, t.collector, t.target, now, res.ms, res.env.get("duration_ms"),
                                              res.env.get("bytes"), info.get("host_id"), lane)
                else:
                    ingest.record_failure(self.conn, t.node, t.collector, t.target, now, res.ms, res.error.kind, res.error.message,
                                          res.error.connectivity, lane, detail=res.error.detail)
                self.conn.execute("COMMIT")
            except Exception:
                self.conn.execute("ROLLBACK")
                raise
        except sqlite3.Error as exc:
            log.error("could not record %s on %s: %s", t.collector, t.node, exc)
            ok = False
        if ok:
            self.counters["ok"] += 1
            if was_down:                                   # the node is back: do not wait out the back-off for the rest of its tasks
                for c in ("host_state", "vm_state"):
                    self.sched.reschedule_now(("node", t.node, c), now)
        else:
            self.counters["failed"] += 1
            if res.error is not None and res.error.connectivity:
                log.warning("%s on %s: %s", t.collector, t.node, res.error.message)
        self.sched.done(t, ok, now)

    def _node_was_down(self, node: str) -> bool:
        r = self.conn.execute("SELECT reachable, checked FROM node_status WHERE node=?", (node,)).fetchone()
        return bool(r and r["checked"] and not r["reachable"])

    # ------------------------------------------------------------------ what the scheduler is told
    def build_topology(self) -> Topology:
        nodes = list(self.cfg["nodes"])
        reach, cluster_of, host_of = {}, {}, {}
        for r in self.conn.execute("SELECT node, host_id, reachable, checked FROM node_status"):
            if r["node"] in nodes:
                reach[r["node"]] = bool(r["reachable"]) if r["checked"] else True
                host_of[r["node"]] = r["host_id"]
        for n in nodes:
            hid = host_of.get(n) or (None if is_address(n) else short_name(n))
            r = self.conn.execute("SELECT h.cluster_id FROM host h JOIN cluster c ON c.cluster_id=h.cluster_id WHERE h.host_id=? AND c.is_clustered=1", (hid,)).fetchone()
            if r:
                cluster_of[n] = r["cluster_id"]
        # A volume's owner is a host_id (the name the node reported for itself). Which LISTED node is that? Mostly the one whose own report said
        # so (node_status.host_id); a name-based guess is only for a node not heard from yet. (Cutting a listed ADDRESS at its first dot gave
        # '172' for 172.18.0.19, so a host listed by address never matched its volumes and was never scanned.)
        by_short = {short_name(n): n for n in nodes if not is_address(n)}
        by_short.update({hid: n for n, hid in host_of.items() if hid})
        csvs, scans = [], []
        for r in self.conn.execute("SELECT csv_id, path, owner_host_id FROM csv WHERE path IS NOT NULL AND IFNULL(backing_type, '') <> 'local' ORDER BY csv_id"):
            csvs.append((r["csv_id"], r["path"], by_short.get(r["owner_host_id"])))
        for r in self.conn.execute("SELECT csv_id, name, owner_host_id, is_system FROM csv WHERE backing_type='local' ORDER BY csv_id"):
            node = by_short.get(r["owner_host_id"])
            folders = localscan.folders_for(self.conn, self.cfg, r["owner_host_id"], r["name"], bool(r["is_system"])) if node else []
            if folders:
                scans.append((r["csv_id"], node, folders))
        return Topology(nodes=nodes, reachable=reach, cluster_of=cluster_of, csvs=csvs, scans=scans)

    # ------------------------------------------------------------------ the loop
    def _worker(self, node: str, lane: str) -> LaneWorker:
        w = self.workers.get((node, lane))
        if w is None or not w.is_alive():
            w = self.workers[(node, lane)] = LaneWorker(self, node, lane)
            w.start()
        return w

    def tick(self, now: float = None) -> dict:
        """One pass of the main loop. Cheap when nothing is due. Returns {'recorded': n, 'dispatched': n}."""
        now = self.clock() if now is None else now
        recorded = 0
        while True:
            try:
                res = self.results.get_nowait()
            except queue.Empty:
                break
            self.record(res, int(now))
            recorded += 1
        if now - self._due["topo"] >= TOPOLOGY_EVERY:
            self._due["topo"] = now
            self.topo = self.build_topology()
        tasks = self.sched.due(now, self.topo) if not self.stop_event.is_set() else []
        for t in tasks:
            self._worker(t.node, t.lane).submit(t)
        self.housekeeping(now)
        return {"recorded": recorded, "dispatched": len(tasks)}

    def housekeeping(self, now: float) -> None:
        if now - self._due["alerts"] >= ALERTS_EVERY:
            self._due["alerts"] = now
            try:
                alerts.apply(self.conn, alerts.evaluate(self.conn, int(now), self.cfg), int(now))
            except sqlite3.Error as exc:
                log.error("alert evaluation failed: %s", exc)
        if now - self._due["sweep"] >= SWEEP_EVERY:
            self._due["sweep"] = now
            try:
                ingest.sweep(self.conn, int(now))
            except sqlite3.Error as exc:
                log.error("sweep failed: %s", exc)
        if now - self._due["rollup"] >= ROLLUP_EVERY:
            self._due["rollup"] = now
            try:
                history.rollup(self.conn, int(now))
            except sqlite3.Error as exc:
                log.error("rollup failed: %s", exc)
        if now - self._due["prune"] >= PRUNE_EVERY:
            self._due["prune"] = now
            try:
                out = history.prune(self.conn, int(now), self.cfg["raw_hours"], self.cfg["rollup_days"], self.cfg["run_days"])
                if out["series"]:
                    self.metrics.reset()
            except sqlite3.Error as exc:
                log.error("prune failed: %s", exc)

    # ------------------------------------------------------------------ email
    def deliver_now(self, now: int = None) -> list:
        """Send owed email on THIS thread (the mailer thread, a test, or the console)."""
        if self.notify is None:
            return []
        return alerts.deliver(self.conn, self.notify, self.enabled, int(self.clock() if now is None else now))

    def start_mailer(self) -> None:
        def loop():
            conn = hvdb.connect(self.ctx)
            try:
                while not self.stop_event.wait(MAIL_EVERY):
                    try:
                        alerts.deliver(conn, self.notify, self.enabled, int(self.clock()))
                    except Exception:  # noqa: BLE001 - mail trouble must never stop the mailer
                        log.exception("sending owed alert email failed")
            finally:
                conn.close()
        if self.notify is not None:
            self._mailer = threading.Thread(target=loop, daemon=True, name="hv-mailer")
            self._mailer.start()

    # ------------------------------------------------------------------ one-shot (console) and shutdown
    def poll_once(self, only=None, progress=None) -> list:
        """Run every collector once, in the order that lets later ones use what earlier ones learned. Inline, one call at a
        time. Returns [Result]. (First the per-node and cluster collectors, which teach the appliance what the clusters
        and volumes are; then the storage and VHD ones, which need that.)"""
        out = []
        for phase in (("host_state", "host_info", "host_volumes", "vm_state", "vm_inventory", "cluster_state"), ("storage_health", "vhd_scan")):
            self.topo = self.build_topology()
            sched = Scheduler(intervals_of(self.cfg))
            for t in sched.due(self.clock(), self.topo, immediate=True):
                if t.collector in phase and (not only or t.collector in only):
                    res = self.execute(t)
                    self.record(res, int(self.clock()))
                    out.append(res)
                    if progress:
                        progress(res)
        return out

    def idle(self) -> bool:
        """Nothing is queued, running or waiting to be recorded (used by tests to know a round has finished)."""
        return not self.results.qsize() and not any(w.q.qsize() or w.busy for w in self.workers.values())

    def status(self) -> dict:
        return {"ok": self.counters["ok"], "failed": self.counters["failed"], "workers": len(self.workers),
                "queued": sum(w.q.qsize() for w in self.workers.values()), "results_waiting": self.results.qsize()}

    def shutdown(self) -> None:
        self.stop_event.set()
        for w in list(self.workers.values()):
            w.retired = True
        threading.Thread(target=lambda: self.transport and self.transport.close(), daemon=True).start()
        for w in list(self.workers.values()):
            w.join(timeout=2)


def summary(conn) -> dict:
    """What the daemon's heartbeat reports about the data."""
    t = queries.totals(conn)
    return {"hosts": t["hosts"], "vms": t["vms"], "alerts": t["alerts"]}
