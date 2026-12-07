"""
The job worker (uapp-worker.service). One single-threaded loop, no threads, no framework:

    every tick:  heartbeat -> reap finished jobs -> enforce timeout / cancel / output cap -> start queued jobs

It runs as the unprivileged service account. For each job it starts

    python -m uapp run <plugin> <command> <args...>

in its OWN process group (so a timeout or cancel kills the whole tree, including the bash scripts and certbot
below it), with stdout and stderr going to /var/lib/uapp/jobs/<id>.log.

WHY A SEPARATE SERVICE. Jobs used to be children of the web service, so restarting the web UI (which applying
a new web certificate does) killed any renewal in progress, and the restart script had to wait for them. The
worker has its own unit and cgroup; the web UI can restart at any time without touching a job.

RULES IT ENFORCES
  group      jobs of the same (plugin, group) never run at the same time (pa-acme renew and redeploy share
             certbot's directory, so they are serialised)
  limit      at most `max_running` jobs at once (default 2)
  timeout    a job running longer than its timeout is stopped (SIGTERM, then SIGKILL after kill_grace)
  retries    a failed or timed-out job with attempts left goes back to `queued` after retry_delay * 2^(n-1) seconds
  cancel     cancel_requested (set by the UI/CLI) stops a running job the same way
  output     a job's output goes through a pipe into its log file with a hard size cap (default 20 MB). Past the
             cap the rest is discarded and the job is stopped, so a runaway cannot fill the disk even if it
             writes faster than the worker polls
  stragglers when a job's main process ends, anything still running in its process group is killed: a job's
             processes end with the job
  enabled    a job whose plugin has been disabled is cancelled instead of started. If plugins.yaml cannot be
             read, nothing new is started and jobs stay queued (an unreadable record is not "disabled")

SHUTDOWN. On SIGTERM the worker stops starting jobs and waits up to UAPP_WORKER_GRACE seconds (default 60) for
running ones to finish; any left are stopped and recorded as "interrupted" (not retried, because a half-done
renewal or deploy should be looked at by a person before it runs again).
"""
import logging
import os
import signal
import subprocess
import sys
import threading
import time

from uapp.core import jobs, paths, plugin_manager, system

log = logging.getLogger("uapp.worker")

CODE_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))   # /opt/uapp
HEARTBEAT_EVERY = 5.0
PRUNE_EVERY = 3600.0           # hourly: routine jobs (a sweep every minute) are only kept a few hours


def _env_int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name) or default)
    except ValueError:
        return default


def _human(n: int) -> str:
    return f"{n // (1024 * 1024)} MB" if n >= 1024 * 1024 else f"{max(1, n // 1024)} KB"


class _Pump(threading.Thread):
    """Copies a job's combined stdout/stderr pipe into its log file, enforcing the size cap exactly.

    A thread per running job (not the worker loop) because a pipe the loop only drains once a second would stall
    a chatty job, and a file the loop only measures once a second could be filled far past the cap in that time.
    Past the cap the output is discarded (still drained, so the job never blocks) and `overflow` tells the loop
    to stop the job."""

    def __init__(self, fd: int, path: str, limit: int):
        super().__init__(daemon=True, name="uapp-job-output")
        self.fd, self.path, self.limit = fd, path, limit
        self.overflow = False

    def run(self) -> None:
        try:
            with open(self.path, "ab", buffering=0) as out:
                written = os.fstat(out.fileno()).st_size
                while True:
                    chunk = os.read(self.fd, 65536)
                    if not chunk:
                        break
                    if self.overflow:
                        continue
                    room = self.limit - written
                    if len(chunk) <= room:
                        out.write(chunk)
                        written += len(chunk)
                    else:
                        if room > 0:
                            out.write(chunk[:room])
                        out.write(b"\n[output limit reached; the rest is discarded]\n")
                        self.overflow = True
        except OSError:
            pass
        finally:
            try:
                os.close(self.fd)
            except OSError:
                pass


class _Running:
    def __init__(self, job: dict, proc, log_path: str, started: float, pump: _Pump):
        self.job, self.proc, self.log_path, self.pump = job, proc, log_path, pump
        self.started = started
        self.reason = None            # None | 'cancel' | 'timeout' | 'output' | 'shutdown'
        self.term_at = None           # when SIGTERM was sent (for the SIGKILL deadline)
        self.killed = False


class Worker:
    def __init__(self, *, max_running: int = None, poll: float = 1.0, kill_grace: float = 10.0,
                 max_log: int = None, clock=time.time):
        self.max_running = max_running or _env_int("UAPP_WORKER_MAX_RUNNING", 2)
        self.poll = poll
        self.kill_grace = kill_grace
        self.max_log = max_log or _env_int("UAPP_JOB_MAX_LOG", 20 * 1024 * 1024)
        self.clock = clock
        self.running = {}                         # job id -> _Running
        self.stopping = False
        self._last_heartbeat = 0.0
        self._last_prune = 0.0

    # ------------------------------------------------------------------ lifecycle

    def start_up(self) -> int:
        """Anything still marked running belongs to a previous worker that died or was stopped: finish it as
        interrupted (this also frees its key, so the same work can be queued again)."""
        conn = jobs.connect()
        try:
            n = conn.execute(
                "UPDATE jobs SET state='failed', finished_at=?, "
                "message='Interrupted: the worker stopped while this job was running.' WHERE state='running'",
                (self.clock(),)).rowcount
        finally:
            conn.close()
        if n:
            log.warning("Marked %d job(s) left running by a previous worker as interrupted", n)
        jobs.write_heartbeat()
        self._last_heartbeat = self.clock()
        return n

    def run_forever(self) -> int:
        signal.signal(signal.SIGTERM, lambda *_: setattr(self, "stopping", True))
        signal.signal(signal.SIGINT, lambda *_: setattr(self, "stopping", True))
        log.info("Job worker started (pid %d, max %d concurrent)", os.getpid(), self.max_running)
        self.start_up()
        while not self.stopping:
            try:
                self.tick()
            except jobs.JobError as exc:
                log.error("Queue unavailable: %s", exc)          # e.g. database briefly locked or unreadable: keep going
            except Exception:  # noqa: BLE001 - one bad tick must not kill the service
                log.exception("Unexpected error in the worker loop")
            time.sleep(self.poll)
        self.shutdown(_env_int("UAPP_WORKER_GRACE", 60))
        log.info("Job worker stopped")
        return 0

    # ------------------------------------------------------------------ one pass

    def tick(self) -> None:
        now = self.clock()
        problem = plugin_manager.state_problem()
        if now - self._last_heartbeat >= HEARTBEAT_EVERY:
            jobs.write_heartbeat(note=problem or "")
            self._last_heartbeat = now
        if now - self._last_prune >= PRUNE_EVERY:
            self._last_prune = now
            try:
                jobs.prune()
            except jobs.JobError:
                pass
        self._supervise(now)
        if not self.stopping and not problem:
            self._start_queued(now)

    # ------------------------------------------------------------------ supervising running jobs

    def _cancel_flags(self) -> set:
        if not self.running:
            return set()
        conn = jobs.connect()
        try:
            marks = ",".join("?" * len(self.running))
            rows = conn.execute(f"SELECT id FROM jobs WHERE cancel_requested=1 AND id IN ({marks})",
                                list(self.running)).fetchall()
            return {r["id"] for r in rows}
        finally:
            conn.close()

    def _supervise(self, now: float) -> None:
        cancels = self._cancel_flags()
        for job_id, rj in list(self.running.items()):
            if self._exited(rj):
                self._signal(rj, signal.SIGKILL)       # stragglers: the job is over, so are its processes
                rc = rj.proc.wait()                     # reaped only now: the pid (= process group id) cannot be reused before this
                rj.pump.join(5)
                self._finish(rj, rc)
                del self.running[job_id]
                continue
            if rj.reason is None:
                if job_id in cancels:
                    rj.reason = "cancel"
                elif now - rj.started > rj.job["timeout_s"]:
                    rj.reason = "timeout"
                elif rj.pump.overflow:
                    rj.reason = "output"
                if rj.reason:
                    self._signal(rj, signal.SIGTERM)
                    rj.term_at = now
            elif not rj.killed and rj.term_at is not None and now - rj.term_at > self.kill_grace:
                self._signal(rj, signal.SIGKILL)          # ignored SIGTERM: do not wait forever
                rj.killed = True

    @staticmethod
    def _signal(rj: _Running, sig: int) -> None:
        try:
            os.killpg(rj.proc.pid, sig)                   # the job's own process group (start_new_session)
        except (ProcessLookupError, PermissionError):
            pass

    @staticmethod
    def _exited(rj: _Running) -> bool:
        """Has the main process ended? Checked WITHOUT reaping it, so its pid stays reserved while we signal its group."""
        try:
            return os.waitid(os.P_PID, rj.proc.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT) is not None
        except ChildProcessError:
            return True

    def _append_log(self, rj: _Running, text: str) -> None:
        try:
            with open(rj.log_path, "a") as f:
                f.write(text)
        except OSError:
            pass

    def _finish(self, rj: _Running, rc: int) -> None:
        job, now = rj.job, self.clock()
        attempt, max_attempts = job["attempt"] + 1, job["max_attempts"]        # job row is pre-start; this run's number
        retryable = False
        if rj.reason == "cancel":
            state, msg = "cancelled", "Cancelled."
        elif rj.reason == "shutdown":
            state, msg = "failed", "Interrupted: the worker was stopped while this job was running."
        elif rj.reason == "output":
            state, msg = "failed", f"Stopped: output exceeded {_human(self.max_log)}."
        elif rj.reason == "timeout":
            state, msg, retryable = "timeout", f"Timed out after {job['timeout_s']}s and was stopped.", True
        elif rc == 0:
            state, msg = "succeeded", "Completed."
        else:
            what = f"signal {-rc}" if rc < 0 else f"code {rc}"
            state, msg, retryable = "failed", f"Exited with {what}.", True

        conn = jobs.connect()
        try:
            if retryable and attempt < max_attempts:
                delay = job["retry_delay_s"] * (2 ** (attempt - 1))
                text = f"{msg} Attempt {attempt} of {max_attempts}; retrying in {delay}s."
                conn.execute("UPDATE jobs SET state='queued', not_before=?, pid=NULL, exit_code=?, message=? WHERE id=?",
                             (now + delay, rc, text, job["id"]))
                self._append_log(rj, f"\n=== attempt {attempt} of {max_attempts} ended: {msg} Retrying in {delay}s ===\n")
            else:
                conn.execute("UPDATE jobs SET state=?, finished_at=?, exit_code=?, pid=NULL, message=? WHERE id=?",
                             (state, now, rc, msg, job["id"]))
                self._append_log(rj, f"\n=== {state}: {msg} (exit code {rc}) ===\n")
        finally:
            conn.close()
        (log.debug if job.get("routine") and state == "succeeded" else log.info)(
            "Job #%d %s/%s %s: %s", job["id"], job["plugin"], job["command"], state, msg)

    # ------------------------------------------------------------------ starting queued jobs

    def _start_queued(self, now: float) -> None:
        if len(self.running) >= self.max_running:
            return
        conn = jobs.connect()
        try:
            rows = conn.execute("SELECT * FROM jobs WHERE state='queued' AND not_before <= ? ORDER BY id",
                                (now,)).fetchall()
        finally:
            conn.close()
        busy_groups = {(r.job["plugin"], r.job["grp"]) for r in self.running.values() if r.job["grp"]}
        for row in rows:
            if len(self.running) >= self.max_running:
                break
            job = jobs._row(row)
            if job["grp"] and (job["plugin"], job["grp"]) in busy_groups:
                continue                                           # another certbot-ish job is running: wait
            if not plugin_manager.is_enabled(job["plugin"]):
                self._refuse(job, "Cancelled: the plugin is not enabled.", "cancelled")
                continue
            try:
                m = plugin_manager.get(job["plugin"])
            except plugin_manager.PluginError:
                self._refuse(job, "Failed: the plugin is no longer installed.", "failed")
                continue
            if job["command"] not in m.commands:
                self._refuse(job, f"Failed: the plugin no longer has a command '{job['command']}'.", "failed")
                continue
            rj = self._launch(job)
            if rj is not None:
                self.running[job["id"]] = rj
                if job["grp"]:
                    busy_groups.add((job["plugin"], job["grp"]))

    def _refuse(self, job: dict, message: str, state: str) -> None:
        conn = jobs.connect()
        try:
            conn.execute("UPDATE jobs SET state=?, finished_at=?, message=? WHERE id=? AND state='queued'",
                         (state, self.clock(), message, job["id"]))
        finally:
            conn.close()
        log.warning("Job #%d %s/%s: %s", job["id"], job["plugin"], job["command"], message)

    def _launch(self, job: dict):
        """Mark the job running (atomically: only if still queued) and start its process."""
        conn = jobs.connect()
        try:
            claimed = conn.execute("UPDATE jobs SET state='running', attempt=attempt+1, started_at=?, "
                                   "message='' WHERE id=? AND state='queued'", (self.clock(), job["id"])).rowcount
        finally:
            conn.close()
        if not claimed:
            return None                                            # cancelled between the SELECT and now
        attempt = job["attempt"] + 1
        try:
            os.makedirs(jobs.logs_dir(), exist_ok=True)
            path = jobs.log_path(job["id"])
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o600)
            header = (f"=== job #{job['id']}: {job['plugin']} {job['command']} {' '.join(job['args'])}\n"
                      f"=== attempt {attempt} of {job['max_attempts']}, timeout {job['timeout_s']}s, "
                      f"started {time.strftime('%Y-%m-%d %H:%M:%S', time.gmtime(self.clock()))} UTC\n")
            with os.fdopen(fd, "ab", buffering=0) as out:
                out.write(header.encode())
            env = dict(os.environ, UAPP_JOB_ID=str(job["id"]), PYTHONDONTWRITEBYTECODE="1")
            env["PYTHONPATH"] = CODE_ROOT + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
            proc = subprocess.Popen(
                [system.venv_python(), "-m", "uapp", "run", job["plugin"], job["command"], *job["args"]],
                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=env, cwd="/",
                start_new_session=True, close_fds=True)
            pump = _Pump(os.dup(proc.stdout.fileno()), path, self.max_log)
            proc.stdout.close()
            pump.start()
        except (OSError, jobs.JobError) as exc:
            conn = jobs.connect()
            try:
                conn.execute("UPDATE jobs SET state='failed', finished_at=?, message=? WHERE id=?",
                             (self.clock(), f"Could not start: {exc}", job["id"]))
            finally:
                conn.close()
            log.error("Job #%d could not be started: %s", job["id"], exc)
            return None
        conn = jobs.connect()
        try:
            conn.execute("UPDATE jobs SET pid=? WHERE id=?", (proc.pid, job["id"]))
        finally:
            conn.close()
        (log.debug if job.get("routine") else log.info)(
            "Job #%d started: %s %s (attempt %d/%d, pid %d)", job["id"], job["plugin"], job["command"],
            attempt, job["max_attempts"], proc.pid)
        return _Running(job, proc, path, self.clock(), pump)

    # ------------------------------------------------------------------ shutdown

    def shutdown(self, grace: float = 60.0) -> None:
        """Stop starting jobs, let running ones finish for up to `grace` seconds, then stop the rest."""
        self.stopping = True
        deadline = self.clock() + grace
        while self.running and self.clock() < deadline:
            self._supervise(self.clock())
            if self.running:
                time.sleep(min(self.poll, 0.2))
        for rj in self.running.values():
            rj.reason = "shutdown"
            self._signal(rj, signal.SIGTERM)
        end = self.clock() + self.kill_grace
        while self.running and self.clock() < end:
            self._supervise(self.clock())
            if self.running:
                time.sleep(0.1)
        for rj in self.running.values():
            self._signal(rj, signal.SIGKILL)
        for job_id, rj in list(self.running.items()):
            try:
                rc = rj.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                rc = -9
            rj.pump.join(5)
            self._finish(rj, rc)
            del self.running[job_id]


def main() -> int:
    if os.geteuid() == 0 and not system.simulated():
        print("The job worker must not run as root (the unit runs it as the service account).", file=sys.stderr)
        return 1
    logging.basicConfig(level=logging.INFO, format="%(asctime)s uapp-worker %(levelname)s %(message)s",
                        stream=sys.stderr)
    paths_log = paths.core_log()
    try:
        fh = logging.FileHandler(paths_log)
        fh.setFormatter(logging.Formatter("%(asctime)s uapp-worker %(levelname)s %(message)s"))
        logging.getLogger().addHandler(fh)
    except OSError:
        pass
    return Worker().run_forever()


if __name__ == "__main__":
    sys.exit(main())
