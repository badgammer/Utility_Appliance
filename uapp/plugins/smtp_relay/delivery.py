"""
The delivery loop: takes queued items out of the spool and sends them through Graph, one at a time, under the rules below.

PACE. One request at a time (Graph allows a few per app and mailbox) and at most `rate_per_minute` a minute (Exchange
Online lets one mailbox send 30 a minute, and the appliance's own alert emails use the same mailbox, so the default
leaves headroom).

RETRY. A temporary failure is retried after 1 min, 5 min, 15 min, 1 h, 4 h, then every 12 h (or whatever Retry-After says
if that is longer) until the message is `retry_hours` old, then it is failed. A temporary failure also pauses the WHOLE loop
briefly: Microsoft is throttling or unreachable for everybody, not just this message, so hammering it would make that worse.

CREDENTIALS. If Microsoft rejects the app's own credentials, no message is failed for it (its tries are not used up): they
wait, the loop retries every couple of minutes so a corrected secret takes effect by itself, and ONE alert says why.

ALERTS ARE OWED, NOT FIRED (the same pattern as ping-monitor). A message that fails permanently is marked "not yet reported";
a digest email listing those goes out when the core's rate limit allows, and they stay owed until it does. A burst of 500
failures is one email, not 500, and an alert that could not be sent because mail was down is not lost.
"""
import logging
import time
from collections import deque
from dataclasses import dataclass, field

from uapp.plugins.smtp_relay import spool

log = logging.getLogger("smtp-relay")

BACKOFF = (60, 300, 900, 3600, 4 * 3600, 12 * 3600)
AUTH_RETRY_SECONDS = 120
BACKLOG_SECONDS = 1800
ALERT_RETRY_SECONDS = 60
AUTH_ALERT_EVERY = 6 * 3600
DIGEST_MAX = 20


def backoff(attempts: int) -> float:
    return float(BACKOFF[max(0, min(attempts - 1, len(BACKOFF) - 1))])


@dataclass
class StepResult:
    sent: int = 0
    retried: int = 0
    failed: int = 0
    paused: bool = False
    auth_problem: bool = False
    notes: list = field(default_factory=list)


class Deliverer:
    def __init__(self, conn, graph, cfg_fn, notify=None, clock=time.time, hostname: str = ""):
        self.conn, self.graph, self.cfg_fn, self.notify, self.clock = conn, graph, cfg_fn, notify, clock
        self.hostname = hostname
        self.pause_until = 0.0
        self.sends = deque()                  # when each request to Graph was made, for the per-minute limit
        self.auth_error = None
        self._auth_alert_at = None            # when the credentials alert last went out (None: never)
        self._next_failure_alert = 0.0
        self._next_backlog_alert = 0.0
        self.stopping = False
        self._poke = False

    def poke(self) -> None:
        """The Microsoft 365 credentials were changed: stop waiting and try everything now. Safe to call from another
        thread (it only sets a flag that the delivery thread acts on at its next pass)."""
        self._poke = True

    # ------------------------------------------------------------------ one pass
    def step(self) -> StepResult:
        res = StepResult()
        at = self.clock()
        if self._poke:
            self._poke = False
            self.pause_until = 0.0
            n = spool.make_due(self.conn, at)
            log.info("the Microsoft 365 credentials changed; trying %d waiting message(s) now", n)
        if at < self.pause_until:
            res.paused = True
            self._alerts(at)
            return res
        spool.recover(self.conn, at)
        cfg = self.cfg_fn()
        while self.sends and self.sends[0] <= at - 60:
            self.sends.popleft()
        allowance = int(cfg["rate_per_minute"]) - len(self.sends)
        if allowance > 0:
            batch = spool.claim_due(self.conn, at, limit=min(allowance, 5))
            for i, item in enumerate(batch):
                if self.stopping:
                    self._release(batch[i:], at)
                    break
                self.sends.append(self.clock())
                out = self.graph.send(item["mailbox"], item["mime"])
                self._record(item, out, res, cfg)
                if self.pause_until > self.clock():
                    self._release(batch[i + 1:], self.pause_until)
                    break
        self._alerts(self.clock())
        res.paused = self.clock() < self.pause_until
        res.auth_problem = self.auth_error is not None
        return res

    def _release(self, items, next_try: float) -> None:
        """Give back items that were claimed but not attempted. Their try is not used up."""
        for it in items:
            spool.mark_retry(self.conn, it["id"], next_try, it.get("last_error") or "", it.get("last_code"),
                             count_attempt=False)

    def _record(self, item: dict, out, res: StepResult, cfg: dict) -> None:
        at = self.clock()
        if out.kind == "sent":
            spool.mark_sent(self.conn, item["id"], at)
            res.sent += 1
            if self.auth_error:
                self.auth_error = None
                spool.meta_set(self.conn, "auth_error", "")
            spool.meta_set(self.conn, "last_sent_at", at)
            log.debug("item %d sent (%s -> %s)", item["id"], item["mailbox"], ",".join(item["rcpts"])[:80])
            return
        if out.kind == "permanent":
            spool.mark_failed(self.conn, item["id"], out.detail, out.code, at)
            res.failed += 1
            log.warning("item %d failed permanently: %s", item["id"], out.detail)
            return
        if out.kind == "auth":
            self.auth_error = out.detail
            spool.meta_set(self.conn, "auth_error", out.detail)
            spool.meta_set(self.conn, "auth_error_at", at)
            self.pause_until = at + AUTH_RETRY_SECONDS
            self._requeue(item, at + AUTH_RETRY_SECONDS, out, res, count_attempt=False)
            return
        # retry: temporary. Pause everybody briefly, then back off this item.
        pause = min(max(out.retry_after or 0, 15.0), 300.0)
        self.pause_until = at + pause
        delay = max(out.retry_after or 0, backoff(item["attempts"]))
        self._requeue(item, at + delay, out, res, count_attempt=True)

    def _requeue(self, item, next_try: float, out, res: StepResult, count_attempt: bool) -> None:
        """Try again later, unless the message has been waiting longer than it is allowed to."""
        at = self.clock()
        if next_try > item["deadline"]:
            hours = max(1, round((item["deadline"] - item["created"]) / 3600))
            spool.mark_failed(self.conn, item["id"], f"Gave up after {hours} hour(s). Last error: {out.detail}", out.code, at)
            res.failed += 1
            log.warning("item %d given up on: %s", item["id"], out.detail)
            return
        spool.mark_retry(self.conn, item["id"], next_try, out.detail, out.code, count_attempt=count_attempt)
        res.retried += 1

    # ------------------------------------------------------------------ owed alerts
    def _alerts(self, at: float) -> None:
        if self.notify is None:
            return
        try:
            self._failure_digest(at)
            self._auth_alert(at)
            self._backlog_alert(at)
        except Exception:  # noqa: BLE001 - alerting must never break delivery
            log.exception("alerting failed")

    def _failure_digest(self, at: float) -> None:
        if at < self._next_failure_alert:
            return
        rows = spool.unreported_failures(self.conn, DIGEST_MAX)
        if not rows:
            return
        total = spool.count_unreported(self.conn)
        lines = [f"{total} message(s) could not be delivered and were NOT sent. They are kept on the appliance "
                 "(SMTP relay > Queue) and can be retried once the cause is fixed.", ""]
        for r in rows:
            lines.append(f"- #{r['id']} {time.strftime('%Y-%m-%d %H:%M', time.gmtime(r['created']))} UTC  "
                         f"from {r['mailbox']}  to {', '.join(r['rcpts'])[:80]}  \"{r['subject'][:60]}\"\n    {r['last_error']}")
        if total > len(rows):
            lines.append(f"... and {total - len(rows)} more.")
        if self.notify("delivery_failed", "failed-messages", "\n".join(lines)):
            spool.mark_alerted(self.conn, [r["id"] for r in rows])
            self._next_failure_alert = at
        else:
            self._next_failure_alert = at + ALERT_RETRY_SECONDS

    def _auth_alert(self, at: float) -> None:
        if not self.auth_error or (self._auth_alert_at is not None and at - self._auth_alert_at < AUTH_ALERT_EVERY):
            return
        if self.notify("credentials_rejected", "m365", self.auth_error + "\n\nMessages are being held, not lost. "
                       "Fix the Microsoft 365 settings on the Notifications page; delivery resumes by itself."):
            self._auth_alert_at = at

    def _backlog_alert(self, at: float) -> None:
        if self.auth_error or at < self._next_backlog_alert:
            return
        st = spool.stats(self.conn, at)
        if st["oldest_age"] is None or st["oldest_age"] < BACKLOG_SECONDS:
            return
        sent = self.notify("queue_backlog", "queue",
                           f"{st['waiting']} message(s) are waiting and the oldest has been queued for "
                           f"{int(st['oldest_age'] // 60)} minutes. Microsoft 365 may be throttling or unreachable.")
        self._next_backlog_alert = at + (6 * 3600 if sent else ALERT_RETRY_SECONDS)

    # ------------------------------------------------------------------ the loop
    def run(self, stop_event, idle: float = 1.0) -> None:
        while not stop_event.is_set():
            self.stopping = stop_event.is_set()
            try:
                res = self.step()
                busy = bool(res.sent or res.failed or res.retried)
            except Exception:  # noqa: BLE001 - one bad pass must not end the daemon
                log.exception("delivery pass failed")
                busy = False
            stop_event.wait(0.05 if busy else idle)
