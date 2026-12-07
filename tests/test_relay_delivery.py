"""smtp-relay delivery loop: pacing, backoff, giving up, pausing on throttling and credential trouble, and owed alerts."""
import pytest

from uapp.plugins.smtp_relay import delivery, spool
from uapp.plugins.smtp_relay.graph import Outcome
from relayhelp import cfg, prep, raw

SENT = Outcome("sent", 202)


class Clock:
    def __init__(self, t=10_000.0):
        self.t = t

    def __call__(self):
        return self.t

    def advance(self, s):
        self.t += s


class Graph:
    """A scripted stand-in for GraphClient: pops one outcome per send (then 'sent'), and records what was sent."""
    def __init__(self, *script):
        self.script, self.calls = list(script), []

    def send(self, mailbox, mime):
        self.calls.append((mailbox, mime))
        return self.script.pop(0) if self.script else SENT


class Notify:
    def __init__(self, deliver=True):
        self.deliver, self.sent = deliver, []

    def __call__(self, event, key, detail):
        self.sent.append((event, key, detail))
        return self.deliver if not callable(self.deliver) else self.deliver()


def put(conn, clock, n=1, hours=48, subject="Scan", mailbox_from="scan@contoso.com"):
    ids = []
    for _ in range(n):
        p = prep(raw(frm=mailbox_from, subject=subject), mail_from=mailbox_from)
        ids += spool.enqueue(conn, p, mailbox_from, "10.0.0.5", hours, clock())
    return ids


@pytest.fixture
def env(rl_conn):
    clock, notify = Clock(), Notify()
    box = {"cfg": cfg(), "graph": Graph()}

    def make(*script, notify_=True):
        box["graph"] = Graph(*script)
        d = delivery.Deliverer(rl_conn, box["graph"], lambda: box["cfg"], notify if notify_ else None, clock, "uapp.test")
        return d
    return clock, notify, box, make, rl_conn


def state(conn, i):
    return spool.get(conn, i)


# ------------------------------------------------------------------ the happy path

def test_a_message_is_sent_marked_sent_and_its_body_dropped(env):
    clock, _n, box, make, conn = env
    (i,) = put(conn, clock)
    res = make().step()
    r = state(conn, i)
    assert (res.sent, r["state"], r["mime"], r["attempts"], r["finished_at"]) == (1, "sent", None, 1, clock())
    assert box["graph"].calls[0][0] == "scan@contoso.com" and box["graph"].calls[0][1].startswith(b"Received:")
    assert float(spool.meta_get(conn, "last_sent_at")) == clock()


def test_an_empty_queue_is_a_quiet_no_op(env):
    _c, _n, _b, make, _conn = env
    res = make().step()
    assert (res.sent, res.retried, res.failed, res.paused) == (0, 0, 0, False)


def test_a_batch_is_sent_in_age_order_one_at_a_time(env):
    clock, _n, box, make, conn = env
    ids = put(conn, clock, 4)
    d = make()
    d.step()
    assert [state(conn, i)["state"] for i in ids] == ["sent"] * 4 and len(box["graph"].calls) == 4


# ------------------------------------------------------------------ pacing

def test_the_per_minute_limit_is_a_sliding_window(env):
    clock, _n, box, make, conn = env
    box["cfg"] = cfg(rate_per_minute=3)
    put(conn, clock, 8)
    d = make()
    assert d.step().sent == 3 and d.step().sent == 0                                     # at the limit: nothing more this minute
    assert len(box["graph"].calls) == 3
    clock.advance(30)
    assert d.step().sent == 0
    clock.advance(31)                                                                    # the first three are now over a minute old
    assert d.step().sent == 3
    clock.advance(61)
    assert d.step().sent == 2 and spool.stats(conn, clock())["waiting"] == 0


def test_a_batch_never_exceeds_five_even_with_a_high_rate(env):
    clock, _n, box, make, conn = env
    box["cfg"] = cfg(rate_per_minute=30)
    put(conn, clock, 12)
    d = make()
    assert d.step().sent == 5 and d.step().sent == 5 and d.step().sent == 2


# ------------------------------------------------------------------ temporary failures

def test_a_temporary_failure_backs_off_one_five_fifteen_minutes_then_an_hour(env):
    clock, _n, box, make, conn = env
    (i,) = put(conn, clock)
    d = make(*[Outcome("retry", 503, "Microsoft Graph said HTTP 503")] * 5)
    waits = []
    for _ in range(5):
        d.step()
        r = state(conn, i)
        waits.append(r["next_try"] - clock())
        assert r["state"] == "queued" and "503" in r["last_error"]
        clock.advance(r["next_try"] - clock() + 1)
        d.pause_until = 0                                                                # isolate the item's own backoff here
    assert waits == [60.0, 300.0, 900.0, 3600.0, 4 * 3600.0] and state(conn, i)["attempts"] == 5


def test_retry_after_longer_than_the_backoff_wins(env):
    clock, _n, _b, make, conn = env
    (i,) = put(conn, clock)
    make(Outcome("retry", 429, "throttled", retry_after=900.0)).step()
    assert state(conn, i)["next_try"] == clock() + 900.0


def test_a_temporary_failure_pauses_the_whole_loop_and_spares_the_rest_of_the_batch(env):
    """Microsoft throttling us is not one message's fault: stop hammering, and do not use up the other messages' tries."""
    clock, _n, box, make, conn = env
    ids = put(conn, clock, 4)
    d = make(Outcome("retry", 429, "throttled", retry_after=30.0))
    res = d.step()
    assert res.retried == 1 and res.paused and len(box["graph"].calls) == 1                # one request, then it stopped
    states = [state(conn, i) for i in ids]
    assert states[0]["attempts"] == 1 and all(s["attempts"] == 0 and s["state"] == "queued" for s in states[1:])
    assert d.step().paused and len(box["graph"].calls) == 1                                # still paused: nothing is sent
    clock.advance(31)
    assert d.step().sent >= 1


def test_the_pause_has_a_floor_and_a_ceiling(env):
    clock, _n, _b, make, conn = env
    put(conn, clock)
    d = make(Outcome("retry", 503, "x", retry_after=1.0))
    d.step()
    assert d.pause_until - clock() == 15.0
    put(conn, clock)                                                                         # a fresh message, due now
    d2 = make(Outcome("retry", 503, "x", retry_after=3600.0))
    d2.step()
    assert d2.pause_until - clock() == 300.0


# ------------------------------------------------------------------ giving up

def test_a_message_that_cannot_be_delivered_in_time_is_failed_with_the_last_error(env):
    clock, _n, _b, make, conn = env
    (i,) = put(conn, clock, hours=1)
    d = make(*[Outcome("retry", 503, "Microsoft Graph said HTTP 503: Try again later.")] * 20, notify_=False)
    for _ in range(20):
        clock.advance(max(1, (state(conn, i)["next_try"] - clock()) + 1)) if state(conn, i)["state"] == "queued" else None
        d.pause_until = 0
        d.step()
        if state(conn, i)["state"] == "failed":
            break
    r = state(conn, i)
    assert r["state"] == "failed" and r["alerted"] == 0 and r["mime"]
    assert r["last_error"].startswith("Gave up after 1 hour(s). Last error: Microsoft Graph said HTTP 503")


def test_a_permanent_failure_is_failed_at_once_and_kept(env):
    clock, _n, _b, make, conn = env
    (i,) = put(conn, clock)
    res = make(Outcome("permanent", 404, "The mailbox scan@contoso.com was not found"), notify_=False).step()
    r = state(conn, i)
    assert res.failed == 1 and (r["state"], r["attempts"], r["last_code"], r["alerted"]) == ("failed", 1, 404, 0) and r["mime"]


def test_one_permanent_failure_does_not_stop_the_others(env):
    clock, _n, box, make, conn = env
    ids = put(conn, clock, 3)
    res = make(SENT, Outcome("permanent", 400, "bad"), SENT).step()
    assert (res.sent, res.failed) == (2, 1) and [state(conn, i)["state"] for i in ids] == ["sent", "failed", "sent"]


# ------------------------------------------------------------------ credentials

def test_rejected_credentials_hold_messages_without_using_their_tries(env):
    clock, notify, box, make, conn = env
    ids = put(conn, clock, 3)
    d = make(Outcome("auth", 401, "Microsoft sign-in rejected the app credentials: AADSTS7000215: Invalid client secret"))
    res = d.step()
    assert res.auth_problem and res.paused and len(box["graph"].calls) == 1
    for i in ids:
        r = state(conn, i)
        assert (r["state"], r["attempts"]) == ("queued", 0)                                 # nobody's tries were used up
    assert state(conn, ids[0])["next_try"] == clock() + delivery.AUTH_RETRY_SECONDS
    assert "AADSTS7000215" in spool.meta_get(conn, "auth_error") and d.auth_error
    assert [e for e, _k, _d in notify.sent] == ["credentials_rejected"] and "Messages are being held" in notify.sent[0][2]


def test_delivery_resumes_by_itself_when_the_secret_is_fixed(env):
    clock, notify, _b, make, conn = env
    ids = put(conn, clock, 2)
    d = make(Outcome("auth", 401, "rejected"))                                              # then 'sent' forever
    d.step()
    clock.advance(delivery.AUTH_RETRY_SECONDS + 1)
    res = d.step()
    assert res.sent == 2 and not d.auth_error and spool.meta_get(conn, "auth_error") == ""
    assert [state(conn, i)["state"] for i in ids] == ["sent", "sent"]


def test_changed_credentials_wake_the_loop_at_once_instead_of_waiting_out_the_retry(env):
    clock, _n, box, make, conn = env
    ids = put(conn, clock, 2)
    d = make(Outcome("auth", 401, "rejected"))
    d.step()
    assert d.step().paused and box["graph"].calls and len(box["graph"].calls) == 1          # held, waiting two minutes
    d.poke()                                                                                  # the operator saved a new secret
    assert d.step().sent == 2 and [state(conn, i)["state"] for i in ids] == ["sent", "sent"]


def test_a_long_credential_outage_eventually_fails_messages_rather_than_holding_them_forever(env):
    clock, _n, _b, make, conn = env
    (i,) = put(conn, clock, hours=1)
    d = make(*[Outcome("auth", 401, "rejected")] * 100)
    for _ in range(100):
        clock.advance(delivery.AUTH_RETRY_SECONDS + 1)
        d.step()
        if state(conn, i)["state"] == "failed":
            break
    assert state(conn, i)["state"] == "failed" and "Gave up" in state(conn, i)["last_error"]


def test_the_credentials_alert_repeats_only_every_six_hours(env):
    clock, notify, _b, make, conn = env
    put(conn, clock, 1)
    d = make(*[Outcome("auth", 401, "rejected")] * 500)
    for _ in range(60):                                                                      # two hours of failing
        clock.advance(delivery.AUTH_RETRY_SECONDS + 1)
        d.step()
    assert len([e for e, *_ in notify.sent if e == "credentials_rejected"]) == 1
    clock.advance(6 * 3600)
    d.step()
    assert len([e for e, *_ in notify.sent if e == "credentials_rejected"]) == 2


# ------------------------------------------------------------------ owed alerts: failures

def test_failures_are_reported_in_one_digest_and_marked_reported(env):
    clock, notify, _b, make, conn = env
    ids = put(conn, clock, 3, subject="Invoice")
    make(*[Outcome("permanent", 404, "mailbox not found")] * 3).step()
    assert len(notify.sent) == 1
    event, key, detail = notify.sent[0]
    assert (event, key) == ("delivery_failed", "failed-messages") and "3 message(s) could not be delivered" in detail
    assert all(f"#{i}" in detail for i in ids) and "mailbox not found" in detail and "Invoice" in detail
    assert spool.count_unreported(conn) == 0


def test_an_alert_that_could_not_be_sent_is_retried_not_lost(env):
    clock, notify, _b, make, conn = env
    notify.deliver = False                                                                   # mail is down, or rate-limited
    (i,) = put(conn, clock)
    d = make(Outcome("permanent", 404, "gone"))
    d.step()
    assert len(notify.sent) == 1 and spool.count_unreported(conn) == 1
    d.step()
    assert len(notify.sent) == 1                                                             # waits a minute before asking again
    clock.advance(delivery.ALERT_RETRY_SECONDS + 1)
    notify.deliver = True
    d.step()
    assert len(notify.sent) == 2 and spool.count_unreported(conn) == 0


def test_a_burst_of_failures_is_one_email_listing_twenty_and_counting_the_rest(env):
    clock, notify, _b, make, conn = env
    for i in put(conn, clock, 27):
        spool.claim_due(conn, clock(), 1)
        spool.mark_failed(conn, i, "bad", 400, clock())
    d = make()
    d.step()
    assert len(notify.sent) == 1
    detail = notify.sent[0][2]
    assert "27 message(s)" in detail and detail.count("\n- #") == 20 and "and 7 more" in detail
    assert spool.count_unreported(conn) == 7                                                 # only the ones listed are marked reported
    clock.advance(1)
    d.step()
    assert len(notify.sent) == 2 and "7 message(s)" in notify.sent[1][2] and spool.count_unreported(conn) == 0


def test_the_core_rate_limit_holds_digests_back_and_the_failures_stay_owed(env):
    """notify() returns False inside the core's per-alert interval; nothing is lost, it goes in the next digest."""
    clock, notify, _b, make, conn = env
    notify.deliver = False
    for i in put(conn, clock, 3):
        spool.claim_due(conn, clock(), 1)
        spool.mark_failed(conn, i, "bad", 400, clock())
    d = make()
    d.step()
    assert spool.count_unreported(conn) == 3
    notify.deliver = True
    clock.advance(delivery.ALERT_RETRY_SECONDS + 1)
    d.step()
    assert spool.count_unreported(conn) == 0


def test_alerting_problems_never_stop_delivery(env):
    clock, _n, _b, make, conn = env
    def boom(*a):
        raise RuntimeError("mail system exploded")
    put(conn, clock, 2)
    d = delivery.Deliverer(conn, Graph(Outcome("permanent", 400, "x"), SENT), lambda: cfg(), boom, clock)
    res = d.step()
    assert (res.failed, res.sent) == (1, 1)


def test_no_notifier_means_no_alerts_but_everything_else_works(env):
    clock, _n, _b, make, conn = env
    (i,) = put(conn, clock)
    make(Outcome("permanent", 400, "x"), notify_=False).step()
    assert state(conn, i)["state"] == "failed"


# ------------------------------------------------------------------ owed alerts: backlog

def test_a_message_waiting_too_long_raises_one_backlog_alert(env):
    clock, notify, _b, make, conn = env
    put(conn, clock)
    d = make(*[Outcome("retry", 503, "down")] * 400)
    d.step()
    assert not [e for e, *_ in notify.sent if e == "queue_backlog"]
    for _ in range(40):
        clock.advance(120)
        d.pause_until = 0
        d.step()
    alerts = [x for x in notify.sent if x[0] == "queue_backlog"]
    assert len(alerts) == 1 and "oldest has been queued for" in alerts[0][2] and alerts[0][1] == "queue"


def test_no_backlog_alert_while_credentials_are_the_reason(env):
    clock, notify, _b, make, conn = env
    put(conn, clock)
    d = make(*[Outcome("auth", 401, "rejected")] * 400)
    for _ in range(60):
        clock.advance(120)
        d.step()
    assert not [e for e, *_ in notify.sent if e == "queue_backlog"] and any(e == "credentials_rejected" for e, *_ in notify.sent)


# ------------------------------------------------------------------ recovery and shutdown

def test_items_left_sending_by_a_dead_loop_are_picked_up_again(env):
    clock, _n, _b, make, conn = env
    (i,) = put(conn, clock)
    spool.claim_due(conn, clock(), 1)                                                         # claimed, then the process died
    d = make()
    assert d.step().sent == 0
    clock.advance(spool.STALE_SENDING_SECONDS + 1)
    assert d.step().sent == 1 and state(conn, i)["state"] == "sent"


def test_stopping_gives_back_whatever_was_not_started(env):
    clock, _n, box, make, conn = env
    ids = put(conn, clock, 3)
    d = make()
    d.stopping = True
    d.step()
    assert box["graph"].calls == [] and [state(conn, i)["state"] for i in ids] == ["queued"] * 3
    assert all(state(conn, i)["attempts"] == 0 for i in ids)


def test_the_run_loop_survives_a_failing_pass_and_stops_on_request(env):
    import threading
    clock, _n, _b, make, conn = env
    d = make()
    calls = []
    real = d.step

    def flaky():
        calls.append(1)
        if len(calls) == 1:
            raise RuntimeError("database is locked")
        stop.set()
        return real()
    d.step = flaky
    stop = threading.Event()
    d.run(stop, idle=0.01)
    assert len(calls) == 2


def test_backoff_table():
    assert [delivery.backoff(n) for n in (1, 2, 3, 4, 5, 6, 7, 50)] == [60, 300, 900, 3600, 14400, 43200, 43200, 43200]
    assert delivery.backoff(0) == 60
