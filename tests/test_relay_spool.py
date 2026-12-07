"""smtp-relay queue: atomic commit, claim, retry bookkeeping, retention, backpressure and the never-root rule."""
import os

import pytest

from uapp.plugins.smtp_relay import spool
from relayhelp import prep, raw


def put(conn, n_hidden=0, at=1000.0, retry_hours=48, subject="Scan"):
    rcpts = ["bob@example.org"] + [f"h{i}@example.org" for i in range(n_hidden)]
    p = prep(raw(subject=subject), rcpts=rcpts)
    return spool.enqueue(conn, p, "scan@contoso.com", "10.0.0.5", retry_hours, at)


# ------------------------------------------------------------------ safety

def test_database_is_private_created_lazily_and_incrementally_vacuumed(rl_ctx):
    assert not os.path.exists(spool.db_path(rl_ctx))
    conn = spool.connect(rl_ctx)
    assert oct(os.stat(spool.db_path(rl_ctx)).st_mode & 0o777) == "0o600"
    assert conn.execute("PRAGMA auto_vacuum").fetchone()[0] == 2
    assert conn.execute("PRAGMA synchronous").fetchone()[0] == 2                  # FULL: a 250 reply must survive power loss
    assert spool.meta_get(conn, "schema_version") == str(spool.SCHEMA_VERSION)


def test_root_never_opens_the_database(rl_ctx, monkeypatch):
    monkeypatch.delenv("UAPP_FAKE_SYSTEM")
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    with pytest.raises(spool.SpoolError, match="never opened as root"):
        spool.connect(rl_ctx)
    assert not os.path.exists(spool.db_path(rl_ctx))


def test_links_and_corruption_are_refused_clearly(rl_ctx, tmp_path):
    real = tmp_path / "elsewhere.db"
    real.write_bytes(b"")
    os.symlink(real, spool.db_path(rl_ctx))
    with pytest.raises(spool.SpoolError, match="symbolic link"):
        spool.connect(rl_ctx)
    os.unlink(spool.db_path(rl_ctx))
    open(spool.db_path(rl_ctx), "wb").write(b"not a database" * 100)
    with pytest.raises(spool.SpoolError, match="Cannot open the relay database"):
        spool.connect(rl_ctx)


def test_enabling_the_plugin_as_root_does_not_create_the_database(rl_ctx):
    from uapp.core import plugin_manager as pm
    pm.enable("smtp-relay", progress=lambda m: None)
    pm.upgrade("smtp-relay", progress=lambda m: None)
    assert not os.path.exists(spool.db_path(rl_ctx))


# ------------------------------------------------------------------ enqueue

def test_every_copy_of_a_message_is_committed_together(rl_conn):
    ids = put(rl_conn, n_hidden=2)
    assert len(ids) == 3
    rows = spool.list_items(rl_conn)
    assert len(rows) == 3 and {r["msg_id"] for r in rows} == {rows[0]["msg_id"]}
    assert sorted(tuple(r["rcpts"]) for r in rows) == [("bob@example.org",), ("h0@example.org",), ("h1@example.org",)]
    r = spool.get(rl_conn, ids[0])
    assert (r["state"], r["mailbox"], r["envelope_from"], r["peer"], r["attempts"], r["subject"]) == \
        ("queued", "scan@contoso.com", "scan@contoso.com", "10.0.0.5", 0, "Scan")
    assert r["next_try"] == 1000.0 and r["deadline"] == 1000.0 + 48 * 3600 and r["mime"].startswith(b"Received:")


def test_a_failure_part_way_through_commits_nothing(rl_conn, monkeypatch):
    p = prep(raw(), rcpts=["bob@example.org", "h@example.org"])
    p.copies[1].to = object()                                     # json.dumps fails on the SECOND copy, after the first insert
    with pytest.raises(Exception):
        spool.enqueue(rl_conn, p, "scan@contoso.com", "10.0.0.5", 48, 1000.0)
    assert spool.list_items(rl_conn) == [] and not rl_conn.in_transaction


def test_disk_errors_become_a_spool_error(rl_conn):
    rl_conn.execute("DROP TABLE items")
    with pytest.raises(spool.SpoolError, match="Could not save the message"):
        put(rl_conn)


# ------------------------------------------------------------------ backpressure

def test_room_counts_waiting_items_and_bytes(rl_conn):
    put(rl_conn, n_hidden=1)
    assert spool.room(rl_conn, max_items=3) is True
    assert spool.room(rl_conn, max_items=2) is False                                    # 2 waiting already
    assert spool.room(rl_conn, max_bytes=10) is False
    assert spool.room(rl_conn, max_bytes=10**9, incoming=10**9) is False
    spool.claim_due(rl_conn, 2000.0, 10)
    assert spool.room(rl_conn, max_items=2) is False                                    # 'sending' still occupies space
    for i in spool.list_items(rl_conn):
        spool.mark_sent(rl_conn, i["id"], 2001.0)
    assert spool.room(rl_conn, max_items=1) is True                                     # finished items do not


# ------------------------------------------------------------------ claim / outcomes

def test_claim_takes_only_due_items_oldest_first_and_marks_them_sending(rl_conn):
    a, = put(rl_conn, at=1000.0)
    b, = put(rl_conn, at=900.0)
    c, = put(rl_conn, at=5000.0)                                                         # not due yet
    got = spool.claim_due(rl_conn, 2000.0, 10)
    assert [g["id"] for g in got] == [b, a] and [g["attempts"] for g in got] == [1, 1]
    assert spool.get(rl_conn, a)["state"] == "sending" and spool.get(rl_conn, c)["state"] == "queued"
    assert spool.claim_due(rl_conn, 2000.0, 10) == []                                    # nothing is handed out twice
    assert len(spool.claim_due(rl_conn, 6000.0, 10)) == 1


def test_claim_respects_the_limit(rl_conn):
    for _ in range(5):
        put(rl_conn)
    assert len(spool.claim_due(rl_conn, 2000.0, 2)) == 2 and spool.stats(rl_conn, 2000.0)["queued"] == 3


def test_two_claimers_never_get_the_same_item(rl_conn, rl_ctx):
    for _ in range(20):
        put(rl_conn)
    other = spool.connect(rl_ctx)
    a = [i["id"] for i in spool.claim_due(rl_conn, 2000.0, 12)]
    b = [i["id"] for i in spool.claim_due(other, 2000.0, 12)]
    assert not set(a) & set(b) and len(a) == 12 and len(b) == 8


def test_sent_drops_the_body_and_clears_the_error(rl_conn):
    i, = put(rl_conn)
    spool.claim_due(rl_conn, 2000.0, 1)
    spool.mark_retry(rl_conn, i, 2100.0, "temporary", 503)
    spool.claim_due(rl_conn, 2200.0, 1)
    spool.mark_sent(rl_conn, i, 2300.0)
    r = spool.get(rl_conn, i)
    assert (r["state"], r["mime"], r["finished_at"], r["last_error"], r["last_code"]) == ("sent", None, 2300.0, "", None)


def test_retry_counts_the_attempt_unless_told_not_to(rl_conn):
    i, = put(rl_conn)
    spool.claim_due(rl_conn, 2000.0, 1)
    spool.mark_retry(rl_conn, i, 2100.0, "x" * 900, 429)
    r = spool.get(rl_conn, i)
    assert (r["state"], r["attempts"], r["next_try"], r["last_code"]) == ("queued", 1, 2100.0, 429) and len(r["last_error"]) == 500
    spool.claim_due(rl_conn, 2200.0, 1)
    spool.mark_retry(rl_conn, i, 2300.0, "credentials", 401, count_attempt=False)         # not this message's fault
    assert spool.get(rl_conn, i)["attempts"] == 1
    for _ in range(3):
        spool.claim_due(rl_conn, 9999.0, 1)
        spool.mark_retry(rl_conn, i, 0, "e", None, count_attempt=False)
    assert spool.get(rl_conn, i)["attempts"] >= 0                                         # never negative


def test_failed_keeps_the_body_and_is_owed_a_report(rl_conn):
    i, = put(rl_conn)
    spool.claim_due(rl_conn, 2000.0, 1)
    spool.mark_failed(rl_conn, i, "mailbox not found", 404, 2001.0)
    r = spool.get(rl_conn, i)
    assert (r["state"], r["alerted"], r["finished_at"]) == ("failed", 0, 2001.0) and r["mime"]
    assert [x["id"] for x in spool.unreported_failures(rl_conn)] == [i] and spool.count_unreported(rl_conn) == 1
    spool.mark_alerted(rl_conn, [i])
    assert spool.unreported_failures(rl_conn) == [] and spool.count_unreported(rl_conn) == 0


# ------------------------------------------------------------------ recovery

def test_stale_sending_items_are_queued_again_but_fresh_ones_are_left(rl_conn):
    old, fresh = put(rl_conn)[0], put(rl_conn)[0]
    spool.claim_due(rl_conn, 1000.0, 1)
    spool.claim_due(rl_conn, 1900.0, 1)
    assert spool.recover(rl_conn, at=1000.0 + spool.STALE_SENDING_SECONDS + 1) == 1
    assert spool.get(rl_conn, old)["state"] == "queued" and spool.get(rl_conn, fresh)["state"] == "sending"


def test_at_start_everything_still_sending_was_cut_off(rl_conn):
    put(rl_conn)
    put(rl_conn)
    spool.claim_due(rl_conn, 1000.0, 5)
    assert spool.recover_all(rl_conn, 1500.0) == 2 and spool.stats(rl_conn, 1500.0)["queued"] == 2


# ------------------------------------------------------------------ operator actions

def test_retry_failed_one_or_all_resets_the_clock_and_needs_a_kept_body(rl_conn):
    a, b, c = put(rl_conn)[0], put(rl_conn)[0], put(rl_conn)[0]
    spool.claim_due(rl_conn, 2000.0, 3)
    for i in (a, b, c):
        spool.mark_failed(rl_conn, i, "boom", 400, 2001.0)
    rl_conn.execute("UPDATE items SET mime=NULL WHERE id=?", (c,))
    assert spool.retry_failed(rl_conn, a, retry_hours=10, at=3000.0) == 1
    r = spool.get(rl_conn, a)
    assert (r["state"], r["attempts"], r["next_try"], r["deadline"], r["last_error"], r["alerted"]) == ("queued", 0, 3000.0, 3000.0 + 36000, "", 1)
    assert spool.retry_failed(rl_conn, retry_hours=10, at=3000.0) == 1                     # b only: c has no body left
    assert spool.get(rl_conn, c)["state"] == "failed"
    assert spool.retry_failed(rl_conn, a) == 0                                              # a is queued now, not failed


def test_retry_now_only_moves_a_queued_item_earlier(rl_conn):
    i = put(rl_conn, at=1000.0)[0]
    spool.claim_due(rl_conn, 1000.0, 1)
    spool.mark_retry(rl_conn, i, 99999.0, "later", 503)
    assert spool.retry_now(rl_conn, i, at=1500.0) and spool.get(rl_conn, i)["next_try"] == 1500.0
    spool.claim_due(rl_conn, 1500.0, 1)
    assert spool.retry_now(rl_conn, i, at=1600.0) is False                                  # sending: leave it alone


def test_make_due_brings_waiting_items_forward_but_not_other_states(rl_conn):
    a, b, c = put(rl_conn, at=1000.0)[0], put(rl_conn, at=1000.0)[0], put(rl_conn, at=1000.0)[0]
    spool.claim_due(rl_conn, 1000.0, 3)
    spool.mark_retry(rl_conn, a, 99999.0, "later", 503)
    spool.mark_failed(rl_conn, b, "x", 400, 1001.0)
    assert spool.make_due(rl_conn, at=2000.0) == 1
    assert spool.get(rl_conn, a)["next_try"] == 2000.0 and spool.get(rl_conn, b)["state"] == "failed"
    assert spool.get(rl_conn, c)["state"] == "sending"


def test_delete_refuses_an_item_that_is_being_sent(rl_conn):
    a, b = put(rl_conn)[0], put(rl_conn)[0]
    spool.claim_due(rl_conn, 2000.0, 1)
    assert spool.delete(rl_conn, a) is False and spool.get(rl_conn, a)
    assert spool.delete(rl_conn, b) is True and spool.get(rl_conn, b) is None and spool.delete(rl_conn, 999) is False


# ------------------------------------------------------------------ retention, stats, listing

def test_prune_removes_old_finished_items_only(rl_conn):
    ids = [put(rl_conn)[0] for _ in range(5)]
    spool.claim_due(rl_conn, 2000.0, 5)
    spool.mark_sent(rl_conn, ids[0], 1000.0)                  # ancient, sent
    spool.mark_failed(rl_conn, ids[1], "x", 400, 1000.0)      # ancient, failed
    spool.mark_sent(rl_conn, ids[2], 2000.0 + 86400 * 20)     # recent
    spool.mark_retry(rl_conn, ids[3], 5000.0, "x", 503)       # queued, however old
    assert spool.prune(rl_conn, keep_days=14, at=2000.0 + 86400 * 20) == 2
    assert [i for i in ids if spool.get(rl_conn, i)] == [ids[2], ids[3], ids[4]]


def test_stats(rl_conn):
    ids = [put(rl_conn, at=1000.0)[0] for _ in range(5)]
    spool.claim_due(rl_conn, 1000.0, 5)
    spool.mark_sent(rl_conn, ids[0], 1000.0)
    spool.mark_sent(rl_conn, ids[1], 900000.0)
    spool.mark_failed(rl_conn, ids[2], "x", 400, 900000.0)
    spool.mark_retry(rl_conn, ids[3], 2000.0, "x", 503)
    s = spool.stats(rl_conn, at=900100.0)
    assert (s["queued"], s["sending"], s["sent"], s["failed"], s["waiting"]) == (1, 1, 2, 1, 2)
    assert (s["sent_24h"], s["failed_24h"]) == (1, 1) and s["oldest_age"] == 900100.0 - 1000.0 and s["queued_bytes"] > 0
    assert spool.stats(rl_conn, 900100.0)["oldest_age"] is not None


def test_stats_of_an_empty_queue(rl_conn):
    s = spool.stats(rl_conn)
    assert (s["waiting"], s["oldest_age"], s["sent_24h"], s["queued_bytes"]) == (0, None, 0, 0)


def test_listing_is_newest_first_filterable_pageable_and_bodiless(rl_conn):
    ids = [put(rl_conn, subject=f"s{i}")[0] for i in range(7)]
    spool.claim_due(rl_conn, 2000.0, 2)
    rows = spool.list_items(rl_conn)
    assert [r["id"] for r in rows] == ids[::-1] and all("mime" not in r for r in rows)
    assert [r["id"] for r in spool.list_items(rl_conn, "sending")] == [ids[1], ids[0]]
    assert [r["id"] for r in spool.list_items(rl_conn, limit=3, offset=2)] == ids[::-1][2:5]
    assert len(spool.list_items(rl_conn, limit=10**6)) == 7


def test_signature_changes_with_the_queue_but_not_with_a_heartbeat(rl_conn):
    s0 = spool.signature(rl_conn)
    i = put(rl_conn)[0]
    s1 = spool.signature(rl_conn)
    spool.meta_set(rl_conn, "daemon", "heartbeat")
    assert s1 != s0 and spool.signature(rl_conn) == s1
    spool.claim_due(rl_conn, 2000.0, 1)
    spool.mark_sent(rl_conn, i, 2001.0)
    assert spool.signature(rl_conn) != s1
