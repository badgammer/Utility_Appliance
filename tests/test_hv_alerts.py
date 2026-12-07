"""Alert rules, their lifecycle, and the emails that are owed."""
import pytest

from uapp.plugins.hyperv_dashboard import alerts, ingest
import hvfix
import hvhelp
from hvfix import T0, TB

NOW = T0 + 100


@pytest.fixture
def world(hv_ctx, hv_conn, monkeypatch, tmp_path):
    "A polled world: the two-node cluster plus the standalone host, with the planted findings."
    hvhelp.world(monkeypatch, tmp_path)
    cfg = hvhelp.configure(hv_ctx)
    rt = hvhelp.runtime(hv_ctx, hv_conn, cfg)
    assert all(r.ok for r in rt.poll_once())
    return types_ns(conn=hv_conn, cfg=cfg, ctx=hv_ctx, rt=rt, monkeypatch=monkeypatch, tmp=tmp_path)


def types_ns(**kw):
    import types
    return types.SimpleNamespace(**kw)


def conds(w, now=NOW):
    return alerts.evaluate(w.conn, now, w.cfg)


def rules(cs):
    return sorted(c.rule for c in cs)


def refresh(w, **over):
    """Replace the fixture world with changes and poll again (the clock moves on so staleness rules can be tested)."""
    hvhelp.world(w.monkeypatch, w.tmp, **over)
    w.rt.poll_once()


# ------------------------------------------------------------------ rules
def test_a_healthy_world_has_only_the_planted_findings(world):
    cs = conds(world)
    # the cluster's planted findings, and the standalone host's own (an orphan disk and its change-tracking file on D:)
    assert rules(cs) == ["hidden_chain", "orphan_cbt", "orphan_cbt", "orphan_vhd", "orphan_vhd"]
    assert {c.severity for c in cs} == {"warning", "info"} and all(c.for_s == 2 * 3600 for c in cs)
    orphans = {c.label: c for c in cs if c.rule == "orphan_vhd"}
    assert set(orphans) == {"VMStorage03", "SA01 D:"}                                   # a local disk is named with its host
    assert orphans["VMStorage03"].details["paths"][0].endswith("ghost.vhdx") and orphans["SA01 D:"].details["paths"][0].endswith("old-test.vhdx")


def test_findings_are_withheld_when_a_node_is_not_polled_or_not_yet_inventoried(world):
    standalone = ["orphan_cbt", "orphan_vhd"]
    world.conn.execute("DELETE FROM node_status WHERE node='HV02'")
    still = conds(world)
    assert rules(still) == standalone and {c.label for c in still} == {"SA01 D:"}      # the cluster is withheld (HV02's VMs are invisible, so every
    #                                                                                     disk would look orphaned); the standalone host is judged on its own
    world.conn.execute("INSERT INTO node_status(node, host_id, reachable, checked) VALUES('HV02','hv02',1,1)")
    world.conn.execute("DELETE FROM collector_stat WHERE node='HV02' AND collector='vm_inventory'")
    assert rules(conds(world)) == standalone                                          # polled, but its VM list has not arrived yet
    ok, why = __import__("uapp.plugins.hyperv_dashboard.queries", fromlist=["x"]).coverage(world.conn, hvfix.CLUSTER_ID)
    assert not ok and "waiting for the first VM inventory from HV02" in why
    world.conn.execute("DELETE FROM node_status WHERE node='SA01'")
    assert rules(conds(world)) == []                                                  # now nothing can be judged anywhere


@pytest.mark.parametrize("free,severity", [(4 * TB, None), (int(0.14 * 10 * TB), "warning"), (int(0.07 * 10 * TB), "critical")])
def test_volume_space_thresholds(world, free, severity):
    refresh(world, **{"HV01/cluster_state": hvfix.cluster_state("HV01", free1=free)})
    got = [c for c in conds(world) if c.rule == "csv_space"]
    assert [c.severity for c in got] == ([severity] if severity else [])
    if severity:
        assert "VMStorage03" in got[0].message and "free" in got[0].message and got[0].for_s == 300 and got[0].event == "capacity"


def test_volume_offline_and_redirected_io(world):
    refresh(world, **{"HV01/cluster_state": hvfix.cluster_state("HV01", io2="FileSystemRedirected", csv2_state="Offline")})
    got = {c.rule: c for c in conds(world)}
    assert got["csv_state"].severity == "critical" and "Infrastructure_1 is Offline" in got["csv_state"].message
    assert got["csv_redirected"].severity == "warning" and got["csv_redirected"].for_s == 600 and "StorageSpaceRepair" in got["csv_redirected"].message
    world.conn.execute("UPDATE csv SET maintenance_mode=1")                           # maintenance mode redirects on purpose
    assert "csv_redirected" not in rules(conds(world))


def test_cluster_node_states(world):
    refresh(world, **{"HV01/cluster_state": hvfix.cluster_state("HV01", states=("Up", "Down"))})
    n = [c for c in conds(world) if c.rule == "cluster_node"]
    assert [(c.eid, c.severity, c.for_s) for c in n] == [("hv02", "critical", 60)]
    world.conn.execute("UPDATE host SET node_state='Paused', drain_status='Completed' WHERE host_id='hv02'")
    n = [c for c in conds(world) if c.rule == "cluster_node"]
    assert [(c.severity, c.for_s) for c in n] == [("info", 0)] and "maintenance" in n[0].message


def test_an_unreachable_node_is_one_alert_not_three(world):
    world.conn.execute("UPDATE host SET node_state='Down' WHERE host_id='hv02'")
    world.conn.execute("UPDATE node_status SET reachable=0, last_ok=?, last_contact=?, fail_count=5, last_error='did not answer in time', error_kind='timeout' WHERE node='HV02'", (NOW - 300, NOW - 300))
    world.conn.execute("UPDATE collector_stat SET fail_streak=9, last_ok=?, last_start=?, last_error='timed out' WHERE node='HV02'", (NOW - 300, NOW - 10))
    cs = conds(world)
    assert [c.rule for c in cs if c.rule in ("node_unreachable", "cluster_node", "collector_failing")] == ["node_unreachable"]
    c = next(c for c in cs if c.rule == "node_unreachable")
    assert c.severity == "critical" and c.eid == "hv02" and "HV02 is not answering" in c.message and "last answered 5m ago" in c.message


def test_a_node_is_unreachable_only_after_the_configured_silence(world):
    world.conn.execute("UPDATE node_status SET reachable=0, last_ok=?, last_contact=?, fail_count=2 WHERE node='HV02'", (NOW - 30, NOW - 30))
    assert "node_unreachable" not in rules(conds(world))
    world.conn.execute("UPDATE node_status SET last_ok=?, last_contact=? WHERE node='HV02'", (NOW - 120, NOW - 120))
    assert "node_unreachable" in rules(conds(world))
    world.conn.execute("UPDATE node_status SET reachable=0, last_ok=NULL, last_contact=NULL, fail_count=2 WHERE node='HV02'")          # never answered: needs 3 failures
    assert "node_unreachable" not in rules(conds(world))
    world.conn.execute("UPDATE node_status SET fail_count=3 WHERE node='HV02'")
    assert "node_unreachable" in rules(conds(world))


def test_vm_problems(world):
    crit = dict(hvfix.VMS["HV01"][0], state="PausedCritical", health="Critical")
    refresh(world, **{"HV01/vm_state": hvfix.vm_state("HV01", vms=[crit] + hvfix.VMS["HV01"][1:])})
    got = {(c.rule, c.label): c for c in conds(world)}
    assert got[("vm_critical", "web01")].severity == "critical" and got[("vm_critical", "web01")].for_s == 120
    refresh(world, **{"HV01/cluster_state": hvfix.cluster_state("HV01", group_state="Failed")})
    got = {(c.rule, c.label): c for c in conds(world)}
    assert got[("vm_group", "hidden01")].severity == "critical" and "Failed" in got[("vm_group", "hidden01")].message
    world.conn.execute("UPDATE vm SET cluster_group_state='PartialOnline' WHERE name='hidden01'")
    assert {(c.rule, c.severity) for c in conds(world) if c.rule == "vm_group"} == {("vm_group", "warning")}
    world.conn.execute("UPDATE vm SET removed_at=? WHERE name='hidden01'", (NOW,))
    assert "vm_group" not in rules(conds(world))                                      # a removed VM raises nothing


def test_storage_health_rules(world):
    refresh(world, **{"HV01/storage_health": hvfix.storage_health("HV01", disk_health="Warning", pool_health="Unhealthy", wear=93)})
    got = {c.rule: c for c in conds(world)}
    assert got["pool_health"].severity == "critical" and got["pdisk_health"].severity == "warning" and got["pdisk_wear"].for_s == 3600
    assert "on HV02" in got["pdisk_health"].message and got["pdisk_health"].event == "storage_health"
    assert len([c for c in conds(world) if c.rule == "pdisk_wear"]) == 4


def test_a_collector_that_keeps_failing_alerts_but_only_for_reachable_nodes(world):
    for _ in range(3):
        ingest.record_failure(world.conn, "HV01", "storage_health", "", NOW - 5, 900, "data", "storage report was empty", False)
    assert "collector_failing" not in rules(conds(world))                              # it worked a moment ago (in the poll that built this world)
    world.conn.execute("UPDATE collector_stat SET last_ok=? WHERE collector='storage_health'", (NOW - 1000,))
    got = [c for c in conds(world) if c.rule == "collector_failing"]
    assert len(got) == 1 and got[0].severity == "warning" and "storage_health on HV01" in got[0].message and "empty" in got[0].message
    world.conn.execute("UPDATE collector_stat SET last_start=? WHERE collector='storage_health'", (NOW - 3 * 3600,))
    assert "collector_failing" not in rules(conds(world))                              # nobody is retrying it any more: the alert clears
    world.conn.execute("UPDATE collector_stat SET last_start=?, last_ok=? WHERE collector='storage_health'", (NOW - 5, NOW - 60))
    assert "collector_failing" not in rules(conds(world))                              # it worked a minute ago: not "keeps failing"


# ------------------------------------------------------------------ lifecycle
def cond(**kw):
    base = dict(rule="r", event="capacity", etype="csv", eid="k1", severity="warning", label="VMStorage03", message="low", cluster_id=None, for_s=300)
    base.update(kw)
    return alerts.Cond(**base)


def open_alerts(conn):
    return [dict(r) for r in conn.execute("SELECT * FROM alert WHERE resolved_at IS NULL")]


def test_an_alert_opens_only_after_the_condition_has_lasted(hv_conn):
    assert alerts.apply(hv_conn, [cond()], 1000) == {"opened": 0, "resolved": 0} and open_alerts(hv_conn) == []
    assert alerts.apply(hv_conn, [cond()], 1299)["opened"] == 0
    assert alerts.apply(hv_conn, [cond()], 1300)["opened"] == 1
    a = open_alerts(hv_conn)[0]
    assert (a["severity"], a["event"], a["label"], a["first_seen"], a["notify_next"], a["notified_open_at"]) == ("warning", "capacity", "VMStorage03", 1300, 1300, None)
    assert alerts.apply(hv_conn, [cond()], 1400)["opened"] == 0 and len(open_alerts(hv_conn)) == 1       # not opened twice


def test_a_blip_restarts_the_clock(hv_conn):
    alerts.apply(hv_conn, [cond()], 1000)
    alerts.apply(hv_conn, [], 1200)                                                   # gone for one evaluation
    alerts.apply(hv_conn, [cond()], 1250)
    assert alerts.apply(hv_conn, [cond()], 1400)["opened"] == 0                       # only 150 s since it came back
    assert alerts.apply(hv_conn, [cond()], 1550)["opened"] == 1


def test_an_open_alert_resolves_a_minute_after_its_condition_goes(hv_conn):
    alerts.apply(hv_conn, [cond(for_s=0)], 1000)
    assert alerts.apply(hv_conn, [], 1030)["resolved"] == 0                           # wobbling around a threshold is one alert, not twenty
    assert alerts.apply(hv_conn, [cond(for_s=0)], 1040)["opened"] == 0
    assert alerts.apply(hv_conn, [], 1090)["resolved"] == 0
    assert alerts.apply(hv_conn, [], 1100)["resolved"] == 1
    assert open_alerts(hv_conn) == [] and hv_conn.execute("SELECT COUNT(*) FROM alert").fetchone()[0] == 1


def test_a_cleared_alert_can_open_again_as_a_new_one(hv_conn):
    alerts.apply(hv_conn, [cond(for_s=0)], 1000)
    alerts.apply(hv_conn, [], 1100)
    alerts.apply(hv_conn, [cond(for_s=0)], 2000)
    assert hv_conn.execute("SELECT COUNT(*) FROM alert").fetchone()[0] == 2 and len(open_alerts(hv_conn)) == 1


def test_escalation_is_announced_again_but_a_message_change_is_not(hv_conn):
    alerts.apply(hv_conn, [cond(for_s=0)], 1000)
    hv_conn.execute("UPDATE alert SET notified_open_at=1001, notify_next=NULL")
    alerts.apply(hv_conn, [cond(for_s=0, message="still low")], 1015)
    a = open_alerts(hv_conn)[0]
    assert a["message"] == "still low" and a["notified_open_at"] == 1001
    alerts.apply(hv_conn, [cond(for_s=0, severity="critical", message="very low")], 1030)
    a = open_alerts(hv_conn)[0]
    assert a["severity"] == "critical" and a["notified_open_at"] is None and a["notify_next"] == 1030


def test_acknowledge_marks_but_does_not_close(hv_conn):
    alerts.apply(hv_conn, [cond(for_s=0)], 1000)
    aid = open_alerts(hv_conn)[0]["alert_id"]
    assert alerts.acknowledge(hv_conn, aid, "cody", 1010) is True
    a = open_alerts(hv_conn)[0]
    assert (a["acknowledged"], a["ack_by"], a["ack_at"]) == (1, "cody", 1010)
    assert alerts.acknowledge(hv_conn, 999, "cody", 1010) is False


# ------------------------------------------------------------------ email
class Mail:
    def __init__(self, ok=True):
        self.ok, self.sent = ok, []

    def __call__(self, event, key, detail):
        self.sent.append((event, key, detail))
        return self.ok


def seed(conn, n=1, event="capacity", severity="warning", first=1000):
    for i in range(n):
        alerts.apply(conn, [cond(for_s=0, eid=f"k{i}", event=event, severity=severity, label=f"Vol{i}", message=f"Volume Vol{i} is low")], first)


def test_an_owed_alert_is_sent_once_with_its_label_and_message(hv_conn):
    seed(hv_conn)
    mail = Mail()
    out = alerts.deliver(hv_conn, mail, lambda e: True, 1010)
    assert out == [("VMStorage03" if False else "Vol0", "capacity", "sent")] and mail.sent == [("capacity", "Vol0", "- [warning] Vol0: Volume Vol0 is low")]
    assert alerts.deliver(hv_conn, mail, lambda e: True, 1020) == [] and len(mail.sent) == 1
    assert open_alerts(hv_conn)[0]["notified_open_at"] == 1010


def test_several_alerts_of_one_kind_go_as_one_digest(hv_conn):
    seed(hv_conn, 5)
    mail = Mail()
    out = alerts.deliver(hv_conn, mail, lambda e: True, 1010)
    assert len(out) == 5 and len(mail.sent) == 1
    event, key, detail = mail.sent[0]
    assert (event, key) == ("capacity", "5 alerts") and all(f"Vol{i}" in detail for i in range(5))
    assert {a["notified_open_at"] for a in open_alerts(hv_conn)} == {1010}


def test_different_kinds_are_not_merged(hv_conn):
    seed(hv_conn, 1, event="capacity")
    alerts.apply(hv_conn, [cond(for_s=0, rule="r2", event="node_unreachable", severity="critical", eid="hv02", etype="host", label="HV02", message="HV02 down")], 1000)
    mail = Mail()
    alerts.deliver(hv_conn, mail, lambda e: True, 1010)
    assert sorted(m[0] for m in mail.sent) == ["capacity", "node_unreachable"]


def test_a_failed_send_is_retried_in_five_minutes_and_dropped_after_a_day(hv_conn):
    seed(hv_conn)
    mail = Mail(ok=False)
    assert alerts.deliver(hv_conn, mail, lambda e: True, 1010) == [("Vol0", "capacity", "retry")]
    assert open_alerts(hv_conn)[0]["notify_next"] == 1010 + alerts.RETRY_SECONDS
    assert alerts.deliver(hv_conn, mail, lambda e: True, 1100) == [] and len(mail.sent) == 1          # backing off
    mail.ok = True
    assert alerts.deliver(hv_conn, mail, lambda e: True, 1400) == [("Vol0", "capacity", "sent")]
    seed(hv_conn, 1, first=5000)
    hv_conn.execute("UPDATE alert SET notified_open_at=NULL, first_seen=1000 WHERE alert_id=2 OR 1=0")
    hv_conn.execute("UPDATE alert SET notified_open_at=NULL, notify_next=NULL WHERE alert_id=1")
    assert alerts.deliver(hv_conn, Mail(ok=False), lambda e: True, 1000 + alerts.EXPIRE_SECONDS + 10) == [("Vol0", "capacity", "expired")]
    assert open_alerts(hv_conn)[0]["notified_open_at"] == 0


def test_an_event_that_is_switched_off_is_handled_not_retried_and_never_sends_an_all_clear(hv_conn):
    seed(hv_conn)
    mail = Mail()
    assert alerts.deliver(hv_conn, mail, lambda e: False, 1010) == [] and mail.sent == []
    assert open_alerts(hv_conn)[0]["notified_open_at"] == 0
    alerts.apply(hv_conn, [], 1200)                                                    # it clears
    assert alerts.deliver(hv_conn, mail, lambda e: True, 1300) == [] and mail.sent == []             # nobody was told it opened: no all-clear


def test_info_alerts_are_never_emailed(hv_conn):
    seed(hv_conn, severity="info")
    mail = Mail()
    alerts.deliver(hv_conn, mail, lambda e: True, 1010)
    assert mail.sent == [] and open_alerts(hv_conn)[0]["notified_open_at"] == 0


def test_the_all_clear_is_sent_only_if_the_alert_was(hv_conn):
    seed(hv_conn)
    mail = Mail()
    alerts.deliver(hv_conn, mail, lambda e: True, 1010)
    alerts.apply(hv_conn, [], 1100)                                                    # resolved
    out = alerts.deliver(hv_conn, mail, lambda e: True, 1110)
    assert out == [("Vol0", "resolved", "sent")]
    event, key, detail = mail.sent[-1]
    assert event == "resolved" and "cleared after 1m" in detail and "Volume Vol0 is low" in detail
    assert alerts.deliver(hv_conn, mail, lambda e: True, 1200) == []


def test_all_clears_are_digested_too_and_can_be_switched_off_separately(hv_conn):
    seed(hv_conn, 4)
    mail = Mail()
    alerts.deliver(hv_conn, mail, lambda e: True, 1010)
    alerts.apply(hv_conn, [], 1100)
    alerts.deliver(hv_conn, mail, lambda e: e != "resolved", 1110)
    assert len(mail.sent) == 1 and hv_conn.execute("SELECT COUNT(*) FROM alert WHERE notified_resolved_at IS NULL").fetchone()[0] == 0
    seed(hv_conn, 4, first=2000)
    alerts.deliver(hv_conn, mail, lambda e: True, 2010)
    alerts.apply(hv_conn, [], 2100)
    alerts.deliver(hv_conn, mail, lambda e: True, 2110)
    assert mail.sent[-1][0] == "resolved" and mail.sent[-1][1] == "4 alerts"


def test_settings_enabled_reads_the_core_notifications_page(hv_ctx):
    from uapp.core import notifications as n
    en = alerts.settings_enabled()
    assert en("capacity") is False                                                     # nothing configured: do not send
    s = n.default_settings()
    s.update(enabled=True, recipients=["a@b.co"], from_address="x@y.co")
    s["events"]["hyperv-dashboard.capacity"] = True
    n.save_settings(s)
    assert en("capacity") is True and en("findings") is False
    s["enabled"] = False
    n.save_settings(s)
    assert en("capacity") is False
