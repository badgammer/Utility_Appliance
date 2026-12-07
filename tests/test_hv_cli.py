"""uappctl run hyperv-dashboard ...: the console commands."""
import os

import pytest

from uapp.core import system
from uapp.plugins.hyperv_dashboard import alerts, cli, config, db
import hvfix
import hvhelp


@pytest.fixture
def env(hv_ctx, monkeypatch, tmp_path):
    hvhelp.world(monkeypatch, tmp_path)
    hvhelp.configure(hv_ctx, finding_hours=0)
    return hv_ctx


def out(capsys):
    c = capsys.readouterr()
    return c.out, c.err


def test_commands_refuse_to_run_as_root(hv_ctx, monkeypatch, capsys):
    monkeypatch.delenv("UAPP_FAKE_SYSTEM")
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    for fn in (cli.status, cli.poll, cli.test_node, cli.alerts_cmd, cli.findings):
        assert fn(hv_ctx, []) == 2
    assert "sudo uappctl run hyperv-dashboard" in out(capsys)[1]


def test_poll_runs_every_collector_and_prints_the_timings(env, capsys):
    assert cli.poll(env, []) == 0
    o, e = out(capsys)
    assert "Polling 3 node(s) once" in o and o.count("  ok ") == 23 and "FAILED" not in o
    assert "host_state" in o and "vhd_scan" in o and "node-side" in o and "23 call(s), 0 problem(s). Now known: 3 host(s), 6 VM(s), 4 volume(s)." in o


def test_poll_reports_failures_by_kind_and_exits_nonzero(env, monkeypatch, tmp_path, capsys):
    hvhelp.world(monkeypatch, tmp_path, **{"HV02/host_state": "auth: HV02 rejected the sign-in", "HV02/vm_state": "network: connection refused"})
    assert cli.poll(env, []) == 1
    o, _ = out(capsys)
    assert "FAILED  HV02" in o and "[auth] HV02 rejected the sign-in" in o and "[network] connection refused" in o and "2 problem(s)" in o


def test_poll_says_when_the_data_layer_refused_a_report(env, monkeypatch, tmp_path, capsys):
    assert cli.poll(env, []) == 0
    out(capsys)
    empty = hvfix.env("storage_health", {"pools": [], "virtual_disks": [], "physical_disks": [], "jobs": []}, "HV01")
    hvhelp.world(monkeypatch, tmp_path, **{"HV01/storage_health": empty})
    assert cli.poll(env, ["--only", "storage_health"]) == 1
    o, _ = out(capsys)
    assert "REFUSED HV01" in o and "run-as account" in o


def test_poll_only_and_bad_arguments(env, capsys):
    assert cli.poll(env, ["--only", "host_state"]) == 0
    o, _ = out(capsys)
    assert o.count("  ok ") == 3 and "vm_state" not in o
    assert cli.poll(env, ["--only", "bogus"]) == 2 and "Unknown collector(s): bogus" in out(capsys)[1]


def test_poll_without_settings_says_what_is_missing(hv_ctx, capsys):
    assert cli.poll(hv_ctx, []) == 1 and "No nodes are listed" in out(capsys)[1]
    cfg = config.load(hv_ctx)
    cfg["nodes"] = ["HV01"]
    config.save(hv_ctx, cfg)
    assert cli.poll(hv_ctx, []) == 1 and "username and password are not set" in out(capsys)[1]


def test_test_node(env, monkeypatch, tmp_path, capsys):
    assert cli.test_node(env, ["HV01"]) == 0
    assert "Connected to HV01" in out(capsys)[0]
    assert cli.test_node(env, []) == 0                                                  # defaults to the first node
    hvhelp.world(monkeypatch, tmp_path, **{"HV02/host_state": "endpoint: HV02 has no 'HvDashCollector' endpoint."})
    assert cli.test_node(env, ["HV02"]) == 1
    assert "FAILED [endpoint]" in out(capsys)[1]
    cfg = config.load(env)
    cfg["password"] = ""
    config.save(env, cfg)
    assert cli.test_node(env, ["HV01"]) == 1 and "connect account is not set" in out(capsys)[1]


def test_status_shows_nodes_and_collector_timings(env, capsys):
    cli.poll(env, [])
    out(capsys)
    assert cli.status(env, []) == 0
    o, _ = out(capsys)
    assert "Collector: NOT RUNNING (uapp-plugin-hyperv-dashboard-collector.service)" in o and "no heartbeat yet" in o
    assert "3 host(s), 6 VM(s) (5 running), 4 volume(s)" in o and "answering" in o and "UNREACHABLE" not in o and "storage_health" in o


def test_status_names_the_reason_when_idle(hv_ctx, capsys):
    assert cli.status(hv_ctx, []) == 0
    assert "IDLE: No nodes are listed yet" in out(capsys)[0]


def test_alerts_and_findings_listings(env, capsys):
    cli.poll(env, [])
    with db.connect(env) as conn:
        alerts.apply(conn, alerts.evaluate(conn, hvhelp.Clock()() , config.load(env)), int(hvhelp.Clock()()))
    out(capsys)
    assert cli.alerts_cmd(env, []) == 0
    o, _ = out(capsys)
    assert "[warning ]" in o and "hidden01" in o and "[info    ]" in o
    assert cli.findings(env, []) == 0
    o, _ = out(capsys)
    lines = o.strip().splitlines()
    assert lines[0] == "kind\tvolume\tsize\tmodified\tpath"
    assert any(l.startswith("orphan-disk\tVMStorage03\t480") and l.endswith("ghost.vhdx") for l in lines)
    assert any(l.startswith("orphan-cbt\t") for l in lines) and any(l.startswith("hidden-chain\t") and l.endswith("hidden01") for l in lines)


def test_alerts_listing_when_there_are_none(env, capsys):
    assert cli.alerts_cmd(env, []) == 0 and "No open alerts." in out(capsys)[0]


def test_the_commands_are_registered_in_the_manifest():
    from uapp.core import plugin_manager as pm
    m = pm.discover()["hyperv-dashboard"]
    assert set(m.raw["commands"]) == {"status", "poll", "test-node", "alerts", "findings"} and all(c["run_as"] == "service" for c in m.raw["commands"].values())
    assert system.fake()
