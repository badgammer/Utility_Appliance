"""The Hyper-V dashboard web UI: access control, every page against a populated database, forms, the node kit download."""
import io
import os
import re
import time
import zipfile

import pytest

from uapp.core import plugin_manager as pm, system
from uapp.core.web import create_app
from uapp.plugins.hyperv_dashboard import alerts, config, db, web
from uapp.plugins.hyperv_dashboard.ingest import Metrics
import hvfix
import hvhelp
from hvfix import T0

PW = "correct-horse-battery"
BASE = "/p/hyperv-dashboard"


@pytest.fixture
def ui(monkeypatch, tmp_path):
    pm.enable("hyperv-dashboard", progress=lambda m: None)
    ctx = pm.context("hyperv-dashboard")
    ctx.ensure_dirs()
    hvhelp.world(monkeypatch, tmp_path)
    app = create_app()
    c = app.test_client()
    assert c.post("/setup", data={"username": "admin", "password": PW, "confirm": PW}).status_code == 302
    assert c.post("/login", data={"username": "admin", "password": PW}).status_code == 302
    c.ctx, c.tmp, c.mp = ctx, tmp_path, monkeypatch
    return c


@pytest.fixture
def conn(ui):
    c = db.connect(ui.ctx)
    yield c
    c.close()


@pytest.fixture
def full(ui, conn):
    "The UI with a populated database: polled once, history for the charts, and the alerts opened (findings need no wait)."
    cfg = hvhelp.configure(ui.ctx, finding_hours=0)
    rt = hvhelp.runtime(ui.ctx, conn, cfg)
    assert all(r.ok for r in rt.poll_once())
    m = Metrics()
    for i in range(60):
        for host in ("hv01", "hv02"):
            m.put(conn, "host", host, "cpu_pct", T0 + i * 60, 20 + (i % 10), "%")
            m.put(conn, "host", host, "mem_used_pct", T0 + i * 60, 40 + (i % 5), "%")
        m.put(conn, "vm", "11111111-0000-0000-0000-000000000001", "cpu_pct", T0 + i * 60, 10 + i % 7, "%")
        m.put(conn, "vm", "11111111-0000-0000-0000-000000000001", "mem_assigned_mb", T0 + i * 60, 8192, "MB")
        m.put(conn, "vm", "11111111-0000-0000-0000-000000000001", "mem_demand_mb", T0 + i * 60, 5000 + i, "MB")
        m.put(conn, "csv", f"{hvfix.CLUSTER_ID}:Cluster Virtual Disk (VMStorage03)", "free_pct", T0 + i * 60, 40 - i * 0.01, "%")
    alerts.apply(conn, alerts.evaluate(conn, int(time.time()), cfg), int(time.time()))
    ui.cfg = cfg
    return ui


def tok(c):
    c.get("/account")
    with c.session_transaction() as s:
        return s["csrf_token"]


def post(c, path, **data):
    return c.post(BASE + path, data={"csrf_token": tok(c), **data}, follow_redirects=True)


def page(c, path, status=200):
    r = c.get(BASE + path)
    assert r.status_code == status, (path, r.status_code)
    return r.data.decode()


GETS = ["/", "/hosts", "/hosts/hv01", "/vms", "/vms/11111111-0000-0000-0000-000000000001", "/storage", "/findings", "/findings/export.csv",
        "/alerts", "/collectors", "/nodes", "/nodekit.zip", "/installer.ps1?mode=local", "/search?q=web"]


# ------------------------------------------------------------------ access control
def test_every_page_needs_login_and_posts_need_csrf(ui):
    anon = create_app().test_client()
    for path in GETS:
        r = anon.get(BASE + path)
        assert r.status_code == 302 and "/login" in r.headers["Location"], path
    for path in ("/nodes", "/nodes/test", "/alerts/1/ack"):
        assert anon.post(BASE + path, data={}).status_code == 302, path
        assert ui.post(BASE + path, data={"node": "x"}).status_code == 400, path


def test_nav_entry_and_dashboard_card(full):
    home = full.get("/").data.decode()
    assert 'href="/p/hyperv-dashboard/"' in home and "Hosts up" in home and "VMs running" in home and "Open dashboard" in home


# ------------------------------------------------------------------ overview
def test_an_unconfigured_appliance_says_what_to_do(ui):
    p = page(ui, "/")
    assert "No nodes are listed yet" in p and "Nothing has been collected yet" in p and f'href="{BASE}/nodes"' in p


def test_overview_shows_the_collector_state_and_the_world(full, monkeypatch):
    p = page(full, "/")
    assert "collector service is not running" in p
    monkeypatch.setattr(system, "unit_active", lambda name: True)
    p = page(full, "/")
    assert "collector service is not running" not in p and "HV-CL1" in p and "SA01" in p and "standalone host" in p
    assert re.search(r"3<span[^>]*> / 3</span></div><div class=\"stat-label\">hosts up", p) and "5<span" in p and "open alerts" in p
    assert 'id="hv-live"' in p and "hv-live-toggle" in p
    assert "Open alerts" in p and "disk file(s) not attached to any VM" in p


def test_overview_warns_about_cluster_hosts_that_are_not_listed(full, conn):
    conn.execute("DELETE FROM node_status WHERE node='HV02'")
    assert "cluster reports 1 host(s) that are not in the node list" in page(full, "/")


def test_overview_lists_nodes_that_stopped_answering(full, conn):
    conn.execute("UPDATE node_status SET reachable=0, last_error='did not answer in time' WHERE node='HV02'")
    p = page(full, "/")
    assert "Nodes that need attention" in p and "did not answer in time" in p and "unreachable" in p


# ------------------------------------------------------------------ hosts and VMs
def test_hosts_page_and_cluster_filter(full):
    p = page(full, "/hosts")
    assert all(n in p for n in ("HV01", "HV02", "SA01")) and "PowerEdge R650" in p and "<svg" in p
    p = page(full, f"/hosts?cluster={hvfix.CLUSTER_ID}")
    assert "/hosts/hv01" in p and "/hosts/sa01" not in p


def test_host_page_shows_facts_charts_vms_and_adapters(full, conn):
    p = page(full, "/hosts/hv01")
    assert "PowerEdge R650" in p and "SN-HV01" in p and "Windows Server 2022" in p and "Mellanox ConnectX-5" in p and "25 Gbps" in p
    assert p.count('class="hv-chart"') == 2 and "web01" in p and "db01" in p and "ConvergedSwitch" in p
    assert "Collectors for this node" in p
    p = page(full, "/hosts/hv01?range=7d")
    assert "<strong>7d</strong>" in p
    page(full, "/hosts/nope", 404)


def test_an_unreachable_host_says_why_on_its_page(full, conn):
    conn.execute("UPDATE node_status SET reachable=0, last_error='Sign-in was rejected' WHERE node='HV02'")
    p = page(full, "/hosts/hv02")
    assert "unreachable" in p and "Sign-in was rejected" in p


def test_vm_list_filters_and_sorts(full):
    p = page(full, "/vms")
    assert "6 VM(s)" in p and all(n in p for n in ("web01", "db01", "old01", "app01", "hidden01", "lab01"))
    assert "1 VM(s) match" in page(full, "/vms?q=web")
    assert "1 VM(s) match" in page(full, "/vms?q=10.0.0.22") and "db01" in page(full, "/vms?q=10.0.0.22")
    off = page(full, "/vms?state=off")
    assert "old01" in off and "web01" not in off
    hidden = page(full, "/vms?flag=hidden")
    assert "hidden01" in hidden and "web01" not in hidden and "hidden chain" in hidden
    assert "app01" in page(full, "/vms?host=hv02") and "web01" not in page(full, "/vms?host=hv02")
    busiest = page(full, "/vms?sort=cpu")
    assert busiest.index("db01") < busiest.index("web01")
    assert "match" in page(full, "/vms?state=bogus&sort=bogus&flag=bogus")             # unknown values are ignored, not an error
    assert "0 VM(s)" in page(full, "/vms?q=%25")                                     # a literal % matches nothing; it is not a wildcard


def test_vm_list_pages(full, monkeypatch):
    monkeypatch.setattr(web.queries, "PER_PAGE", 2)
    p = page(full, "/vms")
    assert "1&ndash;6 of 6" not in p
    from uapp.plugins.hyperv_dashboard import queries
    rows, total = queries.vms(full_conn(full), per_page=2, page=1)
    assert total == 6 and len(rows) == 2


def full_conn(c):
    return db.connect(c.ctx)


def test_vm_page_shows_the_chain_behind_a_disk_and_the_finding(full):
    p = page(full, "/vms/22222222-0000-0000-0000-000000000002")                        # hidden01
    assert "hidden chain" in p and "no checkpoints" in p and "hidden01_A1B2.avhdx" in p and "Differencing" in p and "hidden01.vhdx" in p
    assert "<ol" in p and "VMStorage03" in p
    ok = page(full, "/vms/11111111-0000-0000-0000-000000000001")                       # web01
    assert "Nothing to report" in ok and "10.0.0.21" in ok and "ConvergedSwitch" in ok and ok.count('class="hv-chart"') == 3
    page(full, "/vms/nope", 404)


def test_removed_vms_say_so(full, conn):
    conn.execute("UPDATE vm SET removed_at=? WHERE name='old01'", (int(time.time()) - 100,))
    assert "no longer reported" in page(full, "/vms/11111111-0000-0000-0000-000000000003")
    assert "old01" not in page(full, "/vms")


# ------------------------------------------------------------------ storage and findings
def test_storage_page_shows_volumes_health_and_the_s2d_link(full):
    p = page(full, "/storage")
    assert "VMStorage03" in p and "Infrastructure_1" in p and "Storage Spaces Direct" in p and "Mirror" in p and "S2D on HV-CL1" in p
    assert "hv-bar" in p and "10.0 TB" in p and "Physical disks" in p and "SSD" in p
    assert "redirected I/O" not in p


def test_storage_page_flags_trouble(full, conn):
    conn.execute("UPDATE csv SET io_mode='FileSystemRedirected', redirected_reason='StorageSpaceRepair', free_bytes=100 WHERE name LIKE '%Infrastructure_1)'")
    conn.execute("UPDATE physical_disk SET health='Unhealthy', operational='Lost Communication' WHERE disk_id='{pd-HV02-1}'")
    p = page(full, "/storage")
    assert "redirected I/O" in p and "StorageSpaceRepair" in p and 'class="crit"' in p and "Lost Communication" in p


def test_findings_page_lists_the_planted_problems(full):
    p = page(full, "/findings")
    assert "hidden01" in p and "ghost.vhdx" in p and "ghost.vhdx.rct" in p and "480.0 GB" in p.replace("480 GB", "480.0 GB")
    assert "Download as CSV" in p and "withheld" not in p


def test_findings_are_withheld_for_an_incomplete_cluster_and_say_why(full, conn):
    conn.execute("DELETE FROM node_status WHERE node='HV02'")
    p = page(full, "/findings")
    assert "findings are withheld" in p and "HV02 is not in the node list" in p and "ghost.vhdx" not in p


def test_csv_export_and_formula_injection(full):
    r = full.get(BASE + "/findings/export.csv?kind=orphans")
    assert r.mimetype == "text/csv" and "attachment" in r.headers["Content-Disposition"]
    lines = r.data.decode().strip().splitlines()
    assert lines[0].startswith("volume,path,size_bytes") and "ghost.vhdx" in lines[1] and len(lines) == 3
    assert lines[2].startswith("SA01 D:,D:\\VMs\\old-test\\old-test.vhdx")                          # largest first; the standalone host's is named with its host
    assert full.get(BASE + "/findings/export.csv?kind=bogus").status_code == 400
    assert web._csv_safe("=cmd|' /C calc'!A0") == "'=cmd|' /C calc'!A0" and web._csv_safe("@x") == "'@x" and web._csv_safe("plain") == "plain" and web._csv_safe(None) == ""


# ------------------------------------------------------------------ alerts
def test_alerts_page_and_acknowledge(full, conn):
    p = page(full, "/alerts")
    assert "Open (5)" in p and "hidden01" in p and "waiting to send" in p and "not emailed" in p and "Acknowledge" in p
    assert "Alerts (1)" in p                                                           # the tab counts warning and critical, not info
    aid = conn.execute("SELECT alert_id FROM alert WHERE rule_key='hidden_chain'").fetchone()[0]
    assert b"Acknowledged." in post(full, f"/alerts/{aid}/ack").data
    p = page(full, "/alerts")
    assert "acknowledged by admin" in p and p.count("Acknowledge</button>") == 4
    assert b"no longer open" in post(full, "/alerts/9999/ack").data
    assert conn.execute("SELECT COUNT(*) FROM audit_log WHERE action='alert.acknowledge' AND actor='admin'").fetchone()[0] == 1


# ------------------------------------------------------------------ collectors
def test_collectors_page_shows_timing_failures_and_slow_pollers(full, conn):
    conn.execute("UPDATE collector_stat SET avg_ms=7000 WHERE node='HV01' AND collector='vm_state'")
    conn.execute("INSERT INTO collector_run(collector, tier, target_host, started_at, duration_ms, success, error) VALUES('vm_state','fast','HV01',?,5,0,'timeout: did not answer')", (int(time.time()),))
    p = page(full, "/collectors")
    assert "host_state" in p and "vhd_scan" in p and "slow for its interval" in p and "did not answer" in p and "answering" in p


# ------------------------------------------------------------------ nodes (settings)
def form(**over):
    f = {"nodes": "HV01\nHV02\nSA01", "endpoint": "HvDashCollector", "auth": "ntlm", "ssl": "on", "verify_tls": "on", "username": "CORP\\svc", "password": "", "ca_pem": ""}
    f.update({k: str(v) for k, v in config.DEFAULTS.items() if k in config.LIMITS})
    f.update(over)
    return f


def test_nodes_page_never_shows_the_saved_password(ui):
    cfg = config.load(ui.ctx)
    cfg.update(nodes=["HV01"], username="CORP\\svc", password="hunter2-secret")
    config.save(ui.ctx, cfg)
    p = page(ui, "/nodes")
    assert "hunter2-secret" not in p and "saved; leave blank to keep it" in p and "CORP\\svc" in p and "HV01" in p


def test_saving_settings_keeps_the_password_unless_a_new_one_is_given(ui):
    cfg = config.load(ui.ctx)
    cfg.update(password="old-secret")
    config.save(ui.ctx, cfg)
    assert b"Saved." in post(ui, "/nodes", **form(fast_interval=20)).data
    saved = config.load(ui.ctx)
    assert saved["nodes"] == ["HV01", "HV02", "SA01"] and saved["fast_interval"] == 20 and saved["password"] == "old-secret" and saved["username"] == "CORP\\svc"
    post(ui, "/nodes", **form(password="new-secret"))
    assert config.load(ui.ctx)["password"] == "new-secret"
    with db.connect(ui.ctx) as c:
        assert c.execute("SELECT COUNT(*) FROM audit_log WHERE action='settings.save'").fetchone()[0] == 2


def test_invalid_settings_are_reported_and_keep_what_was_typed(ui):
    r = post(ui, "/nodes", **form(nodes="http://bad host", fast_interval=2, csv_warn_pct=5, csv_crit_pct=10))
    html = r.data.decode()
    assert "Not valid host names: http://bad" in html and "between 5 and 300" in html
    assert 'name="fast_interval" value="2"' in html and re.search(r'<textarea id="f-nodes"[^>]*>http://bad\nhost</textarea>', html)       # what was typed, not what was saved
    assert config.load(ui.ctx)["nodes"] == []                                           # nothing was saved


def test_node_test_button_reports_success_and_each_failure(ui):
    cfg = config.load(ui.ctx)
    cfg.update(nodes=["HV01", "HV02"], username="u", password="p")
    config.save(ui.ctx, cfg)
    hvhelp.world(ui.mp, ui.tmp, **{"HV02/host_state": "auth: HV02 rejected the sign-in. Check the username and password."})
    assert b"Connected to HV01 through the endpoint" in post(ui, "/nodes/test", node="HV01").data
    r = post(ui, "/nodes/test", node="HV02")
    assert b"HV02 rejected the sign-in" in r.data
    assert b"not in the saved list" in post(ui, "/nodes/test", node="NOPE").data
    cfg["password"] = ""
    config.save(ui.ctx, cfg)
    assert b"Enter and save the connect account" in post(ui, "/nodes/test", node="HV01").data


def test_the_node_kit_downloads_as_a_zip_with_windows_line_endings(ui):
    r = ui.get(BASE + "/nodekit.zip")
    assert r.mimetype == "application/zip"
    z = zipfile.ZipFile(io.BytesIO(r.data))
    names = set(z.namelist())
    assert {"HvDash-NodeKit/Install-HvDashNode.ps1", "HvDash-NodeKit/SETUP.md", "HvDash-NodeKit/HvDash.Node/HvDash.Node.psm1",
            "HvDash-NodeKit/HvDash.Node/HvDash.Node.psd1", "HvDash-NodeKit/HvDash.Node/RoleCapabilities/HvDashCollector.psrc",
            "HvDash-NodeKit/tools/Invoke-HvDashProbe.ps1"} <= names
    psm1 = z.read("HvDash-NodeKit/HvDash.Node/HvDash.Node.psm1")
    assert b"\r\n" in psm1 and b"\n" not in psm1.replace(b"\r\n", b"")
    assert r.data == ui.get(BASE + "/nodekit.zip").data                                  # the same bytes every time


# ------------------------------------------------------------------ search, escaping, failure
def test_search_finds_vms_hosts_and_volumes(full):
    p = page(full, "/search?q=web")
    assert "web01" in p and '/vms/11111111-0000-0000-0000-000000000001' in p
    assert "HV01" in page(full, "/search?q=hv01") and "VMStorage03" in page(full, "/search?q=VMStorage")
    assert "No matches" in page(full, "/search?q=zzzz-nothing") and "Type a VM name" in page(full, "/search")


def test_everything_from_the_nodes_is_escaped(full, conn):
    evil = '<img src=x onerror=alert(1)>'
    conn.execute("UPDATE vm SET name=?, primary_ip=? WHERE name='web01'", (evil, '"><script>alert(2)</script>'))
    conn.execute("UPDATE host SET os_version=?, model=? WHERE host_id='hv01'", (evil, evil))
    conn.execute("UPDATE node_status SET last_error=? WHERE node='HV01'", (evil,))
    conn.execute("UPDATE csv SET redirected_reason=?, io_mode='FileSystemRedirected'", (evil,))
    conn.execute("UPDATE alert SET message=? WHERE rule_key='hidden_chain'", (evil,))
    for path in ("/", "/vms", "/vms/11111111-0000-0000-0000-000000000001", "/hosts", "/hosts/hv01", "/storage", "/alerts", "/collectors", "/nodes", "/search?q=img"):
        p = page(full, path)
        assert "<img src=x" not in p and "<script>alert(2)" not in p, path
    assert "&lt;img src=x" in page(full, "/vms")


def test_an_unusable_database_is_a_clear_503_and_the_frame_survives(ui):
    path = db.db_path(ui.ctx)
    for ext in ("", "-wal", "-shm"):
        if os.path.exists(path + ext):
            os.unlink(path + ext)
    open(path, "wb").write(b"junk" * 100)
    for p in ("/", "/vms", "/storage", "/alerts", "/nodes"):
        r = ui.get(BASE + p)
        assert r.status_code == 503 and b"The dashboard's database could not be used" in r.data and b"Cannot open the dashboard database" in r.data, p
    assert ui.get("/").status_code == 200                                               # the rest of the appliance still works


def test_the_live_refresh_script_is_on_the_live_pages_only(full):
    for p in ("/", "/hosts", "/vms", "/storage"):
        html = page(full, p)
        assert 'id="hv-live"' in html and "X-HV-Live" in html, p
    assert "X-HV-Live" not in page(full, "/findings")


# ------------------------------------------------------------------ a single host (not in a cluster)
@pytest.fixture
def single_ui(ui, conn):
    cfg = hvhelp.configure(ui.ctx, nodes=["SA01"], finding_hours=0)
    rt = hvhelp.runtime(ui.ctx, conn, cfg)
    assert all(r.ok for r in rt.poll_once())
    return ui


def test_the_storage_page_shows_a_single_hosts_disks(single_ui):
    p = page(single_ui, "/storage")
    assert "Volumes" in p and "SA01 C:" in p and "SA01 D:" in p and "Local disk" in p and "system drive" in p
    assert "2.0 TB" in p and "hv-bar" in p and '<td class="small">Storage Spaces Direct' not in p
    assert "Physical disks" not in p                                                    # none reported for it in this world
    assert "behind a hardware RAID controller" in p and "On Storage Spaces Direct, check" not in p


def test_the_findings_page_covers_a_single_host_and_does_not_withhold_it(single_ui):
    p = page(single_ui, "/findings")
    assert "old-test.vhdx" in p and "SA01 D:" in p and "withheld" not in p
    assert "folders listed on the Nodes page" in p


def test_the_overview_for_a_single_host(single_ui, monkeypatch):
    monkeypatch.setattr(system, "unit_active", lambda name: True)
    p = page(single_ui, "/")
    assert "SA01" in p and "standalone host" in p and re.search(r"1<span[^>]*> / 1</span></div><div class=\"stat-label\">hosts up", p)
    assert "not in the node list" not in p and "cluster reports" not in p


def test_the_nodes_page_shows_what_will_be_searched_and_saves_extra_folders(single_ui):
    p = page(single_ui, "/nodes")
    assert "Disk files on a host that is not in a cluster" in p and "<strong>SA01</strong> is searched in:" in p and "D:\\VMs" in p
    assert re.search(r'<textarea id="f-scan"[^>]*>\s*</textarea>', p)
    assert b"Saved." in post(single_ui, "/nodes", **form(nodes="SA01", scan_folders="E:\\Hyper-V\n"))\
        .data and config.load(single_ui.ctx)["scan_folders"] == ["E:\\Hyper-V"]
    assert "E:\\Hyper-V" in page(single_ui, "/nodes")


def test_a_bad_folder_is_refused_and_what_was_typed_is_kept(single_ui):
    html = post(single_ui, "/nodes", **form(nodes="SA01", scan_folders="D:\\ok\nC:\\Windows\\System32")).data.decode()
    assert "Folders to search" in html and "operating-system location" in html and "C:\\Windows\\System32" in html
    assert config.load(single_ui.ctx)["scan_folders"] == []


def test_a_host_that_is_not_in_a_cluster_is_never_called_unlisted(single_ui):
    from uapp.plugins.hyperv_dashboard import queries
    with db.connect(single_ui.ctx) as c:
        assert queries.unlisted_hosts(c) == []


# ------------------------------------------------------------------ the one-file installer download
LOCAL_Q = "mode=local&https=1&dns=HV01&ip=10.0.0.5&allow_from=10.0.0.9"
DOMAIN_Q = "mode=domain&connect_group=CORP%5CHvDash-Collectors&gmsa=CORP%5Csvc-hvdash-run%24"


def test_the_installer_downloads_as_a_script_with_the_settings_and_the_kit_inside(ui):
    from uapp.plugins.hyperv_dashboard import installer as I
    r = ui.get(f"{BASE}/installer.ps1?{LOCAL_Q}")
    assert r.status_code == 200 and r.mimetype == "text/plain"
    assert r.headers["Content-Disposition"] == "attachment; filename=Install-HvDash.ps1"
    assert r.headers["Cache-Control"] == "no-store" and r.headers["X-Content-Type-Options"] == "nosniff"
    body = r.data
    body.decode("ascii")
    assert b"\n" not in body.replace(b"\r\n", b"") and body.startswith(b"#requires -Version 5.1 -RunAsAdministrator")
    params, errors = I.parse({"mode": "local", "https": "1", "dns": "HV01", "ip": "10.0.0.5", "allow_from": "10.0.0.9"})
    version = pm.get("hyperv-dashboard").version
    assert errors == [] and body == I.build(params, plugin_version=version)               # exactly what the generator makes, stamped with this plugin's version
    assert f"plugin {version}".encode() in body
    assert b"DnsName = @('hv01')" in body and b"AllowFrom = '10.0.0.9'" in body
    assert body.count(b"@'\r\n") == 1


def test_the_domain_installer_download(ui):
    r = ui.get(f"{BASE}/installer.ps1?{DOMAIN_Q}")
    assert r.status_code == 200 and b"ConnectGroup = 'CORP\\HvDash-Collectors'" in r.data and b"RunAsGmsa = 'CORP\\svc-hvdash-run$'" in r.data
    assert b"Local = $true" not in r.data


def test_the_kit_zip_and_the_installer_carry_the_same_kit(ui):
    import base64, re
    from uapp.plugins.hyperv_dashboard import installer as I
    z = ui.get(BASE + "/nodekit.zip").data
    assert z == I.kit_zip()
    script = ui.get(f"{BASE}/installer.ps1?{LOCAL_Q}").data.decode()
    embedded = base64.b64decode(re.search(r"\$payload = @'\r\n(.*?)\r\n'@", script, re.S).group(1).replace("\r\n", ""))
    assert embedded == z


@pytest.mark.parametrize("query,needle", [
    ("", "Choose a workgroup host or a domain host"), ("mode=nonsense", "Choose a workgroup host or a domain host"),
    ("mode=local&https=1&dns=10.0.0.5", "looks like an IP address"), ("mode=local&https=1&allow_from=0.0.0.0/0", "every address"),
    ("mode=local&https=1&ip=fe80::1%25eth0", "zone suffix"), ("mode=local&connect_user=bad%20name", "Connect account name"),
    ("mode=domain", "Enter the group allowed to connect"), ("mode=domain&connect_group=NoDomain&gmsa=X%5CY", "DOMAIN\\Group"),
])
def test_bad_input_sends_you_back_to_the_form_with_the_reason_and_no_script(ui, query, needle):
    r = ui.get(f"{BASE}/installer.ps1?{query}")
    assert r.status_code == 302 and r.headers["Location"].endswith("/nodes#install") and "attachment" not in r.headers.get("Content-Disposition", "")
    follow = ui.get(f"{BASE}/installer.ps1?{query}", follow_redirects=True)
    assert follow.status_code == 200 and needle in follow.data.decode()


def test_hostile_input_is_never_echoed_unescaped_and_never_produces_a_download(ui):
    for q in ("mode=local&https=1&dns=%3Cscript%3Ealert(1)%3C/script%3E", "mode=local&connect_user=%27%3B%20calc%20%23",
              "mode=domain&connect_group=%3Cimg%20src%3Dx%3E%5Cg&gmsa=C%5Cs"):
        r = ui.get(f"{BASE}/installer.ps1?{q}", follow_redirects=True)
        html = r.data.decode()
        assert r.status_code == 200 and "<script>alert(1)</script>" not in html and "<img src=x>" not in html and "Content-Disposition" not in r.headers


def nodes_as(ui, host):
    """The Nodes page as seen when the browser reached the appliance at `host`. (The session cookie belongs to a host name, so sign in under it.)"""
    base = f"http://{host}"
    assert ui.post("/login", data={"username": "admin", "password": PW}, base_url=base).status_code == 302
    r = ui.get(BASE + "/nodes", base_url=base)
    assert r.status_code == 200, (host, r.status_code)
    return r.data.decode()


def allow_value(html):
    return re.search(r'name="allow_from" value="([^"]*)"', html).group(1)


def test_the_nodes_page_has_both_forms_and_suggests_the_appliances_own_address_as_the_only_allowed_one(ui):
    p = nodes_as(ui, "10.0.0.9")
    assert 'id="install"' in p and p.count('action="/p/hyperv-dashboard/installer.ps1"') == 2
    assert 'name="mode" value="local"' in p and 'name="mode" value="domain"' in p and "Download Install-HvDash.ps1" in p
    assert allow_value(p) == "10.0.0.9"
    assert allow_value(nodes_as(ui, "10.0.0.9:8443")) == "10.0.0.9"                      # a port is dropped
    assert allow_value(nodes_as(ui, "[fd00::9]:8443")) == "fd00::9"
    for host in ("uapp.corp.example.com", "localhost", "uapp.corp.example.com:8443"):
        assert allow_value(nodes_as(ui, host)) == "", host                              # a name is not an address: leave it blank for the operator to fill in
    assert "HvDash-NodeKit.zip" in p and "-ExtractTo" in p


def test_the_prefilled_address_is_what_the_download_then_contains(ui):
    suggested = allow_value(nodes_as(ui, "10.0.0.9"))
    r = ui.get(f"{BASE}/installer.ps1?mode=local&https=1&allow_from={suggested}")
    assert b"AllowFrom = '10.0.0.9'" in r.data and b"only accepts 10.0.0.9" in r.data


def test_a_download_is_recorded_and_does_not_depend_on_the_database(ui, conn):
    assert ui.get(f"{BASE}/installer.ps1?{LOCAL_Q}").status_code == 200 and ui.get(f"{BASE}/installer.ps1?{DOMAIN_Q}").status_code == 200
    rows = [(r["actor"], r["action"], r["target"]) for r in conn.execute("SELECT actor, action, target FROM audit_log WHERE action='installer.download' ORDER BY audit_id")]
    assert rows == [("admin", "installer.download", "local https"), ("admin", "installer.download", "domain")]
    conn.close()
    path = db.db_path(ui.ctx)
    for ext in ("", "-wal", "-shm"):
        if os.path.exists(path + ext):
            os.unlink(path + ext)
    open(path, "wb").write(b"junk" * 100)
    r = ui.get(f"{BASE}/installer.ps1?{LOCAL_Q}")
    assert r.status_code == 200 and r.data.startswith(b"#requires")                       # the page needs the database; getting the script does not



# ------------------------------------------------------------------ why a node shows no data, and the certificate check
import hvcert  # noqa: E402


@pytest.fixture
def tls_ui(ui, conn, tmp_path):
    """The UI configured for a host that is really a TLS server on 127.0.0.1 (certificate checking OFF, as it was in the lab)."""
    made = hvcert.make(["hvhost"], ["127.0.0.1"])
    srv = hvcert.TlsServer(*made.write(tmp_path))
    cfg = config.load(ui.ctx)
    cfg.update(nodes=["127.0.0.1"], port=srv.port, ssl=True, verify_tls=False, username="u", password="p")
    config.save(ui.ctx, cfg)
    ui.made, ui.srv = made, srv
    yield ui
    srv.close()


def post_cert(c, path, **data):
    return c.post(BASE + path, data={"csrf_token": tok(c), **data})


def test_the_certificate_report_shows_what_the_host_presents_and_what_to_do(tls_ui):
    r = post_cert(tls_ui, "/nodes/cert", node="127.0.0.1")
    html = r.data.decode()
    assert r.status_code == 200 and "Certificate of 127.0.0.1" in html and "Not accepted" in html
    assert tls_ui.made.pem.strip().splitlines()[1] in html and "hvhost" in html and "127.0.0.1 <span class=\"badge badge-ok\">is in the certificate" in html
    from uapp.plugins.hyperv_dashboard import certs
    assert certs.fingerprint(tls_ui.made.der) in html and "self-signed" in html
    assert "Trust this certificate" in html and "SHA-256 fingerprint:" in html
    assert "Nothing was sent to the host but the start of a TLS handshake" in html
    assert "Certificate checking is currently <strong>off</strong>" in html


def test_trusting_saves_the_certificate_audits_it_and_the_report_then_says_accepted(tls_ui, conn):
    from uapp.plugins.hyperv_dashboard import certs
    fp = certs.fingerprint(tls_ui.made.der)
    r = tls_ui.post(BASE + "/nodes/cert/trust", data={"csrf_token": tok(tls_ui), "node": "127.0.0.1", "fingerprint": fp, "confirm": "1"}, follow_redirects=True)
    assert b"Trusted. The appliance will now accept the certificate of 127.0.0.1" in r.data and b"Certificate checking is still off" in r.data
    assert certs.fingerprint(tls_ui.made.der)[:23] in r.data.decode()                                       # the Nodes page now lists what is trusted
    assert config.load(tls_ui.ctx)["ca_pem"] == tls_ui.made.pem
    row = conn.execute("SELECT actor, target FROM audit_log WHERE action='certificate.trust'").fetchone()
    assert row["actor"] == "admin" and fp in row["target"] and "127.0.0.1" in row["target"]
    again = post_cert(tls_ui, "/nodes/cert", node="127.0.0.1").data.decode()
    assert "Accepted: the appliance trusts this certificate" in again and "Trust this certificate" not in again and "including this one" in again
    post_cert(tls_ui, "/nodes/cert/trust", node="127.0.0.1", fingerprint=fp, confirm="1")                     # twice is harmless
    assert config.load(tls_ui.ctx)["ca_pem"] == tls_ui.made.pem


def test_trusting_is_refused_without_the_confirmation_or_for_a_certificate_that_is_not_the_one_shown(tls_ui):
    from uapp.plugins.hyperv_dashboard import certs
    fp = certs.fingerprint(tls_ui.made.der)
    r = tls_ui.post(BASE + "/nodes/cert/trust", data={"csrf_token": tok(tls_ui), "node": "127.0.0.1", "fingerprint": fp}, follow_redirects=True)
    assert b"Tick the box to confirm" in r.data and config.load(tls_ui.ctx)["ca_pem"] == ""
    other = certs.fingerprint(hvcert.make(["other"]).der)
    r = tls_ui.post(BASE + "/nodes/cert/trust", data={"csrf_token": tok(tls_ui), "node": "127.0.0.1", "fingerprint": other, "confirm": "1"}, follow_redirects=True)
    assert b"is not the one you were shown" in r.data and b"Nothing was saved" in r.data and config.load(tls_ui.ctx)["ca_pem"] == ""


def test_a_certificate_for_other_addresses_cannot_be_trusted_even_by_posting_directly(ui, conn, tmp_path):
    from uapp.plugins.hyperv_dashboard import certs
    wrong = hvcert.make(["hvhost"], ["10.9.9.9"])
    srv = hvcert.TlsServer(*wrong.write(tmp_path))
    try:
        cfg = config.load(ui.ctx)
        cfg.update(nodes=["127.0.0.1"], port=srv.port, username="u", password="p")
        config.save(ui.ctx, cfg)
        html = post_cert(ui, "/nodes/cert", node="127.0.0.1").data.decode()
        assert "127.0.0.1 is not one of the names or addresses in the certificate (it has: hvhost, 10.9.9.9)" in html and "Trust this certificate" not in html
        r = ui.post(BASE + "/nodes/cert/trust", data={"csrf_token": tok(ui), "node": "127.0.0.1", "fingerprint": certs.fingerprint(wrong.der), "confirm": "1"}, follow_redirects=True)
        assert b"cannot be trusted this way" in r.data and config.load(ui.ctx)["ca_pem"] == ""
    finally:
        srv.close()


def test_the_certificate_pages_only_connect_to_listed_nodes_and_need_login_and_csrf(tls_ui):
    anon = create_app().test_client()
    for path in ("/nodes/cert", "/nodes/cert/trust"):
        assert anon.post(BASE + path, data={"node": "127.0.0.1"}).status_code == 302
        assert tls_ui.post(BASE + path, data={"node": "127.0.0.1"}).status_code == 400
    for path in ("/nodes/cert", "/nodes/cert/trust"):
        r = tls_ui.post(BASE + path, data={"csrf_token": tok(tls_ui), "node": "10.255.255.1", "fingerprint": "AA", "confirm": "1"}, follow_redirects=True)
        assert b"not in the saved list" in r.data                                                           # an address typed into the request is never contacted
    cfg = config.load(tls_ui.ctx)
    cfg["ssl"] = False
    config.save(tls_ui.ctx, cfg)
    assert b"HTTPS is switched off" in tls_ui.post(BASE + "/nodes/cert", data={"csrf_token": tok(tls_ui), "node": "127.0.0.1"}, follow_redirects=True).data


def test_a_host_that_cannot_be_reached_gets_a_message_page_not_an_error(tls_ui):
    cfg = config.load(tls_ui.ctx)
    cfg["port"] = hvcert.closed_port()
    config.save(tls_ui.ctx, cfg)
    r = post_cert(tls_ui, "/nodes/cert", node="127.0.0.1")
    assert r.status_code == 200 and b"nothing is listening there" in r.data and b"Trust this certificate" not in r.data


def test_trusting_one_certificate_does_not_remove_another_already_saved(tls_ui):
    from uapp.plugins.hyperv_dashboard import certs
    earlier = hvcert.make(["earlier"])
    cfg = config.load(tls_ui.ctx)
    cfg["ca_pem"] = earlier.pem
    config.save(tls_ui.ctx, cfg)
    post_cert(tls_ui, "/nodes/cert/trust", node="127.0.0.1", fingerprint=certs.fingerprint(tls_ui.made.der), confirm="1")
    assert certs.pem_to_ders(config.load(tls_ui.ctx)["ca_pem"]) == [earlier.der, tls_ui.made.der]


def test_the_nodes_page_has_a_check_certificate_button_per_host_and_warns_when_checking_is_off(tls_ui):
    p = tls_ui.get(BASE + "/nodes").data.decode()
    assert p.count('action="/p/hyperv-dashboard/nodes/cert"') == 1 and "Check certificate" in p
    assert "Certificate checking is <strong>off</strong>" in p and "Line breaks, indentation and a missing header or footer are forgiven" in p


def test_a_pasted_certificate_with_damaged_line_breaks_is_saved_clean_through_the_form(ui):
    made = hvcert.make(["h"], ["10.0.0.5"])
    r = post(ui, "/nodes", **form(ca_pem=hvcert.damage(made.pem, "wrap20")))
    assert b"Saved." in r.data and config.load(ui.ctx)["ca_pem"] == made.pem
    bad = post(ui, "/nodes", **form(ca_pem=made.pem[:-60]))
    assert b"CA certificate:" in bad.data and b"damaged" in bad.data or b"END CERTIFICATE" in bad.data


# ---- honest node state on the pages
@pytest.fixture
def failing_ui(ui, conn, monkeypatch):
    """A listed host whose every collector replies with an error from the node: reachable, but nothing arrives."""
    from uapp.core import system
    monkeypatch.setattr(system, "unit_active", lambda name: True)
    cfg = hvhelp.configure(ui.ctx, nodes=["SA01"])
    hvhelp.world(ui.mp, ui.tmp, **{f"SA01/{c}": "collector: Get-HvDashHostState on SA01 failed: Access is denied" for c in
                                   ("host_state", "vm_state", "host_info", "host_volumes", "vm_inventory", "cluster_state", "storage_health")})
    rt = hvhelp.runtime(ui.ctx, conn, cfg)
    rt.poll_once()
    db.write_heartbeat(conn, {"ts": time.time(), "problem": "", "ok": 0, "failed": 7})
    return ui


def test_the_overview_nodes_and_collectors_pages_do_not_call_a_failing_node_answering(failing_ui):
    for path in ("/", "/nodes", "/collectors"):
        html = page(failing_ui, path)
        assert "answering, but no data is arriving" in html and "Access is denied" in html, path
        assert ">answering<" not in html, path                                                       # the bare, reassuring word is gone
    assert "Nodes that need attention" in page(failing_ui, "/") and "Nothing has been collected yet: see" in page(failing_ui, "/")


def test_the_hosts_page_lists_a_node_that_has_no_host_data_so_there_is_something_to_see(failing_ui):
    html = page(failing_ui, "/hosts")
    assert "Listed nodes with no host data yet" in html and "SA01" in html and "Access is denied" in html and "answering, but no data is arriving" in html


def test_the_plugins_dashboard_card_and_health_say_it_too(failing_ui):
    from uapp.plugins.hyperv_dashboard.plugin import Plugin
    h = Plugin().health(failing_ui.ctx)
    assert h["status"] == "warn" and "SA01 answering but sending no data" in h["detail"] and "Access is denied" in h["detail"]


def test_a_cluster_host_the_cluster_reports_but_that_sends_nothing_is_not_shown_as_up(ui, conn, monkeypatch):
    from uapp.core import system
    monkeypatch.setattr(system, "unit_active", lambda name: True)
    cfg = hvhelp.configure(ui.ctx, nodes=["HV01", "HV02"])
    hvhelp.world(ui.mp, ui.tmp, **{f"HV02/{c}": "collector: the service is not running" for c in
                                   ("host_state", "vm_state", "host_info", "host_volumes", "vm_inventory", "cluster_state", "storage_health", "vhd_scan")})
    hvhelp.runtime(ui.ctx, conn, cfg).poll_once()
    html = page(ui, "/hosts")
    assert "no data" in html and "the service is not running" in html
    host_page = page(ui, "/hosts/hv02")
    assert "answers, but no data is arriving from it" in host_page


# ------------------------------------------------------------------ the installer form starts from the host that is listed
def installer_form_values(c, base="http://10.0.0.9"):
    import re as _re
    assert c.post("/login", data={"username": "admin", "password": PW}, base_url=base).status_code == 302
    html = c.get(BASE + "/nodes", base_url=base).data.decode()
    return tuple(_re.search(rf'id="{i}" name="{n}" value="([^"]*)"', html).group(1) for i, n in (("i-dns", "dns"), ("i-ip", "ip")))


def test_the_installer_form_starts_from_the_address_or_name_the_one_listed_host_is_reached_by(ui):
    cfg = config.load(ui.ctx)
    cfg["nodes"] = ["172.18.0.19"]
    config.save(ui.ctx, cfg)
    assert installer_form_values(ui) == ("", "172.18.0.19")                                   # listed by address: the certificate must carry it
    cfg["nodes"] = ["HVTEMP-01"]
    config.save(ui.ctx, cfg)
    assert installer_form_values(ui) == ("HVTEMP-01", "")
    cfg["nodes"] = ["HV01", "HV02"]
    config.save(ui.ctx, cfg)
    assert installer_form_values(ui) == ("", "")                                              # several hosts: one script cannot be right for all, so do not guess
    cfg["nodes"] = []
    config.save(ui.ctx, cfg)
    assert installer_form_values(ui) == ("", "")
    cfg["nodes"] = ["172.18.0.19"]
    config.save(ui.ctx, cfg)
    assert "filled in from the host you listed" in ui.get(BASE + "/nodes", base_url="http://10.0.0.9").data.decode()


def test_the_prefilled_address_ends_up_in_the_downloaded_script(ui):
    cfg = config.load(ui.ctx)
    cfg["nodes"] = ["172.18.0.19"]
    config.save(ui.ctx, cfg)
    _dns, ip = installer_form_values(ui)
    r = ui.get(f"{BASE}/installer.ps1?mode=local&https=1&ip={ip}&allow_from=10.0.0.9")
    assert b"IPAddress = '172.18.0.19'" in r.data and b"creates a self-signed certificate for: 172.18.0.19" in r.data


# ------------------------------------------------------------------ a scan that never worked must not read as a clean volume
@pytest.fixture
def findings_ui(ui, conn):
    cfg = hvhelp.configure(ui.ctx, nodes=["SA01"], finding_hours=0)
    hvhelp.world(ui.mp, ui.tmp, **{"SA01/vhd_scan": "collector: Get-HvDashVhdScan on SA01 failed: Argument types do not match"})
    hvhelp.runtime(ui.ctx, conn, cfg).poll_once()
    return ui


def test_the_findings_page_says_the_list_cannot_be_trusted_and_why(findings_ui):
    html = findings_ui.get(BASE + "/findings").data.decode()
    assert "have not been read successfully, so an empty list below does not mean nothing is wrong" in html
    assert "SA01 D:: the last attempt failed: Get-HvDashVhdScan on SA01 failed: Argument types do not match" in html and BASE + "/collectors" in html


def test_a_clean_scan_shows_no_notice(ui, conn):
    cfg = hvhelp.configure(ui.ctx, nodes=["SA01"], finding_hours=0)
    hvhelp.runtime(ui.ctx, conn, cfg).poll_once()
    html = ui.get(BASE + "/findings").data.decode()
    assert "have not been read successfully" not in html and "old-test.vhdx" in html


