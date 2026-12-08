"""Finding out WHY a node shows no data: honest node states, a failing collector that does not look healthy, certificates that can be understood and
fixed, a host listed by address that is still matched to its volumes, and tolerance for stray output. These came from a first real connection to a Windows
host, where the pages said 'answering' while nothing at all arrived."""
import pytest

from uapp.plugins.hyperv_dashboard import alerts, certs, config, db, ingest, queries
from uapp.plugins.hyperv_dashboard.certs import CertError
import hvcert
import hvfix
import hvhelp
from hvfix import T0
from hvcert import damage, make

NOW = T0 + 100


def one(conn, sql, *a):
    r = conn.execute(sql, a).fetchone()
    return dict(r) if r else None


def node(conn, name):
    return next(n for n in queries.nodes(conn, [name]))


def ok(conn, n, c, now, host_id=None):
    ingest.record_success(conn, n, c, "", now, 40, 10, 200, host_id=host_id)


def fail(conn, n, c, now, kind="collector", msg="boom", connectivity=False):
    ingest.record_failure(conn, n, c, "", now, 9, kind, msg, connectivity)


# ================================================================== a node is only "answering" when data arrives
def test_a_node_that_replies_with_errors_is_NOT_called_answering(hv_conn):
    fail(hv_conn, "HV01", "host_state", NOW, "collector", "Get-HvDashHostState on HV01 failed: Access is denied")
    n = node(hv_conn, "HV01")
    assert n["state"] == "no_data" and n["label"] == "answering, but no data is arriving" and n["attention"] is True and n["css"] == "err"
    assert n["reachable"] == 1 and n["has_host"] is False
    assert n["reason"] == "host_state: Get-HvDashHostState on HV01 failed: Access is denied"
    assert n["problems"][0]["kind"] == "collector" and n["last_ok"] is None and n["last_contact"] == NOW


def test_a_failed_collector_does_not_refresh_last_ok_nor_clear_what_it_said(hv_conn):
    ok(hv_conn, "HV01", "host_state", NOW - 1000, host_id="hv01")
    fail(hv_conn, "HV01", "vm_state", NOW, "protocol", "returned something that is not JSON")
    r = one(hv_conn, "SELECT last_ok, last_contact, reachable FROM node_status")
    assert (r["last_ok"], r["last_contact"], r["reachable"]) == (NOW - 1000, NOW, 1)            # contact, yes; success, no
    assert one(hv_conn, "SELECT last_error FROM collector_stat WHERE collector='vm_state'")["last_error"] == "returned something that is not JSON"


@pytest.mark.parametrize("steps,state", [
    ([], "unpolled"),
    ([("fail", "host_state", True)], "unreachable"),
    ([("ok", "host_state"), ("ok", "vm_state")], "ok"),
    ([("ok", "host_state"), ("ok", "vm_state"), ("fail", "vm_state", False)], "ok"),           # one blip after it worked is not a problem yet
    ([("ok", "host_state"), ("fail", "vm_state", False)], "degraded"),                         # but a collector that has NEVER worked is one at once
    ([("ok", "host_state"), ("fail", "vm_state", False), ("fail", "vm_state", False)], "degraded"),
    ([("fail", "host_state", False)], "no_data"),
    ([("ok", "vm_state")], "checking"),                                                        # replied, but host data has not arrived yet
    ([("fail", "host_state", False), ("ok", "host_state")], "ok"),                             # recovers
    ([("ok", "host_state"), ("fail", "host_state", True)], "unreachable"),
])
def test_node_states(hv_conn, steps, state):
    t = NOW
    for step in steps:
        t += 10
        if step[0] == "ok":
            ok(hv_conn, "HV01", step[1], t, host_id="hv01")
        else:
            fail(hv_conn, "HV01", step[1], t, "network" if step[2] else "collector", "x", step[2])
    assert node(hv_conn, "HV01")["state"] == state


def test_has_host_only_once_host_data_exists(hv_conn):
    ok(hv_conn, "HV01", "host_state", NOW, host_id="hv01")
    assert node(hv_conn, "HV01")["has_host"] is False                                          # claimed, but no host row yet
    ingest.apply(hv_conn, ingest.Metrics(), hvfix.host_state("HV01"), "HV01", NOW)
    assert node(hv_conn, "HV01")["has_host"] is True


def test_problems_list_host_state_first_and_say_what_each_failure_was(hv_conn):
    for c in ("vm_inventory", "host_state", "cluster_state"):
        fail(hv_conn, "HV01", c, NOW, "collector", f"{c} broke")
    assert [p["collector"] for p in node(hv_conn, "HV01")["problems"]] == ["host_state", "cluster_state", "vm_inventory"]
    assert node(hv_conn, "HV01")["reason"] == "host_state: host_state broke (and 2 more)"


# ================================================================== the pages say so
@pytest.fixture
def world(hv_ctx, hv_conn, monkeypatch, tmp_path):
    hvhelp.world(monkeypatch, tmp_path)
    cfg = hvhelp.configure(hv_ctx)
    return hvhelp.runtime(hv_ctx, hv_conn, cfg), hv_conn, cfg, hv_ctx, monkeypatch, tmp_path


def test_the_whole_story_a_node_whose_collectors_all_fail(world):
    """Every collector of HV02 returns an error from the node. Reachable, but nothing arrives. It must not be shown as healthy anywhere."""
    rt, conn, cfg, ctx, mp, tmp = world
    err = "collector: Get-HvDashHostState on HV02 failed: The WS-Management service cannot process the request"
    hvhelp.world(mp, tmp, **{f"HV02/{c}": err for c in ("host_state", "vm_state", "host_info", "host_volumes", "vm_inventory", "cluster_state", "storage_health", "vhd_scan")})
    rt.poll_once()
    hv02 = node(conn, "HV02")
    assert hv02["state"] == "no_data" and hv02["has_host"] is False and "WS-Management" in hv02["reason"]
    assert node(conn, "HV01")["state"] == "ok"
    # HV01's cluster report names HV02, so a row for it exists, saying "up" (what the cluster thinks) with no numbers: that must not look healthy
    by_name = {h["name"]: h for h in queries.hosts(conn)}
    assert by_name["HV02"]["status"] == "no data" and by_name["HV02"]["css"] == "err" and "WS-Management" in by_name["HV02"]["node_reason"] and by_name["HV02"]["cpu_pct"] is None
    assert by_name["HV01"]["status"] == "up" and by_name["SA01"]["status"] == "up"
    assert queries.host(conn, "hv02")["status"] == "no data"
    from uapp.plugins.hyperv_dashboard.plugin import Plugin
    from uapp.core import system
    mp.setattr(system, "unit_active", lambda name: True)
    db.write_heartbeat(conn, {"ts": __import__("time").time(), "problem": "", "ok": 1, "failed": 0})
    h = Plugin().health(ctx)
    assert h["status"] == "warn" and "HV02 answering but sending no data" in h["detail"] and "WS-Management" in h["detail"]


def test_status_command_prints_the_real_state_and_the_reason(world, capsys):
    from uapp.plugins.hyperv_dashboard import cli
    rt, conn, cfg, ctx, mp, tmp = world
    hvhelp.world(mp, tmp, **{"HV02/host_state": "collector: the cluster service is not running"})
    rt.poll_once(only={"host_state"})
    cli.status(ctx, [])
    out = capsys.readouterr().out
    assert "ANSWERING, BUT NO DATA IS ARRIVING" in out and "the cluster service is not running" in out and "HV01" in out


# ================================================================== VMs of a host whose VM list cannot be read are not deleted
def test_vms_of_a_host_whose_vm_state_fails_are_not_swept_even_if_other_collectors_succeed(hv_conn):
    ingest.apply(hv_conn, ingest.Metrics(), hvfix.vm_state("HV01"), "HV01", T0)
    ok(hv_conn, "HV01", "vm_state", T0, host_id="hv01")
    later = T0 + 5000
    ok(hv_conn, "HV01", "host_state", later, host_id="hv01")                                   # the node keeps answering other collectors...
    fail(hv_conn, "HV01", "vm_state", later)                                                   # ...but the VM list cannot be read
    assert ingest.sweep(hv_conn, later) == 0
    assert hv_conn.execute("SELECT COUNT(*) FROM vm WHERE removed_at IS NOT NULL").fetchone()[0] == 0


def test_and_they_are_swept_once_the_vm_list_is_read_again_and_is_really_shorter(hv_conn):
    ingest.apply(hv_conn, ingest.Metrics(), hvfix.vm_state("HV01"), "HV01", T0)
    ok(hv_conn, "HV01", "vm_state", T0, host_id="hv01")
    later = T0 + 5000
    ingest.apply(hv_conn, ingest.Metrics(), hvfix.vm_state("HV01", vms=hvfix.VMS["HV01"][:2]), "HV01", later)
    ok(hv_conn, "HV01", "vm_state", later, host_id="hv01")
    assert ingest.sweep(hv_conn, later) == 1


def test_a_node_that_answered_with_an_error_recently_is_not_unreachable(world):
    rt, conn, cfg, ctx, mp, tmp = world
    conn.execute("INSERT INTO node_status(node, host_id, reachable, checked, last_ok, last_contact, fail_count) VALUES('HV02','hv02',0,1,?,?,1)", (NOW - 3000, NOW - 20))
    assert "node_unreachable" not in {c.rule for c in alerts.evaluate(conn, NOW, cfg)}          # it replied (with an error) 20 s ago: it is not "gone"
    conn.execute("UPDATE node_status SET last_contact=? WHERE node='HV02'", (NOW - 3000,))
    assert "node_unreachable" in {c.rule for c in alerts.evaluate(conn, NOW, cfg)}


def test_an_older_database_gets_last_contact_and_keeps_its_history(hv_ctx):
    db.connect(hv_ctx).close()
    import sqlite3
    raw = sqlite3.connect(db.db_path(hv_ctx))
    raw.execute("INSERT INTO node_status(node, host_id, reachable, checked, last_ok) VALUES('HV01','hv01',1,1,12345)")
    raw.execute("ALTER TABLE node_status DROP COLUMN last_contact")
    raw.execute("PRAGMA user_version = 2")
    raw.commit()
    raw.close()
    conn = db.connect(hv_ctx)
    assert one(conn, "SELECT last_ok, last_contact FROM node_status") == {"last_ok": 12345, "last_contact": 12345}
    assert conn.execute("PRAGMA user_version").fetchone()[0] == db.SCHEMA_VERSION
    conn.close()
    db.connect(hv_ctx).close()


# ================================================================== a host listed by ADDRESS is still matched to its volumes
def listed_by_address(rt, ctx, mp, tmp, mapping):
    """Fixture files for a node listed by an address live in a folder of that name; the node still reports its own name inside."""
    import shutil
    root = str(tmp / "fixtures")
    for ip, name in mapping.items():
        shutil.copytree(f"{root}/{name}", f"{root}/{ip}", dirs_exist_ok=True)
    cfg = hvhelp.configure(ctx, nodes=list(mapping))
    rt.reload(cfg)
    return cfg


def test_short_name_does_not_cut_an_address_at_its_first_dot():
    from uapp.plugins.hyperv_dashboard.model import is_address, short_name
    assert short_name("172.18.0.19") == "172.18.0.19" and short_name("fd00::5") == "fd00::5" and short_name("HV01.corp.example.com") == "hv01"
    assert short_name("HV01") == "hv01" and short_name("") == "" and short_name(None) == ""
    assert is_address("10.0.0.1") and is_address("::1") and is_address("[fd00::1]") and not is_address("hv01") and not is_address("10.0.0") and not is_address("")


def test_a_single_host_listed_by_address_is_scanned_and_its_findings_found(world):
    rt, conn, cfg, ctx, mp, tmp = world
    listed_by_address(rt, ctx, mp, tmp, {"172.18.0.19": "sa01"})
    results = rt.poll_once()
    assert all(r.ok for r in results), [(r.task.collector, r.error.message) for r in results if not r.ok]
    scans = [r for r in results if r.task.collector == "vhd_scan"]
    assert [(r.task.node, r.task.args) for r in scans] == [("172.18.0.19", {"Folder": [r"D:\VMs"]})]          # before the fix: no scan at all
    assert conn.execute("SELECT COUNT(*) FROM vhd_file").fetchone()[0] == 3
    assert [r["path"] for r in queries.findings(conn)["orphans"]] == [r"D:\VMs\old-test\old-test.vhdx"]
    n = node(conn, "172.18.0.19")
    assert n["state"] == "ok" and n["host_id"] == "sa01" and n["host_name"] == "SA01" and n["has_host"] is True


def test_cluster_nodes_listed_by_address_get_their_volumes_scanned_on_the_owner(world):
    rt, conn, cfg, ctx, mp, tmp = world
    listed_by_address(rt, ctx, mp, tmp, {"10.0.0.1": "hv01", "10.0.0.2": "hv02"})
    results = rt.poll_once()
    assert all(r.ok for r in results)
    assert sorted((r.task.node, r.task.target.split(":", 1)[1]) for r in results if r.task.collector == "vhd_scan") == \
        [("10.0.0.1", "Cluster Virtual Disk (VMStorage03)"), ("10.0.0.2", "Cluster Virtual Disk (Infrastructure_1)")]
    assert queries.findings(conn)["clusters"][0]["complete"] is True


def test_a_node_listed_by_address_is_not_mistaken_for_a_name_the_cluster_reports(world):
    rt, conn, cfg, ctx, mp, tmp = world
    listed_by_address(rt, ctx, mp, tmp, {"10.0.0.1": "hv01"})
    rt.poll_once()
    assert [u["name"] for u in queries.unlisted_hosts(conn)] == ["HV02"]                         # HV02 is in the cluster but not listed: said so
    assert rt.build_topology().cluster_of == {"10.0.0.1": hvfix.CLUSTER_ID}


# ================================================================== stray output from a cmdlet does not hide the answer
class _Out:
    pass


def test_extra_output_objects_do_not_hide_the_collectors_answer(caplog):
    from uapp.plugins.hyperv_dashboard import transport as tp
    env = '{"schema":1,"collector":"host_state","node":"H","data":{}}'
    assert tp.pick_envelope_text([env], "Get-X", "H") == env                                       # the normal case is untouched
    with caplog.at_level("WARNING", logger="hyperv-dashboard"):
        assert tp.pick_envelope_text(["warning text", env], "Get-X", "H") == env
        assert tp.pick_envelope_text([env, 42], "Get-X", "H") == env
        assert tp.pick_envelope_text([_Out(), "  " + env, "tail"], "Get-X", "H").strip() == env
    assert caplog.text.count("returned 3 objects; using the JSON envelope") == 1 or "using the JSON envelope" in caplog.text


def test_when_none_of_the_output_is_the_answer_the_error_says_what_came_back():
    from uapp.plugins.hyperv_dashboard import transport as tp
    with pytest.raises(tp.TransportError) as e:
        tp.pick_envelope_text(["The WinRM service restarted.", 7, _Out()], "Get-HvDashHostState", "HV01")
    assert e.value.kind == "protocol" and "returned 3 objects and none of them is the collector's JSON" in e.value.message
    assert "str: 'The WinRM service restarted.'" in e.value.message and "int: '7'" in e.value.message and "_Out" in e.value.message


# ================================================================== certificates: what was pasted
@pytest.fixture(scope="module")
def cert():
    return make(["hvhost", "hvhost.corp.example"], ["172.18.0.19"])


@pytest.mark.parametrize("how", ["crlf", "indent", "wrap76", "wrap20", "one_line", "spaces_in_body", "prompt_text", "no_markers", "leading_trailing_blank"])
def test_a_pasted_certificate_survives_the_usual_damage(cert, how):
    clean = certs.normalize_pem(damage(cert.pem, how))
    assert clean == cert.pem                                                                       # exactly the original again: 64-column lines, LF
    assert certs.pem_to_ders(clean) == [cert.der]


def test_several_certificates_and_duplicates(cert):
    other = make(["other"])
    both = certs.normalize_pem(cert.pem + "\n" + other.pem + "\n" + cert.pem)
    assert certs.pem_to_ders(both) == [cert.der, other.der]


def test_nothing_pasted_is_nothing():
    assert certs.normalize_pem("") == "" and certs.normalize_pem("   \n\r\n ") == "" and certs.normalize_pem(None) == ""


@pytest.mark.parametrize("text,needle", [
    ("-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----", "private key"),
    ("-----BEGIN RSA PRIVATE KEY-----\nabc", "private key"),
    ("-----BEGIN CERTIFICATE-----\nMIIB", "-----END CERTIFICATE----- line is missing"),
    ("-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----", "empty"),
    ("-----BEGIN CERTIFICATE-----\nAAAA!!!!BBBB\n-----END CERTIFICATE-----", "characters that are not part of one"),
    ("this is my certificate, please trust it", "characters that are not part of one"),
    ("-----BEGIN CERTIFICATE-----\nMIIBkTCB+wIJAKHBfpegPjMC\n-----END CERTIFICATE-----", "not an X.509 certificate"),
    ("-----BEGIN CERTIFICATE-----\nMIIBkTCB+wIJAKHBfpegPjM\n-----END CERTIFICATE-----", "damaged"),
])
def test_a_bad_paste_says_what_is_wrong(text, needle):
    with pytest.raises(CertError, match=needle):
        certs.normalize_pem(text)


def test_a_certificate_cut_short_is_refused_not_saved(cert):
    pem = cert.pem
    cut = pem[: pem.index("\n", 200)] + "\n-----END CERTIFICATE-----\n"
    with pytest.raises(CertError):
        certs.normalize_pem(cut)
    with pytest.raises(CertError, match="At most"):
        certs.normalize_pem("".join(make([f"h{i}"]).pem for i in range(certs.MAX_CERTS + 1)))


def test_append_adds_only_what_is_not_there(cert):
    other = make(["other"])
    once = certs.append_pem("", cert.pem)
    assert certs.append_pem(once, cert.pem) == once
    both = certs.append_pem(once, other.pem)
    assert certs.pem_to_ders(both) == [cert.der, other.der]


def test_the_settings_form_accepts_a_damaged_paste_and_stores_it_clean(cert):
    f = {"nodes": "H", "endpoint": "HvDashCollector", "auth": "ntlm", "ssl": "on", "verify_tls": "on", "username": "u", "ca_pem": damage(cert.pem, "prompt_text")}
    f.update({k: str(config.DEFAULTS[k]) for k in config.LIMITS})
    cfg, errors = config.from_form(f, dict(config.DEFAULTS))
    assert errors == [] and cfg["ca_pem"] == cert.pem
    head, body = cert.pem.split("\n", 1)
    f["ca_pem"] = head + "\n" + body.replace("A", "?", 3)                                         # damage the body, not the BEGIN line
    _cfg, errors = config.from_form(f, dict(config.DEFAULTS))
    assert any("CA certificate" in e and "characters that are not part" in e for e in errors)


# ================================================================== certificates: what a host presents, and why it is or is not accepted
def test_names_and_addresses_in_a_certificate(cert):
    info = certs.describe(cert.der)
    assert info["dns"] == ["hvhost", "hvhost.corp.example"] and info["ips"] == ["172.18.0.19"] and info["self_signed"] is True and info["server_auth"] is True
    assert info["fingerprint"] == certs.fingerprint(cert.der) and len(info["fingerprint"]) == 95 and info["key"].startswith("RSA 2048") and info["signature"] == "sha256"
    assert info["not_after"] > info["not_before"] > 0
    for host, expected in (("172.18.0.19", True), ("172.18.0.20", False), ("HVHOST", True), ("hvhost.", True), ("hvhost.corp.example", True), ("other", False),
                           ("hvhost.corp.example.com", False), ("fd00::1", False)):
        assert certs.covers(info, host) is expected, host
    assert certs.covers({"fingerprint": "x"}, "h") is None                                         # names unknown: no claim either way


def test_wildcards_cover_one_label_only_and_a_certificate_with_no_names_covers_nothing():
    info = certs.describe(make(["*.corp.example"]).der)
    assert certs.covers(info, "hv1.corp.example") is True and certs.covers(info, "a.b.corp.example") is False and certs.covers(info, "corp.example") is False
    assert certs.covers(certs.describe(make([], [], cn="hv1").der), "hv1") is False                  # a CN alone is not accepted by modern clients
    assert certs.covers(certs.describe(make([], ["fd00::5"]).der), "fd00::5") is True


@pytest.fixture
def serve(tmp_path):
    servers = []

    def start(made, **kw):
        crt, key = made.write(tmp_path, f"s{len(servers)}")
        s = hvcert.TlsServer(crt, key, **kw)
        servers.append(s)
        return s
    yield start
    for s in servers:
        s.close()


def test_a_self_signed_certificate_that_covers_the_address_can_be_trusted(serve, cert):
    srv = serve(cert)
    rep = certs.inspect("127.0.0.1", srv.port, "")                                                  # (the test host is 127.0.0.1: use a cert that has it)
    assert rep["connected"] and rep["covers_host"] is False                                         # cert has 172.18.0.19, not 127.0.0.1
    here = make(["hvhost"], ["127.0.0.1"])
    srv2 = serve(here)
    rep = certs.inspect("127.0.0.1", srv2.port, "")
    assert (rep["connected"], rep["covers_host"], rep["trusted_now"], rep["can_trust"], rep["self_signed"]) == (True, True, False, True, True)
    assert rep["fingerprint"] == certs.fingerprint(here.der) and rep["pem"] == here.pem and rep["saved_count"] == 0 and rep["saved_matches"] is None
    assert any("No certificate is saved" in f for f in rep["findings"])


def test_once_saved_it_is_accepted_and_no_longer_offered(serve):
    here = make(["hvhost"], ["127.0.0.1"])
    rep = certs.inspect("127.0.0.1", serve(here).port, here.pem)
    assert rep["trusted_now"] is True and rep["saved_matches"] is True and rep["can_trust"] is False and rep["verify_error"] == ""
    assert rep["findings"][0].startswith("This certificate is accepted")


def test_an_address_that_is_not_in_the_certificate_is_the_finding_and_trusting_is_not_offered(serve):
    """The most likely real cause: listed by an address the certificate does not carry."""
    wrong = make(["hvhost"], ["10.9.9.9"])
    rep = certs.inspect("127.0.0.1", serve(wrong).port, wrong.pem)                                  # even with it saved
    assert rep["trusted_now"] is False and rep["covers_host"] is False and rep["can_trust"] is False
    msg = " ".join(rep["findings"])
    assert "127.0.0.1 is not one of the names or addresses in the certificate (it has: hvhost, 10.9.9.9)" in msg and "Install-HvDash.ps1" in msg and "trusting it cannot help" in msg
    assert "replaces a certificate it made earlier" in msg
    assert "IP address mismatch" in rep["verify_error"]


def test_an_expired_certificate(serve):
    old = make(["hvhost"], ["127.0.0.1"], days_before=400, days_after=-10)
    rep = certs.inspect("127.0.0.1", serve(old).port, old.pem)
    assert rep["expired"] is True and rep["can_trust"] is False and any("expired on" in f for f in rep["findings"])


def test_a_certificate_that_is_not_valid_yet(serve):
    early = make(["hvhost"], ["127.0.0.1"], days_before=-5, days_after=300)
    rep = certs.inspect("127.0.0.1", serve(early).port, early.pem)
    assert rep["not_yet_valid"] is True and rep["can_trust"] is False and any("not valid until" in f and "clock" in f for f in rep["findings"])


def test_a_different_certificate_was_saved_than_the_one_presented(serve):
    presented, pasted = make(["hvhost"], ["127.0.0.1"]), make(["hvhost"], ["127.0.0.1"])
    rep = certs.inspect("127.0.0.1", serve(presented).port, pasted.pem)
    assert rep["saved_count"] == 1 and rep["saved_matches"] is False and rep["trusted_now"] is False and rep["can_trust"] is True
    assert any("none of them is the one this host presents" in f for f in rep["findings"])


def test_a_certificate_issued_by_a_ca_is_not_offered_for_pinning_but_the_ca_works():
    ca = make_ca_fixture()
    leaf = make(["hvhost"], ["127.0.0.1"], issuer=ca)
    import tempfile
    import pathlib
    tmp = pathlib.Path(tempfile.mkdtemp())
    s = hvcert.TlsServer(*leaf.write(tmp))
    try:
        no_ca = certs.inspect("127.0.0.1", s.port, "")
        assert no_ca["self_signed"] is False and no_ca["can_trust"] is False and no_ca["trusted_now"] is False
        assert any("issued by another authority" in f and "issuing authority" in f for f in no_ca["findings"])
        with_ca = certs.inspect("127.0.0.1", s.port, ca.pem)
        assert with_ca["trusted_now"] is True                                                       # pasting the CA is what works
    finally:
        s.close()


def make_ca_fixture():
    return hvcert.make_ca("Lab CA")


def test_a_certificate_not_marked_for_server_authentication(serve):
    odd = make(["hvhost"], ["127.0.0.1"], eku="client")
    rep = certs.inspect("127.0.0.1", serve(odd).port, odd.pem)
    assert rep["server_auth"] is False and rep["can_trust"] is False and any("not marked for server authentication" in f for f in rep["findings"])


def test_a_certificate_without_a_key_usage_extension_is_fine(serve):
    plain = make(["hvhost"], ["127.0.0.1"], eku=None)
    rep = certs.inspect("127.0.0.1", serve(plain).port, "")
    assert rep["server_auth"] is None and rep["can_trust"] is True


def test_every_way_of_not_connecting_is_a_message_not_an_exception(serve):
    closed = certs.inspect("127.0.0.1", hvcert.closed_port(), "")
    assert closed["connected"] is False and "nothing is listening" in closed["error"] and "winrm enumerate winrm/config/listener" in closed["error"]
    plain = certs.inspect("127.0.0.1", serve(make(["x"]), plain=True).port, "")
    assert plain["connected"] is False and "not with TLS" in plain["error"] and "5985" in plain["error"]
    nores = certs.inspect("no-such-host.invalid", 5986, "")
    assert nores["connected"] is False and "does not resolve" in nores["error"]
    assert certs.inspect("127.0.0.1", 1, "", fetch_fn=lambda h, p: (_ for _ in ()).throw(CertError("no certificate")))["error"] == "no certificate"


def test_the_verification_the_report_uses_is_the_one_the_real_connection_uses(serve, tmp_path):
    """The verdict must be what pypsrp's HTTP client (requests) would do with the same saved text, or the report would mislead."""
    import requests
    from uapp.plugins.hyperv_dashboard import transport as tp
    here = make(["hvhost"], ["127.0.0.1"])
    srv = serve(here)
    ctx = type("C", (), {"etc_dir": str(tmp_path)})()
    cfg = dict(config.DEFAULTS, username="u", password="p", ca_pem=here.pem)
    verify = tp.Conn.from_config(cfg, tp.write_ca(ctx, cfg["ca_pem"])).verify
    assert requests.get(f"https://127.0.0.1:{srv.port}/", verify=verify, timeout=5).text == "ok"
    assert certs.inspect("127.0.0.1", srv.port, here.pem)["trusted_now"] is True
    other = make(["hvhost"], ["127.0.0.1"])
    bad = tp.Conn.from_config(dict(cfg, ca_pem=other.pem), tp.write_ca(ctx, other.pem)).verify
    with pytest.raises(requests.exceptions.SSLError):
        requests.get(f"https://127.0.0.1:{srv.port}/", verify=bad, timeout=5)
    assert certs.inspect("127.0.0.1", srv.port, other.pem)["trusted_now"] is False


def test_the_report_never_sends_anything_to_the_host(serve):
    """A bare TLS handshake: the server must see no HTTP request at all."""
    received = []
    import socket
    import ssl
    here = make(["hvhost"], ["127.0.0.1"])
    import tempfile
    import pathlib
    crt, key = here.write(pathlib.Path(tempfile.mkdtemp()))
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(crt, key)
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    sock.listen(2)
    port = sock.getsockname()[1]
    import threading

    def run():
        sock.settimeout(5)
        for _ in range(2):                                                                         # fetch() and verify() each connect once
            try:
                c, _ = sock.accept()
                with ctx.wrap_socket(c, server_side=True) as t:
                    t.settimeout(1.0)
                    try:
                        received.append(t.recv(100))
                    except (socket.timeout, ssl.SSLError, OSError):
                        received.append(b"")
            except (socket.timeout, OSError, ssl.SSLError):
                pass
    th = threading.Thread(target=run, daemon=True)
    th.start()
    certs.inspect("127.0.0.1", port, "")
    th.join(8)
    sock.close()
    assert received and all(r == b"" for r in received), received


# ================================================================== installer prints the same fingerprint the appliance shows
def test_the_installer_prints_a_fingerprint_in_the_appliances_format():
    import os
    import re
    src = open(os.path.join(os.path.dirname(certs.__file__), "nodekit", "Install-HvDashNode.ps1")).read()
    assert "[System.BitConverter]::ToString([System.Security.Cryptography.SHA256]::Create().ComputeHash($Cert.RawData)).Replace('-', ':')" in src
    assert 'Write-Host "SHA-256 fingerprint: $fingerprint"' in src and 'press "Check certificate"' in src
    import hashlib
    der = b"\x30\x82" + b"x" * 100
    ps_style = "-".join(f"{b:02X}" for b in hashlib.sha256(der).digest()).replace("-", ":")        # what BitConverter.ToString + Replace produce
    assert ps_style == certs.fingerprint(der) and re.fullmatch(r"([0-9A-F]{2}:){31}[0-9A-F]{2}", ps_style)


# ================================================================== the failure history keeps the node's module and line, and `poll` prints it
def test_the_stack_trace_reaches_the_failure_history_and_the_poll_output(hv_ctx, hv_conn, monkeypatch, tmp_path, capsys):
    from uapp.plugins.hyperv_dashboard import cli, collector as col, transport as tp
    detail = "InvalidArgument: (:) [ForEach-Object], ParameterBindingException / at <ScriptBlock>, C:\\Program Files\\WindowsPowerShell\\Modules\\HvDash.Node\\HvDash.Node.psm1: line 311"
    msg = "Get-HvDashVmInventory on SA01 failed: A parameter cannot be found that matches parameter name 'First'. [NamedParameterNotFound,Select-Object]"
    hvhelp.world(monkeypatch, tmp_path)
    cfg = hvhelp.configure(hv_ctx, nodes=["SA01"])
    inner = tp.FixtureTransport(str(tmp_path / "fixtures"))

    class Failing:
        def invoke(self, node, collector, args=None):
            if collector == "vm_inventory":
                raise tp.TransportError("collector", msg, detail)
            return inner.invoke(node, collector, args)

        def close(self):
            pass
    rt = col.Runtime(hv_ctx, hv_conn, cfg, lambda c, g: Failing(), clock=hvhelp.Clock())
    try:
        rt.poll_once(only={"host_state", "vm_inventory"})
    finally:
        rt.shutdown()
    row = hv_conn.execute("SELECT error FROM collector_run WHERE collector='vm_inventory' AND success=0").fetchone()
    assert row["error"].startswith("collector: " + msg) and "HvDash.Node.psm1: line 311" in row["error"]
    assert one(hv_conn, "SELECT last_error FROM collector_stat WHERE collector='vm_inventory'")["last_error"] == msg           # the headline stays short and readable
    assert queries.node_reason(node(hv_conn, "SA01")) == "vm_inventory: " + msg
    monkeypatch.setattr(cli.transport, "make_transport", lambda ctx, cfg: Failing())
    cli.poll(hv_ctx, ["--only", "vm_inventory"])
    out = capsys.readouterr().out
    assert "FAILED  SA01" in out and "NamedParameterNotFound,Select-Object" in out and "detail: InvalidArgument" in out and "line 311" in out


# ================================================================== a scan that has never worked must not look like a clean volume
# (found on a real host: vhd_scan failed, nothing was stored, and Findings was simply empty)
from uapp.plugins.hyperv_dashboard import cli  # noqa: E402


def gaps(conn):
    return {c["name"]: c["scan_gaps"] for c in queries.findings(conn)["clusters"]}


def scan_failed(conn, target, node="SA01", msg="Argument types do not match", now=NOW):
    ingest.record_failure(conn, node, "vhd_scan", target, now, 9, "collector", msg, False, "slow")


def test_before_any_scan_every_volume_that_should_be_scanned_is_listed_as_a_gap(world):
    rt, conn, cfg, ctx, mp, tmp = world
    rt.poll_once(only={"host_state", "vm_state", "vm_inventory", "host_volumes", "host_info", "cluster_state", "storage_health"})       # everything except the scans
    g = gaps(conn)
    assert sorted(x["label"] for x in g["HV-CL1"]) == ["Infrastructure_1", "VMStorage03"] and all(x["why"] == "the scan has not run yet" and not x["failed"] for x in g["HV-CL1"])
    assert [x["label"] for x in g["SA01"]] == ["SA01 D:"]                                        # D: holds the VM folder; C: has none and is not expected to be scanned
    assert queries.findings(conn)["orphans"] == []                                               # which is exactly why an empty list could not be trusted


def test_a_scan_that_works_clears_the_gap_and_a_failed_one_names_its_error(world):
    rt, conn, cfg, ctx, mp, tmp = world
    hvhelp.world(mp, tmp, **{"SA01/vhd_scan": "collector: Get-HvDashVhdScan on SA01 failed: Argument types do not match"})
    rt.poll_once()
    g = gaps(conn)
    assert g["HV-CL1"] == []                                                                     # the cluster's scans worked
    assert [(x["label"], x["failed"]) for x in g["SA01"]] == [("SA01 D:", True)]
    assert "the last attempt failed: Get-HvDashVhdScan on SA01 failed: Argument types do not match" in g["SA01"][0]["why"]
    hvhelp.world(mp, tmp)                                                                        # the fix arrives
    rt.poll_once(only={"vhd_scan"})
    assert gaps(conn)["SA01"] == []


def test_one_good_scan_is_enough_a_later_failure_is_the_collector_alert_not_a_gap(world):
    rt, conn, cfg, ctx, mp, tmp = world
    rt.poll_once()
    assert all(v == [] for v in gaps(conn).values())
    scan_failed(conn, "standalone:sa01:D:")
    assert gaps(conn)["SA01"] == []                                                              # it was read before; the data is there, just not refreshed


def test_a_system_drive_with_no_vm_folder_is_not_a_gap(hv_conn):
    ingest.apply(hv_conn, ingest.Metrics(), hvfix.host_volumes("SA01"), "SA01", T0)
    assert gaps(hv_conn) == {"SA01": []}                                                         # no VMs known, so no folder to scan on either drive


def test_a_local_disk_that_was_tried_and_failed_is_a_gap_even_if_no_vm_folder_is_known(hv_conn):
    ingest.apply(hv_conn, ingest.Metrics(), hvfix.host_volumes("SA01"), "SA01", T0)
    scan_failed(hv_conn, "standalone:sa01:D:")
    assert [(g["label"], g["failed"]) for g in gaps(hv_conn)["SA01"]] == [("SA01 D:", True)]


def test_a_cluster_volume_without_an_owner_or_path_is_not_expected_to_be_scanned(hv_conn):
    ingest.apply(hv_conn, ingest.Metrics(), hvfix.cluster_state("HV01"), "HV01", T0)
    hv_conn.execute("UPDATE csv SET owner_host_id=NULL WHERE path=?", (hvfix.VOL2,))
    assert [g["label"] for g in gaps(hv_conn)["HV-CL1"]] == ["VMStorage03"]


def test_the_console_findings_command_says_it_too(world, capsys):
    rt, conn, cfg, ctx, mp, tmp = world
    hvhelp.world(mp, tmp, **{"SA01/vhd_scan": "collector: scan broke"})
    rt.poll_once()
    capsys.readouterr()
    cli.findings(ctx, [])
    err = capsys.readouterr().err
    assert "SA01: SA01 D: was not scanned (the last attempt failed: scan broke): an empty result for it does not mean nothing is wrong" in err
