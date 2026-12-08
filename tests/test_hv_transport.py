"""The transport: what may be asked, how answers are validated, how failures are classified, and the session behaviour,
against a stand-in for pypsrp that has the same shape (WSMan, RunspacePool, PowerShell, PSInvocationState)."""
import json
import os
import types

import pytest

from uapp.core import system
from uapp.plugins.hyperv_dashboard import transport as tp
from uapp.plugins.hyperv_dashboard.transport import Conn, TransportError
import hvfix


class FakeClock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


class FakeLib:
    """script: one entry per command invocation: ('ok', text) | ('errors', [..]) | ('hang',) | ('raise', exc) | ('polls', n, text)."""
    class PSInvocationState:
        NOT_STARTED, RUNNING, STOPPING, STOPPED, COMPLETED, FAILED = 0, 1, 2, 3, 4, 5

    def __init__(self, clock, script=None, open_error=None):
        self.clock, self.script, self.open_error = clock, list(script or []), open_error
        self.wsman_calls, self.pools, self.invocations, self.stopped = [], [], [], 0
        lib = self

        class WSMan:
            def __init__(self, server, **kw):
                lib.wsman_calls.append((server, kw))

        class RunspacePool:
            def __init__(self, wsman, configuration_name=None, **kw):
                self.cfg, self.opened, self.closed = configuration_name, False, False
                lib.pools.append(self)

            def open(self):
                if lib.open_error:
                    raise lib.open_error
                self.opened = True

            def close(self):
                self.closed = True

        class PowerShell:
            def __init__(self, pool):
                self.pool, self.cmd, self.params, self.state = pool, None, {}, 0
                self.output, self.streams, self.polls = [], types.SimpleNamespace(error=[]), 0

            def add_cmdlet(self, c):
                self.cmd = c
                return self

            def add_parameter(self, k, v=None):
                self.params[k] = v
                return self

            def begin_invoke(self):
                lib.invocations.append(self)
                step = lib.script.pop(0) if lib.script else ("ok", json.dumps(hvfix.host_state()))
                self.step = step
                if step[0] == "raise":
                    raise step[1]
                self.state = 1

            def poll_invoke(self, timeout=None):
                lib.clock.t += timeout or 1
                self.polls += 1
                s = self.step
                if s[0] == "hang":
                    return
                if s[0] == "polls" and self.polls < s[1]:
                    return
                if s[0] in ("ok", "polls"):
                    self.output, self.state = [s[-1]] if isinstance(s[-1], str) else list(s[-1]), 4
                elif s[0] == "errors":
                    self.streams.error, self.state = s[1], 5

            def stop(self):
                lib.stopped += 1
                self.state = 3
        self.WSMan, self.RunspacePool, self.PowerShell = WSMan, RunspacePool, PowerShell


def make(script=None, open_error=None, **conn):
    clock = FakeClock()
    lib = FakeLib(clock, script, open_error)
    return tp.PsrpTransport(Conn(username="u", password="p", **conn), lib=lib, clock=clock), lib, clock


def ok(collector="host_state", node="HV01", **kw):
    return ("ok", json.dumps(hvfix.env(collector, kw.get("data", {"name": node}), node)))


# ------------------------------------------------------------------ what may be asked
def test_only_collectors_with_valid_arguments_can_be_called():
    assert tp.validate_args("host_state", None) == {}
    assert tp.validate_args("vhd_scan", {"CsvPath": [hvfix.VOL1]}) == {"CsvPath": [hvfix.VOL1]}
    assert tp.validate_args("vhd_scan", {"Folder": ["D:\\VMs", "E:\\"]}) == {"Folder": ["D:\\VMs", "E:\\"]}
    for collector, args in [("Get-Process", None), ("vhd_scan", None), ("vhd_scan", {"CsvPath": []}), ("vhd_scan", {"CsvPath": ["C:\\Windows"]}),
                            ("vhd_scan", {"CsvPath": ["C:\\ClusterStorage\\.."]}), ("vhd_scan", {"CsvPath": ["C:\\ClusterStorage\\a\\..\\..\\b"]}),
                            ("vhd_scan", {"CsvPath": [5]}), ("host_state", {"Name": "x"}), ("vhd_scan", {"CsvPath": [hvfix.VOL1], "Extra": 1})]:
        with pytest.raises(ValueError):
            tp.validate_args(collector, args)


def test_the_node_modules_functions_are_exactly_the_collectors():
    from uapp.plugins.hyperv_dashboard.model import COLLECTORS
    kit = os.path.join(os.path.dirname(tp.__file__), "nodekit", "HvDash.Node")
    psm1 = open(os.path.join(kit, "HvDash.Node.psm1")).read()
    for name, spec in COLLECTORS.items():
        assert f"function {spec.cmdlet} " in psm1, spec.cmdlet
        assert f"Out-HvDashResult (New-Envelope '{name}'" in psm1, name


# ------------------------------------------------------------------ envelopes
def test_a_good_envelope_is_returned_with_its_size():
    env = tp.parse_envelope(json.dumps(hvfix.host_state()), "host_state", "HV01")
    assert env["data"]["name"] == "HV01" and env["bytes"] > 50


@pytest.mark.parametrize("text,collector,node,needle", [
    ("not json", "host_state", "HV01", "not JSON"), ("[]", "host_state", "HV01", "not a collector envelope"),
    ('{"schema": 1}', "host_state", "HV01", "not a collector envelope"),
    (json.dumps(dict(hvfix.host_state(), schema=2)), "host_state", "HV01", "envelope schema 2"),
    (json.dumps(hvfix.host_state()), "vm_state", "HV01", "got 'host_state'"),
    (json.dumps(hvfix.host_state("HV07")), "host_state", "HV01", "came from HV07"),
    (b"\xff\xfe", "host_state", "HV01", "not JSON"), (123, "host_state", "HV01", "not the expected JSON text")])
def test_bad_envelopes_are_protocol_errors(text, collector, node, needle):
    with pytest.raises(TransportError, match=needle) as e:
        tp.parse_envelope(text, collector, node)
    assert e.value.kind == "protocol" and not e.value.connectivity


def test_a_name_that_is_an_alias_or_an_address_is_judged_correctly():
    assert tp.parse_envelope(json.dumps(hvfix.host_state("HV01")), "host_state", "hv01.corp.example.com")["node"] == "HV01"
    assert tp.parse_envelope(json.dumps(hvfix.host_state("HV01")), "host_state", "10.0.0.5")["node"] == "HV01"       # an IP cannot be compared
    with pytest.raises(TransportError, match="not by an alias"):
        tp.parse_envelope(json.dumps(hvfix.host_state("HV01")), "host_state", "hv-cl1")


def test_oversize_answers_are_refused(monkeypatch):
    monkeypatch.setattr(tp, "MAX_BYTES", 100)
    with pytest.raises(TransportError, match="refusing it"):
        tp.parse_envelope(json.dumps(hvfix.vm_inventory()), "vm_inventory", "HV01")


# ------------------------------------------------------------------ sessions
def test_a_call_sends_the_cmdlet_and_json_switch_never_script_text():
    t, lib, _ = make([ok("vhd_scan", data=[])])
    env = t.invoke("HV01", "vhd_scan", {"CsvPath": [hvfix.VOL1]})
    ps = lib.invocations[0]
    assert env["collector"] == "vhd_scan"
    assert ps.cmd == "Get-HvDashVhdScan" and ps.params == {"CsvPath": [hvfix.VOL1], "Json": True}


def test_connection_settings_reach_pypsrp():
    t, lib, _ = make([ok()], endpoint="Ep", port=5985, ssl=False, auth="kerberos", verify="/etc/uapp/plugins/x/ca.pem", connect_timeout=7)
    t.invoke("HV01", "host_state")
    server, kw = lib.wsman_calls[0]
    assert server == "HV01" and (kw["port"], kw["ssl"], kw["auth"], kw["username"], kw["password"]) == (5985, False, "kerberos", "u", "p")
    assert kw["cert_validation"] == "/etc/uapp/plugins/x/ca.pem" and kw["connection_timeout"] == 7 and lib.pools[0].cfg == "Ep" and lib.pools[0].opened


def test_a_session_is_reused_and_each_lane_has_its_own():
    t, lib, _ = make([ok("host_state"), ok("vm_state", data=[]), ok("host_state"), ok("storage_health", data={"pools": []}),
                      ok("host_state", node="HV02", data={"name": "HV02"})])
    t.invoke("HV01", "host_state")
    t.invoke("HV01", "vm_state")
    t.invoke("HV01", "host_state")
    assert len(lib.wsman_calls) == 1                                          # one sign-in served three fast-lane calls
    t.invoke("HV01", "storage_health")
    assert len(lib.wsman_calls) == 2                                          # the slow lane is a separate session: a long scan cannot block the live polls
    t.invoke("HV02", "host_state")
    assert [c[0] for c in lib.wsman_calls] == ["HV01", "HV01", "HV02"]        # and so is every node


def test_a_hung_call_is_stopped_and_the_session_rebuilt():
    t, lib, clock = make([("hang",), ok()], call_timeout=12)
    with pytest.raises(TransportError, match="did not finish Get-HvDashHostState within 12 seconds") as e:
        t.invoke("HV01", "host_state")
    assert e.value.kind == "timeout" and e.value.connectivity and lib.stopped == 1 and lib.pools[0].closed
    assert 12 <= clock.t - 1000 < 30                                          # it gave up at the deadline, not much later
    t.invoke("HV01", "host_state")                                            # the next call opens a fresh session and works
    assert len(lib.pools) == 2 and lib.pools[1].opened


def test_slow_commands_are_polled_until_they_finish():
    t, lib, _ = make([("polls", 4, json.dumps(hvfix.host_state()))])
    assert t.invoke("HV01", "host_state")["node"] == "HV01" and lib.invocations[0].polls == 4


def test_an_idle_session_the_endpoint_dropped_is_retried_once_on_a_fresh_one():
    t, lib, _ = make()
    t.invoke("HV01", "host_state")
    lib.script += [("raise", type("ConnectionError", (Exception,), {})("Connection aborted")), ok()]
    assert t.invoke("HV01", "host_state")["node"] == "HV01"
    assert len(lib.pools) == 2 and lib.pools[0].closed                        # one retry, on a new session


def test_a_first_call_failure_is_not_retried_and_auth_never_is():
    t, lib, _ = make([("raise", type("ConnectionError", (Exception,), {})("refused"))])
    with pytest.raises(TransportError) as e:
        t.invoke("HV01", "host_state")
    assert e.value.kind == "network" and len(lib.invocations) == 1
    t, lib, _ = make()
    t.invoke("HV01", "host_state")
    lib.script += [("raise", type("AuthenticationError", (Exception,), {})("401"))]
    with pytest.raises(TransportError) as e:
        t.invoke("HV01", "host_state")
    assert e.value.kind == "auth" and len(lib.invocations) == 2               # a rejected password is not tried twice


@pytest.mark.parametrize("name,msg,kind", [
    ("AuthenticationError", "the specified credentials were rejected by the server", "auth"),
    ("WSManFaultError", "The WS-Management service cannot process the request. Cannot find the HvDashCollector session configuration", "endpoint"),
    ("WSManFaultError", "Access is denied.", "access"),
    ("ConnectTimeout", "timed out", "timeout"), ("ReadTimeout", "read timed out", "timeout"),
    ("SSLError", "certificate verify failed: self-signed certificate", "network"),
    ("ConnectionError", "HTTPSConnectionPool: Max retries exceeded: Name or service not known", "network"),
    ("ConnectionRefusedError", "[Errno 111] Connection refused", "network"),
    ("WinRMTransportError", "http 503", "network"),
    ("KeyError", "something odd", "protocol")])
def test_exceptions_are_classified(name, msg, kind):
    e = tp.classify(type(name, (Exception,), {})(msg), "HV01", Conn())
    assert e.kind == kind and "HV01" in e.message
    assert e.connectivity == (kind in ("auth", "access", "network", "timeout", "endpoint"))


def test_open_failure_is_classified_too():
    t, _lib, _ = make(open_error=type("AuthenticationError", (Exception,), {})("401"))
    with pytest.raises(TransportError) as e:
        t.invoke("HV01", "host_state")
    assert e.value.kind == "auth" and "username and password" in e.value.message


def test_a_collector_that_errors_says_why_and_an_old_module_says_to_update():
    t, _lib, _ = make([("errors", ["Get-ClusterGroup : The cluster service is not running"])])
    with pytest.raises(TransportError, match="cluster service is not running") as e:
        t.invoke("HV01", "cluster_state")
    assert e.value.kind == "collector" and not e.value.connectivity
    t, _lib, _ = make([("errors", ["The term 'Get-HvDashHostInfo' is not recognized as the name of a cmdlet"])])
    with pytest.raises(TransportError, match="older than this plugin"):
        t.invoke("HV01", "host_info")


def test_no_output_or_several_objects_is_an_error():
    t, _l, _c = make([("ok", [])])
    with pytest.raises(TransportError, match="no output"):
        t.invoke("HV01", "host_state")
    t, _l, _c = make([("ok", ["a", "b"])])
    with pytest.raises(TransportError, match="2 objects and none of them is the collector's JSON"):
        t.invoke("HV01", "host_state")


def test_a_stray_object_next_to_the_answer_is_tolerated_through_a_real_call():
    t, _l, _c = make([("ok", ["Some stray text", json.dumps(hvfix.host_state())])])
    assert t.invoke("HV01", "host_state")["node"] == "HV01"


def test_close_closes_every_session():
    t, lib, _ = make()
    t.invoke("HV01", "host_state")
    t.close()
    assert all(p.closed for p in lib.pools)


def test_pypsrp_is_imported_late_and_a_missing_package_is_a_clear_error(monkeypatch):
    import builtins
    real = builtins.__import__

    def block(name, *a, **k):
        if name.startswith("pypsrp"):
            raise ImportError("No module named 'pypsrp'")
        return real(name, *a, **k)
    monkeypatch.setattr(builtins, "__import__", block)
    t = tp.PsrpTransport(Conn(username="u", password="p"))              # constructing it must not import pypsrp
    with pytest.raises(TransportError, match="pypsrp is not installed") as e:
        t.invoke("HV01", "host_state")
    assert e.value.kind == "setup" and not e.value.connectivity


# ------------------------------------------------------------------ fixtures, CA, the helper
def test_fixture_transport_reads_files_and_simulates_failures(tmp_path):
    root = hvfix.write_world(str(tmp_path), **{"HV02/vm_state": "auth: Sign-in rejected"})
    ft = tp.FixtureTransport(root)
    assert ft.invoke("HV01", "host_state")["node"] == "HV01"
    assert ft.invoke("hv01.corp", "vm_state")["data"][0]["name"] == "web01"
    with pytest.raises(TransportError) as e:
        ft.invoke("HV02", "vm_state")
    assert e.value.kind == "auth"
    assert [r["path"] for r in ft.invoke("HV01", "vhd_scan", {"CsvPath": [hvfix.VOL2]})["data"]] == [hvfix.VOL2 + "\\Hyper-V\\app01\\Virtual Hard Disks\\app01.vhdx"]
    with pytest.raises(TransportError, match="No fixture"):
        ft.invoke("NOPE", "host_state")


def test_fixtures_are_only_honoured_in_the_test_fake(hv_ctx, monkeypatch, tmp_path):
    monkeypatch.setenv("UAPP_HVDASH_FIXTURES", str(tmp_path))
    cfg = dict(__import__("uapp.plugins.hyperv_dashboard.config", fromlist=["x"]).DEFAULTS, username="u", password="p")
    assert isinstance(tp.make_transport(hv_ctx, cfg), tp.FixtureTransport)
    monkeypatch.delenv("UAPP_FAKE_SYSTEM")
    assert isinstance(tp.make_transport(hv_ctx, cfg), tp.PsrpTransport)
    assert system.fake() is False


def test_the_ca_file_is_private_and_removed_when_cleared(hv_ctx):
    pem = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"
    path = tp.write_ca(hv_ctx, pem)
    assert open(path).read() == pem and oct(os.stat(path).st_mode & 0o777) == "0o600"
    assert tp.write_ca(hv_ctx, pem) == path
    assert tp.write_ca(hv_ctx, "") == "" and not os.path.exists(path)
    cfg = dict(__import__("uapp.plugins.hyperv_dashboard.config", fromlist=["x"]).DEFAULTS, username="u", password="p", ca_pem=pem)
    assert tp.Conn.from_config(cfg, path).verify == path
    assert tp.Conn.from_config(dict(cfg, verify_tls=False), path).verify is False


def test_test_node_reports_success_and_each_kind_of_failure():
    t, _l, _c = make([ok("host_state", node="HV01", data={"name": "HV01", "node_state": "Up"})])
    r = tp.test_node(t, "HV01")
    assert r["ok"] and r["host"] == "HV01" and r["node_state"] == "Up" and "Connected to HV01" in r["message"]
    t, _l, _c = make([("raise", type("AuthenticationError", (Exception,), {})("401"))])
    r = tp.test_node(t, "HV01")
    assert not r["ok"] and r["kind"] == "auth"


# ------------------------------------------------------------------ the error a real host gave on first contact
ROLE_FAULT = ("Received a WSMan fault message. (Code: 2150992672, Machine: 172.18.0.19, Provider: HvDashCollector, Provider Path: C:\\Windows\\system32\\pwrshplugin.dll, "
              "Provider Fault: Could not find the role capability, 'HvDashCollector'. The role capability must be a file named 'HvDashCollector.psrc' within a "
              "'RoleCapabilities' directory in a module in the current module path.)")


def test_the_role_capability_fault_from_a_real_host_is_recognised_and_says_what_to_do():
    e = tp.classify(type("WSManFaultError", (Exception,), {})(ROLE_FAULT), "172.18.0.19", Conn())
    assert e.kind == "endpoint" and e.connectivity
    assert "accepted the sign-in" in e.message and "cannot find its role definition (HvDashCollector.psrc)" in e.message
    assert "Download a new Install-HvDash.ps1" in e.message and "version folder" in e.message
    assert "Unexpected error" not in e.message and len(e.message) < 600                       # the message carries the answer, not a pasted fault
    assert "2150992672" in e.detail                                                           # and the node's raw text is still there for anyone who wants it


def test_a_certificate_error_points_at_the_check_certificate_button():
    e = tp.classify(type("SSLError", (Exception,), {})("certificate verify failed: self-signed certificate"), "hv1", Conn())
    assert e.kind == "network" and "Check certificate" in e.message and "not trusted" in e.message


def test_a_wsman_fault_we_have_no_rule_for_shows_the_nodes_own_words_not_a_truncated_dump():
    text = "Received a WSMan fault message. (Code: 2150859046, Machine: hv1, Provider: HvDashCollector, Provider Path: C:\\x.dll, Provider Fault: The disk is on fire.)"
    e = tp.classify(type("WSManFaultError", (Exception,), {})(text), "hv1", Conn())
    assert e.kind == "protocol" and e.message == "hv1 reported: The disk is on fire."
    assert tp.provider_fault(text) == "The disk is on fire." and tp.provider_fault("no fault here") == "" and tp.provider_fault("") == ""
    long_fault = "Received a WSMan fault message. (Code: 1, Provider Fault: " + "x " * 400 + ")"
    assert len(tp.classify(Exception(long_fault), "n", Conn()).message) < 400


def test_a_role_capability_error_through_a_real_call_marks_the_node_unreachable_with_that_message():
    t, _lib, _c = make([("raise", type("WSManFaultError", (Exception,), {})(ROLE_FAULT))])
    r = tp.test_node(t, "172.18.0.19")
    assert not r["ok"] and r["kind"] == "endpoint" and "role definition" in r["message"] and "WSManFault" in r["detail"]


def test_other_endpoint_errors_still_classify_as_before():
    assert tp.classify(type("WSManFaultError", (Exception,), {})("Cannot find the HvDashCollector session configuration"), "n", Conn()).message.startswith("n has no 'HvDashCollector' endpoint")
    assert tp.classify(type("WSManFaultError", (Exception,), {})("Access is denied."), "n", Conn()).kind == "access"


# ------------------------------------------------------------------ a command the endpoint cannot find inside a collector (first real run)
REAL_ERRORS = {
    "host_state": ("ObjectNotFound: (Get-CimInstance:String) [Get-HvDashHostState], CommandNotFoundException", "CimCmdlets"),
    "vm_state": ("ObjectNotFound: (Get-VM:String) [Get-HvDashVmState], CommandNotFoundException", "Hyper-V"),
    "storage_health": ("ObjectNotFound: (Get-StoragePool:String) [Get-HvDashStorageHealth], CommandNotFoundException", "Storage"),
    "host_info": ("ObjectNotFound: (Get-CimInstance:String) [Get-HvDashHostInfo], CommandNotFoundException", "CimCmdlets"),
    "host_volumes": ("ObjectNotFound: (Get-CimInstance:String) [Get-HvDashLocalVolumes], CommandNotFoundException", "CimCmdlets"),
    "vm_inventory": ("ObjectNotFound: (Get-VM:String) [Get-HvDashVmInventory], CommandNotFoundException", "Hyper-V"),
}


@pytest.mark.parametrize("collector", sorted(REAL_ERRORS))
def test_the_errors_the_first_real_run_reported_now_say_which_module_is_not_loaded_and_what_to_do(collector):
    error, module = REAL_ERRORS[collector]
    t, _l, _c = make([("errors", [error])])
    with pytest.raises(TransportError) as e:
        t.invoke("172.18.0.19", collector)
    assert e.value.kind == "collector" and not e.value.connectivity
    msg = e.value.message
    assert error in msg and f"(module {module})" in msg and "did not load that module" in msg and "ModulesToImport" in msg
    assert "Download a new Install-HvDash.ps1" in msg and "plugin 1.2.1" in msg
    assert "C:\\Program Files\\WindowsPowerShell\\Modules\\HvDash.Node\\RoleCapabilities\\HvDashCollector.psrc" in msg


def test_a_missing_command_the_table_does_not_know_still_points_at_the_role_definition_and_other_errors_are_untouched():
    assert "ModulesToImport" in tp.missing_command_hint("ObjectNotFound: (Get-Frobnicate:String) [Get-HvDashX], CommandNotFoundException")
    assert "older than this plugin" in tp.missing_command_hint("ObjectNotFound: (Get-HvDashHostInfo:String) [], CommandNotFoundException")
    assert "older than this plugin" in tp.missing_command_hint("The term 'Get-HvDashLocalVolumes' is not recognized as the name of a cmdlet")
    for other in ("Access is denied", "Cannot validate argument on parameter 'Description'", "", None, "ObjectNotFound: (C:\\x:String) [], ItemNotFoundException"):
        assert tp.missing_command_hint(other) == ""


def test_the_table_of_where_commands_come_from_matches_the_module_source():
    import os
    psm1 = open(os.path.join(os.path.dirname(tp.__file__), "nodekit", "HvDash.Node", "HvDash.Node.psm1")).read()
    for cmd in tp.MODULE_OF:
        assert cmd in psm1 or cmd in ("Get-VMNetworkAdapter",), cmd
    assert set(tp.MODULE_OF.values()) == {"CimCmdlets", "Hyper-V", "Storage", "NetAdapter", "FailoverClusters"}


# ------------------------------------------------------------------ the real message, not only the category line (first real run: Select-Object -First)
class Exc:
    """An exception as pypsrp might hand it over."""
    def __init__(self, message=None, shape="attr"):
        if shape == "attr":
            self.message = message
        else:                                                      # a generic complex object: the message sits in a property dictionary
            self.adapted_properties, self.extended_properties, self.to_string = {"Message": message}, {}, "System.Management.Automation.ParameterBindingException"


class Rec:
    """An error record the way pypsrp's ErrorRecordMessage carries one: the CATEGORY text in `message`, the exception separately."""
    def __init__(self, exception, error_id="NamedParameterNotFound,Select-Object", category="InvalidArgument: (:) [ForEach-Object], ParameterBindingException",
                 stack="at <ScriptBlock>, C:\\Program Files\\WindowsPowerShell\\Modules\\HvDash.Node\\HvDash.Node.psm1: line 311\nat Get-HvDashVmInventory, ...: line 278"):
        self.exception, self.fq_error, self.message, self.script_stacktrace = exception, error_id, category, stack


FIRST = "A parameter cannot be found that matches parameter name 'First'."


@pytest.mark.parametrize("exception", [FIRST, Exc(FIRST, "attr"), Exc(FIRST, "dict")], ids=["string", "attribute", "property-dictionary"])
def test_the_exceptions_own_message_leads_and_the_error_id_follows_whatever_form_it_arrives_in(exception):
    text, detail = tp.error_parts(Rec(exception))
    assert text == FIRST + " [NamedParameterNotFound,Select-Object]"
    assert "InvalidArgument: (:) [ForEach-Object], ParameterBindingException" in detail and "HvDash.Node.psm1: line 311" in detail and "line 278" in detail


def test_when_the_exception_text_cannot_be_read_the_error_id_still_names_the_command():
    text, detail = tp.error_parts(Rec(None))
    assert text == "InvalidArgument: (:) [ForEach-Object], ParameterBindingException [NamedParameterNotFound,Select-Object]"
    assert "line 311" in detail
    assert "'Select-Object'" in tp.restricted_command_hint(text)                                  # the id alone is enough to explain it


def test_plain_strings_and_odd_records_are_still_handled():
    assert tp.error_parts("The cluster service is not running") == ("The cluster service is not running", "")
    assert tp.error_parts("x" * 900)[0] == "x" * 400
    bare = type("R", (), {})()
    assert tp.error_parts(bare)[0]                                                                # never raises, never empty
    assert tp.error_parts(Rec(Exc("   ", "attr"), error_id="", category="Something: (:) [], Odd"))[0] == "Something: (:) [], Odd"
    assert tp.error_parts(Rec(Exc("m"), error_id="m"))[0] == "m"                                  # an id already in the message is not repeated


def test_the_hint_names_the_restricted_command_and_the_parameter_and_what_to_do():
    hint = tp.restricted_command_hint(FIRST + " [NamedParameterNotFound,Select-Object]")
    assert "'Select-Object' (it was given -First)" in hint and "cut-down copy" in hint and "node module's own code too" in hint
    assert "node module 0.3.2" in hint and "download a new Install-HvDash.ps1" in hint and "ordinary prompt" in hint
    assert "'Measure-Object'" in tp.restricted_command_hint("A parameter cannot be found that matches parameter name 'Average'. [NamedParameterNotFound,Measure-Object]")
    assert "'Get-Command' (it was given -All)" in tp.restricted_command_hint("A parameter cannot be found that matches parameter name 'All'. [NamedParameterNotFound,Get-Command]")
    no_cmd = tp.restricted_command_hint("A parameter cannot be found that matches parameter name 'Foo'.")
    assert "one of the commands a restricted session replaces" in no_cmd and "-Foo" in no_cmd


@pytest.mark.parametrize("other", ["Access is denied", "Cannot bind argument to parameter 'Path' because it is null.", "The cluster service is not running", "", None])
def test_the_hint_stays_silent_for_errors_that_are_not_about_a_restricted_command(other):
    assert tp.restricted_command_hint(other) == ""


def test_a_parameter_problem_in_an_ordinary_command_is_not_blamed_on_the_restricted_session():
    h = tp.restricted_command_hint("A parameter cannot be found that matches parameter name 'Foo'. [NamedParameterNotFound,Get-VM]")
    assert "'Get-VM'" not in h and "one of the commands a restricted session replaces" in h


def test_through_a_real_call_the_failure_names_the_command_the_parameter_the_module_line_and_the_fix():
    t, _l, _c = make([("errors", [Rec(Exc(FIRST, "dict"))])])
    with pytest.raises(TransportError) as e:
        t.invoke("172.18.0.19", "vm_inventory")
    assert e.value.kind == "collector" and not e.value.connectivity
    m = e.value.message
    assert m.startswith("Get-HvDashVmInventory on 172.18.0.19 failed: " + FIRST) and "[NamedParameterNotFound,Select-Object]" in m
    assert "'Select-Object' (it was given -First)" in m and "download a new Install-HvDash.ps1" in m
    assert "HvDash.Node.psm1: line 311" in e.value.detail and "ForEach-Object" in e.value.detail and FIRST in e.value.detail
    assert "InvalidArgument: (:) [ForEach-Object], ParameterBindingException" not in m            # the category line is no longer the headline


def test_a_missing_module_error_in_a_record_keeps_both_hints_apart():
    rec = Rec(Exc("The term 'Get-VM' is not recognized as the name of a cmdlet, function, script file, or operable program."), "CommandNotFoundException", "ObjectNotFound: (Get-VM:String) [], CommandNotFoundException")
    t, _l, _c = make([("errors", [rec])])
    with pytest.raises(TransportError) as e:
        t.invoke("H", "vm_state")
    assert "older than this plugin" in e.value.message                                              # the text says "not recognized": handled as before
    t, _l, _c = make([("errors", [Rec(Exc("ignored"), "NamedParameterNotFound,Select-Object")])])
    with pytest.raises(TransportError) as e:
        t.invoke("H", "vm_state")
    assert "restricted endpoint replaces 'Select-Object'" in e.value.message and "(module" not in e.value.message


def test_several_errors_are_all_kept_in_the_detail_and_the_first_is_the_headline():
    t, _l, _c = make([("errors", [Rec(Exc("first problem"), "A,B", "Cat1: x"), Rec(Exc("second problem"), "C,D", "Cat2: y")])])
    with pytest.raises(TransportError) as e:
        t.invoke("H", "host_state")
    assert "first problem" in e.value.message and "second problem" not in e.value.message
    assert "first problem" in e.value.detail and "second problem" in e.value.detail and len(e.value.detail) <= 900
