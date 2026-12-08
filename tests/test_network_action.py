"""Change the host name / IPv4 address: the root-side state machine and its safety net, driven against the fake NetworkManager with a
controllable clock (so the 180-second timeout, every failure and every recovery path run instantly), plus the web-side request
functions and the hostile-input cases. See tests/nethelp.py for what the fake does and does not prove."""
import fcntl
import json
import os
import stat
import subprocess

import pytest

from uapp.core import netcfg, network_action as na, plugin_action, system_updates
import nethelp as nh
from nethelp import FakeNM, net_body, write_request

NEW = {"ipv4.method": "manual", "ipv4.addresses": "10.0.9.5/24", "ipv4.gateway": "10.0.9.1", "ipv4.dns": "10.0.9.2", "ipv4.dns-search": "new.example.com",
       "ipv4.ignore-auto-dns": "yes"}


@pytest.fixture
def states(monkeypatch):
    """Every state the status file goes through, in order."""
    seen = []
    real = na.Journal.status

    def spy(self, **fields):
        real(self, **fields)
        if "state" in fields:
            seen.append(fields["state"])
    monkeypatch.setattr(na.Journal, "status", spy)
    return seen


def run(host, body=None, window=180):
    write_request(body if body is not None else net_body())
    return na.run_pending(host=host, window=window)


def status():
    return na.get_status()


def log_text():
    with open(na.log_path()) as f:
        return f.read()


def marker_exists():
    return os.path.exists(na.marker_path())


# ================================================================== a static change that is confirmed
def test_a_confirmed_change_is_kept_and_leaves_nothing_behind(states):
    h = FakeNM()
    h.at(20, nh.signal_confirm)
    assert run(h) == 0
    st = status()
    assert st["state"] == "ok" and "confirmed and kept (10.0.9.5/24)" in st["message"] and st["deadline"] is None
    assert h.profile == NEW and h.active == ["10.0.9.5/24"]
    assert not marker_exists() and not os.path.exists(na.confirm_path())
    assert states == ["running", "pending", "ok"]


def test_the_exact_commands_in_the_exact_order(states):
    """The whole conversation with nmcli for the common case, written out. This is what to compare with the nmcli manual."""
    h = FakeNM()
    h.at(5, nh.signal_confirm)
    run(h)
    fields = netcfg.PROFILE_FIELDS
    assert h.calls == [
        ("nmcli", ["-t", "-f", "DEVICE,TYPE,STATE", "device", "status"]),
        ("nmcli", ["-t", "-f", "NAME,UUID,TYPE,DEVICE", "connection", "show", "--active"]),
        ("nmcli", ["-t", "-f", fields, "connection", "show", "uuid", nh.UUID]),
        ("nmcli", ["-t", "-f", "IP4.ADDRESS", "device", "show", "ens192"]),
        ("arp", ("dad", "ens192", "10.0.9.5")),
        ("nmcli", ["connection", "modify", "uuid", nh.UUID, "ipv4.method", "manual", "ipv4.addresses", "10.0.9.5/24", "ipv4.gateway", "10.0.9.1",
                   "ipv4.dns", "10.0.9.2", "ipv4.dns-search", "new.example.com", "ipv4.ignore-auto-dns", "yes"]),
        ("nmcli", ["-w", "30", "connection", "up", "uuid", nh.UUID]),
        ("nmcli", ["-t", "-f", "IP4.ADDRESS", "device", "show", "ens192"]),
        ("arp", ("probe", "ens192", "10.0.9.1")),
    ]


def test_while_it_waits_the_status_and_the_marker_say_exactly_what_is_pending():
    h = FakeNM()
    seen = {}

    def look():
        seen["status"] = dict(status())
        seen["marker_mode"] = stat.S_IMODE(os.stat(na.marker_path()).st_mode)
        seen["marker"] = json.load(open(na.marker_path()))
        seen["state_dir_mode"] = stat.S_IMODE(os.stat(na.state_dir()).st_mode)
        nh.signal_confirm()
    h.at(7, look)
    run(h, window=60)
    st, m = seen["status"], seen["marker"]
    assert st["state"] == "pending" and st["step"] == "waiting" and st["window"] == 60 and st["addresses"] == ["10.0.9.5/24"]
    assert st["deadline"] == pytest.approx(1000 + 2 + 0.2 + 3 + 60 + 0, abs=12)              # now + window, after the (modelled) time the apply took
    assert st["requested"]["address"] == "10.0.9.5" and st["previous"]["addresses"] == ["10.0.0.5/24"] and st["requested_by"] == "admin" and st["authenticated_as"] == "cody"
    assert "Waiting for you to confirm from 10.0.9.5" in st["message"]
    assert seen["marker_mode"] == 0o600 and seen["state_dir_mode"] == 0o700
    assert m["version"] == 1 and m["uuid"] == nh.UUID and m["interface"] == "ens192" and m["boot_id"] == "boot-A"
    assert m["previous"] == {"method": "manual", "addresses": ["10.0.0.5/24"], "gateway": "10.0.0.1", "dns": ["10.0.0.2", "10.0.0.3"], "search": ["corp.example.com"], "ignore_auto_dns": True}


# ================================================================== the safety net: nothing confirms it
def test_no_confirmation_puts_the_old_settings_back_exactly(states):
    h = FakeNM()
    assert run(h) == 1
    st = status()
    assert st["state"] == "reverted" and "No confirmation arrived within 180 seconds. The previous network settings were restored." in st["message"]
    assert h.profile == h.original and h.active == ["10.0.0.5/24"] and not marker_exists()
    assert 180 <= h.slept <= 200
    assert states == ["running", "pending", "reverted"]
    mods = h.modifies()
    assert len(mods) == 2 and mods[1] == ["connection", "modify", "uuid", nh.UUID, "ipv4.method", "manual", "ipv4.addresses", "10.0.0.5/24", "ipv4.gateway", "10.0.0.1",
                                         "ipv4.dns", "10.0.0.2,10.0.0.3", "ipv4.dns-search", "corp.example.com", "ipv4.ignore-auto-dns", "yes"]
    assert len(h.ups()) == 2


def test_the_waiting_time_is_the_configured_window():
    h = FakeNM()
    run(h, window=30)
    assert 30 <= h.slept <= 50 and status()["window"] == 30


def test_a_confirmation_that_arrives_at_the_same_poll_as_the_deadline_wins():
    """The signals are read BEFORE the deadline is checked, so someone who confirms at the last moment is not undone."""
    h = FakeNM()
    deadline = h.now() + 10
    h.at(10, nh.signal_confirm)                                                         # lands exactly when the clock reaches the deadline
    assert na.wait_for_decision(h, deadline) == "confirm"
    h = FakeNM()
    assert na.wait_for_decision(h, h.now() + 10) == "timeout" and 10 <= h.slept <= 11
    h = FakeNM()
    h.at(4, nh.signal_revert)
    assert na.wait_for_decision(h, h.now() + 10) == "revert"
    h = FakeNM()
    h.at(4, lambda: (nh.signal_confirm(), nh.signal_revert()))
    assert na.wait_for_decision(h, h.now() + 10) == "confirm"                           # both at once: confirm is read first (it cannot be both)


def test_confirming_just_before_the_window_closes_keeps_the_change_end_to_end():
    h = FakeNM()
    seen = {}

    def arm():                                                                          # once the change is pending, confirm one second before its deadline
        if "armed" not in seen and status().get("state") == "pending":
            seen["armed"] = True
            h.at(status()["deadline"] - h.t - 1, nh.signal_confirm)
    real_sleep = h.sleep

    def sleep(seconds):
        real_sleep(seconds)
        arm()
    h.sleep = sleep
    assert run(h) == 0 and status()["state"] == "ok" and h.profile == NEW


def test_the_user_can_revert_early_and_it_does_not_wait():
    h = FakeNM()
    h.at(25, nh.signal_revert)
    assert run(h) == 1
    st = status()
    assert st["state"] == "reverted" and st["message"].startswith("You asked to revert.") and h.profile == h.original
    assert h.slept < 60


def test_a_leftover_confirmation_from_an_earlier_run_does_not_confirm_a_new_change():
    h = FakeNM()
    nh.signal_confirm()
    assert run(h, window=20) == 1 and status()["state"] == "reverted" and h.profile == h.original


@pytest.mark.parametrize("how", ["symlink", "fifo"])
def test_a_confirmation_that_is_not_a_plain_file_is_ignored_and_removed(how, tmp_path):
    h = FakeNM()

    def plant():
        p = na.confirm_path()
        if how == "symlink":
            (tmp_path / "target").write_text("x")
            os.symlink(tmp_path / "target", p)
        else:
            os.mkfifo(p)
    h.at(5, plant)
    assert run(h, window=20) == 1 and status()["state"] == "reverted" and h.profile == h.original
    assert not os.path.lexists(na.confirm_path())


def test_a_directory_where_the_confirmation_should_be_is_never_counted():
    h = FakeNM()
    h.at(5, lambda: os.mkdir(na.confirm_path()))
    assert run(h, window=20) == 1 and status()["state"] == "reverted"
    os.rmdir(na.confirm_path())


def test_a_confirmation_from_the_wrong_owner_is_ignored(monkeypatch):
    """Signals are accepted only from root or the service account (plugin_action.owner_ok); anything else is deleted unread."""
    h = FakeNM()
    h.at(5, nh.signal_confirm)
    write_request(net_body())
    real_owner_ok, strict = plugin_action.owner_ok, {"on": False}
    monkeypatch.setattr(plugin_action, "owner_ok", lambda st: False if strict["on"] else real_owner_ok(st))
    real_take = na._take_signal

    def as_stranger(path):
        strict["on"] = True                                                              # only while the signal files are examined; the request was fine
        try:
            return real_take(path)
        finally:
            strict["on"] = False
    monkeypatch.setattr(na, "_take_signal", as_stranger)
    assert na.run_pending(host=h, window=20) == 1 and status()["state"] == "reverted" and h.profile == h.original
    assert not os.path.exists(na.confirm_path())


# ================================================================== the safety net: something fails
def test_the_connection_not_coming_up_undoes_the_change_and_never_waits(states):
    h = FakeNM()
    h.fail = {"up": "Error: Connection activation failed: IP configuration could not be reserved"}
    # the restore's own `up` would fail too under this switch, so let only the first up fail
    first = {"n": 0}
    real_up = h._up

    def one_failure():
        first["n"] += 1
        if first["n"] == 1:
            return 4, "", "Error: Connection activation failed: IP configuration could not be reserved"
        h.fail.pop("up", None)
        return real_up()
    h.fail = {}
    h._up = one_failure
    assert run(h) == 1
    st = status()
    assert st["state"] == "reverted" and "did not come up with the new settings" in st["message"] and "IP configuration could not be reserved" in st["message"]
    assert h.profile == h.original and not marker_exists() and h.slept < 60
    assert "pending" not in states


def test_a_refused_modify_leaves_the_profile_as_it_was(states):
    h = FakeNM()
    h.fail_modify_calls = {1}
    assert run(h) == 1
    st = status()
    assert st["state"] == "reverted" and "NetworkManager refused the new settings" in st["message"] and h.profile == h.original and not marker_exists()
    assert "pending" not in states


def test_the_new_address_never_appearing_undoes_the_change_after_a_bounded_wait():
    h = FakeNM()
    h.up_no_address = True
    assert run(h) == 1
    st = status()
    assert st["state"] == "reverted" and "did not get 10.0.9.5/24" in st["message"] and h.profile == h.original and h.active == ["10.0.0.5/24"]
    assert na.VERIFY_SECONDS <= h.slept <= na.VERIFY_SECONDS + 20


def test_a_gateway_that_does_not_answer_undoes_the_change_without_waiting_for_the_window(states):
    h = FakeNM()
    h.arp = {}                                                                          # nobody answers for 10.0.9.1
    assert run(h) == 1
    st = status()
    assert st["state"] == "reverted" and "gateway 10.0.9.1 did not answer" in st["message"] and h.profile == h.original and "pending" not in states
    assert h.slept < na.GATEWAY_SECONDS + 30


def test_a_gateway_that_answers_late_is_waited_for():
    h = FakeNM()
    h.arp = {}
    h.at(5, lambda: h.arp.update({"10.0.9.1": 1}))
    h.at(30, nh.signal_confirm)
    assert run(h) == 0 and status()["state"] == "ok"


def test_without_arping_the_gateway_is_tried_with_ping_and_without_either_it_relies_on_the_confirmation():
    h = FakeNM()
    h.have_arping = False
    h.ping_ok = {"10.0.9.1"}
    h.at(10, nh.signal_confirm)
    assert run(h) == 0 and "Could not check whether the address is already in use" in log_text()
    assert ("ping", "10.0.9.1") in h.calls
    h = FakeNM()
    h.have_arping = h.have_ping = False
    h.at(10, nh.signal_confirm)
    assert run(h) == 0 and "Could not test whether the gateway 10.0.9.1 answers" in log_text()
    h = FakeNM()
    h.have_arping, h.ping_ok = False, set()                                              # ping exists but the gateway does not answer
    assert run(h) == 1 and "gateway 10.0.9.1 did not answer" in status()["message"] and h.profile == h.original


def test_an_address_that_another_device_answers_for_is_refused_before_anything_changes(states):
    h = FakeNM()
    h.arp_taken = {"10.0.9.5"}
    assert run(h) == 1
    st = status()
    assert st["state"] == "failed" and "10.0.9.5 already answers on this network" in st["message"]
    assert h.modifies() == [] and h.ups() == [] and not marker_exists() and h.profile == h.original
    assert "pending" not in states


def test_keeping_the_address_and_changing_only_dns_does_not_probe_for_a_duplicate():
    h = FakeNM()
    h.at(5, nh.signal_confirm)
    assert run(h, net_body(address="10.0.0.5", gateway="10.0.0.1", dns=["10.0.0.99"], search=[])) == 0
    assert not [c for c in h.calls if c[0] == "arp" and c[1][0] == "dad"] and h.profile["ipv4.dns"] == "10.0.0.99"


def test_no_gateway_means_no_gateway_probe():
    h = FakeNM()
    h.at(5, nh.signal_confirm)
    assert run(h, net_body(gateway="")) == 0
    assert not [c for c in h.calls if c[0] == "arp" and c[1][0] == "probe"] and h.profile["ipv4.gateway"] == ""


def test_an_unexpected_exception_mid_change_still_puts_the_old_settings_back():
    h = FakeNM()

    def boom():
        raise RuntimeError("disk on fire")
    h.at(5, boom)
    assert run(h) == 1
    st = status()
    assert st["state"] == "reverted" and "Unexpected error: RuntimeError: disk on fire" in st["message"] and h.profile == h.original and not marker_exists()


def test_being_terminated_mid_wait_restores_the_old_settings_and_lets_the_signal_through():
    h = FakeNM()

    def sigterm():
        raise SystemExit("stopped by signal 15")
    h.at(5, sigterm)
    write_request(net_body())
    with pytest.raises(SystemExit):
        na.run_pending(host=h)
    st = status()
    assert st["state"] == "reverted" and "interrupted" in st["message"] and h.profile == h.original and not marker_exists()


def test_when_even_the_restore_fails_the_operator_is_told_how_to_fix_it_by_hand():
    h = FakeNM()
    h.restore_fails = True
    assert run(h, window=10) == 1
    st = status()
    assert st["state"] == "failed" and "could NOT be restored automatically" in st["message"]
    assert f"nmcli connection modify uuid {nh.UUID} ipv4.method manual ipv4.addresses \"10.0.0.5/24\" ipv4.gateway \"10.0.0.1\" ipv4.dns \"10.0.0.2,10.0.0.3\"" in st["message"]
    assert f"nmcli connection up uuid {nh.UUID}" in st["message"]
    assert not marker_exists()                                                           # one attempt: a stale marker must never undo a later manual fix


# ================================================================== refusals before anything is touched
def test_an_interface_that_does_not_exist_is_refused():
    h = FakeNM()
    assert run(h, net_body(interface="ens999")) == 1
    st = status()
    assert st["state"] == "failed" and "ens999 is not an Ethernet interface with an active connection" in st["message"] and h.modifies() == []


def test_a_profile_that_cannot_be_put_back_exactly_is_never_touched():
    h = FakeNM(profile=dict(nh.STATIC_PROFILE, **{"ipv4.dns": "10.0.0.2#53"}))
    assert run(h) == 1
    st = status()
    assert st["state"] == "failed" and "cannot be put back exactly" in st["message"] and "nmcli" in st["message"] and h.modifies() == [] and not marker_exists()
    h = FakeNM(profile=dict(nh.STATIC_PROFILE, **{"ipv4.dns-search": "~."}))
    assert run(h) == 1 and h.modifies() == []


def test_nothing_to_change_touches_nothing():
    h = FakeNM()
    assert run(h, net_body(address="10.0.0.5", gateway="10.0.0.1", dns=["10.0.0.2", "10.0.0.3"], search=["corp.example.com"])) == 0
    st = status()
    assert st["state"] == "ok" and "Nothing to change" in st["message"] and h.modifies() == [] and h.ups() == [] and not marker_exists()


def test_a_static_profile_that_differs_only_in_the_moot_dns_flag_is_not_bounced():
    h = FakeNM(profile=dict(nh.STATIC_PROFILE, **{"ipv4.ignore-auto-dns": "no"}))
    assert run(h, net_body(address="10.0.0.5", gateway="10.0.0.1", dns=["10.0.0.2", "10.0.0.3"], search=["corp.example.com"])) == 0
    assert h.modifies() == []


def test_networkmanager_not_answering_is_a_clear_failure():
    h = FakeNM()
    h.fail = {"discover": "Error: NetworkManager is not running."}
    assert run(h) == 1 and "NetworkManager did not answer" in status()["message"] and h.modifies() == []


@pytest.mark.parametrize("empty,sep", [("--", ","), ("", ","), ("--", ", ")])
def test_it_copes_with_nmclis_formats(empty, sep):
    """An empty property is printed as '--' or as nothing, and a list is joined with ',' or ', ': neither changes what is restored."""
    h = FakeNM(profile=dict(nh.STATIC_PROFILE, **{"ipv4.dns-search": ""}), empty=empty, list_sep=sep)
    assert run(h, window=10) == 1 and h.profile == h.original


# ================================================================== switching to and from DHCP
def test_switching_to_dhcp_clears_the_manual_values_and_reports_the_leased_address():
    h = FakeNM()
    h.at(10, nh.signal_confirm)
    assert run(h, {"kind": "network", "interface": "ens192", "mode": "dhcp", "requested_by": "a", "authenticated_as": "b"}) == 0
    assert h.profile == {"ipv4.method": "auto", "ipv4.addresses": "", "ipv4.gateway": "", "ipv4.dns": "", "ipv4.dns-search": "", "ipv4.ignore-auto-dns": "no"}
    assert status()["state"] == "ok" and "10.0.0.77/24" in status()["message"]
    assert not [c for c in h.calls if c[0] == "arp"]                                     # no duplicate-address probe and no gateway probe for DHCP


def test_dhcp_that_gives_no_address_is_undone():
    h = FakeNM()
    h.dhcp_up = False
    assert run(h, {"kind": "network", "interface": "ens192", "mode": "dhcp", "requested_by": "a", "authenticated_as": "b"}) == 1
    st = status()
    assert st["state"] == "reverted" and "an address from DHCP" in st["message"] and h.profile == h.original and h.active == ["10.0.0.5/24"]


def test_switching_from_dhcp_to_a_static_address_and_back_by_timeout():
    h = FakeNM(profile=nh.DHCP_PROFILE)
    assert h.active == ["10.0.0.77/24"]
    assert run(h) == 1
    assert h.profile == nh.DHCP_PROFILE and h.active == ["10.0.0.77/24"] and status()["state"] == "reverted"


def test_restoring_a_dhcp_profile_whose_server_is_slow_is_still_a_restore():
    h = FakeNM(profile=nh.DHCP_PROFILE)
    marker = {"version": 1, "kind": "network", "uuid": nh.UUID, "interface": "ens192", "boot_id": "x",
              "previous": netcfg.Profile("auto", (), "", (), (), False).as_dict()}
    h.dhcp_up = False
    j = na.Journal()
    ok, detail = na.restore(h, marker, j)
    j.close()
    assert ok and "the old settings are active" in detail and "DHCP server" in detail


def test_restoring_a_profile_with_no_address_to_wait_for_does_not_wait():
    h = FakeNM()
    marker = {"version": 1, "kind": "network", "uuid": nh.UUID, "interface": "ens192", "boot_id": "x",
              "previous": netcfg.Profile("disabled", (), "", (), (), False).as_dict()}
    j = na.Journal()
    ok, detail = na.restore(h, marker, j)
    j.close()
    assert ok and detail == "" and h.slept == 0


# ================================================================== concurrency and the one-run rule
def test_a_second_change_while_one_runs_is_refused_and_touches_nothing():
    h = FakeNM()
    os.makedirs(na.status_dir(), exist_ok=True)
    fd = os.open(na.lock_path(), os.O_RDWR | os.O_CREAT, 0o600)
    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    try:
        assert run(h) == 1
    finally:
        os.close(fd)
    assert "Another network change is already running" in status()["message"] and h.calls == []


def test_the_request_is_consumed_so_one_request_is_one_run():
    h = FakeNM()
    h.at(5, nh.signal_confirm)
    run(h)
    assert not os.path.exists(na.request_path())
    assert na.run_pending(host=FakeNM()) == 2 and "request file missing" in status()["message"]


# ================================================================== host names
def test_a_host_name_change():
    h = FakeNM()
    assert run(h, nh.host_body("uapp-02")) == 0
    st = status()
    assert st["state"] == "ok" and st["message"] == "The host name is now uapp-02." and h.static_name == h.kernel == "uapp-02"
    assert [c for c in h.calls if c[0] == "hostnamectl"] == [("hostnamectl", ["--static"]), ("hostnamectl", ["set-hostname", "--static", "--transient", "uapp-02"]),
                                                              ("hostnamectl", ["--static"])]
    assert st["previous"] == {"hostname": "uapp"} and st["requested"] == {"hostname": "uapp-02"} and h.nmcli_calls() == []        # no network call at all


def test_the_pretty_host_name_is_never_touched():
    """--static --transient only: a plain `set-hostname` would clear the pretty name too."""
    h = FakeNM()
    run(h, nh.host_body("uapp-02"))
    sets = [c[1] for c in h.calls if c[0] == "hostnamectl" and c[1][0] == "set-hostname"]
    assert sets == [["set-hostname", "--static", "--transient", "uapp-02"]] and "--pretty" not in sets[0]


def test_setting_the_name_it_already_has_does_nothing():
    h = FakeNM()
    assert run(h, nh.host_body("uapp")) == 0 and "already uapp" in status()["message"] and not [c for c in h.calls if c[0] == "hostnamectl" and c[1][0] == "set-hostname"]


def test_hostnamectl_refusing_is_reported():
    h = FakeNM()
    h.fail = {"hostnamectl": "Could not set property: Access denied"}
    assert run(h, nh.host_body("uapp-02")) == 1
    st = status()
    assert st["state"] == "failed" and "Access denied" in st["message"] and h.static_name == "uapp"


def test_a_change_that_did_not_stick_is_not_reported_as_done():
    h = FakeNM()
    h.fail = {"hostnamectl_noop": 1}
    assert run(h, nh.host_body("uapp-02")) == 1 and "was not saved (it is still 'uapp')" in status()["message"]


def test_a_running_name_that_lags_is_said_so():
    h = FakeNM()
    h.kernel_follows = False
    assert run(h, nh.host_body("uapp-02")) == 0 and "The running name will follow at the next restart" in status()["message"]


# ================================================================== the request file is hostile input
@pytest.mark.parametrize("body,needle", [
    ({"kind": "hostname", "hostname": "x; reboot"}, "Request refused"), ({"kind": "hostname", "hostname": "a" * 65}, "at most 64"), ({"kind": "hostname", "hostname": "foo?"}, "Request refused"),
    ({"kind": "hostname"}, "Enter a host name"), ({"kind": "hostname", "hostname": ["a"]}, "Enter a host name"), ({"kind": "hostname", "hostname": "localhost"}, "reserved"),
    ({"kind": "reboot"}, "unknown kind"), ({"kind": None}, "unknown kind"), ({}, "unknown kind"), ({"kind": "network"}, "Request refused"),
    (net_body(address="10.0.9.5; reboot"), "Request refused"), (net_body(address="127.0.0.1"), "loopback"), (net_body(gateway="10.1.1.1"), "not inside the subnet"),
    (net_body(prefix=33), "Request refused"), (net_body(prefix=0), "Request refused"), (net_body(interface="lo"), "Choose a network interface"),
    (net_body(interface="../../etc/passwd"), "Choose a network interface"), (net_body(interface="eth0 -x"), "Choose a network interface"), (net_body(mode="evil"), "automatic"),
    (net_body(dns=["8.8.8.8", "dns.example.com"]), "Request refused"), (net_body(search=["a_b"]), "Request refused"), (net_body(dns=["1.1.1.1", "8.8.8.8", "9.9.9.9", "4.4.4.4"]), "At most 3"),
])
def test_a_request_that_does_not_validate_is_refused_before_anything_is_touched(body, needle):
    h = FakeNM()
    assert run(h, body) == 2
    st = status()
    assert st["state"] == "failed" and needle in st["message"] and h.calls == [] and not marker_exists()


def test_the_request_file_itself_is_checked_before_it_is_read(tmp_path, monkeypatch):
    h = FakeNM()
    p = na.request_path()
    os.makedirs(os.path.dirname(p), exist_ok=True)
    # a symbolic link
    (tmp_path / "real.json").write_text(json.dumps(net_body()))
    os.symlink(tmp_path / "real.json", p)
    assert na.run_pending(host=h) == 2 and "could not be opened safely" in status()["message"] and h.calls == []
    os.unlink(p)
    # a FIFO: must not block the root unit forever
    os.mkfifo(p)
    assert na.run_pending(host=h) == 2 and "not a regular file" in status()["message"]
    os.unlink(p)
    # a directory
    os.mkdir(p)
    assert na.run_pending(host=h) == 2
    os.rmdir(p)
    # too large
    open(p, "w").write(" " * (na.MAX_REQUEST_BYTES + 1))
    assert na.run_pending(host=h) == 2 and "too large" in status()["message"]
    # not JSON / not an object
    for text in ("not json", "[1, 2]", "\xff\xfe", '"hostname"', "null"):
        open(p, "w", errors="surrogateescape").write(text)
        assert na.run_pending(host=h) == 2
    # the wrong owner
    write_request(net_body())
    monkeypatch.setattr(plugin_action, "owner_ok", lambda st: False)
    assert na.run_pending(host=h) == 2 and "unexpected owner" in status()["message"]
    assert h.calls == []


def test_fields_in_the_request_that_are_not_part_of_it_are_ignored_and_labels_are_made_printable():
    h = FakeNM()
    h.at(5, nh.signal_confirm)
    body = net_body(requested_by="ad\x1b[31mmin\n", authenticated_as="co\x00dy", extra="rm -rf /", command=["reboot"], __class__="x")
    assert run(h, body) == 0
    st = status()
    assert all(32 <= ord(c) < 127 for c in st["requested_by"] + st["authenticated_as"]) and "rm -rf" not in json.dumps(st) and "reboot" not in json.dumps(st)
    assert not any("rm -rf" in " ".join(a) or "reboot" in " ".join(a) for k, a in h.calls if k == "nmcli")


def test_nothing_from_a_request_ever_reaches_a_shell():
    """Every command is an argument LIST given to subprocess without a shell (see NmHost); the values in it were parsed by netcfg first."""
    import inspect
    src = inspect.getsource(na)
    assert "shell=True" not in src and "os.system" not in src and "os.popen" not in src
    h = FakeNM()
    h.at(5, nh.signal_confirm)
    run(h, net_body(dns=["10.0.9.2"], search=["a.example.com"]))
    for kind, argv in h.calls:
        if kind == "nmcli":
            assert all(isinstance(x, str) for x in argv) and not any(any(c in x for c in ";&|`$<>\n") for x in argv)


# ================================================================== the persistent marker
def put_marker(**over):
    m = {"version": 1, "kind": "network", "uuid": nh.UUID, "interface": "ens192", "boot_id": "boot-A", "created": 1, "window": 180,
         "previous": netcfg.parse_profile(nh.STATIC_PROFILE).as_dict()}
    m.update(over)
    d = na._secure_state_dir()
    path = os.path.join(d, "pending.json")
    with open(path, "w") as f:
        json.dump(m, f)
    os.chmod(path, 0o600)
    return m


def test_a_valid_marker_loads():
    m = put_marker()
    assert na.load_marker() == m


@pytest.mark.parametrize("make", [
    lambda: put_marker(version=2), lambda: put_marker(kind="hostname"), lambda: put_marker(uuid="nope"), lambda: put_marker(uuid=nh.UUID + "; id"),
    lambda: put_marker(interface="lo"), lambda: put_marker(interface="x y"), lambda: put_marker(boot_id=5), lambda: put_marker(previous={"method": "evil"}),
    lambda: put_marker(previous={"method": "manual", "addresses": ["10.0.0.5; reboot"], "gateway": "", "dns": [], "search": [], "ignore_auto_dns": True}),
    lambda: put_marker(previous=None)])
def test_a_marker_with_anything_wrong_in_it_is_refused_and_removed(make):
    make()
    with pytest.raises(na.ActionError, match="removed"):
        na.load_marker()
    assert not marker_exists()


def test_a_marker_with_the_wrong_permissions_symlink_or_garbage_is_refused_and_removed(tmp_path):
    put_marker()
    os.chmod(na.marker_path(), 0o644)
    with pytest.raises(na.ActionError, match="wrong owner, permissions or size"):
        na.load_marker()
    assert not marker_exists()
    na._secure_state_dir()
    (tmp_path / "t.json").write_text(json.dumps(put_marker()))
    os.unlink(na.marker_path())
    os.symlink(tmp_path / "t.json", na.marker_path())
    with pytest.raises(na.ActionError, match="could not be opened safely"):
        na.load_marker()
    assert not os.path.lexists(na.marker_path())
    open(na.marker_path(), "w").write("{broken")
    os.chmod(na.marker_path(), 0o600)
    with pytest.raises(na.ActionError, match="not valid"):
        na.load_marker()
    assert na.load_marker() is None


def test_the_state_directory_must_be_a_real_directory_and_private(tmp_path, monkeypatch):
    d = na.state_dir()
    os.makedirs(d, mode=0o755, exist_ok=True)
    os.chmod(d, 0o755)
    assert na._secure_state_dir() == d and stat.S_IMODE(os.stat(d).st_mode) == 0o700           # loosened permissions are tightened
    os.rmdir(d)
    (tmp_path / "elsewhere").mkdir()
    os.symlink(tmp_path / "elsewhere", d)
    with pytest.raises(na.ActionError, match="symbolic link"):
        na._secure_state_dir()
    with pytest.raises(na.ActionError):
        na.save_marker({"x": 1})


def test_an_unwritable_marker_stops_the_change_before_anything_is_touched(monkeypatch):
    h = FakeNM()

    def nope(marker):
        raise OSError("read-only file system")
    monkeypatch.setattr(na, "save_marker", nope)
    assert run(h) == 1
    assert "safety record could not be saved, so nothing was changed" in status()["message"] and h.modifies() == []


# ================================================================== recovery after a kill or a restart
def test_settle_after_a_killed_action_puts_the_old_settings_back_and_keeps_the_failed_runs_log():
    h = FakeNM()
    h.at(5, lambda: (_ for _ in ()).throw(KeyboardInterrupt()))                          # not an Exception: bypasses the except clauses, finally still runs
    write_request(net_body())
    with pytest.raises(KeyboardInterrupt):
        na.run_pending(host=h)
    # the finally already restored; simulate a harder kill: change applied, process gone, marker still there
    h2 = FakeNM()
    h2.profiles[nh.UUID] = dict(NEW)
    h2.active = ["10.0.9.5/24"]
    h2.original = dict(nh.STATIC_PROFILE)
    put_marker()
    before = log_text() if os.path.exists(na.log_path()) else ""
    na.Journal().close()
    open(na.log_path(), "w").write("LINE FROM THE FAILED RUN\n")
    assert na.settle(host=h2) == 0
    assert h2.profile == nh.STATIC_PROFILE and not marker_exists()
    assert status()["state"] == "reverted" and "interrupted" in status()["message"]
    text = log_text()
    assert "LINE FROM THE FAILED RUN" in text and "undoing it" in text and before is not None


def test_settle_with_nothing_recorded_does_nothing():
    h = FakeNM()
    assert na.settle(host=h) == 0 and h.calls == []


def test_settle_that_cannot_restore_says_how_to_fix_it_by_hand():
    h = FakeNM()
    h.profiles[nh.UUID] = dict(NEW)
    h.restore_fails = True
    put_marker()
    assert na.settle(host=h) == 1
    assert status()["state"] == "failed" and "nmcli connection modify uuid" in status()["message"] and not marker_exists()


def test_recovery_after_a_restart_undoes_an_unconfirmed_change():
    h = FakeNM()
    h.profiles[nh.UUID] = dict(NEW)
    h.active = ["10.0.9.5/24"]
    h.boot = "boot-B"                                                                   # the system restarted since the marker was written
    put_marker(boot_id="boot-A")
    assert na.recover(host=h) == 0
    assert h.profile == nh.STATIC_PROFILE and h.active == ["10.0.0.5/24"] and not marker_exists()
    assert status()["state"] == "reverted" and "system restarted" in status()["message"]


def test_recovery_in_the_same_boot_leaves_a_running_action_alone():
    h = FakeNM()
    h.profiles[nh.UUID] = dict(NEW)
    put_marker(boot_id="boot-A")
    assert na.recover(host=h) == 0 and h.calls == [] and marker_exists()


def test_recovery_with_nothing_recorded_or_with_a_hostile_marker_does_nothing():
    h = FakeNM()
    assert na.recover(host=h) == 0 and h.calls == []
    put_marker(uuid="evil; reboot")
    assert na.recover(host=h) == 0 and h.calls == [] and not marker_exists()


def test_recovery_that_fails_reports_it_and_still_clears_the_marker():
    h = FakeNM()
    h.profiles[nh.UUID] = dict(NEW)
    h.boot = "boot-B"
    h.restore_fails = True
    put_marker()
    assert na.recover(host=h) == 1 and status()["state"] == "failed" and "after a restart" in status()["message"] and not marker_exists()


# ================================================================== the console
def test_console_status_in_each_state():
    assert na.status_text().startswith("State: idle")
    os.makedirs(na.status_dir(), exist_ok=True)
    json.dump({"state": "pending", "kind": "network", "deadline": __import__("time").time() + 90, "message": "Waiting"}, open(na.status_path(), "w"))
    text = na.status_text()
    assert "State: pending (network)" in text and "seconds left" in text and "sudo uappctl network revert" in text
    put_marker()
    assert "recorded as unconfirmed" in na.status_text() and "nmcli connection modify uuid" in na.status_text()


def test_console_status_as_a_normal_user_says_so_instead_of_reporting_a_permission_error(monkeypatch):
    monkeypatch.setattr(na.system, "is_root", lambda: False)
    monkeypatch.setattr(na.system, "simulated", lambda: False)
    assert "Run with sudo" in na.status_text()


def test_console_revert_with_nothing_pending():
    assert na.console_revert(host=FakeNM()) == (True, "Nothing to revert: no network change is waiting.")


def test_console_revert_restores_from_the_marker_when_no_action_is_running():
    h = FakeNM()
    h.profiles[nh.UUID] = dict(NEW)
    h.active = ["10.0.9.5/24"]
    put_marker()
    ok, message = na.console_revert(host=h)
    assert ok and "restored" in message and h.profile == nh.STATIC_PROFILE and not marker_exists() and status()["state"] == "reverted"


def test_console_revert_asks_a_running_action_to_revert_and_reports_its_answer():
    h = FakeNM()
    os.makedirs(na.status_dir(), exist_ok=True)
    json.dump({"state": "pending", "kind": "network", "deadline": __import__("time").time() + 100}, open(na.status_path(), "w"))

    def action_answers():
        assert os.path.exists(na.revert_path())                                          # the signal is there for the running action to see
        json.dump({"state": "reverted", "message": "You asked to revert. The previous network settings were restored."}, open(na.status_path(), "w"))
    h.at(3, action_answers)
    assert na.console_revert(host=h) == (True, "You asked to revert. The previous network settings were restored.")


def test_console_revert_gives_up_politely_if_the_action_never_answers():
    h = FakeNM()
    json.dump({"state": "pending", "deadline": __import__("time").time() + 100}, open(_status_file(), "w"))
    ok, message = na.console_revert(host=h, wait_seconds=5)
    assert not ok and "did not answer in time" in message


def _status_file():
    os.makedirs(na.status_dir(), exist_ok=True)
    return na.status_path()


# ================================================================== the web side (unprivileged)
@pytest.fixture
def systemd(monkeypatch):
    """Stand-in for systemd: records the commands; `start` succeeds or fails on demand; the unit is idle unless told otherwise."""
    calls, state = [], {"active": False, "start_rc": 0, "stderr": ""}

    def fake_run(cmd, timeout=20):
        calls.append(list(cmd))
        if cmd[:2] == ["systemctl", "is-active"]:
            return 0, ("active\n" if state["active"] else "inactive\n"), ""
        if cmd == na.START_ARGV:
            return state["start_rc"], "", state["stderr"]
        return 0, "", ""
    monkeypatch.setattr(system_updates, "_run", fake_run)
    return calls, state


def netstate(host=None):
    host = host or FakeNM()
    return netcfg.read_state(lambda args, timeout=6.0: host.nmcli(args))


def test_a_host_name_request_is_validated_queued_and_the_unit_started_with_exactly_the_sudoers_command(systemd):
    calls, _ = systemd
    ok, message = na.request_hostname("UAPP-02", "admin", "cody")
    assert ok and "uapp-02" in message
    body = json.load(open(na.request_path()))
    assert body["kind"] == "hostname" and body["hostname"] == "uapp-02" and body["requested_by"] == "admin" and body["authenticated_as"] == "cody"
    assert stat.S_IMODE(os.stat(na.request_path()).st_mode) == 0o600
    assert calls[-1] == na.START_ARGV == ["sudo", "-n", "systemctl", "start", "--no-block", "uapp-network-action.service"]


def test_a_bad_host_name_never_queues_anything(systemd):
    calls, _ = systemd
    for bad in ("", "a b", "x;y", "foo?", "a" * 70, "10.0.0.5"):
        ok, message = na.request_hostname(bad, "admin", "cody")
        assert not ok and message and not os.path.exists(na.request_path())
    assert na.START_ARGV not in calls


def test_a_request_while_another_runs_is_refused(systemd):
    calls, state = systemd
    state["active"] = True
    ok, message = na.request_hostname("uapp-02", "admin", "cody")
    assert not ok and "already in progress" in message and not os.path.exists(na.request_path())
    state["active"] = False
    os.makedirs(na.status_dir(), exist_ok=True)
    json.dump({"state": "pending", "deadline": __import__("time").time() + 60}, open(na.status_path(), "w"))
    assert not na.request_hostname("uapp-02", "admin", "cody")[0]


def test_if_systemd_will_not_start_the_unit_the_request_is_withdrawn(systemd):
    _, state = systemd
    state.update(start_rc=1, stderr="sudo: a password is required")
    ok, message = na.request_hostname("uapp-02", "admin", "cody")
    assert not ok and "Could not start the host name change" in message and "a password is required" in message and not os.path.exists(na.request_path())


def test_queueing_clears_a_signal_left_over_from_an_earlier_change(systemd):
    nh.signal_confirm()
    nh.signal_revert()
    assert na.request_hostname("uapp-02", "admin", "cody")[0]
    assert not os.path.exists(na.confirm_path()) and not os.path.exists(na.revert_path())


def test_a_network_request_is_queued_with_its_validated_values_and_says_what_to_expect(systemd):
    req = netcfg.parse_network_request({"interface": "ens192", "mode": "static", "address": "10.0.9.5", "mask": "24", "gateway": "10.0.9.1", "dns": "10.0.9.2", "search": ""})
    ok, message, queued = na.request_network(req, "admin", "cody", state=netstate())
    assert ok and queued and "within 3 minutes from the new address" in message and "come back by themselves" in message
    body = json.load(open(na.request_path()))
    assert body == {"kind": "network", "interface": "ens192", "mode": "static", "address": "10.0.9.5", "prefix": 24, "gateway": "10.0.9.1", "dns": ["10.0.9.2"], "search": [],
                    "requested_by": "admin", "authenticated_as": "cody", "requested_at": body["requested_at"]}
    assert netcfg.parse_network_request(body) == req                                      # exactly what the root side will parse


def test_a_missing_gateway_or_dns_is_flagged_in_the_message(systemd):
    req = netcfg.parse_network_request({"interface": "ens192", "mode": "static", "address": "10.0.9.5", "mask": "24"})
    ok, message, queued = na.request_network(req, "admin", "cody", state=netstate())
    assert queued and "No gateway was set" in message and "No DNS server was set" in message


def test_network_requests_that_cannot_work_are_answered_here_without_queueing(systemd):
    calls, _ = systemd
    req = netcfg.parse_network_request({"interface": "ens192", "mode": "static", "address": "10.0.9.5", "mask": "24", "gateway": "10.0.9.1", "dns": "10.0.9.2"})
    ok, message, queued = na.request_network(req, "a", "b", state={"available": False, "problem": "NetworkManager (nmcli) is not available here.", "interfaces": []})
    assert (ok, queued) == (False, False) and "not available" in message
    other = netcfg.parse_network_request({"interface": "ens999", "mode": "dhcp"})
    ok, message, queued = na.request_network(other, "a", "b", state=netstate())
    assert (ok, queued) == (False, False) and "ens999 is not an Ethernet interface" in message
    bad = FakeNM(profile=dict(nh.STATIC_PROFILE, **{"ipv4.dns": "10.0.0.2#53"}))
    ok, message, queued = na.request_network(req, "a", "b", state=netstate(bad))
    assert (ok, queued) == (False, False) and "cannot be changed here" in message
    same = netcfg.parse_network_request({"interface": "ens192", "mode": "static", "address": "10.0.0.5", "mask": "24", "gateway": "10.0.0.1", "dns": "10.0.0.2, 10.0.0.3",
                                         "search": "corp.example.com"})
    ok, message, queued = na.request_network(same, "a", "b", state=netstate())
    assert (ok, queued) == (True, False) and message.startswith("Nothing to change")
    assert not os.path.exists(na.request_path()) and na.START_ARGV not in calls


def test_confirm_and_revert_only_work_while_a_change_is_waiting(systemd):
    ok, message = na.confirm()
    assert not ok and "no network change waiting" in message and not os.path.exists(na.confirm_path())
    os.makedirs(na.status_dir(), exist_ok=True)
    json.dump({"state": "pending", "deadline": __import__("time").time() + 100}, open(na.status_path(), "w"))
    ok, message = na.confirm()
    assert ok and os.path.exists(na.confirm_path()) and stat.S_IMODE(os.stat(na.confirm_path()).st_mode) == 0o600
    ok, message = na.revert()
    assert ok and os.path.exists(na.revert_path())
    os.unlink(na.confirm_path())
    json.dump({"state": "pending", "deadline": __import__("time").time() - 5}, open(na.status_path(), "w"))       # the window has closed
    assert not na.confirm()[0] and not os.path.exists(na.confirm_path())
    json.dump({"state": "ok"}, open(na.status_path(), "w"))
    assert not na.revert()[0]


def test_effective_status_counts_down_and_recognises_a_dead_action(systemd):
    import time
    _, state = systemd
    os.makedirs(na.status_dir(), exist_ok=True)
    json.dump({"state": "pending", "deadline": time.time() + 100}, open(na.status_path(), "w"))
    st = na.effective_status()
    assert st["state"] == "pending" and 95 <= st["seconds_left"] <= 100
    json.dump({"state": "pending", "deadline": time.time() - 60}, open(na.status_path(), "w"))           # long past and nothing running: it died
    assert na.effective_status()["state"] == "failed" and "stopped unexpectedly" in na.effective_status()["message"]
    state["active"] = True                                                              # ... but a running unit is still reverting: not dead
    assert na.effective_status()["state"] == "pending"
    state["active"] = False
    json.dump({"state": "pending", "deadline": time.time() - 5}, open(na.status_path(), "w"))            # just past: still being reverted, not dead yet
    assert na.effective_status()["state"] == "pending" and na.effective_status()["seconds_left"] == 0
    json.dump({"state": "running", "started_epoch": time.time() - 3600}, open(na.status_path(), "w"))
    assert na.effective_status()["state"] == "failed"
    json.dump({"state": "running", "started_epoch": time.time() - 5}, open(na.status_path(), "w"))
    assert na.effective_status()["state"] == "running"
    assert na.banner_status()["state"] == "running" and na.busy()
    json.dump({"state": "ok"}, open(na.status_path(), "w"))
    assert na.banner_status() == {} and not na.busy()
    os.unlink(na.status_path())
    assert na.get_status() == {} and na.effective_status() == {}


def test_a_damaged_status_file_is_treated_as_no_status():
    os.makedirs(na.status_dir(), exist_ok=True)
    for text in ("{broken", "[1]", "", "null"):
        open(na.status_path(), "w").write(text)
        assert na.get_status() == {}


# ================================================================== output parsing and builders
@pytest.mark.parametrize("text,expected", [
    ("ARPING 10.0.0.1 from 10.0.0.5 ens192\nUnicast reply from 10.0.0.1 [52:54:00:12:35:02]  0.640ms\nSent 1 probes (1 broadcast(s))\nReceived 1 response(s)\n", 1),
    ("ARPING 10.0.0.1 from 10.0.0.5 ens192\nSent 3 probes (3 broadcast(s))\nReceived 0 response(s)\n", 0),
    ("Sent 3 probes\nReceived 2 response(s)", 2), ("Unicast reply from 10.0.0.1 [AA:BB:CC:DD:EE:FF]\nUnicast reply from 10.0.0.1 [AA:BB:CC:DD:EE:00]\n", 2),
    ("Broadcast reply from 10.0.0.1", 1), ("", None), (None, None), ("arping: socket: Operation not permitted", None), ("usage: arping [-fqbDUAV] ...", None)])
def test_arping_output_is_read_by_what_it_says_not_by_its_exit_status(text, expected):
    assert na.parse_arping(text) == expected


def test_the_builders_are_exact():
    p = netcfg.Profile("manual", ("10.0.0.5/24", "10.0.0.6/24"), "10.0.0.1", ("1.1.1.1", "8.8.8.8"), ("a.com", "b.org"), True)
    assert na.modify_argv(nh.UUID, p) == ["connection", "modify", "uuid", nh.UUID, "ipv4.method", "manual", "ipv4.addresses", "10.0.0.5/24,10.0.0.6/24", "ipv4.gateway", "10.0.0.1",
                                          "ipv4.dns", "1.1.1.1,8.8.8.8", "ipv4.dns-search", "a.com,b.org", "ipv4.ignore-auto-dns", "yes"]
    d = netcfg.Profile("auto", (), "", (), (), False)
    assert na.modify_argv(nh.UUID, d) == ["connection", "modify", "uuid", nh.UUID, "ipv4.method", "auto", "ipv4.addresses", "", "ipv4.gateway", "", "ipv4.dns", "",
                                          "ipv4.dns-search", "", "ipv4.ignore-auto-dns", "no"]
    assert na.up_argv(nh.UUID) == ["-w", "30", "connection", "up", "uuid", nh.UUID]


# ================================================================== the real host object, with the processes replaced
def test_nmhost_runs_commands_without_a_shell_with_a_fixed_path_and_the_c_locale(monkeypatch):
    seen = []

    def fake_run(argv, **kw):
        seen.append((argv, kw))
        return subprocess.CompletedProcess(argv, 0, "out", "err")
    monkeypatch.setattr(subprocess, "run", fake_run)
    monkeypatch.setenv("LC_ALL", "de_DE.UTF-8")
    monkeypatch.setenv("PATH", "/tmp/evil:/usr/bin")
    h = na.NmHost()
    assert h.nmcli(["-t", "device", "status"]) == (0, "out", "err") and h.hostnamectl(["--static"]) == (0, "out", "err")
    for argv, kw in seen:
        assert isinstance(argv, list) and "shell" not in kw and kw["env"] == {"PATH": na.SAFE_PATH, "LC_ALL": "C", "LANG": "C"} and "/tmp/evil" not in kw["env"]["PATH"]
    assert seen[0][0] == ["nmcli", "-t", "device", "status"] and seen[1][0] == ["hostnamectl", "--static"]
    assert seen[0][1]["timeout"] == na.NMCLI_TIMEOUT


def test_nmhost_turns_a_missing_binary_and_a_hang_into_results(monkeypatch):
    def missing(*a, **k):
        raise FileNotFoundError()
    monkeypatch.setattr(subprocess, "run", missing)
    assert na.NmHost().nmcli(["x"])[0] == 127
    def hang(*a, **k):
        raise subprocess.TimeoutExpired("nmcli", 1)
    monkeypatch.setattr(subprocess, "run", hang)
    assert na.NmHost().nmcli(["x"])[0] == 124


def test_nmhost_arping_and_ping_are_built_as_argument_lists(monkeypatch):
    seen = []

    def fake_run(argv, **kw):
        seen.append(argv)
        return subprocess.CompletedProcess(argv, 0, "Sent 1 probes\nReceived 1 response(s)\n", "")
    monkeypatch.setattr(subprocess, "run", fake_run)
    h = na.NmHost()
    monkeypatch.setattr(h, "have", lambda name: True)
    assert h.arp_probe("ens192", "10.0.0.9", dad=True) == 1 and h.arp_probe("ens192", "10.0.0.1", dad=False) == 1 and h.ping("10.0.0.1") is True
    assert seen[0] == ["arping", "-c", "1", "-w", "3", "-I", "ens192", "-D", "10.0.0.9"]
    assert seen[1] == ["arping", "-c", "1", "-w", "3", "-I", "ens192", "10.0.0.1"] and seen[2] == ["ping", "-c", "1", "-W", "3", "10.0.0.1"]
    monkeypatch.setattr(h, "have", lambda name: False)
    assert h.arp_probe("ens192", "10.0.0.9", dad=True) is None and h.ping("10.0.0.1") is None


def test_nmhost_small_things(monkeypatch):
    h = na.NmHost()
    assert isinstance(h.now(), float) and isinstance(h.kernel_hostname(), str) and isinstance(h.boot_id(), str)
    slept = []
    monkeypatch.setattr(na.time, "sleep", lambda s: slept.append(s))
    h.sleep(2)
    assert slept == [2]


def test_main_refuses_to_run_unless_root_and_knows_its_subcommands(monkeypatch, capsys):
    monkeypatch.setattr(na.system, "simulated", lambda: False)
    monkeypatch.setattr(na.system, "is_root", lambda: False)
    assert na.main(["run"]) == 2 and "must run as root" in capsys.readouterr().err
    monkeypatch.setattr(na.system, "simulated", lambda: True)
    assert na.main(["nonsense"]) == 2 and "usage" in capsys.readouterr().err
    calls = []
    monkeypatch.setattr(na, "recover", lambda: calls.append("recover") or 0)
    monkeypatch.setattr(na, "settle", lambda: calls.append("settle") or 0)
    assert na.main(["recover"]) == 0 and na.main(["settle"]) == 0 and calls == ["recover", "settle"]


def test_main_turns_sigterm_into_an_exit_that_runs_the_restore(monkeypatch):
    import signal
    handlers = {}
    monkeypatch.setattr(na.signal, "signal", lambda sig, fn: handlers.setdefault(sig, fn))
    monkeypatch.setattr(na, "run_pending", lambda: 0)
    assert na.main(["run"]) == 0
    with pytest.raises(SystemExit):
        handlers[signal.SIGTERM](signal.SIGTERM, None)
    assert signal.SIGINT in handlers
