"""The contract between the web process, sudoers, the two systemd units, the installer and the code: what the unprivileged account may
start, what the root units run, what they are allowed to do to the system, and the console commands."""
import os
import re

import pytest

from uapp.core import netcfg, network_action as na, plugin_action
from uapp import cli
import nethelp as nh
from nethelp import FakeNM, net_body, write_request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def read(*parts):
    with open(os.path.join(ROOT, *parts)) as f:
        return f.read()


SUDOERS = read("iso-build", "sudoers.d", "uapp-updates")
ACTION = read("systemd", "uapp-network-action.service")
RECOVER = read("systemd", "uapp-network-recover.service")


def rules():
    return [l.strip() for l in SUDOERS.splitlines() if l.strip() and not l.startswith("#")]


# ================================================================== sudoers
def test_sudoers_allows_exactly_the_command_the_web_process_runs():
    wanted = "/usr/bin/" + " ".join(na.START_ARGV[2:])                 # sudo -n systemctl start --no-block <unit>
    assert f"uapp ALL=(root) NOPASSWD: {wanted}" in rules()
    assert na.START_ARGV == ["sudo", "-n", "systemctl", "start", "--no-block", "uapp-network-action.service"]


def test_sudoers_has_no_wildcards_and_gives_the_web_account_no_other_network_power():
    assert not any("*" in r for r in rules())
    network_rules = [r for r in rules() if "network" in r]
    assert network_rules == ["uapp ALL=(root) NOPASSWD: /usr/bin/systemctl start --no-block uapp-network-action.service"]
    assert not any("recover" in r or "settle" in r or "nmcli" in r or "hostnamectl" in r for r in rules())       # the web account cannot start those itself
    assert not any(r.endswith("systemctl") or " ALL" in r.split("NOPASSWD:")[1] for r in rules())


def test_the_new_line_sits_next_to_the_plugin_action_line_and_follows_the_same_shape():
    plugin_rule = "uapp ALL=(root) NOPASSWD: /usr/bin/" + " ".join(plugin_action.START_ARGV[2:])
    net_rule = "uapp ALL=(root) NOPASSWD: /usr/bin/" + " ".join(na.START_ARGV[2:])
    assert plugin_rule in rules() and net_rule in rules()
    assert re.sub(r"uapp-[a-z-]+\.service", "UNIT", plugin_rule) == re.sub(r"uapp-[a-z-]+\.service", "UNIT", net_rule)


# ================================================================== the action unit
def test_the_action_unit_runs_the_runner_as_root_with_a_clean_environment_and_no_arguments_from_anyone():
    assert re.search(r"^User=root$", ACTION, re.M) and re.search(r"^Type=oneshot$", ACTION, re.M)
    assert "ExecStart=/opt/uapp/venv/bin/python -m uapp.core.network_action run" in ACTION
    assert "Environment=PYTHONDONTWRITEBYTECODE=1" in ACTION and "Environment=PYTHONPATH=/opt/uapp" in ACTION and "Environment=LC_ALL=C" in ACTION
    assert "%" not in "".join(l for l in ACTION.splitlines() if l.startswith("Exec")) and "/bin/sh" not in ACTION and "bash" not in ACTION
    assert "$" not in "".join(l for l in ACTION.splitlines() if l.startswith("Exec"))


def test_a_killed_or_timed_out_action_runs_the_settle_step():
    assert "ExecStopPost=/opt/uapp/venv/bin/python -m uapp.core.network_action settle" in ACTION


def test_the_timeout_is_longer_than_everything_the_action_can_legitimately_do():
    m = re.search(r"^TimeoutStartSec=(\d+)min$", ACTION, re.M)
    worst = na.CONFIRM_SECONDS + na.VERIFY_SECONDS * 2 + na.GATEWAY_SECONDS + na.DAD_SECONDS + 2 * 60 + 2 * na.NMCLI_TIMEOUT       # apply + wait + restore, with slack
    assert m and int(m.group(1)) * 60 > worst


def test_the_action_unit_hides_only_what_it_does_not_need():
    assert "PrivateTmp=true" in ACTION and "ProtectHome=true" in ACTION
    assert "ProtectSystem" not in ACTION and "RestrictAddressFamilies" not in ACTION and "PrivateNetwork" not in ACTION      # it must reach D-Bus, the network and /run/uapp
    assert "NoNewPrivileges" not in ACTION                                                                                   # nmcli and arping are run by root; nothing to drop


# ================================================================== the recover unit
def test_the_recover_unit_only_runs_when_a_change_was_left_unconfirmed():
    cond = re.search(r"^ConditionPathExists=(.+)$", RECOVER, re.M).group(1)
    assert cond == "/var/lib/uapp-network/pending.json"
    assert cond == os.path.join("/var/lib/uapp-network", os.path.basename(na.marker_path()))      # the file the action writes is the file the unit looks for


def test_the_recover_unit_is_a_boot_unit_that_waits_for_networkmanager_and_runs_the_recover_step_as_root():
    assert re.search(r"^User=root$", RECOVER, re.M) and re.search(r"^Type=oneshot$", RECOVER, re.M)
    assert "ExecStart=/opt/uapp/venv/bin/python -m uapp.core.network_action recover" in RECOVER
    assert "After=NetworkManager.service" in RECOVER and "Wants=NetworkManager.service" in RECOVER
    assert re.search(r"^\[Install\]\s*\nWantedBy=multi-user\.target$", RECOVER, re.M)


def test_the_default_state_directory_is_root_only_and_outside_the_service_accounts_tree(monkeypatch):
    monkeypatch.delenv("UAPP_FAKE_SYSTEM", raising=False)
    monkeypatch.delenv("UAPP_NET_STATE", raising=False)
    assert na.state_dir() == "/var/lib/uapp-network"
    assert not na.state_dir().startswith("/var/lib/uapp/")                                   # the web account owns /var/lib/uapp
    tmpfiles = read("systemd", "uapp.tmpfiles.conf")
    assert "d /var/lib/uapp-network 0700 root root -" in tmpfiles


def test_the_installer_installs_both_units_and_enables_the_recover_one_only():
    install = read("install.sh")
    assert "uapp-*.service" in install                                                         # the glob that copies every unit in systemd/
    assert os.path.exists(os.path.join(ROOT, "systemd", "uapp-network-action.service")) and os.path.exists(os.path.join(ROOT, "systemd", "uapp-network-recover.service"))
    enable = re.search(r"^systemctl enable (.+)$", install, re.M).group(1).split()
    assert "uapp-network-recover.service" in enable and "uapp-network-action.service" not in enable        # the action unit is started on demand, never at boot


def test_the_web_unit_gains_no_new_port_or_privilege():
    web = "\n".join(l for l in read("systemd", "uapp-web.service").splitlines() if not l.lstrip().startswith("#"))      # directives only, not the comments
    assert web.count("--bind") == 1 and "--bind 0.0.0.0:8443" in web and "NoNewPrivileges" not in web and "ProtectSystem=strict" in web
    assert "/var/lib/uapp-network" not in web and "ReadWritePaths=/etc/uapp /var/lib/uapp /var/log/uapp /run/uapp" in web      # the web unit cannot even write there


# ================================================================== what the root side is allowed to do to the system
NMCLI_VERBS = {("device", "status"), ("device", "show"), ("connection", "show"), ("connection", "modify"), ("connection", "up")}


def verb(argv):
    """The (object, command) pair of an nmcli argument list, after its global options."""
    i = 0
    while i < len(argv) and argv[i] in ("-w", "-t", "-f"):
        i += 2 if argv[i] in ("-w", "-f") else 1
    return tuple(argv[i:i + 2])


def all_flows():
    """Run many different flows and collect every command the root side sent."""
    hosts = []
    for body, setup in [
        (net_body(), lambda h: h.at(5, nh.signal_confirm)), (net_body(), lambda h: None), (net_body(), lambda h: h.at(5, nh.signal_revert)),
        (net_body(), lambda h: setattr(h, "up_no_address", True)), (net_body(), lambda h: setattr(h, "arp", {})), (net_body(), lambda h: h.arp_taken.add("10.0.9.5")),
        (net_body(), lambda h: setattr(h, "fail_modify_calls", {1})), (net_body(mode="dhcp"), lambda h: h.at(5, nh.signal_confirm)),
        (net_body(mode="dhcp"), lambda h: setattr(h, "dhcp_up", False)), (nh.host_body("uapp-02"), lambda h: None), (net_body(interface="ens999"), lambda h: None),
        (net_body(gateway="", dns=[], search=[]), lambda h: h.at(5, nh.signal_confirm))]:
        h = FakeNM()
        setup(h)
        write_request(body)
        na.run_pending(host=h, window=20)
        hosts.append(h)
    return hosts


def test_across_every_flow_the_root_side_only_ever_runs_an_allowlist_of_nmcli_verbs():
    seen = set()
    for h in all_flows():
        for argv in h.nmcli_calls():
            seen.add(verb(argv))
    assert seen <= NMCLI_VERBS and seen == NMCLI_VERBS


def test_it_never_deletes_adds_or_disables_anything_and_never_touches_ipv6_or_other_connection_properties():
    props_touched = set()
    for h in all_flows():
        for argv in h.nmcli_calls():
            joined = " ".join(argv)
            for bad in ("delete", " add ", "networking", "radio", "general", "device disconnect", "device connect", "device modify", "connection down", "connection reload", "monitor", "agent"):
                assert bad not in " " + joined + " ", (bad, argv)
            if "modify" in argv:
                pairs = argv[argv.index(argv[3]) + 1:]
                props_touched |= set(pairs[::2])
            if "up" in argv[:4]:
                assert argv[:4] == ["-w", "30", "connection", "up"] and argv[4] == "uuid" and netcfg.valid_uuid(argv[5])
    assert props_touched == {"ipv4.method", "ipv4.addresses", "ipv4.gateway", "ipv4.dns", "ipv4.dns-search", "ipv4.ignore-auto-dns"}


def test_hostnamectl_is_only_asked_for_the_static_name_and_to_set_static_and_transient_names():
    for h in all_flows():
        for kind, argv in h.calls:
            if kind == "hostnamectl":
                assert argv == ["--static"] or (argv[:3] == ["set-hostname", "--static", "--transient"] and len(argv) == 4 and netcfg.parse_hostname(argv[3]) == argv[3])


def test_every_address_that_reaches_arping_or_ping_is_an_address_netcfg_parsed():
    for h in all_flows():
        for kind, detail in h.calls:
            if kind == "arp":
                assert str(netcfg.parse_ipv4(detail[2])) == detail[2] and netcfg.valid_interface(detail[1])
            if kind == "ping":
                assert str(netcfg.parse_ipv4(detail)) == detail


def test_the_runner_never_reads_anything_but_its_own_files_the_request_and_the_signals():
    """The only inputs the unprivileged account can influence are the request and the two signal files; nothing else under /run/uapp is read."""
    import inspect
    src = inspect.getsource(na)
    reads = set(re.findall(r"(request_path|confirm_path|revert_path|marker_path|status_path|log_path|lock_path)\(\)", src))
    assert {"request_path", "confirm_path", "revert_path"} <= reads
    for line in src.splitlines():
        if "os.open(" in line and "O_RDONLY" in line:
            assert "O_NOFOLLOW" in line and "O_NONBLOCK" in line, line                       # every read: no symlink, no blocking on a planted FIFO


# ================================================================== the console
def test_the_console_commands_exist_and_run_as_root_not_as_the_service_account():
    p = cli.build_parser()
    for sub in ("status", "revert"):
        args = p.parse_args(["network", sub])
        assert args.cmd == "network" and args.network_cmd == sub and not cli._needs_service_account(args)
    with pytest.raises(SystemExit):
        p.parse_args(["network"])
    with pytest.raises(SystemExit):
        p.parse_args(["network", "set"])
    assert "uappctl network status|revert" in cli.__doc__


def test_console_status_prints_and_revert_needs_root(monkeypatch, capsys):
    assert cli.main(["network", "status"]) == 0 and "State:" in capsys.readouterr().out
    monkeypatch.setattr("uapp.core.system.simulated", lambda: False)
    monkeypatch.setattr("uapp.core.system.is_root", lambda: False)
    assert cli.main(["network", "revert"]) == 2 and "needs root" in capsys.readouterr().err
    monkeypatch.setattr("uapp.core.system.is_root", lambda: True)
    monkeypatch.setattr(na, "console_revert", lambda host=None, wait_seconds=40: (True, "The previous network settings were restored."))
    assert cli.main(["network", "revert"]) == 0 and "restored" in capsys.readouterr().out
    monkeypatch.setattr(na, "console_revert", lambda host=None, wait_seconds=40: (False, "Could not restore: x"))
    assert cli.main(["network", "revert"]) == 1 and "Could not restore" in capsys.readouterr().err


# ================================================================== the guide says what the code does
GUIDE = read("docs", "SYSTEM-NETWORK.md")


def test_the_guide_states_the_real_window_paths_and_commands():
    assert f"({na.CONFIRM_SECONDS // 60} minutes)" in GUIDE or f"Waiting ({na.CONFIRM_SECONDS // 60} minutes)" in GUIDE
    assert f"within {na.CONFIRM_SECONDS} seconds" in GUIDE
    for needle in ("/var/lib/uapp-network/pending.json", "/run/uapp/network-request.json", "/run/uapp/system/network-status.json", "/run/uapp/system/network-action.log",
                   "sudo uappctl network status", "sudo uappctl network revert", "uapp-network-action.service", "uapp-network-recover.service", "ExecStopPost",
                   "hostnamectl set-hostname --static --transient", "hostnamectl --static", "nmcli -w 30 connection up uuid", "nmcli connection modify uuid"):
        assert needle in GUIDE, needle
    for prop in ("ipv4.method", "ipv4.addresses", "ipv4.gateway", "ipv4.dns", "ipv4.dns-search", "ipv4.ignore-auto-dns"):
        assert prop in GUIDE, prop
    assert na.marker_path() != "" and os.path.join("/var/lib/uapp-network", "pending.json") in GUIDE


def test_the_guide_is_honest_about_what_was_not_tested():
    flat = re.sub(r"\s+", " ", GUIDE)
    assert "never run against a real NetworkManager" in flat and "Not tested, because it needs a real appliance" in flat
    assert "from the VM console on a lab appliance" in flat and "a change you can afford to lose" in flat


def test_the_readme_and_architecture_point_at_the_guide_and_list_it_as_untested():
    readme, arch = read("README.md"), read("docs", "ARCHITECTURE.md")
    assert "docs/SYSTEM-NETWORK.md" in readme and "against a real NetworkManager" in re.sub(r"\s+", " ", readme)
    assert "Changing the host name or IP address from the web UI" in arch and "uapp-network-recover.service" in arch and "SYSTEM-NETWORK.md" in arch


def test_the_system_page_text_matches_the_behaviour_it_describes():
    page = read("uapp", "core", "web", "templates", "system.html")
    flat = re.sub(r"\s+", " ", page)
    assert "{{ confirm_minutes }} minutes" in flat and "restarts in the meantime" in flat and "Only IPv4 is changed here" in flat
    assert "does <strong>not</strong> update DNS records" in flat and "SMTP relay reads the name when it starts" in flat


def test_the_upgrade_path_is_documented_where_a_stale_sudoers_file_would_bite():
    readme, guide = re.sub(r"\s+", " ", read("README.md")), re.sub(r"\s+", " ", GUIDE)
    for text in (readme, guide):
        assert "uapp-network-action.service" in text and "install.sh" in text and "a password is required" in text
    assert "sudo uappctl network revert" in readme and "3 minutes" in readme


import shutil
import subprocess


@pytest.mark.skipif(shutil.which("systemd-analyze") is None, reason="systemd-analyze is not installed")
@pytest.mark.parametrize("unit", ["uapp-network-action.service", "uapp-network-recover.service"])
def test_systemd_itself_finds_nothing_wrong_with_the_unit_files(unit, tmp_path):
    """`systemd-analyze verify` parses the unit exactly as systemd will. The one message tolerated is that the appliance's own interpreter
    (/opt/uapp/venv/bin/python) does not exist on the machine running the tests."""
    shutil.copy(os.path.join(ROOT, "systemd", unit), tmp_path / unit)
    r = subprocess.run(["systemd-analyze", "verify", "--man=no", str(tmp_path / unit)], capture_output=True, text=True, timeout=60)
    lines = [l for l in (r.stdout + r.stderr).splitlines() if l.strip()]
    unexpected = [l for l in lines if "/opt/uapp/venv/bin/python is not executable" not in l]
    assert unexpected == [], unexpected
