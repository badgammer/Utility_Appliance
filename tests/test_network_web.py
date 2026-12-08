"""The System page's Network and Host name cards, their routes, the pending-change banner shown on every page, and an end-to-end run
where the web request and the root-side runner execute concurrently."""
import json
import os
import re
import threading
import time

import pytest

from uapp.core import netcfg, network_action as na, system_updates
from uapp.core.web import create_app
import nethelp as nh
from nethelp import PW, FakeNM, TwoNics



@pytest.fixture
def nm(monkeypatch):
    """The page reads the network through netcfg.run_nmcli; point it at the fake."""
    host = FakeNM()
    monkeypatch.setattr(netcfg, "run_nmcli", lambda args, timeout=6.0: host.nmcli(args))
    return host


@pytest.fixture
def systemd(monkeypatch):
    calls, state = [], {"active": False, "start_rc": 0, "stderr": "", "on_start": None}

    def fake_run(cmd, timeout=20):
        calls.append(list(cmd))
        if cmd[:2] == ["systemctl", "is-active"]:
            return 0, ("active\n" if state["active"] else "inactive\n"), ""
        if cmd == na.START_ARGV:
            if state["on_start"]:
                state["on_start"]()
            return state["start_rc"], "", state["stderr"]
        return 0, "", ""
    monkeypatch.setattr(system_updates, "_run", fake_run)
    return calls, state


@pytest.fixture
def stepup(monkeypatch):
    """The Linux password check, replaced: accepts the pair cody / right and records everything it is asked."""
    asked = []

    def verify(username, password):
        asked.append((username, password))
        if (username, password) != ("cody", "right"):
            raise system_updates.StepUpAuthError("That Linux username or password is not valid, or the account is not in the wheel group.")
    monkeypatch.setattr(system_updates, "verify_step_up_credentials", verify)
    return asked


@pytest.fixture
def c(nm, systemd, stepup):
    app = create_app()
    client = app.test_client()
    assert client.post("/setup", data={"username": "admin", "password": PW, "confirm": PW}).status_code == 302
    assert client.post("/login", data={"username": "admin", "password": PW}).status_code == 302
    return client


def tok(client):
    client.get("/account")
    with client.session_transaction() as s:
        return s["csrf_token"]


def post(client, path, **data):
    return client.post(path, data={"csrf_token": tok(client), **data}, follow_redirects=False)


def netform(**over):
    f = {"interface": "ens192", "mode": "static", "address": "10.0.9.5", "mask": "255.255.255.0", "gateway": "10.0.9.1", "dns": "10.0.9.2", "search": "",
         "sudo_username": "cody", "sudo_password": "right"}
    f.update(over)
    return f


def page(client, path="/system"):
    r = client.get(path)
    assert r.status_code == 200, path
    return r.data.decode()


def set_status(**fields):
    os.makedirs(na.status_dir(), exist_ok=True)
    json.dump(fields, open(na.status_path(), "w"))


def pending(left=120, **extra):
    set_status(state="pending", kind="network", deadline=time.time() + left, window=180, addresses=["10.0.9.5/24"], message="Waiting", **extra)


def request_body():
    return json.load(open(na.request_path()))


# ================================================================== the page
def test_the_page_shows_the_host_name_and_the_network_with_the_settings_in_force(c):
    p = page(c)
    assert "<h1>System</h1>" in p and 'id="hostname-card"' in p and 'id="network-card"' in p and "OS updates" in p
    assert re.search(r'name="hostname" value="[^"]+"', p)
    assert "ens192" in p and "static" in p and "10.0.0.5/24" in p and "10.0.0.1" in p and "10.0.0.2" in p and "52:54:00:12:34:56" in p
    for name, value in (("address", "10.0.0.5"), ("mask", "24"), ("gateway", "10.0.0.1"), ("dns", "10.0.0.2, 10.0.0.3"), ("search", "corp.example.com")):
        assert f'name="{name}" value="{value}"' in p, name
    assert 'id="net_mode_static" name="mode" value="static" checked' in p and "Only IPv4 is changed here" in p
    assert "Requires step-up authentication" in p and p.count('type="password"') >= 2


def test_a_dhcp_interface_starts_the_form_from_what_it_has_right_now(c, nm):
    nm.profiles[nh.UUID] = dict(nh.DHCP_PROFILE)
    nm.active = ["10.0.0.77/24"]
    p = page(c)
    assert "automatic (DHCP)" in p and 'id="net_mode_dhcp" name="mode" value="dhcp" checked' in p
    assert 'name="address" value="10.0.0.77"' in p and 'name="mask" value="24"' in p                       # pins the lease instead of starting blank


def test_the_page_explains_the_safety_net_in_plain_words(c):
    p = re.sub(r"\s+", " ", page(c))                                                      # the template wraps lines; compare the text, not the layout
    assert "How a change is made safely" in p and "3 minutes" in p and "at its new address" in p and "put back by themselves" in p and "restarts in the meantime" in p
    assert "already answers for is refused before anything changes" in p


def test_the_confirmation_dialog_and_its_checks_are_in_the_page(c):
    p = page(c)
    for needle in ("window.confirm(msg)", "No gateway is set", "No DNS server is set", "you are connected through the address that is changing".capitalize() if False else
                   "You are connected through the address that is changing", "Open that address, sign in and press Confirm", "data-connected-via=", "data-minutes=\"3\""):
        assert needle in p, needle


def test_without_networkmanager_the_page_says_so_and_still_offers_the_host_name(monkeypatch, systemd, stepup):
    monkeypatch.setattr(netcfg, "run_nmcli", lambda args, timeout=6.0: (127, "", "nmcli is not installed"))
    app = create_app()
    cl = app.test_client()
    cl.post("/setup", data={"username": "admin", "password": PW, "confirm": PW})
    cl.post("/login", data={"username": "admin", "password": PW})
    p = page(cl)
    assert "NetworkManager (nmcli) is not available here" in p and 'id="net-form"' not in p and 'id="hostname-form"' in p


def test_an_interface_that_cannot_be_edited_is_listed_with_why_and_gets_no_form(c, nm):
    nm.profiles[nh.UUID]["ipv4.dns"] = "10.0.0.2#53"
    p = page(c)
    assert "ens192 cannot be changed here" in p and "not a plain IPv4 address" in p and "None of the interfaces can be edited" in p and 'id="net-form"' not in p


def test_a_profile_with_several_addresses_warns_that_saving_replaces_them_all(c, nm):
    nm.profiles[nh.UUID]["ipv4.addresses"] = "10.0.0.5/24,10.0.0.6/24"
    nm.active = ["10.0.0.5/24", "10.0.0.6/24"]
    assert "has 2 IPv4 addresses configured. Saving a static address here replaces all of them" in page(c)


def test_with_two_interfaces_there_is_a_selector_that_starts_each_from_its_own_settings(monkeypatch, systemd, stepup):
    monkeypatch.setattr(netcfg, "run_nmcli", TwoNics())
    app = create_app()
    cl = app.test_client()
    cl.post("/setup", data={"username": "admin", "password": PW, "confirm": PW})
    cl.post("/login", data={"username": "admin", "password": PW})
    p = page(cl)
    assert '<select id="net_interface" name="interface">' in p and "ens224 (192.168.5.9/24)" in p
    assert p.count("data-d='") == 2 and '"mode": "dhcp"' in p and '"address": "192.168.5.9"' in p and '"address": "10.0.0.5"' in p


# ================================================================== host name route
def test_the_routes_need_a_login_and_a_csrf_token(c, nm):
    anon = create_app().test_client()
    for path in ("/system/hostname", "/system/network", "/system/network/confirm", "/system/network/revert"):
        assert anon.post(path, data={}).status_code == 302 and "/login" in anon.post(path, data={}).headers["Location"]
        assert c.post(path, data={"hostname": "x"}).status_code == 400, path
    assert anon.get("/system/network/status.json").status_code == 302


def test_a_good_host_name_with_the_right_password_is_queued_and_the_page_returns_to_the_system_page(c, systemd, stepup):
    calls, _ = systemd
    r = post(c, "/system/hostname", hostname="UAPP-02", sudo_username="cody", sudo_password="right")
    assert r.status_code == 302 and r.headers["Location"].endswith("/system")
    assert request_body()["kind"] == "hostname" and request_body()["hostname"] == "uapp-02" and request_body()["authenticated_as"] == "cody" and request_body()["requested_by"] == "admin"
    assert na.START_ARGV in calls and stepup == [("cody", "right")]
    assert "Changing the host name to uapp-02" in page(c)                                 # the flash survives the redirect


def test_a_bad_host_name_is_explained_keeps_what_was_typed_and_never_asks_for_the_password(c, stepup):
    r = post(c, "/system/hostname", hostname="my_host?", sudo_username="cody", sudo_password="right")
    p = r.data.decode()
    assert r.status_code == 200 and "may contain only the letters" in p and 'value="my_host?"' in p
    assert stepup == [] and not os.path.exists(na.request_path())


def test_a_wrong_password_queues_nothing_and_keeps_the_name_typed(c, stepup):
    r = post(c, "/system/hostname", hostname="uapp-02", sudo_username="cody", sudo_password="Zx9-not-the-pw")
    p = r.data.decode()
    assert r.status_code == 200 and "not valid" in p and 'value="uapp-02"' in p and not os.path.exists(na.request_path())
    assert "Zx9-not-the-pw" not in p                                                     # the password is never echoed back


def test_a_host_name_change_while_a_network_change_is_pending_is_refused(c):
    pending()
    r = post(c, "/system/hostname", hostname="uapp-02", sudo_username="cody", sudo_password="right")
    assert "already in progress" in r.data.decode() and not os.path.exists(na.request_path())


def test_the_hostname_form_says_what_it_does_not_change(c):
    p = re.sub(r"\s+", " ", page(c))
    assert "does <strong>not</strong> update DNS records" in p and "self-signed certificate" in p and "Let's Encrypt" in p


# ================================================================== network route
def test_a_static_change_is_queued_and_the_new_address_is_in_the_message(c, systemd):
    calls, _ = systemd
    r = post(c, "/system/network", **netform())
    assert r.status_code == 302
    body = request_body()
    assert body["kind"] == "network" and body["address"] == "10.0.9.5" and body["prefix"] == 24 and body["gateway"] == "10.0.9.1" and body["dns"] == ["10.0.9.2"] and na.START_ARGV in calls
    p = page(c)
    assert "Applying the network change" in p and "New address: https://10.0.9.5/ . Open it, sign in, and press Confirm." in p


def test_the_new_address_in_the_message_carries_the_port_the_browser_used_and_a_new_origin_needs_a_new_login(c):
    base = "https://uapp.example:8443"
    assert c.get("/system", base_url=base).status_code == 302                              # a session is per host: the old login does not carry over
    assert c.post("/login", data={"username": "admin", "password": PW}, base_url=base).status_code == 302
    c.get("/account", base_url=base)
    with c.session_transaction(base_url=base) as s:
        token = s["csrf_token"]
    r = c.post("/system/network", data={"csrf_token": token, **netform()}, base_url=base)
    assert r.status_code == 302
    assert "https://10.0.9.5:8443/" in c.get("/system", base_url=base).data.decode()


def test_a_dhcp_change_tells_you_where_to_find_the_new_address(c):
    r = post(c, "/system/network", **netform(mode="dhcp"))
    assert r.status_code == 302 and request_body()["mode"] == "dhcp"
    assert "comes from your DHCP server" in page(c)


@pytest.mark.parametrize("over,needle", [
    ({"address": "999.1.1.1"}, "not a valid IPv4 address"), ({"address": "10.0.9.0"}, "network address"), ({"mask": "33"}, "supported range"), ({"gateway": "10.5.5.5"}, "not inside the subnet"),
    ({"dns": "a,b"}, "not a valid IPv4 DNS server"), ({"address": "169.254.1.1"}, "link-local"), ({"mode": "wat"}, "automatic (DHCP) or a static address"), ({"interface": "lo"}, "Choose a network interface")])
def test_an_invalid_form_is_explained_keeps_every_field_and_never_asks_for_the_password(c, stepup, over, needle):
    r = post(c, "/system/network", **netform(**over))
    p = r.data.decode()
    assert r.status_code == 200 and needle in p
    for k in ("address", "gateway"):
        v = over.get(k, netform()[k])
        assert f'name="{k}" value="{v}"' in p or k not in ("address", "gateway") or over.get("mode")        # what was typed comes back
    assert stepup == [] and not os.path.exists(na.request_path())


def test_a_wrong_password_keeps_the_whole_form(c):
    r = post(c, "/system/network", **netform(sudo_password="Zx9-not-the-pw", address="10.0.9.77", dns="10.0.9.2, 10.0.9.3", search="x.example.com"))
    p = r.data.decode()
    assert r.status_code == 200 and "not valid" in p and not os.path.exists(na.request_path())
    assert 'name="address" value="10.0.9.77"' in p and 'name="dns" value="10.0.9.2, 10.0.9.3"' in p and 'name="search" value="x.example.com"' in p and "Zx9-not-the-pw" not in p


def test_nothing_to_change_and_an_unrestorable_profile_are_answered_without_queueing(c, nm):
    r = post(c, "/system/network", **netform(address="10.0.0.5", gateway="10.0.0.1", dns="10.0.0.2, 10.0.0.3", search="corp.example.com"))
    assert r.status_code == 302 and not os.path.exists(na.request_path()) and "Nothing to change" in page(c)
    nm.profiles[nh.UUID]["ipv4.dns"] = "10.0.0.2#53"
    r = post(c, "/system/network", **netform())
    assert r.status_code == 200 and "cannot be changed here" in r.data.decode() and not os.path.exists(na.request_path())


def test_a_network_change_while_another_is_running_is_refused(c):
    pending()
    r = post(c, "/system/network", **netform())
    assert r.status_code == 200 and "already in progress" in r.data.decode() and not os.path.exists(na.request_path())


def test_the_step_up_password_never_reaches_a_response_a_request_file_or_a_log(c, stepup, caplog):
    secret = "right"
    with caplog.at_level("DEBUG"):
        r = post(c, "/system/network", **netform())
        follow = c.get("/system").data.decode()
    assert secret not in r.data.decode() and secret not in follow and secret not in open(na.request_path()).read() and "sudo_password" not in open(na.request_path()).read()
    assert secret not in caplog.text and any("requested by web user 'admin'" in m for m in caplog.messages)


# ================================================================== confirm / revert / status
def test_confirm_and_revert_write_their_signal_only_while_a_change_waits(c):
    r = post(c, "/system/network/confirm")
    assert r.status_code == 302 and not os.path.exists(na.confirm_path())
    assert "no network change waiting" in page(c)
    pending()
    assert post(c, "/system/network/confirm").status_code == 302 and os.path.exists(na.confirm_path())
    assert "Confirmed" in page(c)
    assert post(c, "/system/network/revert").status_code == 302 and os.path.exists(na.revert_path())


def test_confirming_needs_only_the_web_login_not_the_linux_password(c, stepup):
    pending()
    post(c, "/system/network/confirm")
    assert os.path.exists(na.confirm_path()) and stepup == []


def test_the_status_endpoint_is_small_uncached_and_has_no_internals(c):
    r = c.get("/system/network/status.json")
    assert r.get_json() == {"state": "idle"} and r.headers["Cache-Control"] == "no-store"
    pending(requested={"address": "10.0.9.5"}, previous={"x": 1}, connection="Wired connection 1")
    j = c.get("/system/network/status.json").get_json()
    assert set(j) <= {"state", "kind", "message", "seconds_left", "addresses", "step"} and j["state"] == "pending" and 115 <= j["seconds_left"] <= 120 and j["addresses"] == ["10.0.9.5/24"]
    assert "deadline" not in j and "previous" not in j and "connection" not in j


# ================================================================== the banner on every page
@pytest.mark.parametrize("path", ["/", "/system", "/plugins", "/logs", "/jobs", "/notifications", "/account"])
def test_a_pending_change_is_announced_on_every_page_with_confirm_and_revert_buttons(c, path):
    pending(left=100)
    p = page(c, path)
    assert 'id="net-pending"' in p and "A network change is waiting for your confirmation" in p and "10.0.9.5/24" in p
    assert re.search(r'id="net-left" class="mono">1:(39|40|38)<', p)
    assert p.count('action="/system/network/confirm"') == 1 and p.count('action="/system/network/revert"') == 1 and "Confirm: keep the new settings" in p
    assert p.count('name="csrf_token"') >= 2 and "fetch('/system/network/status.json'" in p


def test_the_banner_stays_while_the_change_is_being_applied_without_buttons(c):
    set_status(state="running", kind="network", started_epoch=time.time())
    p = page(c)
    assert "Applying a network change" in p and "open the new address and sign in there" in p and 'action="/system/network/confirm"' not in p


@pytest.mark.parametrize("state", ["ok", "failed", "reverted"])
def test_no_banner_when_nothing_is_pending(c, state):
    set_status(state=state, message="done")
    assert 'id="net-pending"' not in page(c, "/")


def test_an_anonymous_visitor_never_sees_a_banner_or_the_status(c):
    pending()
    anon = create_app().test_client()
    p = anon.get("/login").data.decode()
    assert "net-pending" not in p and "10.0.9.5" not in p


def test_while_a_change_is_pending_the_forms_are_hidden_so_nothing_can_be_started_over_it(c):
    pending()
    p = page(c)
    assert 'id="net-form"' not in p and 'id="hostname-form"' not in p and p.count("A network change is in progress") == 2


def test_the_last_result_is_shown_on_the_card_it_belongs_to(c):
    set_status(state="reverted", kind="network", message="No confirmation arrived within 180 seconds. The previous network settings were restored.", finished_at="2026-12-08T10:00:00Z")
    p = page(c)
    assert "No confirmation arrived" in p and "2026-12-08T10:00:00Z" in p and p.count("No confirmation arrived") == 1
    set_status(state="ok", kind="hostname", message="The host name is now uapp-02.", finished_at="2026-12-08T10:01:00Z")
    p = page(c)
    assert "The host name is now uapp-02." in p and p.index("The host name is now") < p.index('id="network-card"')
    set_status(state="failed", kind="hostname", message="The host name could not be changed: Access denied")
    assert "Access denied" in page(c)


# ================================================================== what comes from nmcli is escaped
def test_values_that_come_from_nmcli_and_the_status_file_cannot_inject_markup(c, nm, monkeypatch):
    evil = "<img src=x onerror=alert(1)>"
    real = nm.nmcli

    def hostile(args):
        rc, out, err = real(args)
        return rc, out.replace("52\\:54\\:00\\:12\\:34\\:56", evil.replace(":", "\\:")).replace("IP4.DNS[1]:10.0.0.2", f"IP4.DNS[1]:{evil}"), err
    monkeypatch.setattr(netcfg, "run_nmcli", lambda args, timeout=6.0: hostile(args))
    set_status(state="failed", kind="network", message=evil, finished_at=evil)
    p = page(c)
    assert "<img src=x" not in p and "&lt;img src=x" in p


# ================================================================== end to end: the web request and the root side, concurrently
class RealtimeHost(FakeNM):
    """The fake, but with real (shortened) time, so the web request and the runner can interleave."""
    def now(self):
        return time.time()

    def sleep(self, seconds):
        time.sleep(min(seconds, 0.03))


def test_end_to_end_confirmed_from_the_page_while_the_runner_waits(c, systemd, monkeypatch):
    monkeypatch.setattr(na, "POLL_SECONDS", 0.03)
    _, state = systemd
    host = RealtimeHost()
    monkeypatch.setattr(netcfg, "run_nmcli", lambda args, timeout=6.0: host.nmcli(args))
    result = {}

    def start():
        t = threading.Thread(target=lambda: result.update(rc=na.run_pending(host=host, window=8)), daemon=True)
        t.start()
        result["thread"] = t
    state["on_start"] = start
    assert post(c, "/system/network", **netform()).status_code == 302

    end = time.time() + 5
    while time.time() < end and na.get_status().get("state") != "pending":
        time.sleep(0.02)
    assert na.get_status()["state"] == "pending" and host.profile["ipv4.addresses"] == "10.0.9.5/24"
    p = page(c, "/")                                                                       # whoever signs in at the new address lands on the dashboard
    assert "A network change is waiting for your confirmation" in p
    assert post(c, "/system/network/confirm").status_code == 302
    result["thread"].join(5)
    assert result["rc"] == 0 and na.get_status()["state"] == "ok" and host.profile["ipv4.addresses"] == "10.0.9.5/24" and not os.path.exists(na.marker_path())
    assert 'id="net-pending"' not in page(c, "/") and "confirmed and kept" in page(c)


def test_end_to_end_not_confirmed_restores_the_old_settings(c, systemd, monkeypatch):
    monkeypatch.setattr(na, "POLL_SECONDS", 0.03)
    _, state = systemd
    host = RealtimeHost()
    monkeypatch.setattr(netcfg, "run_nmcli", lambda args, timeout=6.0: host.nmcli(args))
    result = {}

    def start():
        t = threading.Thread(target=lambda: result.update(rc=na.run_pending(host=host, window=1.5)), daemon=True)
        t.start()
        result["thread"] = t
    state["on_start"] = start
    assert post(c, "/system/network", **netform()).status_code == 302
    result["thread"].join(10)
    assert result["rc"] == 1 and host.profile == host.original and na.get_status()["state"] == "reverted"
    p = page(c)
    assert "No confirmation arrived" in p and "10.0.0.5/24" in p and 'id="net-pending"' not in p


def test_end_to_end_reverted_by_the_user_from_the_banner(c, systemd, monkeypatch):
    monkeypatch.setattr(na, "POLL_SECONDS", 0.03)
    _, state = systemd
    host = RealtimeHost()
    monkeypatch.setattr(netcfg, "run_nmcli", lambda args, timeout=6.0: host.nmcli(args))
    result = {}

    def start():
        t = threading.Thread(target=lambda: result.update(rc=na.run_pending(host=host, window=30)), daemon=True)
        t.start()
        result["thread"] = t
    state["on_start"] = start
    post(c, "/system/network", **netform())
    end = time.time() + 5
    while time.time() < end and na.get_status().get("state") != "pending":
        time.sleep(0.02)
    post(c, "/system/network/revert")
    result["thread"].join(10)
    assert result["rc"] == 1 and host.profile == host.original and na.get_status()["state"] == "reverted" and "You asked to revert" in na.get_status()["message"]


# ================================================================== the current host name is prominent (it was easy to miss inside a paragraph)
def hostnames(monkeypatch, current="uapp-lab", static="uapp-lab"):
    monkeypatch.setattr(netcfg, "current_hostnames", lambda: {"current": current, "static": static})


def current_block(html):
    return re.search(r'<div class="current-name" id="current-hostname">(.*?)</div>\s*(?:<div class="current-name-note|<p class="helptext">)', html, re.S)


def test_the_current_host_name_is_the_first_thing_on_the_card_in_large_type(c, monkeypatch):
    hostnames(monkeypatch, "uapp-lab", "uapp-lab")
    p = page(c)
    card = p[p.index('id="hostname-card"'):p.index('id="network-card"')]
    assert re.search(r'<h2[^>]*>Host name</h2>\s*(?:\{#.*?#\}\s*)?<div class="current-name" id="current-hostname">', card, re.S)          # directly under the heading
    assert 'class="stat-label">Current host name</div>' in card and re.search(r'<div class="stat-value mono-name" id="current-hostname-value">uapp-lab</div>', card)
    assert card.index("Current host name") < card.index("The appliance's name on the network") < card.index('id="hostname-form"')     # before the explanation and the form
    assert ".current-name" in open(os.path.join(os.path.dirname(netcfg.__file__), "web", "static", "style.css")).read()
    assert "It is now" not in card                                                      # the old buried sentence is gone, so the name is not shown twice in prose
    assert "restart pending" not in card and "No permanent name" not in card            # nothing alarming when the two names agree


def test_the_current_name_is_not_the_text_in_the_input_so_it_stays_visible_while_you_type(c, monkeypatch):
    hostnames(monkeypatch, "uapp-lab", "uapp-lab")
    r = post(c, "/system/hostname", hostname="my_bad_name", sudo_username="cody", sudo_password="right")      # rejected: the box keeps what was typed
    p = r.data.decode()
    assert r.status_code == 200 and 'name="hostname" value="my_bad_name"' in p
    assert re.search(r'id="current-hostname-value">uapp-lab</div>', p)                  # but the large name still says what the appliance is called now
    r = post(c, "/system/hostname", hostname="valid-name", sudo_username="cody", sudo_password="wrong-password")
    assert 'name="hostname" value="valid-name"' in r.data.decode() and 'id="current-hostname-value">uapp-lab</div>' in r.data.decode()


def test_when_the_configured_name_differs_from_the_running_one_both_are_shown_with_a_restart_note(c, monkeypatch):
    hostnames(monkeypatch, current="uapp-old", static="uapp-new")
    p = page(c)
    assert 'id="current-hostname-value">uapp-old</div>' in p                           # "current" is what is running
    block = re.sub(r"\s+", " ", p[p.index('id="current-hostname"'):p.index("The appliance's name on the network")])
    assert "restart pending" in block and "Configured as <span class=\"mono\">uapp-new</span>" in block and "the running name is still <span class=\"mono\">uapp-old</span>" in block
    assert "follows at the next restart" in block


def test_an_empty_etc_hostname_is_explained_not_hidden(c, monkeypatch):
    hostnames(monkeypatch, current="localhost", static="")
    p = re.sub(r"\s+", " ", page(c))
    assert 'id="current-hostname-value">localhost</div>' in p and "No permanent name is configured" in p and "/etc/hostname" in p and "restart pending" not in p


def test_an_unknown_name_never_renders_a_blank_heading(c, monkeypatch):
    hostnames(monkeypatch, current="", static="")
    assert 'id="current-hostname-value">(unknown)</div>' in page(c)


def test_a_name_with_markup_in_it_is_escaped(c, monkeypatch):
    hostnames(monkeypatch, current="<img src=x onerror=alert(1)>", static="<b>x</b>")
    p = page(c)
    assert "<img src=x" not in p and "<b>x</b>" not in p and "&lt;img src=x" in p


def test_after_a_successful_change_the_page_shows_the_new_name_once_the_system_reports_it(c, monkeypatch):
    hostnames(monkeypatch, "uapp-lab", "uapp-lab")
    assert post(c, "/system/hostname", hostname="uapp-two", sudo_username="cody", sudo_password="right").status_code == 302
    set_status(state="ok", kind="hostname", message="The host name is now uapp-two.", finished_at="2026-12-08T10:00:00Z")
    hostnames(monkeypatch, "uapp-two", "uapp-two")                                       # what the system reports once the root unit has run
    p = page(c)
    assert 'id="current-hostname-value">uapp-two</div>' in p and "The host name is now uapp-two." in p and "uapp-lab" not in p.split('id="network-card"')[0].split("current-hostname-value")[1][:40]


def test_the_name_is_prominent_while_a_network_change_hides_the_forms(c, monkeypatch):
    hostnames(monkeypatch, "uapp-lab", "uapp-lab")
    pending()
    p = page(c)
    assert 'id="hostname-form"' not in p and 'id="current-hostname-value">uapp-lab</div>' in p      # the name is information, not an action: it stays
