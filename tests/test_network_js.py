"""The inline JavaScript of the System page (the confirmation dialog, the DHCP/static toggle, the interface selector) and of the pending-change
banner (countdown and refresh), executed in Node against a stand-in DOM generated from the real rendered HTML. Skipped where node is missing."""
import json
import os
import re
import shutil
import subprocess
import time
from html.parser import HTMLParser

import pytest

from uapp.core import netcfg, network_action as na, system_updates
from uapp.core.web import create_app
import nethelp as nh
from nethelp import PW, FakeNM, TwoNics

pytestmark = pytest.mark.skipif(shutil.which("node") is None, reason="node is not installed")
HARNESS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "net_js_harness.js")


class Collect(HTMLParser):
    """Every element with an id or a name, with its attributes, and a select's options."""
    def __init__(self):
        super().__init__()
        self.elements, self._select = [], None

    def handle_starttag(self, tag, attrs):
        a = {k: (v if v is not None else "") for k, v in attrs}
        if tag == "option" and self._select is not None:
            self._select["options"].append({"attrs": a})
            if "selected" in a:
                self._select["selectedIndex"] = len(self._select["options"]) - 1
            return
        if a.get("id") or a.get("name"):
            d = {"tag": tag, "attrs": a}
            if tag == "select":
                d["options"], d["selectedIndex"] = [], 0
                self._select = d
            self.elements.append(d)

    def handle_endtag(self, tag):
        if tag == "select":
            self._select = None


def run_js(html: str, which: str, steps, **extra):
    """Run the first inline script that contains `which`, with a stand-in DOM made from `html`."""
    scripts = [s for s in re.findall(r"<script>(.*?)</script>", html, re.S) if which in s]
    assert scripts, f"no script containing {which!r}"
    p = Collect()
    p.feed(html)
    spec = {"script": scripts[0], "elements": p.elements, "steps": steps, **extra}
    path = os.path.join(os.environ["UAPP_RUN"], "spec.json")
    with open(path, "w") as f:
        json.dump(spec, f)
    r = subprocess.run(["node", HARNESS, path], capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stderr
    return json.loads(r.stdout.strip().splitlines()[-1])


@pytest.fixture
def client(monkeypatch):
    host = FakeNM()
    monkeypatch.setattr(netcfg, "run_nmcli", lambda args, timeout=6.0: host.nmcli(args))
    monkeypatch.setattr(system_updates, "_run", lambda cmd, timeout=20: (0, "inactive\n", ""))
    c = create_app().test_client()
    c.post("/setup", data={"username": "admin", "password": PW, "confirm": PW})
    c.post("/login", data={"username": "admin", "password": PW})
    c.host = host
    return c


def system_html(c, base="http://10.0.0.5:8443"):
    c.post("/login", data={"username": "admin", "password": PW}, base_url=base)
    return c.get("/system", base_url=base).data.decode()


STATIC = [{"op": "set", "id": "net_address", "value": "10.0.9.5"}, {"op": "set", "id": "net_mask", "value": "255.255.255.0"},
          {"op": "set", "id": "net_gateway", "value": "10.0.9.1"}, {"op": "set", "id": "net_dns", "value": "10.0.9.2"}]


# ================================================================== the network form
def test_the_script_loads_and_shows_the_static_fields_for_a_static_profile(client):
    r = run_js(system_html(client), "net-form", [])
    assert r["errors"] == [] and r["styles"]["net-static"] == "" and r["checked"]["net_mode_static"] is True


def test_choosing_dhcp_hides_the_static_fields_and_choosing_static_shows_them_again(client):
    r = run_js(system_html(client), "net-form", [{"op": "check", "states": {"net_mode_dhcp": True, "net_mode_static": False}}, {"op": "fire", "id": "net_mode_dhcp", "type": "change"}])
    assert r["errors"] == [] and r["styles"]["net-static"] == "none"
    r = run_js(system_html(client), "net-form", [{"op": "check", "states": {"net_mode_dhcp": True, "net_mode_static": False}}, {"op": "fire", "id": "net_mode_dhcp", "type": "change"},
                                                  {"op": "check", "states": {"net_mode_dhcp": False, "net_mode_static": True}}, {"op": "fire", "id": "net_mode_static", "type": "change"}])
    assert r["styles"]["net-static"] == ""


def test_a_dhcp_profile_starts_with_the_static_fields_hidden(client):
    client.host.profiles[nh.UUID] = dict(nh.DHCP_PROFILE)
    client.host.active = ["10.0.0.77/24"]
    r = run_js(system_html(client), "net-form", [])
    assert r["errors"] == [] and r["styles"]["net-static"] == "none" and r["checked"]["net_mode_dhcp"] is True


def test_submitting_a_static_change_asks_with_the_new_address_the_port_and_the_window(client):
    r = run_js(system_html(client, "http://uapp.example:8443"), "net-form", STATIC + [{"op": "fire", "id": "net-form", "type": "submit"}], port="8443")
    assert r["errors"] == [] and len(r["confirms"]) == 1 and r["prevented"] == 0
    m = r["confirms"][0]
    assert "Change the IP address to 10.0.9.5 / 255.255.255.0?" in m and "https://10.0.9.5:8443/" in m and "within 3 minutes" in m and "goes back to its old settings by itself" in m
    assert "Open that address, sign in and press Confirm" in m                                 # the step the whole safety net depends on
    assert "No gateway" not in m and "No DNS" not in m and "connected through the address that is changing" not in m


def test_the_dialog_warns_about_a_missing_gateway_and_a_missing_dns_server(client):
    steps = [{"op": "set", "id": "net_address", "value": "10.0.9.5"}, {"op": "set", "id": "net_mask", "value": "24"}, {"op": "set", "id": "net_gateway", "value": ""},
             {"op": "set", "id": "net_dns", "value": ""}, {"op": "fire", "id": "net-form", "type": "submit"}]
    m = run_js(system_html(client), "net-form", steps)["confirms"][0]
    assert "No gateway is set: the appliance will reach only its own subnet" in m and "No DNS server is set" in m


def test_the_dialog_says_when_you_are_connected_through_the_address_that_is_changing(client):
    steps = STATIC + [{"op": "fire", "id": "net-form", "type": "submit"}]
    m = run_js(system_html(client, "http://10.0.0.5:8443"), "net-form", steps)["confirms"][0]               # browsing to 10.0.0.5, the address in use now
    assert "You are connected through the address that is changing, so this page will stop responding." in m
    m = run_js(system_html(client, "http://uapp.example:8443"), "net-form", steps)["confirms"][0]           # browsing by a name: nothing to warn about
    assert "connected through the address" not in m


def test_declining_the_dialog_stops_the_submit_and_accepting_lets_it_through(client):
    html = system_html(client)
    declined = run_js(html, "net-form", STATIC + [{"op": "answer", "value": False}, {"op": "fire", "id": "net-form", "type": "submit"}])
    accepted = run_js(html, "net-form", STATIC + [{"op": "answer", "value": True}, {"op": "fire", "id": "net-form", "type": "submit"}])
    assert declined["prevented"] == 1 and accepted["prevented"] == 0 and len(declined["confirms"]) == len(accepted["confirms"]) == 1


def test_submitting_dhcp_explains_where_the_new_address_comes_from(client):
    steps = [{"op": "check", "states": {"net_mode_dhcp": True, "net_mode_static": False}}, {"op": "fire", "id": "net-form", "type": "submit"}]
    m = run_js(system_html(client), "net-form", steps)["confirms"][0]
    assert "Switch ens192 to automatic (DHCP)?" in m and "DHCP server" in m and "VM console" in m and "within 3 minutes" in m and "https://" not in m


def test_with_two_interfaces_choosing_one_fills_the_form_from_that_interfaces_own_settings(monkeypatch, client):
    monkeypatch.setattr(netcfg, "run_nmcli", TwoNics())
    html = system_html(client)
    r = run_js(html, "net-form", [{"op": "select", "id": "net_interface", "index": 1}])
    assert r["errors"] == [] and r["values"]["net_address"] == "192.168.5.9" and r["values"]["net_mask"] == "24" and r["values"]["net_gateway"] == "192.168.5.1"
    assert r["checked"]["net_mode_dhcp"] is True and r["styles"]["net-static"] == "none"                     # ens224 is on DHCP in that model
    r = run_js(html, "net-form", [{"op": "select", "id": "net_interface", "index": 1}, {"op": "select", "id": "net_interface", "index": 0}])
    assert r["values"]["net_address"] == "10.0.0.5" and r["checked"]["net_mode_static"] is True and r["styles"]["net-static"] == ""
    m = run_js(html, "net-form", [{"op": "select", "id": "net_interface", "index": 1}, {"op": "fire", "id": "net-form", "type": "submit"}])["confirms"][0]
    assert "Switch ens224 to automatic (DHCP)?" in m


# ================================================================== the banner
def pending_html(client, left=100):
    os.makedirs(na.status_dir(), exist_ok=True)
    json.dump({"state": "pending", "kind": "network", "deadline": time.time() + left, "addresses": ["10.0.9.5/24"]}, open(na.status_path(), "w"))
    return client.get("/").data.decode()


def test_the_countdown_counts_down_from_the_time_the_page_loaded(client):
    html = pending_html(client, 100)
    left = int(re.search(r'data-left="(\d+)"', html).group(1))                               # what the server said at load (whole seconds)
    assert 98 <= left <= 100
    steps = [{"op": "now", "ms": 1000000 + 10000}, {"op": "timer", "ms": 500}]
    r = run_js(html, "net-pending", steps)
    assert r["errors"] == [] and sorted(r["timers"]) == [500, 2500]
    assert r["texts"]["net-left"] == f"{(left - 10) // 60}:{(left - 10) % 60:02d}"            # 10 s after load: 10 s less
    r = run_js(html, "net-pending", [{"op": "now", "ms": 1000000 + 100000}, {"op": "timer", "ms": 500}])
    assert r["texts"]["net-left"] == "0:00"
    r = run_js(html, "net-pending", [{"op": "now", "ms": 1000000 + 400000}, {"op": "timer", "ms": 500}])
    assert r["texts"]["net-left"] == "0:00"                                                  # never negative


def test_the_banner_reloads_the_page_when_the_state_changes_and_not_otherwise(client):
    html = pending_html(client)
    same = run_js(html, "net-pending", [{"op": "timer", "ms": 2500}], statusBody={"state": "pending"})
    assert same["reloads"] == 0 and same["fetches"] == ["/system/network/status.json"]
    changed = run_js(html, "net-pending", [{"op": "timer", "ms": 2500}], statusBody={"state": "ok"})
    assert changed["reloads"] == 1
    gone = run_js(html, "net-pending", [{"op": "timer", "ms": 2500}], statusBody={"state": "reverted"})
    assert gone["reloads"] == 1


def test_the_applying_banner_waits_for_the_state_to_change_without_a_countdown(client):
    os.makedirs(na.status_dir(), exist_ok=True)
    json.dump({"state": "running", "started_epoch": time.time()}, open(na.status_path(), "w"))
    html = client.get("/").data.decode()
    r = run_js(html, "net-pending", [{"op": "timer", "ms": 500}, {"op": "timer", "ms": 2500}], statusBody={"state": "pending"})
    assert r["errors"] == [] and r["reloads"] == 1 and "net-left" not in r["texts"]
