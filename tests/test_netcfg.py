"""Host name and IPv4 validation, nmcli parsing and the profile model (uapp/core/netcfg.py). No privileges, no processes."""
import pytest

from conftest import REAL_RUN_NMCLI
from uapp.core import netcfg
from uapp.core.netcfg import NetError


# ================================================================== host name
@pytest.mark.parametrize("raw,expected", [
    ("uapp", "uapp"), ("UAPP-01", "uapp-01"), ("  uapp  ", "uapp"), ("uapp.corp.example.com", "uapp.corp.example.com"), ("a", "a"), ("0abc", "0abc"),
    ("web.01.example.com", "web.01.example.com"), ("a-b-c", "a-b-c"), ("x" * 63, "x" * 63), ("uapp.local", "uapp.local"), ("MiXeD.Case.COM", "mixed.case.com"),
    (("a" * 30 + ".") * 2 + "b" * 2, ("a" * 30 + ".") * 2 + "bb")])
def test_good_host_names_are_normalised_to_lower_case(raw, expected):
    assert netcfg.parse_hostname(raw) == expected


@pytest.mark.parametrize("raw", [
    "", "   ", None, 5, [], "a b", "a_b", "a/b", "a\\b", "a:b", "a@b", "a,b", "a;b", "a&b", "a|b", "a`b", "a$b", "$", "$-$", "a?b", "???", "foo-????", "a*b", "a'b", 'a"b', "a%b",
    "-a", "a-", "-", "a--", ".a", "a.", "a..b", ".", "..", "a.-b", "a-.b", "a\nb", "a\tb", "a\x00b", "a\rb", "ünï", "caf\u00e9", "\u212a", "xn--é", "a\u200bb",
    "123", "10.0.0.5", "a.123", "1.2.3.4", "host.5", "x" * 64 + ".com", "x" * 65, "a" * 33 + "." + "b" * 33, "localhost", "LOCALHOST", "localhost.localdomain", "foo.localhost", "(none)"])
def test_bad_host_names_are_refused_with_a_reason(raw):
    with pytest.raises(NetError) as e:
        netcfg.parse_hostname(raw)
    assert str(e.value) and "\n" not in str(e.value)


def test_the_token_characters_systemd_would_expand_can_never_get_through():
    """systemd expands '?' and '$' in /etc/hostname, so the name that is set would not be the name that was typed."""
    for c in "?$":
        for pattern in (f"a{c}b", f"{c}ab", f"ab{c}", c):
            with pytest.raises(NetError):
                netcfg.parse_hostname(pattern)


def test_the_length_limit_counts_the_whole_name_not_a_part():
    ok = ("a" * 31 + ".") + ("b" * 30 + ".") + "c"                  # 64 characters in all
    assert len(ok) == 64 and netcfg.parse_hostname(ok) == ok
    with pytest.raises(NetError, match="at most 64"):
        netcfg.parse_hostname(ok + "d")


def test_error_text_never_carries_control_characters():
    with pytest.raises(NetError) as e:
        netcfg.parse_hostname("bad\x1b[31mname\x00")
    assert all(32 <= ord(c) < 127 for c in str(e.value))
    for bad in ("\x1b[2J" * 30, "x\ny" * 40):
        for fn in (netcfg.parse_ipv4, netcfg.parse_interface):
            with pytest.raises(NetError) as e:
                fn(bad)
            assert all(32 <= ord(c) < 127 for c in str(e.value)) and len(str(e.value)) < 300


# ================================================================== IPv4 addresses
@pytest.mark.parametrize("raw", ["10.0.0.5", "192.168.1.1", "1.1.1.1", "255.255.255.254", "172.16.0.1", " 10.0.0.5 "])
def test_good_ipv4_addresses(raw):
    assert str(netcfg.parse_ipv4(raw)) == raw.strip()


@pytest.mark.parametrize("raw", ["", None, 5, "10.0.0", "10.0.0.5.6", "256.1.1.1", "10.0.0.256", "10.0.0.-1", "a.b.c.d", "010.0.0.1", "10.00.0.1", "10.0.0.01",
                                 "1e1.0.0.1", "0x10.0.0.1", "10.0.0.5/24", "10 .0.0.5", "10.0.0.5\n10.0.0.6", "::1", "10.0.0.5:80", "１０.0.0.5", "10,0,0,5"])
def test_bad_ipv4_addresses_including_the_ambiguous_leading_zero_forms(raw):
    with pytest.raises(NetError):
        netcfg.parse_ipv4(raw)


def test_surrounding_whitespace_is_stripped_and_only_the_stripped_value_is_ever_used():
    """A pasted trailing newline is harmless because what comes back has none: nothing downstream sees the original text."""
    assert str(netcfg.parse_ipv4(" 10.0.0.5\n")) == "10.0.0.5" and netcfg.parse_interface("eth0\n") == "eth0" and netcfg.parse_hostname("uapp\r\n") == "uapp"
    s = netcfg.parse_static(" 10.0.0.5/24\n", "", " 10.0.0.1 ", "10.0.0.2\n", "corp.example.com\n")
    for value in (s.address, s.gateway, *s.dns, *s.search):
        assert value == value.strip() and "\n" not in value and " " not in value


@pytest.mark.parametrize("addr,why", [
    ("0.0.0.0", "0.0.0.0/8"), ("0.1.2.3", "0.0.0.0/8"), ("127.0.0.1", "loopback"), ("127.255.255.255", "loopback"), ("224.0.0.1", "multicast"), ("239.1.1.1", "multicast"),
    ("240.0.0.1", "reserved"), ("255.255.255.255", "reserved"), ("169.254.1.1", "link-local"), ("169.254.0.0", "link-local")])
def test_addresses_nothing_can_use_are_refused_for_the_address_gateway_and_dns(addr, why):
    with pytest.raises(NetError, match=why):
        netcfg.parse_static(addr, 24)
    with pytest.raises(NetError, match=why):
        netcfg.parse_dns_servers(addr)
    with pytest.raises(NetError):
        netcfg.parse_static("10.0.0.5", 24, addr)


# ================================================================== prefix / mask
@pytest.mark.parametrize("raw,expected", [
    (24, 24), ("24", 24), ("/24", 24), (" 24 ", 24), ("255.255.255.0", 24), ("255.255.0.0", 16), ("255.0.0.0", 8), ("255.255.255.252", 30), ("255.255.254.0", 23),
    ("255.255.255.128", 25), (8, 8), (30, 30), ("/8", 8)])
def test_masks_and_prefixes(raw, expected):
    assert netcfg.parse_prefix(raw) == expected


@pytest.mark.parametrize("raw", [0, 7, 31, 32, 33, 100, -1, "0", "7", "31", "32", "/0", "/32", "255.255.255.255", "0.0.0.0", "255.255.255.254", "128.0.0.0", "255.0.255.0",
                                 "255.255.0.255", "255.255.255.1", "abc", "", None, "24.5", "2 4", "٢٤", True, False, 24.0 if False else "24abc", "--24"])
def test_bad_masks_and_prefixes_including_non_contiguous_masks_and_out_of_range_lengths(raw):
    with pytest.raises(NetError):
        netcfg.parse_prefix(raw)


# ================================================================== a static configuration
def test_a_full_static_configuration():
    s = netcfg.parse_static("192.168.1.50", "255.255.255.0", "192.168.1.1", "192.168.1.2, 192.168.1.3", "Corp.Example.com, example.org")
    assert (s.address, s.prefix, s.gateway, s.dns, s.search, s.cidr) == ("192.168.1.50", 24, "192.168.1.1", ("192.168.1.2", "192.168.1.3"),
                                                                       ("corp.example.com", "example.org"), "192.168.1.50/24")


def test_the_prefix_may_be_part_of_the_address_and_must_agree_with_the_mask_field():
    assert netcfg.parse_static("10.0.0.5/16", "").prefix == 16
    assert netcfg.parse_static("10.0.0.5/16", "255.255.0.0").prefix == 16
    assert netcfg.parse_static("10.0.0.5/16", 16).prefix == 16
    with pytest.raises(NetError, match="says /16 but the subnet mask says /24"):
        netcfg.parse_static("10.0.0.5/16", "255.255.255.0")
    with pytest.raises(NetError, match="subnet mask"):
        netcfg.parse_static("10.0.0.5", "")


def test_the_network_and_broadcast_addresses_are_not_host_addresses():
    for addr, net in (("10.0.0.0", "10.0.0.0/24"), ("10.0.0.255", "10.0.0.0/24"), ("192.168.4.0", "192.168.4.0/22"), ("192.168.7.255", "192.168.4.0/22"), ("10.255.255.255", "10.0.0.0/8")):
        mask = {"10.0.0.0/24": 24, "192.168.4.0/22": 22, "10.0.0.0/8": 8}[net]
        with pytest.raises(NetError, match="network address|broadcast address"):
            netcfg.parse_static(addr, mask)
    assert netcfg.parse_static("192.168.5.0", 22).address == "192.168.5.0"        # inside a /22 this is an ordinary host address


@pytest.mark.parametrize("gw,ok", [("10.0.0.1", True), ("10.0.0.254", True), ("", True), (None, True), ("10.0.1.1", False), ("10.0.0.5", False), ("10.0.0.0", False),
                                   ("10.0.0.255", False), ("192.168.0.1", False), ("0.0.0.0", False), ("127.0.0.1", False), ("10.0.0", False), ("gateway", False)])
def test_the_gateway_must_be_a_different_host_inside_the_subnet(gw, ok):
    if ok:
        s = netcfg.parse_static("10.0.0.5", 24, gw)
        assert s.gateway == (gw or "")
    else:
        with pytest.raises(NetError):
            netcfg.parse_static("10.0.0.5", 24, gw)


def test_dns_servers_are_split_deduplicated_limited_and_validated():
    assert netcfg.parse_dns_servers("1.1.1.1,1.0.0.1;8.8.8.8") == ("1.1.1.1", "1.0.0.1", "8.8.8.8")
    assert netcfg.parse_dns_servers("1.1.1.1 1.1.1.1\n8.8.8.8") == ("1.1.1.1", "8.8.8.8")
    assert netcfg.parse_dns_servers(["9.9.9.9", "1.1.1.1"]) == ("9.9.9.9", "1.1.1.1")
    assert netcfg.parse_dns_servers("") == () and netcfg.parse_dns_servers(None) == () and netcfg.parse_dns_servers("  ,  ; ") == ()
    with pytest.raises(NetError, match="At most 3"):
        netcfg.parse_dns_servers("1.1.1.1,8.8.8.8,9.9.9.9,4.4.4.4")
    for bad in ("dns.example.com", "1.1.1.1,bad", "1.1.1", "8.8.8.8:53", "::1", "1.1.1.1;;2.2.2.256"):
        with pytest.raises(NetError):
            netcfg.parse_dns_servers(bad)


def test_search_domains():
    assert netcfg.parse_search_domains("Corp.Example.COM, example.org.") == ("corp.example.com", "example.org")
    assert netcfg.parse_search_domains("") == () and netcfg.parse_search_domains(None) == ()
    assert netcfg.parse_search_domains("a.com a.com") == ("a.com",)
    with pytest.raises(NetError, match="At most 6"):
        netcfg.parse_search_domains(",".join(f"d{i}.com" for i in range(7)))
    for bad in ("~.", "-a.com", "a..com", "a_b.com", "ünï.com", "a.com/x", "a b", "x" * 64 + ".com", ("a" * 60 + ".") * 5 + "com", "*.com", "a.com:80"):
        if bad == "a b":
            continue                                                                   # a space separates two domains: "a" and "b", both fine
        with pytest.raises(NetError):
            netcfg.parse_search_domains(bad)


@pytest.mark.parametrize("raw,ok", [("ens192", True), ("eth0", True), ("enp1s0", True), ("eno1", True), ("bond0.100", True), ("br-lan", True), ("a" * 15, True), ("a" * 16, False),
                                    ("", False), (None, False), ("lo", False), ("-eth0", False), ("eth 0", False), ("eth0;id", False), ("../x", False), ("eth0\x00", False), ("eth/0", False)])
def test_interface_names(raw, ok):
    if ok:
        assert netcfg.parse_interface(raw) == raw
    else:
        with pytest.raises(NetError):
            netcfg.parse_interface(raw)


# ================================================================== a whole request
def req(**over):
    base = {"interface": "ens192", "mode": "static", "address": "10.0.0.5", "mask": "255.255.255.0", "gateway": "10.0.0.1", "dns": "10.0.0.2", "search": ""}
    base.update(over)
    return base


def test_a_static_request_from_the_form_and_the_same_from_the_request_file_are_the_same_thing():
    a = netcfg.parse_network_request(req())
    b = netcfg.parse_network_request({"interface": "ens192", "mode": "static", "address": "10.0.0.5", "prefix": 24, "gateway": "10.0.0.1", "dns": ["10.0.0.2"], "search": []})
    assert a == b and a.as_dict() == b.as_dict() == {"interface": "ens192", "mode": "static", "address": "10.0.0.5", "prefix": 24, "gateway": "10.0.0.1",
                                                     "dns": ["10.0.0.2"], "search": []}
    assert netcfg.parse_network_request(b.as_dict()) == a                               # and as_dict() round-trips


def test_a_dhcp_request_needs_only_the_interface_and_ignores_leftover_static_fields():
    r = netcfg.parse_network_request(req(mode="dhcp", address="not even an address", mask="x", gateway="?", dns="junk"))
    assert r.mode == "dhcp" and r.static is None and r.as_dict() == {"interface": "ens192", "mode": "dhcp"}


@pytest.mark.parametrize("over", [{"mode": ""}, {"mode": "manual"}, {"mode": None}, {"interface": ""}, {"interface": "lo"}, {"address": ""}, {"address": "10.0.0.5; reboot"},
                                  {"mask": ""}, {"mask": "33"}, {"gateway": "10.9.9.9"}, {"dns": "x"}, {"search": "-"}])
def test_bad_requests_are_refused(over):
    with pytest.raises(NetError):
        netcfg.parse_network_request(req(**over))


def test_prefix_wins_over_mask_when_the_request_file_carries_both_keys():
    r = netcfg.parse_network_request({"interface": "ens192", "mode": "static", "address": "10.0.0.5", "prefix": 16, "mask": "255.255.255.0"})
    assert r.static.prefix == 16


def test_advisories_say_what_a_missing_gateway_or_dns_means():
    both = netcfg.advisories(netcfg.parse_network_request(req(gateway="", dns="")))
    assert len(both) == 2 and "updates" in both[0] and "DNS" in both[1]
    assert netcfg.advisories(netcfg.parse_network_request(req())) == []
    assert netcfg.advisories(netcfg.parse_network_request(req(mode="dhcp"))) == []


# ================================================================== a connection profile
GOOD = {"ipv4.method": "manual", "ipv4.addresses": "10.0.0.5/24", "ipv4.gateway": "10.0.0.1", "ipv4.dns": "10.0.0.2,10.0.0.3", "ipv4.dns-search": "corp.example.com",
        "ipv4.ignore-auto-dns": "yes"}


def test_a_plain_profile_parses_and_empty_values_may_be_blank_or_dashes():
    p = netcfg.parse_profile(GOOD)
    assert (p.method, p.addresses, p.gateway, p.dns, p.search, p.ignore_auto_dns) == ("manual", ("10.0.0.5/24",), "10.0.0.1", ("10.0.0.2", "10.0.0.3"), ("corp.example.com",), True)
    for empty in ("", "--", "  --  "):
        p = netcfg.parse_profile({"ipv4.method": "auto", "ipv4.addresses": empty, "ipv4.gateway": empty, "ipv4.dns": empty, "ipv4.dns-search": empty, "ipv4.ignore-auto-dns": "no"})
        assert p == netcfg.Profile("auto", (), "", (), (), False)


def test_nmclis_list_formats_with_commas_spaces_or_both_all_parse():
    for text in ("10.0.0.5/24, 10.0.0.6/24", "10.0.0.5/24,10.0.0.6/24", "10.0.0.5/24 10.0.0.6/24"):
        assert netcfg.parse_profile(dict(GOOD, **{"ipv4.addresses": text})).addresses == ("10.0.0.5/24", "10.0.0.6/24")


@pytest.mark.parametrize("key,value", [
    ("ipv4.method", "bogus"), ("ipv4.method", ""), ("ipv4.addresses", "10.0.0.5"), ("ipv4.addresses", "10.0.0.5/24 10.0.0.1"), ("ipv4.addresses", "10.0.0.5/33"),
    ("ipv4.addresses", "010.0.0.5/24"), ("ipv4.addresses", "10.0.0.5/24;"), ("ipv4.gateway", "gw"), ("ipv4.gateway", "10.0.0.1 extra"), ("ipv4.dns", "10.0.0.2#53"),
    ("ipv4.dns", "dns.example.com"), ("ipv4.dns", "::1"), ("ipv4.dns-search", "~."), ("ipv4.dns-search", "~corp.example.com"), ("ipv4.dns-search", "a_b.com"),
    ("ipv4.ignore-auto-dns", "maybe")])
def test_a_profile_with_anything_that_cannot_be_written_back_exactly_is_refused(key, value):
    with pytest.raises(NetError):
        netcfg.parse_profile(dict(GOOD, **{key: value}))


def test_a_marker_round_trips_and_a_tampered_one_is_refused():
    p = netcfg.parse_profile(GOOD)
    assert netcfg.profile_from_marker(p.as_dict()) == p
    for tampered in (None, [], {}, "x", {**p.as_dict(), "method": "evil"}, {**p.as_dict(), "addresses": ["10.0.0.5; reboot"]}, {**p.as_dict(), "addresses": "10.0.0.5/24"},
                     {**p.as_dict(), "gateway": ["10.0.0.1"]}, {**p.as_dict(), "dns": [5]}, {**p.as_dict(), "search": ["~."]}, {**p.as_dict(), "ignore_auto_dns": "yes"},
                     {k: v for k, v in p.as_dict().items() if k != "dns"}):
        with pytest.raises(NetError):
            netcfg.profile_from_marker(tampered)


def test_desired_profiles():
    s = netcfg.desired_profile(netcfg.parse_network_request(req(search="corp.example.com")))
    assert s == netcfg.Profile("manual", ("10.0.0.5/24",), "10.0.0.1", ("10.0.0.2",), ("corp.example.com",), True)
    assert netcfg.desired_profile(netcfg.parse_network_request(req(mode="dhcp"))) == netcfg.Profile("auto", (), "", (), (), False)


def test_equivalent_profiles_ignore_the_flag_that_means_nothing_for_a_static_one():
    a = netcfg.parse_profile(GOOD)
    b = netcfg.parse_profile(dict(GOOD, **{"ipv4.ignore-auto-dns": "no"}))
    assert a != b and netcfg.profiles_equivalent(a, b)                                  # no pointless link bounce for a profile that is already right
    dhcp_yes = netcfg.Profile("auto", (), "", (), (), True)
    assert not netcfg.profiles_equivalent(dhcp_yes, netcfg.Profile("auto", (), "", (), (), False))     # for DHCP it does mean something
    assert not netcfg.profiles_equivalent(a, netcfg.parse_profile(dict(GOOD, **{"ipv4.gateway": "10.0.0.9"})))
    assert netcfg.profile_matches_request(a, netcfg.parse_network_request(req(search="corp.example.com", dns="10.0.0.2, 10.0.0.3")))
    assert not netcfg.profile_matches_request(a, netcfg.parse_network_request(req(mode="dhcp")))


def test_helpers():
    assert netcfg.valid_uuid("0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d") and not netcfg.valid_uuid("nope") and not netcfg.valid_uuid(None) and not netcfg.valid_uuid("0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d; id")
    assert netcfg.valid_interface("ens192") and not netcfg.valid_interface("lo") and not netcfg.valid_interface(5)
    assert netcfg.usable_cidr("10.0.0.5/24") and not netcfg.usable_cidr("169.254.3.4/16") and not netcfg.usable_cidr("127.0.0.1/8") and not netcfg.usable_cidr("junk")


# ================================================================== nmcli's terse output
def test_terse_splitting_and_unescaping():
    assert netcfg.split_terse("a:b:c") == ["a", "b", "c"] and netcfg.split_terse("a\\:b:c") == ["a:b", "c"] and netcfg.split_terse("a\\\\:b") == ["a\\", "b"]
    assert netcfg.split_terse("") == [""] and netcfg.split_terse(":") == ["", ""] and netcfg.split_terse("trailing\\") == ["trailing\\"]
    assert netcfg.unescape_terse("52\\:54\\:00") == "52:54:00" and netcfg.unescape_terse("a\\\\b") == "a\\b" and netcfg.unescape_terse("a\\xb") == "a\\xb"


def test_key_value_lines_collect_indexed_keys_and_keep_escaped_colons():
    kv = netcfg.parse_kv("IP4.ADDRESS[1]:10.0.0.5/24\nIP4.ADDRESS[2]:10.0.0.6/24\nGENERAL.HWADDR:52\\:54\\:00\\:12\\:34\\:56\nIP4.GATEWAY:\nIP4.DNS[1]:10.0.0.2\nnonsense\n:novalue\n\n")
    assert kv == {"IP4.ADDRESS": ["10.0.0.5/24", "10.0.0.6/24"], "GENERAL.HWADDR": ["52:54:00:12:34:56"], "IP4.GATEWAY": [""], "IP4.DNS": ["10.0.0.2"]}
    assert netcfg.one(kv, "IP4.GATEWAY") == "" and netcfg.one(kv, "missing") == "" and netcfg.many(kv, "IP4.ADDRESS") == ["10.0.0.5/24", "10.0.0.6/24"]
    assert netcfg.one({"k": ["--"]}, "k") == "" and netcfg.many({"k": ["--", "x", ""]}, "k") == ["x"]


STATUS = "lo:loopback:unmanaged\nens192:ethernet:connected\nens224:ethernet:disconnected\nwlan0:wifi:connected\nbr0:bridge:connected\nvirbr0:bridge:connected (externally)\n"
ACTIVE = ("Wired connection 1:0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d:802-3-ethernet:ens192\nlo:99999999-9999-4999-8999-999999999999:loopback:lo\n"
          "Home Wi\\:Fi:11111111-2222-4333-8444-555555555555:wifi:wlan0\nbr0:22222222-2222-4333-8444-555555555555:bridge:br0\n")


def test_only_connected_ethernet_devices_with_an_active_profile_are_offered():
    devs = netcfg.parse_devices(STATUS, ACTIVE)
    assert [(d.name, d.uuid, d.connection) for d in devs] == [("ens192", "0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d", "Wired connection 1")]
    assert netcfg.parse_devices("ens192:ethernet:connected\n", ACTIVE.replace("802-3-ethernet", "ethernet"))[0].name == "ens192"          # the newer type name
    assert netcfg.parse_devices("ens192:ethernet:connected\n", "") == []                                                                  # connected but no profile found: not editable
    assert netcfg.parse_devices("", ACTIVE) == [] and netcfg.parse_devices(None, None) == []
    assert netcfg.parse_devices("-bad;name:ethernet:connected\n", "x:0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d:ethernet:-bad;name\n") == []


class Runner:
    """A scripted nmcli for read_state: {args-tuple-prefix: (rc, out, err)}."""
    def __init__(self, replies):
        self.replies, self.calls = replies, []

    def __call__(self, args, timeout=6.0):
        self.calls.append(list(args))
        for key, val in self.replies.items():
            if key in " ".join(args):
                return val
        return 0, "", ""


def test_read_state_assembles_the_interfaces(monkeypatch):
    run = Runner({"device status": (0, STATUS, ""), "connection show --active": (0, ACTIVE, ""),
                  "device show ens192": (0, "GENERAL.HWADDR:52\\:54\\:00\\:12\\:34\\:56\nIP4.ADDRESS[1]:10.0.0.5/24\nIP4.GATEWAY:10.0.0.1\nIP4.DNS[1]:10.0.0.2\nIP4.DOMAIN[1]:corp.example.com\n", ""),
                  "connection show uuid": (0, "ipv4.method:manual\nipv4.addresses:10.0.0.5/24\nipv4.gateway:10.0.0.1\nipv4.dns:10.0.0.2\nipv4.dns-search:corp.example.com\nipv4.ignore-auto-dns:yes\n", "")})
    st = netcfg.read_state(run)
    assert st["available"] and st["problem"] == "" and len(st["interfaces"]) == 1
    i = st["interfaces"][0]
    assert (i.name, i.mac, i.addresses, i.gateway, i.dns, i.domains) == ("ens192", "52:54:00:12:34:56", ["10.0.0.5/24"], "10.0.0.1", ["10.0.0.2"], ["corp.example.com"])
    assert i.profile.method == "manual" and i.profile_problem == "" and st["hostname"]["current"]
    monkeypatch.setattr(netcfg, "run_nmcli", run)                                      # and a test can replace the default runner
    assert netcfg.read_state()["interfaces"][0].name == "ens192"


def test_read_state_never_raises_and_explains_each_way_it_can_fail():
    assert netcfg.read_state(lambda a, timeout=6.0: (127, "", "nmcli is not installed"))["problem"].startswith("NetworkManager (nmcli) is not available")
    assert netcfg.read_state(lambda a, timeout=6.0: (124, "", "slow"))["available"] is False
    st = netcfg.read_state(lambda a, timeout=6.0: (8, "", "NetworkManager is not running\n"))
    assert not st["available"] and "NetworkManager is not running" in st["problem"]
    st = netcfg.read_state(Runner({"device status": (0, STATUS, ""), "connection show --active": (1, "", "boom")}))
    assert not st["available"] and "boom" in st["problem"]
    st = netcfg.read_state(Runner({"device status": (0, "lo:loopback:unmanaged\n", ""), "connection show --active": (0, "", "")}))
    assert st["available"] and st["interfaces"] == [] and "No Ethernet interface" in st["problem"]


def test_a_profile_that_cannot_be_edited_is_listed_with_the_reason():
    run = Runner({"device status": (0, STATUS, ""), "connection show --active": (0, ACTIVE, ""), "device show": (0, "IP4.ADDRESS[1]:10.0.0.5/24\n", ""),
                  "connection show uuid": (0, "ipv4.method:manual\nipv4.addresses:10.0.0.5/24\nipv4.gateway:10.0.0.1\nipv4.dns:10.0.0.2#53\nipv4.dns-search:\nipv4.ignore-auto-dns:no\n", "")})
    i = netcfg.read_state(run)["interfaces"][0]
    assert i.profile is None and "not a plain IPv4 address" in i.profile_problem and "console" in i.profile_problem
    run.replies["connection show uuid"] = (3, "", "denied")
    assert netcfg.read_state(run)["interfaces"][0].profile_problem == "the connection's settings could not be read"


def test_run_nmcli_reports_a_missing_binary_and_a_hang_as_results(monkeypatch):
    import subprocess
    def boom(*a, **k):
        raise FileNotFoundError()
    monkeypatch.setattr(subprocess, "run", boom)
    assert REAL_RUN_NMCLI(["x"])[0] == 127
    def hang(*a, **k):
        raise subprocess.TimeoutExpired("nmcli", 1)
    monkeypatch.setattr(subprocess, "run", hang)
    assert REAL_RUN_NMCLI(["x"])[0] == 124
    seen = {}
    def ok(argv, **k):
        seen.update(k)
        return subprocess.CompletedProcess(argv, 0, "out", "")
    monkeypatch.setattr(subprocess, "run", ok)
    assert REAL_RUN_NMCLI(["-t", "x"]) == (0, "out", "") and seen["env"]["LC_ALL"] == "C" and seen["timeout"] == 6.0
