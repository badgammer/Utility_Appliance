"""smtp-relay access policy and settings: who may relay, as whom, to whom. These are the rules that keep it from being
an open relay, so each has a test for both the allowed and the refused side."""
import pytest

from uapp.plugins.smtp_relay import config, policy
from relayhelp import cfg


# ------------------------------------------------------------------ networks

@pytest.mark.parametrize("peer,nets,expected", [
    (("10.1.2.3", 5555), ["10.0.0.0/8"], True),
    (("11.1.2.3", 5555), ["10.0.0.0/8"], False),
    (("10.1.2.3", 1), [], False),                                     # nothing listed: nobody
    (("192.168.1.20", 1), ["192.168.1.20/32"], True),
    (("192.168.1.21", 1), ["192.168.1.20/32"], False),
    (("::1", 1, 0, 0), ["::1/128"], True),                           # IPv6 peers arrive as 4-tuples
    (("fd00::5", 1, 0, 0), ["fd00::/8"], True),
    (("2001:db8::1", 1, 0, 0), ["10.0.0.0/8"], False),               # a v6 address is never inside a v4 network
    (("::ffff:10.1.2.3", 1, 0, 0), ["10.0.0.0/8"], True),            # IPv4 mapped into IPv6 is judged as IPv4
    (("::ffff:11.1.2.3", 1, 0, 0), ["10.0.0.0/8"], False),
    (("not-an-ip", 1), ["10.0.0.0/8"], False),
    (None, ["10.0.0.0/8"], False),
    ((), ["10.0.0.0/8"], False),
])
def test_network_allowed(peer, nets, expected):
    assert policy.network_allowed(peer, nets) is expected


def test_garbage_in_the_network_list_never_widens_access():
    assert policy.network_allowed(("10.0.0.1", 1), ["bogus", "999.1.1.1/8"]) is False


def test_is_loopback():
    assert policy.is_loopback(("127.0.0.1", 1)) and policy.is_loopback(("::1", 1, 0, 0))
    assert not policy.is_loopback(("10.0.0.1", 1)) and not policy.is_loopback(None)


# ------------------------------------------------------------------ senders

@pytest.mark.parametrize("addr,allowed,own,expected", [
    ("scan@contoso.com", ["scan@contoso.com"], "", True),
    ("SCAN@Contoso.com", ["scan@contoso.com"], "", True),            # case-insensitive
    ("other@contoso.com", ["scan@contoso.com"], "", False),
    ("anyone@contoso.com", ["@contoso.com"], "", True),
    ("anyone@sub.contoso.com", ["@contoso.com"], "", False),         # a domain entry is exact: no subdomains
    ("anyone@evilcontoso.com", ["@contoso.com"], "", False),
    ("relay@contoso.com", [], "relay@contoso.com", True),            # the relay's own mailbox is always allowed
    ("RELAY@contoso.com", [], "Relay@Contoso.com", True),
    ("ceo@contoso.com", [], "relay@contoso.com", False),
    ("", ["@contoso.com"], "", False), ("no-at-sign", ["@contoso.com"], "", False), (None, ["@contoso.com"], "", False),
    ("<scan@contoso.com>", ["scan@contoso.com"], "", True),
])
def test_sender_allowed(addr, allowed, own, expected):
    assert policy.sender_allowed(addr, allowed, own) is expected


def test_reject_policy_refuses_a_sender_that_is_not_allowed():
    act, mailbox, why = policy.decide_sender("ceo@contoso.com", cfg(allowed_senders=["@printers.contoso.com"]), "relay@contoso.com")
    assert (act, mailbox) == ("reject", "") and "ceo@contoso.com" in why


def test_allowed_sender_is_used_as_it_is_under_either_policy():
    for pol in ("reject", "rewrite"):
        assert policy.decide_sender("Scan@Contoso.com", cfg(sender_policy=pol), "relay@contoso.com") == ("send", "scan@contoso.com", "")


def test_rewrite_policy_sends_as_the_relay_mailbox():
    act, mailbox, _ = policy.decide_sender("device@corp.local", cfg(sender_policy="rewrite"), "Relay@Contoso.com")
    assert (act, mailbox) == ("rewrite", "relay@contoso.com")


def test_rewrite_without_any_mailbox_to_rewrite_to_is_refused_not_guessed():
    act, _, why = policy.decide_sender("device@corp.local", cfg(sender_policy="rewrite"), "")
    assert act == "reject" and "no default sender" in why


# ------------------------------------------------------------------ recipients

def test_recipient_domains():
    assert policy.recipients_allowed(["a@anything.org"], []) == (True, "")
    assert policy.recipients_allowed(["a@example.com", "B@EXAMPLE.com"], ["example.com"]) == (True, "")
    ok, why = policy.recipients_allowed(["a@example.com", "x@evil.org"], ["example.com"])
    assert not ok and "evil.org" in why
    assert not policy.recipients_allowed(["a@sub.example.com"], ["example.com"])[0]       # exact domains only
    assert not policy.recipients_allowed(["no-at-sign"], ["example.com"])[0]


def test_split_address():
    assert policy.split_address("<Bob@Example.COM>") == ("bob", "example.com")
    assert policy.split_address("plain") == ("plain", "")


# ------------------------------------------------------------------ settings: parsing and validation

def test_defaults_are_the_safe_ones():
    c = config.DEFAULTS
    assert c["allowed_networks"] == [] and c["sender_policy"] == "reject" and c["allowed_senders"] == []
    assert c["require_tls"] is False and c["rate_per_minute"] <= 30                          # Exchange Online's per-mailbox limit


def test_parse_networks_normalises_and_dedupes():
    assert config.parse_networks("10.0.5.0/24, 192.168.1.20;10.0.5.0/24\n2001:db8::/32") == \
        ["10.0.5.0/24", "192.168.1.20/32", "2001:db8::/32"]
    assert config.parse_networks("10.0.5.7/24") == ["10.0.5.0/24"]                           # host bits are cleared
    assert config.parse_networks("") == [] and config.parse_networks(None) == []


@pytest.mark.parametrize("bad", ["0.0.0.0/0", "::/0", "0.0.0.0/0, 10.0.0.0/8"])
def test_the_whole_internet_is_refused_by_name(bad):
    with pytest.raises(config.ConfigError, match="entire Internet"):
        config.parse_networks(bad)


def test_bad_networks_are_all_named():
    with pytest.raises(config.ConfigError) as e:
        config.parse_networks("10.0.0.0/8, banana, 300.1.1.1, 10.0.1.0/24")
    assert "banana" in str(e.value) and "300.1.1.1" in str(e.value) and "10.0.1.0/24" not in str(e.value)
    with pytest.raises(config.ConfigError, match="At most"):
        config.parse_networks([f"10.{i // 250}.{i % 250}.0/24" for i in range(config.MAX_LIST + 1)])


def test_parse_senders():
    assert config.parse_senders("Scan@Example.com, @Corp.Example.com, example.org\nscan@example.com") == \
        ["scan@example.com", "@corp.example.com", "@example.org"]
    for bad in ("not an address", "a@b", "@", "x@@y.com"):
        with pytest.raises(config.ConfigError):
            config.parse_senders(bad)


def test_parse_domains():
    assert config.parse_domains("Example.com, @corp.org") == ["example.com", "corp.org"]
    with pytest.raises(config.ConfigError):
        config.parse_domains("nodots")


def test_load_with_nothing_saved_gives_defaults(rl_ctx):
    assert config.load(rl_ctx) == config.DEFAULTS


def test_a_damaged_saved_list_falls_back_to_NOBODY_never_to_everybody(rl_ctx):
    rl_ctx.save_config({"allowed_networks": ["10.0.0.0/8", "garbage"], "allowed_senders": ["bad sender"],
                        "sender_policy": "allow-everything", "max_message_mb": "huge", "rate_per_minute": 9999,
                        "default_sender": "not-an-address", "require_tls": 1})
    c = config.load(rl_ctx)
    assert c["allowed_networks"] == [] and c["allowed_senders"] == [] and c["sender_policy"] == "reject"
    assert c["max_message_mb"] == 10 and c["rate_per_minute"] == 20 and c["default_sender"] == "" and c["require_tls"] is True


def test_save_and_load_roundtrip_and_privacy(rl_ctx):
    import os
    new = {**config.DEFAULTS, "allowed_networks": ["10.0.0.0/8"], "sender_policy": "rewrite", "default_sender": "relay@x.com",
           "allowed_senders": ["@x.com"], "max_recipients": 7}
    config.save(rl_ctx, new)
    assert config.load(rl_ctx) == new
    assert oct(os.stat(rl_ctx.config_path()).st_mode & 0o777) == "0o600"


class Form(dict):
    def getlist(self, k):
        return self.get(k, [])


def good_form(**over):
    f = Form(allowed_networks="10.0.0.0/8", allowed_senders="@x.com", allowed_recipient_domains="", sender_policy="reject",
             default_sender="", max_message_mb="10", max_recipients="50", rate_per_minute="20", retry_hours="48", keep_days="14")
    f.update(over)
    return f


def test_from_form_ok():
    c, errors = config.from_form(good_form(require_tls="on", default_sender=" Relay@X.com "))
    assert errors == [] and c["require_tls"] is True and c["default_sender"] == "relay@x.com"
    assert c["allowed_networks"] == ["10.0.0.0/8"] and c["max_message_mb"] == 10


@pytest.mark.parametrize("over,needle", [
    ({"allowed_networks": "0.0.0.0/0"}, "entire Internet"), ({"allowed_networks": "banana"}, "Not valid networks"),
    ({"allowed_senders": "nope nope"}, "Allowed senders"), ({"allowed_recipient_domains": "x"}, "Allowed recipient domains"),
    ({"sender_policy": "yolo"}, "Choose what to do"), ({"default_sender": "a b"}, "Default sender"),
    ({"rate_per_minute": "31"}, "between 1 and 30"), ({"rate_per_minute": "abc"}, "whole number"),
    ({"max_message_mb": "0"}, "between 1 and 25"), ({"keep_days": "100"}, "between 1 and 90"),
])
def test_from_form_errors(over, needle):
    _c, errors = config.from_form(good_form(**over))
    assert any(needle in e for e in errors), errors
