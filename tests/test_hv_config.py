"""Settings: validation in, safe fallbacks out, secrets kept."""
import re

import pytest

from uapp.plugins.hyperv_dashboard import config
from uapp.plugins.hyperv_dashboard.config import ConfigError


class Form(dict):
    pass


def good_form(**over):
    f = Form(nodes="HV01\nHV02.corp.example.com", endpoint="HvDashCollector", auth="ntlm", ssl="on", verify_tls="on", username="CORP\\svc", password="",
             ca_pem="")
    for k, (lo, hi, typ, _l) in config.LIMITS.items():
        f[k] = str(config.DEFAULTS[k])
    f.update(over)
    return f


@pytest.mark.parametrize("raw,expected", [("HV01, hv02;HV03\nhv01", ["HV01", "hv02", "HV03"]), ("hv01.corp.local HV01", ["hv01.corp.local"]),
                                           ("10.0.0.5, 10.0.0.5, fe80::1", ["10.0.0.5", "fe80::1"]), ("", []), ("  ", [])])
def test_parse_nodes(raw, expected):
    assert config.parse_nodes(raw) == expected


@pytest.mark.parametrize("bad", ["http://hv01", "hv01/foo", "hv 01 x/y", "-hv", "a..b", "$(id)", "999.1.1.1", "hv01:5986", "x" * 70 + ".com"])
def test_bad_nodes_are_refused(bad):
    with pytest.raises(ConfigError):
        config.parse_nodes(bad)


def test_too_many_nodes():
    with pytest.raises(ConfigError, match="At most"):
        config.parse_nodes([f"hv{i}" for i in range(config.MAX_NODES + 1)])


def test_defaults_and_roundtrip(hv_ctx):
    cfg = config.load(hv_ctx)
    assert cfg["nodes"] == [] and cfg["port"] == 5986 and cfg["ssl"] and cfg["verify_tls"] and cfg["auth"] == "ntlm"
    assert config.ready(cfg).startswith("No nodes")
    cfg.update(nodes=["HV01"], username="u", password="p")
    config.save(hv_ctx, cfg)
    assert config.load(hv_ctx)["nodes"] == ["HV01"] and config.ready(config.load(hv_ctx)) == ""


def test_password_is_stored_privately(hv_ctx):
    import os
    cfg = config.load(hv_ctx)
    cfg["password"] = "hunter2"
    config.save(hv_ctx, cfg)
    assert oct(os.stat(hv_ctx.config_path()).st_mode & 0o777) == "0o600"


def test_damaged_saved_values_fall_back_to_defaults(hv_ctx):
    hv_ctx.save_config({"nodes": ["ok", "bad node!"], "port": "banana", "fast_interval": 1, "auth": "plaintext", "endpoint": "a b", "ca_pem": "junk",
                        "csv_warn_pct": 5, "csv_crit_pct": 20, "username": "x\x00y"})
    cfg = config.load(hv_ctx)
    assert cfg["nodes"] == ["ok"] and cfg["port"] == 5986 and cfg["fast_interval"] == 10 and cfg["auth"] == "ntlm"       # one bad name loses that name only
    assert cfg["endpoint"] == "HvDashCollector" and cfg["ca_pem"] == "" and cfg["username"] == ""
    assert (cfg["csv_warn_pct"], cfg["csv_crit_pct"]) == (15, 8)                     # crit >= warn is nonsense: back to the defaults


def test_form_keeps_the_stored_password_when_blank_and_replaces_it_when_given():
    existing = dict(config.DEFAULTS, password="old")
    cfg, errors = config.from_form(good_form(), existing)
    assert errors == [] and cfg["password"] == "old" and cfg["nodes"] == ["HV01", "HV02.corp.example.com"]
    cfg, errors = config.from_form(good_form(password="new"), existing)
    assert cfg["password"] == "new"


@pytest.mark.parametrize("over,needle", [
    ({"nodes": "http://x"}, "Not valid host names"), ({"endpoint": "a b"}, "Endpoint name"), ({"auth": "basic"}, "sign-in method"),
    ({"port": "99999"}, "between 1 and 65535"), ({"fast_interval": "2"}, "between 5 and 300"), ({"fast_interval": "abc"}, "whole number"),
    ({"csv_warn_pct": "5", "csv_crit_pct": "10"}, "critical free-space level must be lower"), ({"ca_pem": "hello"}, "damaged|not part|X.509"),
    ({"ca_pem": "-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----"}, "private key"), ({"username": "a" * 200}, "too long"),
])
def test_form_errors_save_nothing(over, needle):
    cfg, errors = config.from_form(good_form(**over), dict(config.DEFAULTS))
    assert any(re.search(needle, e) for e in errors), errors


def test_a_ca_certificate_is_accepted_and_normalised():
    from hvcert import make
    pem = make(["hv1"], ["10.0.0.5"]).pem.replace("\n", "\r\n")
    cfg, errors = config.from_form(good_form(ca_pem=pem), dict(config.DEFAULTS))
    assert errors == [] and "\r" not in cfg["ca_pem"] and cfg["ca_pem"].startswith("-----BEGIN CERTIFICATE-----\n") and cfg["ca_pem"].endswith("-----END CERTIFICATE-----\n")


def test_unticked_boxes_turn_the_option_off():
    f = good_form()
    del f["ssl"], f["verify_tls"]
    cfg, _ = config.from_form(f, dict(config.DEFAULTS))
    assert cfg["ssl"] is False and cfg["verify_tls"] is False


def test_connection_signature_changes_only_for_connection_settings():
    a = dict(config.DEFAULTS, username="u", password="p")
    assert config.connection_signature(a) == config.connection_signature(dict(a, fast_interval=30, nodes=["x"]))
    assert config.connection_signature(a) != config.connection_signature(dict(a, password="q"))
    assert config.connection_signature(a) != config.connection_signature(dict(a, port=5985))
