"""Certificate expiry scan of the pa-acme plugin (ported from the standalone appliance's notifications tests)."""
import os
from datetime import datetime, timedelta, timezone

import pytest
import yaml

from uapp.core import notifications as n
from uapp.plugins.pa_acme import config as acme_config
from uapp.plugins.pa_acme import expiry
from fakes import _make_cert

DOMAINS = [{"name": "vpn.example.com"}, {"name": "*.example.org", "additional_names": ["example.org"]},
           {"name": "healthy.example.net"}]


def _lineage(live, name, days, san):
    d = live / name
    d.mkdir(parents=True)
    key, crt = _make_cert(d, name="cert", days=days, san=san)
    os.rename(crt, d / "cert.pem")
    os.remove(key)


@pytest.fixture
def certs(tmp_path):
    live = tmp_path / "live"
    _lineage(live, "vpn.example.com", 5, ["vpn.example.com"])
    _lineage(live, "wild.example.org", 6, ["*.example.org", "example.org"])
    _lineage(live, "healthy.example.net", 60, ["healthy.example.net"])
    _lineage(live, "deleted.example.io", 2, ["deleted.example.io"])       # lineage for a domain no longer configured
    return live


@pytest.fixture
def sent(monkeypatch):
    box = []
    monkeypatch.setattr(n, "send_message", lambda s, subj, body, to=None: box.append((subj, body, list(to))))
    return box


def _setup(tmp_path, *, enabled=True, warn_days=14, event_on=True):
    s = n.default_settings()
    s.update(enabled=enabled, recipients=["ops@x.com"], subject_prefix="[ACME]", from_address="a@b.co")
    s["smtp"]["host"] = "h"
    s["events"]["pa-acme.cert_expiring"] = event_on
    n.save_settings(s)
    cfg = acme_config.load_config(str(tmp_path / "appliance.yaml"))
    cfg["domains"] = DOMAINS
    cfg["alerts"]["expiry_warn_days"] = warn_days
    path = str(tmp_path / "appliance.yaml")
    acme_config.save_config(cfg, path)
    return path


def test_scan_filters_to_configured_names(certs):
    names = expiry.configured_names({"domains": DOMAINS})
    assert names == {"vpn.example.com", "example.org", "healthy.example.net"}   # wildcard prefix normalised
    found = {c["lineage"]: c for c in expiry.scan_certificates(str(certs), names)}
    assert set(found) == {"vpn.example.com", "wild.example.org", "healthy.example.net"}   # stale lineage ignored
    assert 4.5 < found["vpn.example.com"]["days_left"] < 5.1
    assert "*.example.org" in found["wild.example.org"]["names"]
    assert len(expiry.scan_certificates(str(certs), None)) == 4                       # no filter -> everything


def test_check_expiry_digest_dedupe_and_escalation(tmp_path, certs, sent):
    cfgp = _setup(tmp_path)
    res = expiry.check_expiry(cfgp, str(certs))
    assert res["sent"] and res["scanned"] == 3
    assert [e["lineage"] for e in res["expiring"]] == ["vpn.example.com", "wild.example.org"]   # soonest first
    assert len(sent) == 1                                                        # ONE digest, not one per cert
    subj, body, _ = sent[0]
    assert subj.startswith("[ACME] 2 certificate(s) expiring soon (4d left)") or "d left" in subj
    assert "vpn.example.com" in body and "*.example.org (+1 more)" in body
    assert "deleted.example.io" not in body and "healthy.example.net" not in body

    res = expiry.check_expiry(cfgp, str(certs))                                  # immediately again
    assert not res["sent"] and res["skipped"] == "already alerted recently" and len(sent) == 1

    later = datetime.now(timezone.utc) + timedelta(days=3.5)                     # past the 72h repeat interval
    res = expiry.check_expiry(cfgp, str(certs), now=later)
    assert res["sent"] and len(sent) == 2
    # expired certs are reported as EXPIRED, with the 24h repeat once <= 3 days remain
    far = datetime.now(timezone.utc) + timedelta(days=30)
    res = expiry.check_expiry(cfgp, str(certs), now=far)
    assert res["sent"] and "EXPIRED" in sent[-1][1] and "EXPIRED" in sent[-1][0]


def test_check_expiry_respects_settings(tmp_path, certs, sent):
    off = _setup(tmp_path, enabled=False)
    res = expiry.check_expiry(off, str(certs))
    assert not res["sent"] and res["expiring"] and "disabled" in res["skipped"] and sent == []
    ev_off = _setup(tmp_path, event_on=False)
    assert "disabled" in expiry.check_expiry(ev_off, str(certs))["skipped"] and sent == []
    cfgp = _setup(tmp_path, warn_days=3)                                          # nothing within 3 days
    assert expiry.check_expiry(cfgp, str(certs))["expiring"] == []
    dry = _setup(tmp_path)
    res = expiry.check_expiry(dry, str(certs), send=False)
    assert not res["sent"] and res["expiring"] and sent == []
    assert expiry.check_expiry(dry, str(tmp_path / "no-live-dir"))["scanned"] == 0     # missing dir is fine


def test_command_dry_run(tmp_path, certs, sent, capsys, monkeypatch):
    cfgp = _setup(tmp_path)
    monkeypatch.setenv("ACME_APPLIANCE_CONFIG", cfgp)
    monkeypatch.setenv("ACME_APPLIANCE_LE_CONFIG_DIR", str(certs.parent))
    from uapp.core import plugin_manager as pm
    assert pm.run_command("pa-acme", "check-expiry", ["--dry-run"]) == 0
    out = capsys.readouterr().out
    assert "expiring 2" in out and "vpn.example.com" in out and sent == []


def test_config_defaults_and_legacy_migration(tmp_path):
    cfg = acme_config.load_config(str(tmp_path / "missing.yaml"))
    assert cfg["alerts"]["expiry_warn_days"] == 14 and cfg["domains"] == []
    legacy = {"acme": {"email": "a@b.co"}, "panos_firewalls": {"fw": {"hostname": "1.2.3.4"}},
              "domains": [{"name": "a.com", "panos_targets": [{"firewall": "fw", "ssl_tls_profile": "P"}]}]}
    p = tmp_path / "legacy.yaml"
    p.write_text(yaml.safe_dump(legacy))
    cfg = acme_config.load_config(str(p))
    assert cfg["deploy_providers"]["fw"]["type"] == "panos"
    assert cfg["domains"][0]["deploy_targets"] == [{"target": "fw", "cert_field_type": "ssl_tls_profile",
                                                   "cert_field_value": "P"}]
    assert "panos_targets" not in yaml.safe_load(p.read_text())["domains"][0]      # persisted once


def test_config_in_use_helpers():
    cfg = {"domains": [{"name": "a.com", "deploy_targets": [{"target": "fw1"}]}],
           "dns_providers": {"alias": {"type": "network_solutions", "settings": {"target_provider": "azure1"}}}}
    # Regression from the standalone appliance: this raised NameError after a bulk string replace.
    assert acme_config.deploy_provider_in_use(cfg, "fw1") == ["a.com"]
    assert acme_config.deploy_provider_in_use(cfg, "unused") == []
    assert acme_config.deploy_provider_in_use(cfg, "azure1") == []       # a DNS-alias target is not a deploy target
    assert acme_config.dns_provider_in_use(cfg, "azure1") == ["DNS provider alias 'alias'"]
