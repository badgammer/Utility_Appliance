#!/usr/bin/env python3
"""certbot manual auth-hook / cleanup-hook dispatcher.

Run by certbot as:  python -m uapp.plugins.pa_acme.dns_dispatcher {add|remove}
"""
import logging
import os
import sys
import time

import yaml

from uapp.core import paths

from .dns_providers import get_provider, DnsProviderError
from .cert_naming import resolve_dns_provider_for_name

CONFIG_PATH = os.environ.get("ACME_APPLIANCE_CONFIG") or os.path.join(paths.plugin_etc("pa-acme"), "appliance.yaml")

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s dns_dispatcher %(levelname)s %(message)s",
    filename=os.environ.get("ACME_APPLIANCE_LOG") or paths.plugin_log("pa-acme"),
)
log = logging.getLogger("dns_dispatcher")


def _alert_dns_failure(domain: str, action: str, fqdn: str, instance_name: str, provider_type: str, exc) -> None:
    """Email a DNS-failure alert if notifications are enabled. Must never break (or slow) the challenge flow
    beyond its own send timeout, so every error is swallowed."""
    try:
        from uapp.core import notifications  # lazy: a problem in the alert code can't stop DNS validation
        notifications.notify_event(
            "pa-acme.dns_failure", domain,
            f"Action: {action} TXT record\nRecord: {fqdn}\nProvider: {instance_name} ({provider_type})\n\n{exc}",
        )
    except Exception:  # noqa: BLE001
        log.exception("Could not send DNS failure notification")


def load_config():
    with open(CONFIG_PATH, "r") as f:
        return yaml.safe_load(f)


def _entry_contains_name(entry: dict, domain: str) -> bool:
    """
    True if `domain` is either this entry's primary name, or appears
    (as a plain string OR as the "name" of a {"name": ..., "dns_provider":
    ...} override dict) in its additional_names list.
    """
    if entry["name"] == domain:
        return True
    for item in entry.get("additional_names", []):
        item_name = item["name"] if isinstance(item, dict) else item
        if item_name == domain:
            return True
    return False


def find_domain_config(cfg, domain: str):
    for entry in cfg["domains"]:
        if entry["name"] == domain or domain.endswith(entry["name"]):
            return entry
        if _entry_contains_name(entry, domain):
            return entry
    raise SystemExit(f"No domains[] entry in appliance.yaml matches '{domain}'")


def acme_challenge_fqdn(domain: str) -> str:
    base = domain[2:] if domain.startswith("*.") else domain
    return f"_acme-challenge.{base}"


def main():
    if len(sys.argv) != 2 or sys.argv[1] not in ("add", "remove"):
        raise SystemExit("Usage: dns_dispatcher.py {add|remove}")

    action = sys.argv[1]
    domain = os.environ.get("CERTBOT_DOMAIN")
    validation = os.environ.get("CERTBOT_VALIDATION")
    if not domain or not validation:
        raise SystemExit("CERTBOT_DOMAIN / CERTBOT_VALIDATION not set - run via certbot hooks")

    fqdn = acme_challenge_fqdn(domain)

    cfg = load_config()
    domain_cfg = find_domain_config(cfg, domain)

    # Resolve which DNS provider instance to use for THIS SPECIFIC name --
    # normally the domain entry's own default dns_provider, but this
    # respects a per-name override set in additional_names[], letting a
    # single SAN certificate span multiple DNS zones/accounts as long as
    # each zone's provider is configured somewhere in dns_providers[].
    instance_name = resolve_dns_provider_for_name(domain_cfg, domain)
    try:
        instance_cfg = cfg["dns_providers"][instance_name]
    except KeyError:
        raise SystemExit(
            f"domains[] entry for '{domain_cfg['name']}' resolved dns_provider "
            f"'{instance_name}' for name '{domain}', which has no matching entry "
            f"under dns_providers[]"
        )
    provider_type = instance_cfg["type"]
    provider_settings = instance_cfg.get("settings", {})

    try:
        provider = get_provider(provider_type, provider_settings, instances=cfg["dns_providers"])
        if action == "add":
            log.info("Adding TXT %s via provider instance=%s (type=%s)", fqdn, instance_name, provider_type)
            provider.add_txt_record(fqdn, validation)
            wait = provider.propagation_seconds()
            log.info("Sleeping %ss for DNS propagation", wait)
            time.sleep(wait)
        else:
            log.info("Removing TXT %s via provider instance=%s (type=%s)", fqdn, instance_name, provider_type)
            provider.remove_txt_record(fqdn, validation)
    except DnsProviderError as exc:
        log.error("DNS provider error: %s", exc)
        _alert_dns_failure(domain, action, fqdn, instance_name, provider_type, exc)
        raise SystemExit(1)


if __name__ == "__main__":
    main()
