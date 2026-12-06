"""
The pa-acme plugin's configuration file (appliance.yaml): ACME account, DNS provider instances,
deploy target instances, domains, and this plugin's alert thresholds.

Location: $ACME_APPLIANCE_CONFIG if set (the certbot hooks and shell scripts pass it explicitly),
otherwise /etc/uapp/plugins/pa-acme/appliance.yaml. The schema is deliberately IDENTICAL to the
standalone PA-LE-APP appliance.yaml (plus an `alerts:` block), so `uappctl run pa-acme import-legacy`
is mostly a file copy. Email sender settings are NOT stored here any more: they live in the core's
core.yaml and are shared by every plugin.
"""
import copy
import os
from typing import Optional

from uapp.core import paths, yamlstore

DEFAULT_CONFIG = {
    "acme": {"email": "", "server": "https://acme-v02.api.letsencrypt.org/directory"},
    "alerts": {"expiry_warn_days": 14},
    "dns_providers": {},
    "deploy_providers": {},
    "domains": [],
}


def config_path() -> str:
    return os.environ.get("ACME_APPLIANCE_CONFIG") or os.path.join(paths.plugin_etc("pa-acme"), "appliance.yaml")


def _migrate_legacy_config(cfg: dict) -> bool:
    """
    One-time, in-memory migration of pre-multi-target appliance.yaml
    files (from before the "single pane of glass" deploy_providers/
    generalization) into the current schema:
      - the old top-level panos_firewalls[] map becomes deploy_providers[]
        (each entry tagged type: "panos", with its old settings kept as-is).
      - each domain's old panos_targets[] list becomes deploy_targets[],
        with each {"firewall": ..., "ssl_tls_profile"/"globalprotect_portal": ...,
        "vsys": ...} row rewritten to {"target": ..., "cert_field_type": ...,
        "cert_field_value": ..., "vsys": ...}.
    Returns True if anything was migrated, in which case the caller
    should persist the result via save_config() so this only ever runs
    once per appliance.yaml file (subsequent loads will find
    deploy_providers/deploy_targets already in place and skip migration
    entirely).
    """
    migrated = False

    if "panos_firewalls" in cfg:
        cfg.setdefault("deploy_providers", {})
        for name, settings in cfg.pop("panos_firewalls").items():
            cfg["deploy_providers"].setdefault(name, {"type": "panos", "settings": settings})
        migrated = True

    for d in cfg.get("domains", []):
        if "panos_targets" in d:
            new_targets = []
            for t in d.pop("panos_targets"):
                entry = {"target": t["firewall"]}
                if t.get("globalprotect_portal"):
                    entry["cert_field_type"] = "globalprotect_portal"
                    entry["cert_field_value"] = t["globalprotect_portal"]
                else:
                    entry["cert_field_type"] = "ssl_tls_profile"
                    entry["cert_field_value"] = t.get("ssl_tls_profile", "")
                if t.get("vsys"):
                    entry["vsys"] = t["vsys"]
                new_targets.append(entry)
            d["deploy_targets"] = new_targets
            migrated = True

    return migrated


def load_config(path: str = None) -> dict:
    path = path or config_path()
    cfg = yamlstore.load(path, DEFAULT_CONFIG)
    for key, default in DEFAULT_CONFIG.items():
        cfg.setdefault(key, copy.deepcopy(default))
    cfg["acme"].setdefault("email", "")
    cfg["acme"].setdefault("server", DEFAULT_CONFIG["acme"]["server"])
    cfg["alerts"].setdefault("expiry_warn_days", DEFAULT_CONFIG["alerts"]["expiry_warn_days"])
    if _migrate_legacy_config(cfg):
        save_config(cfg, path)
    return cfg


def save_config(cfg: dict, path: str = None) -> None:
    yamlstore.save(path or config_path(), cfg)


def get_domain(cfg: dict, name: str) -> Optional[dict]:
    for d in cfg["domains"]:
        if d["name"] == name:
            return d
    return None


def upsert_domain(cfg: dict, name: str, new_entry: dict) -> None:
    for i, d in enumerate(cfg["domains"]):
        if d["name"] == name:
            cfg["domains"][i] = new_entry
            return
    cfg["domains"].append(new_entry)


def delete_domain(cfg: dict, name: str) -> None:
    cfg["domains"] = [d for d in cfg["domains"] if d["name"] != name]


def upsert_dns_provider(cfg: dict, instance_name: str, provider_type: str, settings: dict) -> None:
    cfg["dns_providers"][instance_name] = {"type": provider_type, "settings": settings}


def delete_dns_provider(cfg: dict, instance_name: str) -> None:
    cfg["dns_providers"].pop(instance_name, None)


def dns_provider_in_use(cfg: dict, instance_name: str) -> list:
    """
    Returns the list of domain entry names that reference this DNS
    provider instance -- either as the entry's own top-level
    dns_provider, OR as a per-name override on one of its
    additional_names (SANs). Checking both is required before allowing
    deletion of a provider instance, since a per-name override alone
    would otherwise be silently orphaned.
    """
    used = []
    for d in cfg["domains"]:
        if d.get("dns_provider") == instance_name:
            used.append(d["name"])
            continue
        for item in d.get("additional_names", []):
            if isinstance(item, dict) and item.get("dns_provider") == instance_name:
                used.append(d["name"])
                break
    # CNAME-alias providers (network_solutions / cname_alias) write their TXT
    # records THROUGH another instance, so that target can't be deleted either.
    for alias_name, inst in cfg.get("dns_providers", {}).items():
        if inst.get("type") in ("network_solutions", "cname_alias") \
                and inst.get("settings", {}).get("target_provider") == instance_name:
            used.append(f"DNS provider alias '{alias_name}'")
    return used


def upsert_deploy_provider(cfg: dict, name: str, provider_type: str, settings: dict) -> None:
    cfg["deploy_providers"][name] = {"type": provider_type, "settings": settings}


def delete_deploy_provider(cfg: dict, name: str) -> None:
    cfg["deploy_providers"].pop(name, None)


def deploy_provider_in_use(cfg: dict, name: str) -> list:
    used = []
    for d in cfg["domains"]:
        for t in d.get("deploy_targets", []):
            if t.get("target") == name:
                used.append(d["name"])
                break
    return used
