"""
Plugin registry / factory for certificate DEPLOY TARGETS.

Mirrors dns_providers/__init__.py's registry pattern one level further down the pipeline:
dns_providers[] answer "how do we prove domain ownership to Let's Encrypt"; deploy_providers[]
answer "where does the issued certificate actually go". Each entry in PROVIDER_TYPES is a TYPE of
deploy target (e.g. "panos" for Palo Alto firewalls, "iis" for Windows/IIS servers via WinRM); each
named INSTANCE of a type (e.g. "hq-firewall", "iis01-prod") lives under the top-level
deploy_providers[] map in the pa-acme plugin's appliance.yaml.

Every domain's deploy_targets[] entry references one of these named instances by name (the "target"
key) plus whatever TARGET_FIELDS that type needs to know WHERE on that instance to put the
certificate (an SSL/TLS profile on a firewall, or an IIS site + binding on a Windows server).

(The old MSP install profile that restricted which types were available no longer exists: the
appliance is one tenant per host.)
"""

from .base import BaseDeployProvider, DeployProviderError
from .panos import PanosDeployProvider
from .uapp_web import UappWebDeployProvider

try:
    from .iis import IisDeployProvider
except ImportError:  # pragma: no cover -- pywinrm not installed
    IisDeployProvider = None

# Every deploy provider type this plugin knows how to build. "iis" is only present when pywinrm
# is importable (the plugin's manifest lists it as a Python requirement).
_ALL_PROVIDER_TYPES = {"panos": PanosDeployProvider, "uapp-web": UappWebDeployProvider}
if IisDeployProvider is not None:
    _ALL_PROVIDER_TYPES["iis"] = IisDeployProvider

# Connection-level settings for each named INSTANCE, shown on the
# "Add/Edit deploy target" form -- parallels dns_providers.PROVIDER_FIELDS.
_ALL_INSTANCE_FIELDS = {
    "uapp-web": {"label": "This appliance (web UI certificate)", "fields": []},
    "panos": {
        "label": "Palo Alto Firewall (PAN-OS)",
        "fields": [
            {"name": "hostname", "label": "Management hostname or IP", "required": True},
            {"name": "api_key", "label": "API key", "secret": True},
            {"name": "username", "label": "Username (alternative to API key)"},
            {"name": "password", "label": "Password", "secret": True},
            {"name": "verify_tls", "label": "Verify TLS certificate", "type": "checkbox", "default": False},
            {"name": "cleanup_old_certs", "label": "Automatically delete old certs sharing the same prefix",
             "type": "checkbox", "default": True},
        ],
    },
    "iis": {
        "label": "Windows / IIS Server (WinRM)",
        "fields": [
            {"name": "hostname", "label": "WinRM hostname or IP", "required": True},
            {"name": "winrm_port", "label": "WinRM port", "type": "number", "default": 5986},
            {"name": "transport", "label": "WinRM auth transport", "type": "select",
             "options": ["ntlm", "kerberos", "credssp", "basic"], "default": "ntlm"},
            {"name": "username", "label": "Username (DOMAIN\\\\user or user@domain)", "required": True},
            {"name": "password", "label": "Password", "secret": True, "required": True},
            {"name": "verify_tls", "label": "Verify WinRM TLS certificate", "type": "checkbox", "default": False},
            {"name": "cert_store_location", "label": "Certificate store path", "default": "Cert:\\LocalMachine\\My"},
            {"name": "cleanup_old_certs", "label": "Automatically delete old certs sharing the same prefix",
             "type": "checkbox", "default": True},
        ],
    },
}

# Per-domain deploy_targets[] entry fields for each type -- rendered on
# the Domain form once a target instance of that type is picked in a
# row. Fields flagged "fetchable" get a "Fetch options" button wired up
# to GET /deploy-providers/<instance>/options (see web.py).
_ALL_TARGET_FIELDS = {
    "uapp-web": {"fields": []},
    "panos": {
        "fields": [
            {"name": "cert_field_type", "label": "Target type", "type": "select",
             "options": [["ssl_tls_profile", "SSL/TLS Service Profile"],
                         ["globalprotect_portal", "GlobalProtect portal cert field"]],
             "default": "ssl_tls_profile"},
            {"name": "cert_field_value", "label": "Profile / portal name", "required": True, "fetchable": True},
            {"name": "vsys", "label": "vsys (optional)"},
        ],
    },
    "iis": {
        "fields": [
            {"name": "site_name", "label": "IIS site name", "required": True, "fetchable": True},
            {"name": "binding_ip", "label": "Binding IP (optional, default: all)", "default": "*"},
            {"name": "binding_port", "label": "Binding port", "type": "number", "default": 443},
            {"name": "hostname", "label": "Hostname / SNI (optional)"},
        ],
    },
}


PROVIDER_TYPES = dict(_ALL_PROVIDER_TYPES)
INSTANCE_FIELDS = {k: v for k, v in _ALL_INSTANCE_FIELDS.items() if k in PROVIDER_TYPES}
TARGET_FIELDS = {k: v for k, v in _ALL_TARGET_FIELDS.items() if k in PROVIDER_TYPES}


def get_provider(provider_type: str, settings: dict) -> BaseDeployProvider:
    try:
        cls = PROVIDER_TYPES[provider_type]
    except KeyError as exc:
        raise DeployProviderError(
            f"Unknown deploy provider type '{provider_type}'. Available: {', '.join(PROVIDER_TYPES)}"
        ) from exc
    return cls(settings)
