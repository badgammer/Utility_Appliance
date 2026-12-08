import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from uapp.core import netcfg, notifications, system  # noqa: E402

REAL_RUN_NMCLI = netcfg.run_nmcli          # the tests that exercise it replace subprocess; every other test gets the stub below

_ENV_TO_CLEAR = [
    "ACME_APPLIANCE_CONFIG", "ACME_APPLIANCE_LOG", "ACME_APPLIANCE_LE_CONFIG_DIR",
    "ACME_APPLIANCE_LE_WORK_DIR", "ACME_APPLIANCE_LE_LOGS_DIR", "ACME_APPLIANCE_REDEPLOY",
    "UAPP_DRY_RUN", "UAPP_CORE_CONFIG", "UAPP_USERS", "UAPP_PLUGIN_STATE", "UAPP_LOG_FILE",
    "UAPP_NOTIFY_STATE", "UAPP_SECRET_KEY_FILE", "UAPP_WEB_TLS_DIR", "UAPP_HOME",
]


@pytest.fixture(autouse=True)
def fast_bcrypt(monkeypatch):
    """bcrypt at production cost makes every login in the web tests take ~0.3s; cost 4 is the minimum."""
    import bcrypt
    real = bcrypt.gensalt
    monkeypatch.setattr(bcrypt, "gensalt", lambda rounds=4, prefix=b"2b": real(rounds=4, prefix=prefix))


@pytest.fixture(autouse=True)
def isolated_appliance(tmp_path, monkeypatch):
    """Every test gets its own etc/var/log/run and a fake OS layer, so nothing touches the real machine."""
    for name in _ENV_TO_CLEAR:
        monkeypatch.delenv(name, raising=False)
    base = tmp_path / "uapp-root"
    for sub in ("etc", "var", "log", "run", "units"):
        (base / sub).mkdir(parents=True)
    monkeypatch.setenv("UAPP_ETC", str(base / "etc"))
    monkeypatch.setenv("UAPP_VAR", str(base / "var"))
    monkeypatch.setenv("UAPP_LOG", str(base / "log"))
    monkeypatch.setenv("UAPP_RUN", str(base / "run"))
    monkeypatch.setenv("UAPP_UNIT_DIR", str(base / "units"))
    monkeypatch.setenv("UAPP_FAKE_SYSTEM", "1")
    monkeypatch.setenv("UAPP_UI_TLS", "0")
    # The System page reads the network with nmcli. No test may consult the real NetworkManager of the machine it runs on; the tests
    # for that feature install their own fake (tests/nethelp.py).
    monkeypatch.setattr(netcfg, "run_nmcli", lambda args, timeout=6.0: (127, "", "nmcli is not installed (test environment)"))
    notifications.reset_registry()
    system.CALLS.clear()
    yield base
    notifications.reset_registry()
    system.CALLS.clear()


# ------------------------------------------------------------------ ping-monitor helpers
@pytest.fixture
def pm_ctx():
    """The ping-monitor plugin's context (its private dirs are created on first use, like the real service)."""
    from uapp.core import plugin_manager
    return plugin_manager.context("ping-monitor")


@pytest.fixture
def pm_conn(pm_ctx):
    from uapp.plugins.ping_monitor import db
    c = db.connect(pm_ctx)
    yield c
    c.close()


# ------------------------------------------------------------------ smtp-relay helpers
@pytest.fixture
def rl_ctx():
    """The smtp-relay plugin's context (private dirs created, like the real service would have them)."""
    from uapp.core import plugin_manager
    ctx = plugin_manager.context("smtp-relay")
    ctx.ensure_dirs()
    return ctx


@pytest.fixture
def rl_conn(rl_ctx):
    from uapp.plugins.smtp_relay import spool
    c = spool.connect(rl_ctx)
    yield c
    c.close()


# ------------------------------------------------------------------ hyperv-dashboard helpers
@pytest.fixture
def hv_ctx():
    "The hyperv-dashboard plugin's context (private dirs created, like the real service would have them)."
    from uapp.core import plugin_manager
    ctx = plugin_manager.context("hyperv-dashboard")
    ctx.ensure_dirs()
    return ctx


@pytest.fixture
def hv_conn(hv_ctx):
    from uapp.plugins.hyperv_dashboard import db
    c = db.connect(hv_ctx)
    yield c
    c.close()
