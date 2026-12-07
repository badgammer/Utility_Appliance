"""A fresh appliance does not have pypsrp yet: `plugin enable` installs it. Everything enable, the web UI, the Plugins page and
the console load BEFORE that must import without it; only an actual call to a node needs it. (Same lesson as the relay: these
run a clean interpreter with the package made unimportable, because this machine has it installed.)"""
import os
import subprocess
import sys
import textwrap

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

BLOCK = textwrap.dedent('''
    import sys
    class _Block:
        def find_spec(self, name, path=None, target=None):
            if name == "pypsrp" or name.startswith("pypsrp."):
                raise ModuleNotFoundError("No module named 'pypsrp'", name="pypsrp")
    sys.meta_path.insert(0, _Block())
''')


def run(code: str):
    env = {k: v for k, v in os.environ.items() if k.startswith("UAPP_") or k == "PATH"}
    env.update(PYTHONPATH=ROOT, PYTHONDONTWRITEBYTECODE="1")
    return subprocess.run([sys.executable, "-c", BLOCK + textwrap.dedent(code)], env=env, capture_output=True, text=True, cwd="/")


def test_enable_installs_pypsrp_and_works_without_it_present():
    r = run('''
        from uapp.core import plugin_manager as pm, system
        pm.enable("hyperv-dashboard", progress=lambda m: None)
        assert pm.is_enabled("hyperv-dashboard")
        calls = [" ".join(c) for c in system.CALLS]
        assert any("-m pip install --quiet pypsrp>=0.8.1 requests>=2.31" in c for c in calls), calls
        assert any("enable" in c and "uapp-plugin-hyperv-dashboard-collector" in c for c in calls), calls
        print("ENABLED")
    ''')
    assert r.returncode == 0 and "ENABLED" in r.stdout, r.stdout + r.stderr


def test_everything_but_a_real_call_imports_without_pypsrp():
    r = run('''
        import importlib, sys
        for m in ("plugin", "web", "cli", "daemon", "collector", "transport", "ingest", "alerts", "queries", "scheduler", "history", "charts", "config", "db"):
            importlib.import_module("uapp.plugins.hyperv_dashboard." + m)
        assert not [k for k in sys.modules if k.startswith("pypsrp")]
        from uapp.core import plugin_manager as pm
        pm.enable("hyperv-dashboard", progress=lambda m: None)
        from uapp.core.web import create_app
        app = create_app()
        print("IMPORTED", sorted(r.rule for r in app.url_map.iter_rules() if "hyperv" in r.endpoint)[:2])
    ''')
    assert r.returncode == 0 and "IMPORTED" in r.stdout, r.stdout + r.stderr


def test_a_call_without_pypsrp_is_a_clear_message_not_a_crash():
    r = run('''
        from uapp.plugins.hyperv_dashboard import transport
        t = transport.PsrpTransport(transport.Conn(username="u", password="p"))
        try:
            t.invoke("HV01", "host_state")
        except transport.TransportError as e:
            print(e.kind, "|", e.message)
    ''')
    assert r.returncode == 0 and r.stdout.startswith("setup | The Python package pypsrp is not installed"), r.stdout + r.stderr


def test_health_and_widget_work_before_anything_is_configured():
    r = run('''
        from uapp.core import plugin_manager as pm, system
        pm.enable("hyperv-dashboard", progress=lambda m: None)
        ctx = pm.context("hyperv-dashboard")
        from uapp.plugins.hyperv_dashboard.plugin import Plugin
        pl = Plugin()
        h = pl.health(ctx)
        print("HEALTH", h["status"], "|", h["detail"][:60])
    ''')
    assert r.returncode == 0 and "HEALTH fail" in r.stdout and "collector service is not running" in r.stdout, r.stdout + r.stderr
