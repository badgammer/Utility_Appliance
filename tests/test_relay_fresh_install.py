"""
A fresh appliance does not have the relay's Python requirement (aiosmtpd) yet: `plugin enable` installs it. Everything that
`enable`, the web UI, the Plugins page and the console load BEFORE that must therefore import without it, and only the
daemon itself may need it. This was a real bug (enable instantiated the plugin class first, which imported the daemon, which
imported aiosmtpd, so a first-time enable failed with ModuleNotFoundError); these tests run a clean interpreter with the
package made unimportable, because the test machine itself has it installed.
"""
import os
import subprocess
import sys
import textwrap

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

BLOCK = textwrap.dedent('''
    import sys
    class _Block:
        """Makes `import aiosmtpd...` fail exactly as it does on a machine where it is not installed."""
        def find_spec(self, name, path=None, target=None):
            if name == "aiosmtpd" or name.startswith("aiosmtpd."):
                raise ModuleNotFoundError("No module named 'aiosmtpd'", name="aiosmtpd")
    sys.meta_path.insert(0, _Block())
''')


def run(code: str):
    env = {k: v for k, v in os.environ.items() if k.startswith("UAPP_") or k == "PATH"}
    env.update(PYTHONPATH=ROOT, PYTHONDONTWRITEBYTECODE="1")
    return subprocess.run([sys.executable, "-c", BLOCK + textwrap.dedent(code)], env=env, capture_output=True, text=True, cwd="/")


def test_enable_works_before_aiosmtpd_is_installed():
    r = run('''
        from uapp.core import plugin_manager as pm, system
        pm.enable("smtp-relay", progress=lambda m: None)
        assert pm.is_enabled("smtp-relay")
        calls = [" ".join(c) for c in system.CALLS]
        assert any(c.endswith("-m pip install --quiet aiosmtpd>=1.4.4 requests>=2.31") for c in calls), calls
        print("ENABLED")
    ''')
    assert r.returncode == 0 and "ENABLED" in r.stdout, r.stdout + r.stderr


def test_the_web_ui_plugin_and_console_import_without_it():
    r = run('''
        import importlib
        for m in ("plugin", "web", "cli", "actions", "config", "policy", "mime", "spool", "graph", "delivery"):
            importlib.import_module("uapp.plugins.smtp_relay." + m)
        print("IMPORTED")
    ''')
    assert r.returncode == 0 and "IMPORTED" in r.stdout, r.stdout + r.stderr


def test_the_daemon_itself_says_how_to_fix_it():
    r = run('''
        try:
            import uapp.plugins.smtp_relay.daemon
        except ImportError as e:
            print("MSG:", e)
        else:
            raise SystemExit("the daemon imported without aiosmtpd")
    ''')
    assert r.returncode == 0 and "sudo uappctl plugin enable smtp-relay" in r.stdout, r.stdout + r.stderr


def test_health_and_the_plugins_page_work_while_the_requirement_is_missing(tmp_path):
    r = run('''
        from uapp.core import plugin_manager as pm
        pm.enable("smtp-relay", progress=lambda m: None)
        h = pm.safe_health(pm.get("smtp-relay"))
        assert h["status"] == "fail" and "not running" in h["detail"], h          # the daemon is not running, and it says so
        from uapp.core.web import create_app
        app = create_app()
        assert not app.config["PLUGIN_LOAD_ERRORS"], app.config["PLUGIN_LOAD_ERRORS"]
        print("OK")
    ''')
    assert r.returncode == 0 and "OK" in r.stdout, r.stdout + r.stderr
