"""Builds throwaway plugin packages on disk so the plugin manager can be tested without touching pa-acme."""
import sys
import textwrap

import yaml

MANIFEST = {
    "id": "t-demo", "name": "Demo plugin", "version": "1.0.0", "api_version": 1,
    "description": "Test plugin.",
    "requires": {"os_enable_repos": ["demo-crb"], "os_repos": ["demo-repo"], "os_packages": ["socat"], "python": ["left-pad>=1.0"]},
    "ports": ["2525/tcp"],
    "web": ".web:bp",
    "nav": {"label": "Demo", "endpoint": "t_demo.index"},
    "events": {"ping": {"label": "Device pinged", "subject": "Ping", "default": True, "key_label": "Device"}},
    "commands": {"hello": {"entry": ".cmds:hello"}, "sh": {"exec": "scripts/hi.sh"}},
    "tasks": [{"command": "hello", "schedule": "*:0/5", "random_delay": 30}],
}

PLUGIN_PY = '''
import json, os
from uapp.core.plugin import BasePlugin

def _rec(name, *a):
    with open(os.environ["T_DEMO_LOG"], "a") as f:
        f.write(json.dumps([name, *a]) + "\\n")

class Plugin(BasePlugin):
    def install(self, ctx):
        _rec("install")
        if os.environ.get("T_DEMO_FAIL_INSTALL"):
            raise RuntimeError("install exploded")
    def enable(self, ctx): _rec("enable")
    def disable(self, ctx): _rec("disable")
    def upgrade(self, ctx, from_version): _rec("upgrade", from_version)
    def uninstall(self, ctx, purge=False): _rec("uninstall", purge)
    def health(self, ctx):
        if os.environ.get("T_DEMO_HEALTH_RAISES"):
            raise ValueError("nope")
        return {"status": "warn", "detail": "demo warning"}
    def widget(self, ctx):
        return {"title": "Demo", "stats": [{"label": "things", "value": 3}], "link": "t_demo.index", "link_text": "Open demo"}
'''

WEB_PY = '''
from flask import Blueprint, render_template_string
from uapp.core.web.security import check_csrf

bp = Blueprint("t_demo", __name__)

@bp.route("/")
def index():
    return render_template_string("DEMO-PAGE {{ csrf_token() }}")

@bp.route("/mutate", methods=["POST"])
def mutate():
    check_csrf()
    return "mutated"
'''

CMDS_PY = '''
import json, os

def hello(ctx, argv):
    with open(os.environ["T_DEMO_LOG"], "a") as f:
        f.write(json.dumps(["hello", argv]) + "\\n")
    return 3 if "--fail" in argv else 0

def stubborn(ctx, argv):
    import signal, time
    signal.signal(signal.SIGTERM, signal.SIG_IGN)      # the job's MAIN process ignores SIGTERM
    print("ignoring SIGTERM", flush=True)
    time.sleep(31.37)
    return 0
'''


# Scripts the job-queue tests run for real (through the worker, as a separate process group).
JOB_SCRIPTS = {
    "sleep.sh": 'echo "sleeping $1"; sleep "${1:-30}"; echo "slept"\n',
    "echo.sh": 'echo "job=$UAPP_JOB_ID args=[$*] n=$#"\nfor a in "$@"; do echo "arg:<$a>"; done\nexit ${T_DEMO_EXIT:-0}\n',
    "exit.sh": 'echo "about to exit with $1"; exit "${1:-1}"\n',
    "flaky.sh": ('n=$(cat "$T_DEMO_COUNTER" 2>/dev/null || echo 0); n=$((n+1)); echo $n > "$T_DEMO_COUNTER"\n'
                 'echo "flaky run $n"; if [ "$n" -le "${1:-2}" ]; then exit 1; fi; echo "flaky ok"\n'),
    "stubborn.sh": 'trap "" TERM\necho "ignoring SIGTERM"\nsleep 31.37\n',
    "noisy.sh": 'yes "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"\n',
}


def make_plugin(root, pkg="t_demo", manifest_over=None, web=True, drop=()):
    """Create <root>/<pkg>/ with a manifest and code. Returns the manifest dict used."""
    d = root / pkg
    (d / "scripts").mkdir(parents=True)
    (d / "__init__.py").write_text("")
    m = dict(MANIFEST)
    m.update(manifest_over or {})
    for key in drop:
        m.pop(key, None)
    (d / "manifest.yaml").write_text(yaml.safe_dump(m))
    (d / "plugin.py").write_text(textwrap.dedent(PLUGIN_PY))
    (d / "cmds.py").write_text(textwrap.dedent(CMDS_PY))
    if web:
        (d / "web.py").write_text(textwrap.dedent(WEB_PY))
    sh = d / "scripts" / "hi.sh"
    sh.write_text('#!/bin/bash\necho "hi from $UAPP_PLUGIN_ID $1"\nexit ${2:-0}\n')
    sh.chmod(0o755)
    for name, body in JOB_SCRIPTS.items():
        f = d / "scripts" / name
        f.write_text("#!/bin/bash\n" + body)
        f.chmod(0o755)
    return m


def forget(prefix="uapp.plugins.t_"):
    for name in [k for k in sys.modules if k.startswith(prefix)]:
        del sys.modules[name]
