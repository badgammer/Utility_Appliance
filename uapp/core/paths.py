"""
Filesystem layout, resolved at call time so tests (and unusual installs) can relocate everything
with environment variables.

    UAPP_ETC   configuration and secrets       default /etc/uapp
    UAPP_VAR   state, databases, caches        default /var/lib/uapp
    UAPP_LOG   log files                       default /var/log/uapp
    UAPP_RUN   locks and runtime status        default /run/uapp
    UAPP_HOME  code root (venv/, uapp/, ...)   default /opt/uapp

Every plugin gets its own private directory under etc/, var/ and log/, named after its id:

    /etc/uapp/plugins/<id>/      0700   plugin config and credentials
    /var/lib/uapp/plugins/<id>/         plugin state / SQLite
    /var/lib/uapp/jobs.db               the job queue (core). /var/lib/uapp/jobs/<id>.log is each job's output
    /var/log/uapp/plugins/<id>.log      plugin log
"""
import os


def _env(name: str, default: str) -> str:
    return os.environ.get(name) or default


def etc() -> str:
    return _env("UAPP_ETC", "/etc/uapp")


def var() -> str:
    return _env("UAPP_VAR", "/var/lib/uapp")


def log_dir() -> str:
    return _env("UAPP_LOG", "/var/log/uapp")


def run() -> str:
    return _env("UAPP_RUN", "/run/uapp")


def home() -> str:
    return _env("UAPP_HOME", "/opt/uapp")


def core_config() -> str:
    return _env("UAPP_CORE_CONFIG", os.path.join(etc(), "core.yaml"))


def users_file() -> str:
    return _env("UAPP_USERS", os.path.join(etc(), "users.yaml"))


def secret_key_file() -> str:
    return _env("UAPP_SECRET_KEY_FILE", os.path.join(etc(), "web_secret_key"))


def plugin_state_file() -> str:
    return _env("UAPP_PLUGIN_STATE", os.path.join(etc(), "plugins.yaml"))


def core_log() -> str:
    return _env("UAPP_LOG_FILE", os.path.join(log_dir(), "uapp.log"))


def notify_state_file() -> str:
    return _env("UAPP_NOTIFY_STATE", os.path.join(var(), "notification-state.json"))


def web_tls_dir() -> str:
    return _env("UAPP_WEB_TLS_DIR", os.path.join(etc(), "web-tls"))


def jobs_db() -> str:
    return _env("UAPP_JOBS_DB", os.path.join(var(), "jobs.db"))


def jobs_dir() -> str:
    """Per-job output logs: <jobs_dir>/<job id>.log"""
    return _env("UAPP_JOBS_DIR", os.path.join(var(), "jobs"))


def plugin_etc(plugin_id: str) -> str:
    return os.path.join(etc(), "plugins", plugin_id)


def plugin_var(plugin_id: str) -> str:
    return os.path.join(var(), "plugins", plugin_id)


def plugin_log(plugin_id: str) -> str:
    return os.path.join(log_dir(), "plugins", f"{plugin_id}.log")
