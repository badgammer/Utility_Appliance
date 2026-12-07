"""
PluginContext: the ONLY object a plugin needs from the core. Everything a plugin may touch is
reached through it, so the core can change underneath without breaking plugins:

    ctx.id / ctx.name / ctx.version
    ctx.etc_dir / ctx.var_dir / ctx.log_file      the plugin's private directories (never shared)
    ctx.config_path(name)  ctx.load_config(default)  ctx.save_config(data)
    ctx.log                                       logger "uapp.plugin.<id>"
    ctx.notify(event, key, detail)                email alert through the core sender; never raises
    ctx.enqueue(command, args=None, key=None)     queue one of this plugin's manifest commands as a job
    ctx.jobs                                      uapp.core.jobs (is_busy / active / enqueue ...)
    ctx.system                                    uapp.core.system (dnf/pip/systemd/firewalld)
"""
import logging
import os

from uapp.core import jobs, notifications, paths, system, yamlstore


class PluginContext:
    def __init__(self, manifest):
        self.manifest = manifest
        self.id = manifest.id
        self.name = manifest.name
        self.version = manifest.version
        self.jobs = jobs
        self.system = system
        self.log = logging.getLogger(f"uapp.plugin.{self.id}")

    # ---- directories -------------------------------------------------------
    @property
    def etc_dir(self) -> str:
        return paths.plugin_etc(self.id)

    @property
    def var_dir(self) -> str:
        return paths.plugin_var(self.id)

    @property
    def log_file(self) -> str:
        return paths.plugin_log(self.id)

    def ensure_dirs(self) -> None:
        if system.dry_run():
            return
        system.ensure_dir(self.etc_dir, 0o700)
        system.ensure_dir(self.var_dir, 0o750)
        system.ensure_dir(os.path.dirname(self.log_file), 0o750)
        if not os.path.exists(self.log_file):
            open(self.log_file, "a").close()
        system.chown_service(self.log_file)

    # ---- config ------------------------------------------------------------
    def config_path(self, name: str = "config.yaml") -> str:
        return os.path.join(self.etc_dir, name)

    def load_config(self, default: dict = None, name: str = "config.yaml") -> dict:
        return yamlstore.load(self.config_path(name), default or {})

    def save_config(self, data: dict, name: str = "config.yaml") -> None:
        yamlstore.save(self.config_path(name), data)

    # ---- background work ---------------------------------------------------
    def enqueue(self, command: str, args: list = None, key: str = None, requested_by: str = "") -> tuple:
        """(True, job_id) or (False, reason). `key` names the thing being worked on: while a job with the same
        key is queued or running, a second one is refused."""
        return jobs.enqueue(self.id, command, args, key, source="plugin", requested_by=requested_by)

    # ---- alerts ------------------------------------------------------------
    def notify(self, event: str, key: str = "", detail: str = "", label: str = None) -> bool:
        """`event` is the short name from this plugin's manifest ('renewal_failed')."""
        full = event if "." in event else f"{self.id}.{event}"
        return notifications.notify_event(full, key, detail, label=label)
