"""
Base class for plugin lifecycle hooks. A plugin package exposes a class named `Plugin` (or whatever
manifest.yaml's `plugin:` points at) deriving from BasePlugin. Every hook has a safe default, so a
plugin that only serves web pages and declares tasks in its manifest needs no Python class at all.

Contract (api_version 1):

    install(ctx)               one-time OS/pip/systemd work beyond what the manifest declares.
                               MUST be idempotent: `uappctl plugin enable` can be re-run to repair.
    enable(ctx)                called after install, ports and timers are in place
    disable(ctx)               called before timers are stopped and ports closed
    upgrade(ctx, from_version) called by `uappctl plugin upgrade` when the manifest version changed
    uninstall(ctx, purge)      called by `uappctl plugin uninstall`; purge=True also deletes data
    health(ctx) -> dict        {"status": "ok"|"warn"|"fail"|"unknown", "detail": str}
    widget(ctx) -> dict|None   dashboard card: {"title", "stats": [{"label","value"}], "link", "link_text",
                               "note"}. Plain data only; the core renders it.
"""


class BasePlugin:
    def install(self, ctx) -> None:
        pass

    def enable(self, ctx) -> None:
        pass

    def disable(self, ctx) -> None:
        pass

    def upgrade(self, ctx, from_version: str) -> None:
        pass

    def uninstall(self, ctx, purge: bool = False) -> None:
        pass

    def health(self, ctx) -> dict:
        return {"status": "unknown", "detail": "No health check implemented."}

    def widget(self, ctx):
        return None
