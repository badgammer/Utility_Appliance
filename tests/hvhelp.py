"""Helpers for the hyperv-dashboard tests: a configured plugin, a runtime wired to fixture files, a controllable clock."""
from uapp.plugins.hyperv_dashboard import collector, config, transport
from hvfix import T0, write_world


class Clock:
    def __init__(self, t=float(T0 + 100)):
        self.t = t

    def __call__(self):
        return self.t

    def advance(self, s):
        self.t += s


def configure(ctx, **over):
    cfg = config.load(ctx)
    cfg.update(nodes=["HV01", "HV02", "SA01"], username="svc-hvdash-conn", password="s3cret")
    cfg.update(over)
    config.save(ctx, cfg)
    return config.load(ctx)


def world(monkeypatch, tmp_path, **over):
    root = write_world(str(tmp_path / "fixtures"), **over)
    monkeypatch.setenv("UAPP_HVDASH_FIXTURES", root)
    return root


def runtime(ctx, conn, cfg=None, clock=None, notify=None, enabled=None):
    cfg = cfg or config.load(ctx)
    return collector.Runtime(ctx, conn, cfg, transport.make_transport, notify=notify, enabled=enabled or (lambda e: True),
                             clock=clock or Clock())


def wait_workers(rt, limit=5.0):
    """Wait until every lane worker has finished what it was given (their results are recorded by the next tick)."""
    import time
    deadline = time.time() + limit
    while time.time() < deadline and any(w.q.qsize() or w.busy for w in rt.workers.values()):
        time.sleep(0.002)


def settle(rt, clock, seconds=30, step=1.0):
    """Drive the runtime like the daemon does: tick, let the lane workers answer, tick again (simulated time moves by `step`)."""
    end = clock() + seconds
    while clock() < end:
        rt.tick(clock())
        wait_workers(rt)
        clock.advance(step)
    for _ in range(3):
        rt.tick(clock())
        wait_workers(rt)
    rt.tick(clock())
