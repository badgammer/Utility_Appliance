"""The plugin's settings (config.yaml in the plugin's private directory). Device data lives in the database."""
import copy

DEFAULTS = {
    "probe_timeout": 2.0,       # seconds to wait for one reply
    "probe_attempts": 2,        # tries per check; one reply is enough to count as up
    "down_after": 3,            # consecutive failed sweeps before a device is DOWN (a sweep runs every minute)
    "up_after": 2,              # consecutive good sweeps before a DOWN device is declared recovered
    "samples_hours": 48,        # how long individual check results are kept (daily totals are kept 400 days)
}

LIMITS = {
    "probe_timeout": (0.5, 10.0, float, "Reply timeout (seconds)"),
    "probe_attempts": (1, 5, int, "Tries per check"),
    "down_after": (1, 20, int, "Failed checks before DOWN"),
    "up_after": (1, 10, int, "Good checks before recovered"),
    "samples_hours": (6, 168, int, "Keep individual results (hours)"),
}


def load(ctx) -> dict:
    """Saved settings merged over the defaults; a damaged value falls back to its default rather than breaking a sweep."""
    saved = ctx.load_config(default={})
    cfg = copy.deepcopy(DEFAULTS)
    for key, (lo, hi, typ, _label) in LIMITS.items():
        try:
            v = typ(saved.get(key, cfg[key]))
        except (TypeError, ValueError):
            continue
        if lo <= v <= hi:
            cfg[key] = v
    return cfg


def parse_form(form) -> tuple:
    """(settings, errors) from a submitted form (anything with .get). Nothing is saved when errors is non-empty."""
    cfg, errors = {}, []
    for key, (lo, hi, typ, label) in LIMITS.items():
        raw = str(form.get(key, "")).strip()
        try:
            v = typ(raw)
        except ValueError:
            errors.append(f"{label}: enter a number.")
            continue
        if not lo <= v <= hi:
            errors.append(f"{label}: must be between {lo} and {hi}.")
            continue
        cfg[key] = v
    return cfg, errors


def save(ctx, cfg: dict) -> None:
    ctx.save_config({k: cfg[k] for k in DEFAULTS})
