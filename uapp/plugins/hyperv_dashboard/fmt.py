"""Plain-text formatting shared by the alert messages, the console commands and the page templates."""
import time


def bytes_(n) -> str:
    if n is None:
        return "-"
    n = float(n)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if abs(n) < 1024 or unit == "TB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}" if abs(n) < 100 else f"{n:.0f} {unit}"
        n /= 1024.0
    return f"{n:.1f} PB"


def mb(n) -> str:
    """A size given in megabytes."""
    return "-" if n is None else bytes_(float(n) * 1024 * 1024)


def pct(v, digits: int = 0) -> str:
    return "-" if v is None else f"{float(v):.{digits}f}%"


def duration(seconds) -> str:
    if seconds is None:
        return "-"
    s = int(max(0, seconds))
    d, rem = divmod(s, 86400)
    h, rem = divmod(rem, 3600)
    m, sec = divmod(rem, 60)
    if d:
        return f"{d}d {h}h"
    if h:
        return f"{h}h {m}m"
    if m:
        return f"{m}m" if m >= 5 else f"{m}m {sec}s"
    return f"{sec}s"


def ago(ts, now=None) -> str:
    if not ts:
        return "never"
    return duration((now if now is not None else time.time()) - ts) + " ago"


def when(ts) -> str:
    return "-" if not ts else time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(ts)) + " UTC"


def ms(v) -> str:
    if v is None:
        return "-"
    return f"{v:.0f} ms" if v < 10000 else f"{v / 1000.0:.1f} s"


def day(ts) -> str:
    return "-" if not ts else time.strftime("%Y-%m-%d", time.gmtime(ts))
