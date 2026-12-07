"""Small inline-SVG charts (no JavaScript, no external files): a sparkline for a table cell and a line chart for a detail page."""
import time

from markupsafe import Markup, escape

LINE = "#4da3ff"
AREA = "rgba(77,163,255,0.15)"
GRID = "#2a3948"
TEXT = "#94a3b3"


def _fmt(v: float, unit: str) -> str:
    if unit == "MB":
        from uapp.plugins.hyperv_dashboard import fmt
        return fmt.mb(v)
    if unit == "B":
        from uapp.plugins.hyperv_dashboard import fmt
        return fmt.bytes_(v)
    return f"{v:.0f}{unit}" if abs(v) >= 100 else f"{v:.1f}{unit}"


def spark(points: list, width: int = 120, height: int = 26, ymax: float = None, unit: str = "") -> Markup:
    """A tiny line with no axes. points: [(ts, value)]. Empty input gives a grey 'no data' dash."""
    if len(points) < 2:
        return Markup(f'<svg class="hv-spark" width="{width}" height="{height}" role="img" aria-label="no data">'
                      f'<line x1="2" y1="{height // 2}" x2="{width - 2}" y2="{height // 2}" stroke="{GRID}" stroke-dasharray="3 3"/></svg>')
    vals = [v for _t, v in points]
    top = ymax if ymax is not None else max(max(vals) * 1.1, 1e-9)
    t0, t1 = points[0][0], points[-1][0]
    span = max(t1 - t0, 1)
    xy = [(2 + (width - 4) * (t - t0) / span, height - 2 - (height - 4) * min(max(v, 0), top) / top) for t, v in points]
    line = " ".join(f"{x:.1f},{y:.1f}" for x, y in xy)
    area = f"2,{height - 2} " + line + f" {width - 2},{height - 2}"
    last = _fmt(vals[-1], unit)
    return Markup(f'<svg class="hv-spark" width="{width}" height="{height}" role="img" aria-label="latest {escape(last)}">'
                  f'<title>latest {escape(last)}, max {escape(_fmt(max(vals), unit))}</title>'
                  f'<polygon points="{area}" fill="{AREA}"/><polyline points="{line}" fill="none" stroke="{LINE}" stroke-width="1.5"/></svg>')


def chart(points: list, width: int = 520, height: int = 140, ymax: float = None, unit: str = "", title: str = "") -> Markup:
    """A line chart with a few gridlines and the min / average / max underneath."""
    left, bottom = 44, 18
    if len(points) < 2:
        return Markup(f'<div class="hv-chart-empty muted">{escape(title)}: not enough data yet.</div>')
    vals = [v for _t, v in points]
    top = ymax if ymax is not None else max(max(vals) * 1.15, 1e-9)
    t0, t1 = points[0][0], points[-1][0]
    span = max(t1 - t0, 1)
    pw, ph = width - left - 6, height - bottom - 6

    def x(t):
        return left + pw * (t - t0) / span

    def y(v):
        return 6 + ph - ph * min(max(v, 0), top) / top
    grid = "".join(f'<line x1="{left}" y1="{y(top * f):.1f}" x2="{width - 6}" y2="{y(top * f):.1f}" stroke="{GRID}" stroke-width="1"/>'
                   f'<text x="{left - 4}" y="{y(top * f) + 3:.1f}" fill="{TEXT}" font-size="10" text-anchor="end">{escape(_fmt(top * f, unit))}</text>'
                   for f in (0, 0.5, 1.0))
    line = " ".join(f"{x(t):.1f},{y(v):.1f}" for t, v in points)
    area = f"{left},{y(0):.1f} " + line + f" {x(t1):.1f},{y(0):.1f}"

    def hhmm(ts):
        return time.strftime("%m-%d %H:%M" if span > 86400 else "%H:%M", time.gmtime(ts))
    avg = sum(vals) / len(vals)
    return Markup(
        f'<figure class="hv-chart"><figcaption>{escape(title)}</figcaption>'
        f'<svg width="{width}" height="{height}" viewBox="0 0 {width} {height}" role="img" aria-label="{escape(title)}">{grid}'
        f'<polygon points="{area}" fill="{AREA}"/><polyline points="{line}" fill="none" stroke="{LINE}" stroke-width="1.6"/>'
        f'<text x="{left}" y="{height - 4}" fill="{TEXT}" font-size="10">{hhmm(t0)}</text>'
        f'<text x="{width - 6}" y="{height - 4}" fill="{TEXT}" font-size="10" text-anchor="end">{hhmm(t1)} UTC</text></svg>'
        f'<div class="muted small">min {escape(_fmt(min(vals), unit))} &middot; avg {escape(_fmt(avg, unit))} &middot; max {escape(_fmt(max(vals), unit))}</div></figure>')
