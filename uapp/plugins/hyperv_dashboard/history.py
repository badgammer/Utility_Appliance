"""
Metric history. Ingest stores one raw sample per series per minute (ingest.Metrics). This module turns that into
something that can be kept for months and drawn quickly:

    raw samples        one per minute, kept `raw_hours` (default 24)      metric_sample
    15-minute rollups  min / average / max / count, kept `rollup_days`    metric_rollup (bucket = 900)

A rollup bucket is written only once it is complete, and raw samples are deleted only after they have been rolled up,
so a collector that was stopped for a while catches up instead of losing history.
"""
BUCKET = 900


def rollup(conn, now: int) -> int:
    """Aggregate every complete 15-minute bucket not yet rolled up. Returns how many bucket rows were written."""
    from uapp.plugins.hyperv_dashboard import db as hvdb
    end = (now // BUCKET) * BUCKET
    start = int(hvdb.meta_get(conn, "rollup_to", 0) or 0)
    if not start:
        first = conn.execute("SELECT MIN(ts) FROM metric_sample").fetchone()[0]
        if first is None:
            return 0
        start = (int(first) // BUCKET) * BUCKET
    if end <= start:
        return 0
    n = conn.execute("INSERT OR REPLACE INTO metric_rollup (series_id, bucket, ts, min, avg, max, count) "
                     "SELECT series_id, ?, (ts / ?) * ?, MIN(value), AVG(value), MAX(value), COUNT(*) FROM metric_sample "
                     "WHERE ts >= ? AND ts < ? GROUP BY series_id, ts / ?", (BUCKET, BUCKET, BUCKET, start, end, BUCKET)).rowcount
    hvdb.meta_set(conn, "rollup_to", end)
    return n


def prune(conn, now: int, raw_hours: int, rollup_days: int, run_days: int, alert_days: int = 365) -> dict:
    """Delete what has aged out. Raw samples go only up to the rollup watermark."""
    from uapp.plugins.hyperv_dashboard import db as hvdb
    watermark = int(hvdb.meta_get(conn, "rollup_to", 0) or 0)
    raw_cut = min(now - raw_hours * 3600, watermark) if watermark else now - raw_hours * 3600 * 7
    out = {
        "samples": conn.execute("DELETE FROM metric_sample WHERE ts < ?", (raw_cut,)).rowcount,
        "rollups": conn.execute("DELETE FROM metric_rollup WHERE ts < ?", (now - rollup_days * 86400,)).rowcount,
        "runs": conn.execute("DELETE FROM collector_run WHERE started_at < ?", (now - run_days * 86400,)).rowcount,
        "alerts": conn.execute("DELETE FROM alert WHERE resolved_at IS NOT NULL AND resolved_at < ?", (now - alert_days * 86400,)).rowcount,
        "audit": conn.execute("DELETE FROM audit_log WHERE ts < ?", (now - 400 * 86400,)).rowcount,
    }
    out["series"] = conn.execute("DELETE FROM metric_series WHERE series_id NOT IN (SELECT DISTINCT series_id FROM metric_sample) "
                                 "AND series_id NOT IN (SELECT DISTINCT series_id FROM metric_rollup)").rowcount
    return out


def series_id(conn, entity_type: str, entity_id: str, metric: str):
    r = conn.execute("SELECT series_id FROM metric_series WHERE entity_type=? AND entity_id=? AND metric=?",
                     (entity_type, entity_id, metric)).fetchone()
    return r["series_id"] if r else None


def points(conn, entity_type: str, entity_id: str, metric: str, hours: float, now: int, max_points: int = 120) -> list:
    """[(ts, value)] oldest first, at most about max_points of them. Up to a day comes from the raw samples; longer
    spans come from the 15-minute averages, with the raw samples appended for the part not rolled up yet."""
    sid = series_id(conn, entity_type, entity_id, metric)
    if sid is None:
        return []
    since = now - int(hours * 3600)
    pts = []
    if hours > 24:
        from uapp.plugins.hyperv_dashboard import db as hvdb
        watermark = int(hvdb.meta_get(conn, "rollup_to", 0) or 0)
        pts = [(r["ts"], r["avg"]) for r in conn.execute(
            "SELECT ts, avg FROM metric_rollup WHERE series_id=? AND bucket=? AND ts>=? ORDER BY ts", (sid, BUCKET, since))]
        since = max(since, watermark)
    pts += [(r["ts"], r["value"]) for r in conn.execute(
        "SELECT ts, value FROM metric_sample WHERE series_id=? AND ts>=? ORDER BY ts", (sid, since))]
    if len(pts) > max_points:
        step = len(pts) / float(max_points)
        out, i = [], 0.0
        while int(i) < len(pts):
            chunk = pts[int(i):int(i + step) or int(i) + 1]
            out.append((chunk[0][0], sum(v for _t, v in chunk) / len(chunk)))
            i += step
        pts = out
    return pts
