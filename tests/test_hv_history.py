"""Metric history: rollups, pruning, and the points drawn on a chart."""
from uapp.plugins.hyperv_dashboard import history
from uapp.plugins.hyperv_dashboard.ingest import Metrics

T = 1_800_000_000 - (1_800_000_000 % 900)        # a bucket boundary


def fill(conn, minutes, start=T, value=lambda i: float(i)):
    m = Metrics()
    for i in range(minutes):
        m.put(conn, "host", "hv01", "cpu_pct", start + i * 60, value(i), "%")


def test_only_complete_buckets_are_rolled_up_and_only_once(hv_conn):
    fill(hv_conn, 40)                                        # 40 minutes: two complete 15-minute buckets and 10 minutes of a third
    assert history.rollup(hv_conn, T + 40 * 60) == 2
    rows = hv_conn.execute("SELECT ts, min, avg, max, count FROM metric_rollup ORDER BY ts").fetchall()
    assert [tuple(r) for r in rows] == [(T, 0.0, 7.0, 14.0, 15), (T + 900, 15.0, 22.0, 29.0, 15)]
    assert history.rollup(hv_conn, T + 40 * 60) == 0         # nothing new is complete
    assert history.rollup(hv_conn, T + 46 * 60) == 1         # the third bucket completes at +45 minutes
    assert hv_conn.execute("SELECT COUNT(*) FROM metric_rollup").fetchone()[0] == 3


def test_a_collector_that_was_down_catches_up(hv_conn):
    fill(hv_conn, 30)
    history.rollup(hv_conn, T + 30 * 60)
    fill(hv_conn, 30, start=T + 3 * 3600)                    # two hours of nothing, then data again
    assert history.rollup(hv_conn, T + 4 * 3600) == 2
    assert hv_conn.execute("SELECT COUNT(*) FROM metric_rollup").fetchone()[0] == 4


def test_raw_samples_are_kept_until_rolled_up_and_old_enough(hv_conn):
    fill(hv_conn, 120)
    now = T + 3 * 86400
    assert history.prune(hv_conn, now, raw_hours=24, rollup_days=90, run_days=7)["samples"] == 0     # old, but never rolled up: kept
    history.rollup(hv_conn, now)
    out = history.prune(hv_conn, now, raw_hours=24, rollup_days=90, run_days=7)
    assert out["samples"] == 120 and hv_conn.execute("SELECT COUNT(*) FROM metric_rollup").fetchone()[0] > 0


def test_old_rollups_runs_alerts_and_orphan_series_are_pruned(hv_conn):
    fill(hv_conn, 30)
    history.rollup(hv_conn, T + 3600)
    hv_conn.execute("INSERT INTO collector_run (collector, tier, target_host, started_at, success) VALUES ('x','fast','n',?,0)", (T,))
    hv_conn.execute("INSERT INTO cluster(cluster_id,name,last_seen) VALUES('c','C',1)")
    hv_conn.execute("INSERT INTO alert(cluster_id,rule_key,severity,message,first_seen,last_seen,resolved_at) VALUES('c','r','info','m',?,?,?)", (T, T, T))
    now = T + 400 * 86400
    out = history.prune(hv_conn, now, raw_hours=24, rollup_days=90, run_days=7)
    assert out["rollups"] > 0 and out["runs"] == 1 and out["alerts"] == 1 and out["series"] == 1
    assert hv_conn.execute("SELECT COUNT(*) FROM metric_series").fetchone()[0] == 0


def test_points_come_from_raw_samples_for_a_day_and_from_rollups_beyond(hv_conn):
    fill(hv_conn, 24 * 60 * 3, value=lambda i: 50.0)         # three days
    now = T + 3 * 86400
    history.rollup(hv_conn, now)
    history.prune(hv_conn, now, raw_hours=24, rollup_days=90, run_days=7)
    six = history.points(hv_conn, "host", "hv01", "cpu_pct", 6, now, 1000)
    assert 355 <= len(six) <= 361 and all(v == 50.0 for _t, v in six)
    week = history.points(hv_conn, "host", "hv01", "cpu_pct", 168, now, 1000)
    assert len(week) > 200 and week[0][0] < now - 2 * 86400 and week == sorted(week)           # older than the raw window: from rollups


def test_points_are_downsampled_and_a_missing_series_is_empty(hv_conn):
    fill(hv_conn, 600)
    pts = history.points(hv_conn, "host", "hv01", "cpu_pct", 12, T + 600 * 60, max_points=60)
    assert 55 <= len(pts) <= 65 and pts[0][0] == T
    assert history.points(hv_conn, "host", "nope", "cpu_pct", 6, T) == []
