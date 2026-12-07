-- Hyper-V Dashboard database (SQLite 3.35+). One database per appliance: <plugin var dir>/hyperv.db
-- Timestamps are Unix epoch seconds (UTC).
--
-- Derived from the HvDash schema v1 (Lightweight-HyperV-Dashboard). What changed, and why:
--   appliance_config   removed: settings live in the plugin's config.yaml, like every other plugin.
--   meta               added (heartbeat, rollup watermarks).
--   host               + cpu_pct, mem_used_mb      latest values, so a page does not need a metrics query.
--   csv                + io_mode, maintenance_mode what Get-HvDashClusterState reports.
--   alert              + event, label, notify columns, ack columns   the owed-email lifecycle (alerts.py).
--   vhd_file / vm_disk foreign keys now cascade / set null so a rescan can replace rows.
--   node_status, collector_stat, alert_condition   added: reachability, collector timing, and the "has this
--                      been true long enough" clock for alert rules.
--   csv                + is_system, and backing_type 'local': a standalone host's own disks are stored as volumes too, so the
--                      same space alerts, VHD scan and findings work for a host with no cluster.
-- The DDL is idempotent (IF NOT EXISTS; views are dropped and recreated). PRAGMAs are set by db.connect().
-- Version 2 added csv.is_system, version 3 added node_status.last_contact: db.connect() adds them to an older database (CREATE TABLE IF NOT EXISTS cannot).

-- ---------------------------------------------------------------- housekeeping
CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT NOT NULL);

CREATE TABLE IF NOT EXISTS audit_log (
  audit_id   INTEGER PRIMARY KEY,
  ts         INTEGER NOT NULL,
  actor      TEXT NOT NULL,
  action     TEXT NOT NULL,
  target     TEXT,
  source_ip  TEXT,
  success    INTEGER NOT NULL
);

-- ---------------------------------------------------------------- inventory
CREATE TABLE IF NOT EXISTS cluster (
  cluster_id    TEXT PRIMARY KEY,
  name          TEXT NOT NULL,
  fqdn          TEXT,
  is_clustered  INTEGER NOT NULL DEFAULT 1,
  platform      TEXT,
  os_version    TEXT,
  s2d_enabled   INTEGER NOT NULL DEFAULT 0,
  state         TEXT,
  last_seen     INTEGER NOT NULL,
  raw_json      TEXT
);

CREATE TABLE IF NOT EXISTS host (
  host_id            TEXT PRIMARY KEY,
  cluster_id         TEXT NOT NULL REFERENCES cluster(cluster_id),
  name               TEXT NOT NULL,
  fqdn               TEXT,
  os_version         TEXT,
  manufacturer       TEXT,
  model              TEXT,
  serial             TEXT,
  logical_cpus       INTEGER,
  memory_total_mb    INTEGER,
  node_state         TEXT,
  drain_status       TEXT,
  uptime_seconds     INTEGER,
  last_boot_time     INTEGER,
  cpu_pct            REAL,
  mem_used_mb        INTEGER,
  reachable          INTEGER NOT NULL DEFAULT 1,
  last_seen          INTEGER NOT NULL,
  raw_json           TEXT
);
CREATE INDEX IF NOT EXISTS ix_host_cluster ON host(cluster_id);

CREATE TABLE IF NOT EXISTS host_nic (
  nic_id         TEXT PRIMARY KEY,
  host_id        TEXT NOT NULL REFERENCES host(host_id),
  name           TEXT,
  description    TEXT,
  mac            TEXT,
  link_speed_bps INTEGER,
  status         TEXT,
  is_virtual     INTEGER,
  vswitch_name   TEXT,
  last_seen      INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS vm (
  vm_id               TEXT PRIMARY KEY,
  cluster_id          TEXT NOT NULL REFERENCES cluster(cluster_id),
  host_id             TEXT REFERENCES host(host_id),
  name                TEXT NOT NULL,
  generation          INTEGER,
  state               TEXT,
  health              TEXT,
  is_clustered        INTEGER,
  cluster_group_state TEXT,
  cpu_count           INTEGER,
  cpu_pct             REAL,
  memory_assigned_mb  INTEGER,
  memory_demand_mb    INTEGER,
  dynamic_memory      INTEGER,
  uptime_seconds      INTEGER,
  integration_state   TEXT,
  checkpoint_count    INTEGER,
  config_path         TEXT,
  primary_ip          TEXT,
  os_name             TEXT,
  last_seen           INTEGER NOT NULL,
  removed_at          INTEGER,
  raw_json            TEXT
);
CREATE INDEX IF NOT EXISTS ix_vm_host    ON vm(host_id);
CREATE INDEX IF NOT EXISTS ix_vm_cluster ON vm(cluster_id);
CREATE INDEX IF NOT EXISTS ix_vm_name    ON vm(name COLLATE NOCASE);

CREATE TABLE IF NOT EXISTS vm_nic (
  vm_nic_id     TEXT PRIMARY KEY,
  vm_id         TEXT NOT NULL REFERENCES vm(vm_id),
  name          TEXT,
  mac           TEXT,
  vswitch_name  TEXT,
  vlan_id       INTEGER,
  ip_addresses  TEXT,
  last_seen     INTEGER NOT NULL
);

-- ------------------------------------------------------------------ storage
CREATE TABLE IF NOT EXISTS csv (
  csv_id            TEXT PRIMARY KEY,
  cluster_id        TEXT NOT NULL REFERENCES cluster(cluster_id),
  name              TEXT NOT NULL,
  path              TEXT,
  owner_host_id     TEXT REFERENCES host(host_id),
  state             TEXT,
  redirected_reason TEXT,
  io_mode           TEXT,
  maintenance_mode  INTEGER NOT NULL DEFAULT 0,
  size_bytes        INTEGER,
  free_bytes        INTEGER,
  fs_type           TEXT,
  backing_type      TEXT,                       -- s2d | san | local (a standalone host's own disk)
  virtual_disk_id   TEXT,
  is_system         INTEGER NOT NULL DEFAULT 0, -- local volumes only: the operating-system drive
  last_seen         INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS storage_pool (
  pool_id         TEXT PRIMARY KEY,
  cluster_id      TEXT NOT NULL REFERENCES cluster(cluster_id),
  name            TEXT,
  health          TEXT,
  operational     TEXT,
  size_bytes      INTEGER,
  allocated_bytes INTEGER,
  last_seen       INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS virtual_disk (
  virtual_disk_id TEXT PRIMARY KEY,
  pool_id         TEXT NOT NULL REFERENCES storage_pool(pool_id),
  name            TEXT,
  resiliency      TEXT,
  copies          INTEGER,
  columns         INTEGER,
  size_bytes      INTEGER,
  footprint_bytes INTEGER,
  provisioning    TEXT,
  health          TEXT,
  operational     TEXT,
  last_seen       INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS physical_disk (
  disk_id         TEXT PRIMARY KEY,
  cluster_id      TEXT NOT NULL REFERENCES cluster(cluster_id),
  host_id         TEXT REFERENCES host(host_id),
  pool_id         TEXT REFERENCES storage_pool(pool_id),
  friendly_name   TEXT,
  serial          TEXT,
  media_type      TEXT,
  usage           TEXT,
  size_bytes      INTEGER,
  health          TEXT,
  operational     TEXT,
  wear_pct        INTEGER,
  temperature_c   INTEGER,
  read_errors     INTEGER,
  write_errors    INTEGER,
  last_seen       INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS storage_job (
  job_id          TEXT PRIMARY KEY,
  cluster_id      TEXT NOT NULL REFERENCES cluster(cluster_id),
  name            TEXT,
  state           TEXT,
  percent         INTEGER,
  bytes_total     INTEGER,
  bytes_processed INTEGER,
  started_at      INTEGER,
  last_seen       INTEGER NOT NULL
);

-- ------------------------------------------------------------- disk & chain
CREATE TABLE IF NOT EXISTS vhd_file (
  file_id         TEXT PRIMARY KEY,        -- csv_id || ':' || lower(path)
  csv_id          TEXT REFERENCES csv(csv_id) ON DELETE CASCADE,
  path            TEXT NOT NULL,
  folder          TEXT,
  file_kind       TEXT NOT NULL,           -- vhdx avhdx vhd avhd rct mrt vmrs vmgs
  vhd_type        TEXT,                    -- Fixed Dynamic Differencing
  parent_path     TEXT,
  size_bytes      INTEGER,
  file_size_bytes INTEGER,
  created_at      INTEGER,
  modified_at     INTEGER,
  is_readable     INTEGER,
  read_error      TEXT,
  last_seen       INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_vhd_path   ON vhd_file(lower(path));
CREATE INDEX IF NOT EXISTS ix_vhd_parent ON vhd_file(lower(parent_path));

CREATE TABLE IF NOT EXISTS vm_disk (
  vm_disk_id          TEXT PRIMARY KEY,
  vm_id               TEXT NOT NULL REFERENCES vm(vm_id),
  controller_type     TEXT,
  controller_number   INTEGER,
  controller_location INTEGER,
  path                TEXT NOT NULL,
  file_id             TEXT REFERENCES vhd_file(file_id) ON DELETE SET NULL,
  is_pass_through     INTEGER DEFAULT 0,
  last_seen           INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_vmdisk_vm ON vm_disk(vm_id);

-- ------------------------------------------------------------------ metrics
CREATE TABLE IF NOT EXISTS metric_series (
  series_id    INTEGER PRIMARY KEY,
  entity_type  TEXT NOT NULL,
  entity_id    TEXT NOT NULL,
  metric       TEXT NOT NULL,
  unit         TEXT,
  UNIQUE (entity_type, entity_id, metric)
);

CREATE TABLE IF NOT EXISTS metric_sample (
  series_id INTEGER NOT NULL,
  ts        INTEGER NOT NULL,
  value     REAL NOT NULL,
  PRIMARY KEY (series_id, ts)
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS metric_rollup (
  series_id INTEGER NOT NULL,
  bucket    INTEGER NOT NULL,              -- 60 or 900 (seconds)
  ts        INTEGER NOT NULL,
  min REAL, avg REAL, max REAL, count INTEGER,
  PRIMARY KEY (series_id, bucket, ts)
) WITHOUT ROWID;

-- ------------------------------------------------------ alerts & collectors
CREATE TABLE IF NOT EXISTS alert (
  alert_id     INTEGER PRIMARY KEY,
  cluster_id   TEXT REFERENCES cluster(cluster_id),
  entity_type  TEXT,
  entity_id    TEXT,
  rule_key     TEXT NOT NULL,
  severity     TEXT NOT NULL,
  message      TEXT NOT NULL,
  details_json TEXT,
  first_seen   INTEGER NOT NULL,
  last_seen    INTEGER NOT NULL,
  resolved_at  INTEGER,
  acknowledged INTEGER DEFAULT 0,
  event        TEXT,
  label        TEXT,
  notified_open_at     INTEGER,   -- NULL: owed. 0: suppressed (event off). else when it was sent
  notified_resolved_at INTEGER,
  notify_next  INTEGER,
  ack_by       TEXT,
  ack_at       INTEGER
);
-- Only one OPEN alert per rule+entity. (A plain UNIQUE including resolved_at
-- does not work: NULLs are distinct in SQLite, so duplicates would be allowed.)
CREATE UNIQUE INDEX IF NOT EXISTS ux_alert_open
  ON alert(rule_key, IFNULL(entity_type,''), IFNULL(entity_id,''))
  WHERE resolved_at IS NULL;

CREATE TABLE IF NOT EXISTS collector_run (
  run_id       INTEGER PRIMARY KEY,
  cluster_id   TEXT,
  collector    TEXT NOT NULL,
  tier         TEXT,
  target_host  TEXT,
  started_at   INTEGER NOT NULL,
  duration_ms  INTEGER,
  success      INTEGER NOT NULL,
  error        TEXT
);
CREATE INDEX IF NOT EXISTS ix_run_started ON collector_run(started_at);

-- -------------------------------------------------------------------- views
-- Every path reachable from an attached leaf, walking parent links.
DROP VIEW IF EXISTS v_vhd_chain;
CREATE VIEW v_vhd_chain AS
WITH RECURSIVE chain(vm_id, leaf_path, path, depth) AS (
  SELECT d.vm_id, d.path, d.path, 0 FROM vm_disk d
  UNION ALL
  SELECT c.vm_id, c.leaf_path, f.parent_path, c.depth + 1
  FROM chain c JOIN vhd_file f ON lower(f.path) = lower(c.path)
  WHERE f.parent_path IS NOT NULL AND c.depth < 50
)
SELECT * FROM chain;

-- Disk files not referenced by any VM and not in any VM's chain.
DROP VIEW IF EXISTS v_orphan_vhd;
CREATE VIEW v_orphan_vhd AS
SELECT f.* FROM vhd_file f
WHERE f.file_kind IN ('vhdx','avhdx','vhd','avhd')
  AND lower(f.path) NOT IN (SELECT lower(path) FROM v_vhd_chain);

-- Differencing disks attached while the VM reports zero checkpoints.
DROP VIEW IF EXISTS v_hidden_chain;
CREATE VIEW v_hidden_chain AS
SELECT v.vm_id, v.name, COUNT(DISTINCT f.file_id) AS diff_files
FROM vm v
JOIN vm_disk d  ON d.vm_id = v.vm_id
JOIN v_vhd_chain c ON c.vm_id = v.vm_id AND c.leaf_path = d.path
JOIN vhd_file f ON lower(f.path) = lower(c.path)
WHERE f.vhd_type = 'Differencing' AND IFNULL(v.checkpoint_count,0) = 0
GROUP BY v.vm_id, v.name;

-- RCT/MRT change-tracking files whose base disk is no longer in any chain.
-- Files look like <disk>.vhdx.rct / <disk>.avhdx.mrt, so strip the 4-char suffix.
DROP VIEW IF EXISTS v_orphan_cbt;
CREATE VIEW v_orphan_cbt AS
SELECT f.* FROM vhd_file f
WHERE f.file_kind IN ('rct','mrt')
  AND lower(substr(f.path, 1, length(f.path) - 4)) NOT IN
      (SELECT lower(path) FROM v_vhd_chain);

-- Which CSV each attached disk lives on.
DROP VIEW IF EXISTS v_vm_disk_csv;
CREATE VIEW v_vm_disk_csv AS
SELECT d.vm_id, d.path, c.csv_id, c.name AS csv_name
FROM vm_disk d
LEFT JOIN csv c
  ON c.path IS NOT NULL
 AND lower(substr(d.path, 1, length(c.path) + 1)) = lower(c.path) || '\';

-- VMs whose config + disks span more than one CSV (cluster volumes only).
DROP VIEW IF EXISTS v_vm_split_storage;
CREATE VIEW v_vm_split_storage AS
WITH locs AS (
  -- A standalone host's local disks do not count: a VM with its configuration on C: and its disks on D: is ordinary there.
  SELECT vm_id, csv_id FROM v_vm_disk_csv
  WHERE csv_id IS NOT NULL AND csv_id NOT IN (SELECT csv_id FROM csv WHERE backing_type = 'local')
  UNION
  SELECT v.vm_id, c.csv_id
  FROM vm v JOIN csv c
    ON v.config_path IS NOT NULL AND c.path IS NOT NULL AND IFNULL(c.backing_type, '') <> 'local'
   AND lower(substr(v.config_path, 1, length(c.path) + 1)) = lower(c.path) || '\'
)
SELECT l.vm_id, v.name, COUNT(DISTINCT l.csv_id) AS csv_count
FROM locs l JOIN vm v ON v.vm_id = l.vm_id
GROUP BY l.vm_id, v.name
HAVING COUNT(DISTINCT l.csv_id) > 1;

DROP VIEW IF EXISTS v_search;
CREATE VIEW v_search AS
SELECT 'vm' AS kind, v.vm_id AS id, v.name AS title,
       c.name || ' / ' || IFNULL(h.name,'?') AS subtitle,
       IFNULL(v.primary_ip,'') AS extra
FROM vm v JOIN cluster c ON c.cluster_id = v.cluster_id
LEFT JOIN host h ON h.host_id = v.host_id
WHERE v.removed_at IS NULL
UNION ALL
SELECT 'host', host_id, name, IFNULL(os_version,''), '' FROM host
UNION ALL
SELECT 'csv', csv_id, name, IFNULL(path,''), IFNULL(backing_type,'') FROM csv;



-- ------------------------------------------------------- nodes, collectors, conditions
-- One row per node in the plugin's node list (the name as typed, which may be an FQDN).
CREATE TABLE IF NOT EXISTS node_status (
  node          TEXT PRIMARY KEY,
  host_id       TEXT,                       -- learned from what the node itself reports
  reachable     INTEGER NOT NULL DEFAULT 0,
  checked       INTEGER NOT NULL DEFAULT 0, -- has been polled at least once
  last_attempt  INTEGER,
  last_ok       INTEGER,                    -- the last time a collector call SUCCEEDED (data arrived)
  last_contact  INTEGER,                    -- the last time the node REPLIED at all, even if the collector then failed
  fail_count    INTEGER NOT NULL DEFAULT 0, -- consecutive connectivity failures
  last_error    TEXT,
  error_kind    TEXT
);

-- Timing and outcome of each (node, collector, target): what the Collectors page shows, and what tells you
-- whether the fast tier can really run every few seconds.
CREATE TABLE IF NOT EXISTS collector_stat (
  node        TEXT NOT NULL,
  collector   TEXT NOT NULL,
  target      TEXT NOT NULL DEFAULT '',
  last_start  INTEGER,
  last_ok     INTEGER,
  last_ms     INTEGER,                      -- round trip as the appliance saw it
  node_ms     INTEGER,                      -- time the node says the collector itself took
  avg_ms      REAL,
  max_ms      INTEGER,
  last_bytes  INTEGER,
  ok_count    INTEGER NOT NULL DEFAULT 0,
  fail_count  INTEGER NOT NULL DEFAULT 0,
  fail_streak INTEGER NOT NULL DEFAULT 0,
  last_error  TEXT,
  error_kind  TEXT,
  PRIMARY KEY (node, collector, target)
);

-- A rule's condition is true for an entity; since = when it became true. An alert opens only after it has been
-- true for the rule's time, so a blip never pages anybody.
CREATE TABLE IF NOT EXISTS alert_condition (
  rule_key    TEXT NOT NULL,
  entity_type TEXT NOT NULL,
  entity_id   TEXT NOT NULL,
  since       INTEGER NOT NULL,
  PRIMARY KEY (rule_key, entity_type, entity_id)
);

CREATE INDEX IF NOT EXISTS ix_alert_open ON alert(resolved_at, severity);
CREATE INDEX IF NOT EXISTS ix_run_collector ON collector_run(collector, started_at);
CREATE INDEX IF NOT EXISTS ix_vm_state ON vm(state);
