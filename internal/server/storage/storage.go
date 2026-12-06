// Package storage defines the SQLite WAL schema, single-writer batching engine,
// tiered downsampling, monthly traffic billing, and VACUUM INTO hot backups.
package storage

// Pragmas lists the SQLite connection PRAGMA settings applied by Store.
var Pragmas = []string{
	"PRAGMA journal_mode = WAL;",
	"PRAGMA synchronous = NORMAL;",
	"PRAGMA foreign_keys = ON;",
	"PRAGMA busy_timeout = 5000;",
}

// SchemaDDL contains the core tables using STRICT and WITHOUT ROWID where appropriate.
const SchemaDDL = `
CREATE TABLE IF NOT EXISTS users (
	id TEXT PRIMARY KEY,
	username TEXT NOT NULL UNIQUE,
	password_hash TEXT NOT NULL,
	created_ts INTEGER NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS sessions (
	id TEXT PRIMARY KEY,
	user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
	csrf_token TEXT NOT NULL,
	expires_ts INTEGER NOT NULL,
	created_ts INTEGER NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS api_keys (
	id TEXT PRIMARY KEY,
	name TEXT NOT NULL,
	prefix TEXT NOT NULL,
	token_hash TEXT NOT NULL UNIQUE,
	last_used_ts INTEGER NOT NULL DEFAULT 0,
	created_ts INTEGER NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS nodes (
	id TEXT PRIMARY KEY,
	name TEXT NOT NULL,
	agent_secret_enc BLOB NOT NULL,
	report_interval_sec INTEGER NOT NULL DEFAULT 30,
	billing_reset_day INTEGER NOT NULL DEFAULT 1,
	billing_mode TEXT NOT NULL DEFAULT 'bidirectional',
	traffic_quota_bytes INTEGER NOT NULL DEFAULT 0,
	public_enabled INTEGER NOT NULL DEFAULT 0,
	public_alias TEXT UNIQUE,
	public_region TEXT NOT NULL DEFAULT '',
	public_sort_order INTEGER NOT NULL DEFAULT 0,
	os_info TEXT NOT NULL DEFAULT '',
	cpu_cores INTEGER NOT NULL DEFAULT 0,
	mem_total_bytes INTEGER NOT NULL DEFAULT 0,
	disk_total_bytes INTEGER NOT NULL DEFAULT 0,
	probe_revision INTEGER NOT NULL DEFAULT 0,
	last_seen_ts INTEGER NOT NULL DEFAULT 0,
	created_ts INTEGER NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS metrics_raw (
	node_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
	ts INTEGER NOT NULL,
	cpu_avg_pct REAL NOT NULL,
	cpu_max_pct REAL NOT NULL,
	mem_avg_pct REAL NOT NULL,
	mem_max_pct REAL NOT NULL,
	disk_avg_pct REAL NOT NULL,
	disk_max_pct REAL NOT NULL,
	load1_avg REAL NOT NULL,
	net_rx_rate REAL NOT NULL DEFAULT 0,
	net_tx_rate REAL NOT NULL DEFAULT 0,
	detail_json TEXT NOT NULL DEFAULT '{}',
	PRIMARY KEY (node_id, ts)
) STRICT, WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS container_metrics_raw (
	node_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
	container_id TEXT NOT NULL,
	ts INTEGER NOT NULL,
	container_name TEXT NOT NULL,
	state TEXT NOT NULL,
	cpu_pct REAL NOT NULL,
	mem_pct REAL NOT NULL,
	net_rx_rate REAL NOT NULL DEFAULT 0,
	net_tx_rate REAL NOT NULL DEFAULT 0,
	PRIMARY KEY (node_id, container_id, ts)
) STRICT, WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS metrics_15m (
	node_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
	bucket_ts INTEGER NOT NULL,
	sample_count INTEGER NOT NULL,
	cpu_avg_pct REAL NOT NULL,
	cpu_max_pct REAL NOT NULL,
	mem_avg_pct REAL NOT NULL,
	mem_max_pct REAL NOT NULL,
	disk_avg_pct REAL NOT NULL,
	disk_max_pct REAL NOT NULL,
	PRIMARY KEY (node_id, bucket_ts)
) STRICT, WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS metrics_1d (
	node_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
	bucket_ts INTEGER NOT NULL,
	sample_count INTEGER NOT NULL,
	cpu_avg_pct REAL NOT NULL,
	cpu_max_pct REAL NOT NULL,
	mem_avg_pct REAL NOT NULL,
	mem_max_pct REAL NOT NULL,
	disk_avg_pct REAL NOT NULL,
	disk_max_pct REAL NOT NULL,
	PRIMARY KEY (node_id, bucket_ts)
) STRICT, WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS traffic_billing_cycles (
	node_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
	cycle_start_ts INTEGER NOT NULL,
	used_rx_bytes INTEGER NOT NULL DEFAULT 0,
	used_tx_bytes INTEGER NOT NULL DEFAULT 0,
	last_raw_rx INTEGER NOT NULL DEFAULT 0,
	last_raw_tx INTEGER NOT NULL DEFAULT 0,
	PRIMARY KEY (node_id, cycle_start_ts)
) STRICT, WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS disk_smart_status (
	node_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
	device TEXT NOT NULL,
	model TEXT NOT NULL DEFAULT '',
	healthy INTEGER NOT NULL DEFAULT 1,
	temperature_c INTEGER NOT NULL DEFAULT 0,
	power_on_hours INTEGER NOT NULL DEFAULT 0,
	wear_level_pct INTEGER NOT NULL DEFAULT 0,
	standby_skipped INTEGER NOT NULL DEFAULT 0,
	updated_ts INTEGER NOT NULL,
	PRIMARY KEY (node_id, device)
) STRICT, WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS public_status_config (
	id INTEGER PRIMARY KEY CHECK (id = 1),
	enabled INTEGER NOT NULL DEFAULT 0,
	site_title TEXT NOT NULL DEFAULT 'Pit-Viper Status',
	announcement TEXT NOT NULL DEFAULT '',
	theme TEXT NOT NULL DEFAULT 'system'
) STRICT;

CREATE TABLE IF NOT EXISTS probes (
	id TEXT PRIMARY KEY,
	node_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
	name TEXT NOT NULL,
	kind TEXT NOT NULL,
	target TEXT NOT NULL,
	interval_sec INTEGER NOT NULL DEFAULT 60,
	timeout_ms INTEGER NOT NULL DEFAULT 5000,
	revision INTEGER NOT NULL DEFAULT 1
) STRICT;

CREATE TABLE IF NOT EXISTS probe_results_raw (
	probe_id TEXT NOT NULL REFERENCES probes(id) ON DELETE CASCADE,
	ts INTEGER NOT NULL,
	ok INTEGER NOT NULL,
	latency_ms INTEGER NOT NULL,
	tls_expire_days INTEGER,
	PRIMARY KEY (probe_id, ts)
) STRICT, WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS alert_channels (
	id TEXT PRIMARY KEY,
	name TEXT NOT NULL,
	kind TEXT NOT NULL,
	config_enc BLOB NOT NULL,
	enabled INTEGER NOT NULL DEFAULT 1,
	created_ts INTEGER NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS alert_rules (
	id TEXT PRIMARY KEY,
	node_id TEXT REFERENCES nodes(id) ON DELETE CASCADE,
	metric TEXT NOT NULL,
	threshold REAL NOT NULL,
	duration_sec INTEGER NOT NULL DEFAULT 60,
	cooldown_sec INTEGER NOT NULL DEFAULT 300,
	enabled INTEGER NOT NULL DEFAULT 1
) STRICT;

CREATE TABLE IF NOT EXISTS alert_events (
	id TEXT PRIMARY KEY,
	rule_id TEXT NOT NULL REFERENCES alert_rules(id) ON DELETE CASCADE,
	node_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
	status TEXT NOT NULL,
	message TEXT NOT NULL,
	fired_ts INTEGER NOT NULL,
	resolved_ts INTEGER NOT NULL DEFAULT 0
) STRICT;
`
