package storage

import (
	"context"
	"database/sql"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"time"

	_ "modernc.org/sqlite" // Pure-Go SQLite driver (CGO_ENABLED=0)
)

const (
	defaultBatchSize     = 100
	defaultFlushInterval = 2 * time.Second
	defaultQueueCapacity = 1024
)

// Options tunes the SQLite single-writer batching and reader pool behavior.
type Options struct {
	BatchSize     int
	FlushInterval time.Duration
	QueueCapacity int
	ReadMaxConns  int
}

func (o *Options) normalize() {
	if o.BatchSize <= 0 {
		o.BatchSize = defaultBatchSize
	}
	if o.FlushInterval <= 0 {
		o.FlushInterval = defaultFlushInterval
	}
	if o.QueueCapacity <= 0 {
		o.QueueCapacity = defaultQueueCapacity
	}
	if o.ReadMaxConns <= 0 {
		o.ReadMaxConns = max(4, runtime.NumCPU())
	}
}

type writeTask struct {
	ctx  context.Context
	fn   func(tx *sql.Tx) error
	done chan error
}

// Store manages separated SQLite WAL read/write pools and a single-writer batching goroutine.
type Store struct {
	writeDB *sql.DB
	readDB  *sql.DB
	opts    Options

	metricCh chan writeRequest
	taskCh   chan writeTask
	stopCh   chan struct{}
	closeMu  sync.Mutex
	closed   bool
	wg       sync.WaitGroup
}

// Open initializes the SQLite database in WAL mode, runs schema migrations, and starts the single writer loop.
func Open(ctx context.Context, dbPath string, opts Options) (*Store, error) {
	opts.normalize()

	if err := os.MkdirAll(filepath.Dir(dbPath), 0o750); err != nil {
		return nil, fmt.Errorf("create db parent dir: %w", err)
	}

	dsn := buildSQLiteDSN(dbPath)
	writeDB, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open write pool: %w", err)
	}
	writeDB.SetMaxOpenConns(1)
	writeDB.SetMaxIdleConns(1)

	if err := initSchema(ctx, writeDB); err != nil {
		_ = writeDB.Close()
		return nil, err
	}

	readDB, err := sql.Open("sqlite", dsn)
	if err != nil {
		_ = writeDB.Close()
		return nil, fmt.Errorf("open read pool: %w", err)
	}
	readDB.SetMaxOpenConns(opts.ReadMaxConns)
	readDB.SetMaxIdleConns(opts.ReadMaxConns)

	if err := readDB.PingContext(ctx); err != nil {
		_ = readDB.Close()
		_ = writeDB.Close()
		return nil, fmt.Errorf("ping read pool: %w", err)
	}

	s := &Store{
		writeDB:  writeDB,
		readDB:   readDB,
		opts:     opts,
		metricCh: make(chan writeRequest, opts.QueueCapacity),
		taskCh:   make(chan writeTask, 64),
		stopCh:   make(chan struct{}),
	}
	s.wg.Add(1)
	go s.writerLoop()

	return s, nil
}

func buildSQLiteDSN(dbPath string) string {
	u := url.URL{
		Scheme: "file",
		Path:   filepath.ToSlash(dbPath),
	}
	q := u.Query()
	q.Add("_pragma", "journal_mode(WAL)")
	q.Add("_pragma", "synchronous(NORMAL)")
	q.Add("_pragma", "foreign_keys(1)")
	q.Add("_pragma", "busy_timeout(5000)")
	u.RawQuery = q.Encode()
	return u.String()
}

func initSchema(ctx context.Context, db *sql.DB) error {
	for _, p := range Pragmas {
		if _, err := db.ExecContext(ctx, p); err != nil {
			return fmt.Errorf("apply pragma %q: %w", p, err)
		}
	}
	if _, err := db.ExecContext(ctx, SchemaDDL); err != nil {
		return fmt.Errorf("apply schema ddl: %w", err)
	}
	if err := ensureTableColumns(ctx, db, "nodes", []columnMigration{
		{"os_info", `ALTER TABLE nodes ADD COLUMN os_info TEXT NOT NULL DEFAULT '';`},
		{"cpu_cores", `ALTER TABLE nodes ADD COLUMN cpu_cores INTEGER NOT NULL DEFAULT 0;`},
		{"mem_total_bytes", `ALTER TABLE nodes ADD COLUMN mem_total_bytes INTEGER NOT NULL DEFAULT 0;`},
		{"disk_total_bytes", `ALTER TABLE nodes ADD COLUMN disk_total_bytes INTEGER NOT NULL DEFAULT 0;`},
		{"probe_revision", `ALTER TABLE nodes ADD COLUMN probe_revision INTEGER NOT NULL DEFAULT 0;`},
	}); err != nil {
		return err
	}
	if err := ensureTableColumns(ctx, db, "metrics_raw", []columnMigration{
		{"detail_json", `ALTER TABLE metrics_raw ADD COLUMN detail_json TEXT NOT NULL DEFAULT '{}';`},
	}); err != nil {
		return err
	}
	if _, err := db.ExecContext(ctx, `INSERT OR IGNORE INTO public_status_config (id) VALUES (1);`); err != nil {
		return fmt.Errorf("seed public_status_config: %w", err)
	}
	return nil
}

type columnMigration struct {
	col string
	ddl string
}

func ensureTableColumns(ctx context.Context, db *sql.DB, table string, migrations []columnMigration) error {
	rows, err := db.QueryContext(ctx, fmt.Sprintf(`PRAGMA table_info(%s);`, table))
	if err != nil {
		return fmt.Errorf("inspect %s columns: %w", table, err)
	}
	existing := make(map[string]bool)
	for rows.Next() {
		var cid int
		var name, colType string
		var notNull, pk int
		var dflt sql.NullString
		if err := rows.Scan(&cid, &name, &colType, &notNull, &dflt, &pk); err != nil {
			_ = rows.Close()
			return err
		}
		existing[name] = true
	}
	if err := rows.Close(); err != nil {
		return err
	}
	if err := rows.Err(); err != nil {
		return err
	}

	for _, m := range migrations {
		if existing[m.col] {
			continue
		}
		if _, err := db.ExecContext(ctx, m.ddl); err != nil {
			return fmt.Errorf("migrate %s.%s: %w", table, m.col, err)
		}
	}
	return nil
}

// ReadDB returns the read-only connection pool for concurrent queries.
func (s *Store) ReadDB() *sql.DB {
	return s.readDB
}

// Close flushes pending writes, stops the single-writer goroutine, and closes DB pools.
func (s *Store) Close() error {
	s.closeMu.Lock()
	if s.closed {
		s.closeMu.Unlock()
		return nil
	}
	s.closed = true
	close(s.stopCh)
	s.closeMu.Unlock()

	s.wg.Wait()

	rErr := s.readDB.Close()
	wErr := s.writeDB.Close()
	if rErr != nil {
		return rErr
	}
	return wErr
}

// withTx executes fn inside a single SQLite write transaction with automatic rollback on error.
func withTx(ctx context.Context, db *sql.DB, fn func(tx *sql.Tx) error) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	if err := fn(tx); err != nil {
		_ = tx.Rollback()
		return err
	}
	return tx.Commit()
}

// execWriteTask serializes non-metric write transactions onto the single-writer goroutine.
func (s *Store) execWriteTask(ctx context.Context, fn func(tx *sql.Tx) error) error {
	s.closeMu.Lock()
	closed := s.closed
	s.closeMu.Unlock()
	if closed {
		return ErrStoreClosed
	}

	task := writeTask{
		ctx:  ctx,
		fn:   fn,
		done: make(chan error, 1),
	}

	select {
	case s.taskCh <- task:
	case <-s.stopCh:
		return ErrStoreClosed
	case <-ctx.Done():
		return ctx.Err()
	}

	select {
	case err := <-task.done:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}
