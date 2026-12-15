package migrations

import (
	"context"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"fmt"
	"io/fs"
	"log"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

//go:embed *.sql
var embeddedSQL embed.FS

// advisoryLockKey is a fixed 64-bit PostgreSQL advisory lock key dedicated to Ars0n Framework
// schema migrations so concurrent API processes cannot race DDL on boot.
const advisoryLockKey int64 = 7382910451123456

var migrationFileRE = regexp.MustCompile(`^(\d{4})_([a-z0-9_]+)\.sql$`)

// Migration represents a single embedded versioned SQL migration.
type Migration struct {
	Version  int
	Name     string
	Filename string
	Checksum string
	SQL      string
}

// AppliedSummary records what Apply did on a single boot.
type AppliedSummary struct {
	AlreadyApplied int
	NewlyApplied   []int
}

// Load reads and validates all embedded SQL migrations in ascending version order.
func Load() ([]Migration, error) {
	return loadFromFS(embeddedSQL)
}

func loadFromFS(fsys fs.FS) ([]Migration, error) {
	entries, err := fs.ReadDir(fsys, ".")
	if err != nil {
		return nil, fmt.Errorf("read embedded migrations: %w", err)
	}

	var out []Migration
	seen := make(map[int]string)
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".sql") {
			continue
		}
		m := migrationFileRE.FindStringSubmatch(entry.Name())
		if m == nil {
			return nil, fmt.Errorf("migration file %q must match NNNN_snake_case.sql", entry.Name())
		}
		ver, err := strconv.Atoi(m[1])
		if err != nil || ver <= 0 {
			return nil, fmt.Errorf("migration file %q has invalid version", entry.Name())
		}
		if prev, dup := seen[ver]; dup {
			return nil, fmt.Errorf("duplicate migration version %04d: %q and %q", ver, prev, entry.Name())
		}
		seen[ver] = entry.Name()

		raw, err := fs.ReadFile(fsys, entry.Name())
		if err != nil {
			return nil, fmt.Errorf("read migration %q: %w", entry.Name(), err)
		}
		sqlText := strings.TrimSpace(strings.ReplaceAll(string(raw), "\r\n", "\n"))
		if sqlText == "" {
			return nil, fmt.Errorf("migration %q is empty", entry.Name())
		}
		sum := sha256.Sum256([]byte(sqlText))
		out = append(out, Migration{
			Version:  ver,
			Name:     m[2],
			Filename: entry.Name(),
			Checksum: hex.EncodeToString(sum[:]),
			SQL:      sqlText,
		})
	}

	sort.Slice(out, func(i, j int) bool {
		return out[i].Version < out[j].Version
	})
	return out, nil
}

// txRunner abstracts a PostgreSQL transaction for Apply testing without requiring a live server.
type txRunner interface {
	Exec(ctx context.Context, sql string, arguments ...any) (pgconn.CommandTag, error)
	Commit(ctx context.Context) error
	Rollback(ctx context.Context) error
}

// connRunner abstracts an acquired session connection holding the migration advisory lock.
type connRunner interface {
	Exec(ctx context.Context, sql string, arguments ...any) (pgconn.CommandTag, error)
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	Begin(ctx context.Context) (txRunner, error)
	Release()
}

type poolConnAdapter struct {
	conn *pgxpool.Conn
}

func (a *poolConnAdapter) Exec(ctx context.Context, sql string, arguments ...any) (pgconn.CommandTag, error) {
	return a.conn.Exec(ctx, sql, arguments...)
}

func (a *poolConnAdapter) Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error) {
	return a.conn.Query(ctx, sql, args...)
}

func (a *poolConnAdapter) Begin(ctx context.Context) (txRunner, error) {
	return a.conn.Begin(ctx)
}

func (a *poolConnAdapter) Release() {
	a.conn.Release()
}

// Apply runs all pending embedded migrations in ascending version order under a PostgreSQL
// session-level advisory lock. Each migration executes inside its own transaction and records
// its version and SHA-256 checksum into schema_migrations upon commit.
func Apply(ctx context.Context, pool *pgxpool.Pool) (AppliedSummary, error) {
	if pool == nil {
		return AppliedSummary{}, fmt.Errorf("migrations: nil database pool")
	}
	list, err := Load()
	if err != nil {
		return AppliedSummary{}, err
	}
	conn, err := pool.Acquire(ctx)
	if err != nil {
		return AppliedSummary{}, fmt.Errorf("migrations: acquire connection: %w", err)
	}
	return applyWithConn(ctx, &poolConnAdapter{conn: conn}, list)
}

func applyWithConn(ctx context.Context, conn connRunner, list []Migration) (AppliedSummary, error) {
	defer conn.Release()

	if _, err := conn.Exec(ctx, "SELECT pg_advisory_lock($1)", advisoryLockKey); err != nil {
		return AppliedSummary{}, fmt.Errorf("migrations: acquire advisory lock: %w", err)
	}
	defer func() {
		// Use a detached background context so unlock still runs even if ctx was cancelled.
		if _, err := conn.Exec(context.Background(), "SELECT pg_advisory_unlock($1)", advisoryLockKey); err != nil {
			log.Printf("[WARN] migrations: failed to release advisory lock: %v", err)
		}
	}()

	const createLedgerSQL = `
		CREATE TABLE IF NOT EXISTS schema_migrations (
			version INTEGER PRIMARY KEY,
			name TEXT NOT NULL,
			checksum TEXT NOT NULL DEFAULT '',
			applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
		);`
	if _, err := conn.Exec(ctx, createLedgerSQL); err != nil {
		return AppliedSummary{}, fmt.Errorf("migrations: ensure schema_migrations: %w", err)
	}

	// Ensure checksum column exists if an earlier install created a minimal schema_migrations table.
	if _, err := conn.Exec(ctx, `ALTER TABLE schema_migrations ADD COLUMN IF NOT EXISTS checksum TEXT NOT NULL DEFAULT ''`); err != nil {
		return AppliedSummary{}, fmt.Errorf("migrations: ensure checksum column: %w", err)
	}

	applied := make(map[int]string)
	rows, err := conn.Query(ctx, `SELECT version, COALESCE(checksum, '') FROM schema_migrations`)
	if err != nil {
		return AppliedSummary{}, fmt.Errorf("migrations: read applied versions: %w", err)
	}
	for rows.Next() {
		var ver int
		var sum string
		if err := rows.Scan(&ver, &sum); err != nil {
			rows.Close()
			return AppliedSummary{}, fmt.Errorf("migrations: scan applied version: %w", err)
		}
		applied[ver] = sum
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return AppliedSummary{}, fmt.Errorf("migrations: iterate applied versions: %w", err)
	}

	summary := AppliedSummary{AlreadyApplied: len(applied)}
	for _, m := range list {
		if prevSum, ok := applied[m.Version]; ok {
			if prevSum != "" && prevSum != m.Checksum {
				log.Printf("[WARN] migrations: version %04d (%s) checksum differs from applied ledger (applied=%s current=%s); skipping re-run",
					m.Version, m.Name, prevSum[:minInt(12, len(prevSum))], m.Checksum[:minInt(12, len(m.Checksum))])
			}
			continue
		}

		log.Printf("[INFO] migrations: applying %04d_%s...", m.Version, m.Name)
		tx, err := conn.Begin(ctx)
		if err != nil {
			return summary, fmt.Errorf("migrations: begin tx for %s: %w", m.Filename, err)
		}

		if _, err := tx.Exec(ctx, m.SQL); err != nil {
			_ = tx.Rollback(ctx)
			return summary, fmt.Errorf("migrations: execute %s: %w", m.Filename, err)
		}

		if _, err := tx.Exec(ctx,
			`INSERT INTO schema_migrations (version, name, checksum) VALUES ($1, $2, $3)`,
			m.Version, m.Name, m.Checksum,
		); err != nil {
			_ = tx.Rollback(ctx)
			return summary, fmt.Errorf("migrations: record %s in schema_migrations: %w", m.Filename, err)
		}

		if err := tx.Commit(ctx); err != nil {
			return summary, fmt.Errorf("migrations: commit %s: %w", m.Filename, err)
		}
		summary.NewlyApplied = append(summary.NewlyApplied, m.Version)
		log.Printf("[INFO] migrations: applied %04d_%s", m.Version, m.Name)
	}

	return summary, nil
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
