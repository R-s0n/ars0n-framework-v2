package utils

import (
	"context"
	"net"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// testDatabaseDown makes the test database refuse every connection, as it does while it restarts. The pool
// itself stays, because scans that still run read it at the same moment.
var testDatabaseDown atomic.Bool

func init() {
	databaseRetryEvery, abandonedGrace, abandonedAfter = 50*time.Millisecond, 100*time.Millisecond, 300*time.Millisecond
}

// useTestPool gives the package a pool for one test. It takes the pool away only after the checks of the
// scans of this test ended.
func useTestPool(t *testing.T, ctx context.Context, dsn string) *pgxpool.Pool {
	t.Helper()
	config, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatalf("read the database URL: %v", err)
	}
	dial := config.ConnConfig.DialFunc
	config.ConnConfig.DialFunc = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if testDatabaseDown.Load() {
			return nil, &net.OpError{Op: "dial", Net: network, Err: syscall.ECONNREFUSED}
		}
		return dial(ctx, network, addr)
	}
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	// A test without a database can leave a check behind, too.
	if !WaitForRowChecks(20 * time.Second) {
		t.Error("the check of a scan row of an earlier test did not end")
	}
	prev := dbPool
	InitDB(pool)
	t.Cleanup(func() {
		testDatabaseDown.Store(false)
		if !WaitForRowChecks(20 * time.Second) {
			t.Error("the check of a scan row did not end")
		}
		pool.Close()
		InitDB(prev)
	})
	return pool
}

// stopTestDatabase makes every query fail as it does while the database restarts, until start is called.
func stopTestDatabase(t *testing.T) (start func()) {
	t.Helper()
	testDatabaseDown.Store(true)
	dbPool.Reset()
	start = func() { testDatabaseDown.Store(false) }
	t.Cleanup(start)
	return start
}
