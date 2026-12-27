package utils

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// testDatabaseDown makes the test database refuse every connection, as it does while it restarts. The pool
// itself stays, because scans that still run read it at the same moment.
var testDatabaseDown atomic.Bool

// The check of a row that stayed open goes on after its scan ended, so it is counted here.
var rowChecks struct {
	sync.Mutex
	live int
}

func init() {
	databaseRetryEvery, abandonedGrace, abandonedAfter = 50*time.Millisecond, 100*time.Millisecond, 300*time.Millisecond
	startRowCheck = func(kindKey, runID string) {
		rowChecks.Lock()
		rowChecks.live++
		rowChecks.Unlock()
		go func() {
			closeRowLeftOpen(kindKey, runID)
			rowChecks.Lock()
			rowChecks.live--
			rowChecks.Unlock()
		}()
	}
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
	prev := dbPool
	InitDB(pool)
	t.Cleanup(func() {
		testDatabaseDown.Store(false)
		if err := waitForRowChecks(); err != nil {
			t.Error(err)
		}
		pool.Close()
		InitDB(prev)
	})
	return pool
}

func waitForRowChecks() error {
	for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		rowChecks.Lock()
		live := rowChecks.live
		rowChecks.Unlock()
		if live == 0 {
			return nil
		}
	}
	return errors.New("the check of a scan row did not end")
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
