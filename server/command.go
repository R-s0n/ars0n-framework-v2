package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"ars0n-framework-v2-server/utils"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const commandUsage = `Usage: docker compose exec api ./main reset-password <email>

Sets a new random password for an account, prints it once and turns off its authenticator app.`

// runCommand runs a one-off command from inside the api container and returns its exit code. The
// server is normally still running next to it, so a command only touches the database.
func runCommand(args []string, stdout, stderr io.Writer) int {
	if len(args) != 2 || args[0] != "reset-password" {
		fmt.Fprintln(stderr, commandUsage)
		return 2
	}
	dsn := os.Getenv("DATABASE_URL")
	if dsn == "" {
		fmt.Fprintln(stderr, "DATABASE_URL is not set. Run this inside the api container.")
		return 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	pool, err := pgxpool.New(ctx, dsn)
	if err == nil {
		err = pool.Ping(ctx)
	}
	if err != nil {
		fmt.Fprintf(stderr, "Could not reach the database: %v\n", err)
		return 1
	}
	defer pool.Close()
	utils.InitDB(pool)
	return resetPasswordCommand(ctx, pool, args[1], stdout, stderr)
}

func resetPasswordCommand(ctx context.Context, pool *pgxpool.Pool, email string, stdout, stderr io.Writer) int {
	email = strings.ToLower(strings.TrimSpace(email))
	var userID string
	var disabled bool
	err := pool.QueryRow(ctx, `SELECT id::text, disabled_at IS NOT NULL FROM users WHERE LOWER(email) = $1`, email).Scan(&userID, &disabled)
	if errors.Is(err, pgx.ErrNoRows) {
		fmt.Fprintf(stderr, "No account uses %s.\n", email)
		listAccounts(ctx, pool, stderr)
		return 1
	}
	if err != nil {
		fmt.Fprintf(stderr, "Could not read the account: %v\n", err)
		return 1
	}
	password, err := utils.ResetAccount(ctx, userID, utils.AccountReset{Password: true, TwoFactor: true})
	if err != nil {
		fmt.Fprintf(stderr, "Could not reset the password, so nothing changed: %v\n", err)
		return 1
	}
	utils.RecordSecurityAudit(ctx, "", "password_reset_from_command_line", "user", userID, "", map[string]interface{}{"email": email})

	fmt.Fprintf(stdout, `New password for %s:

    %s

It is shown only this once. Sign in with it, then choose your own under Account security.
The authenticator app and its recovery codes are off, and every signed-in browser was signed out.
Passkeys and API tokens still work.
If signing in says there were too many attempts, run: docker compose restart api
`, email, password)
	if disabled {
		fmt.Fprintln(stdout, "This account is disabled. An admin has to enable it before it can sign in.")
	}
	return 0
}

func listAccounts(ctx context.Context, pool *pgxpool.Pool, out io.Writer) {
	rows, err := pool.Query(ctx, `SELECT email FROM users ORDER BY created_at LIMIT 20`)
	if err != nil {
		return
	}
	emails, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil || len(emails) == 0 {
		return
	}
	fmt.Fprintf(out, "Accounts: %s\n", strings.Join(emails, ", "))
}
