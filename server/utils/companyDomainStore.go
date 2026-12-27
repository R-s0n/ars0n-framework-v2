package utils

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log"
	"regexp"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// Amass Enum, DNSx and Katana each run once per selected domain. What they share lives here: running
// the tool, replacing one domain's stored rows, and saying which domains failed.

var ansiEscapes = regexp.MustCompile(`\x1b\[[0-9;]*m`)

type companyDomainRun struct {
	Stdout  string
	Stderr  string
	Command string
	Err     error
}

// companyDomainLimitError marks a domain that was stopped by its own time limit.
type companyDomainLimitError struct{ limit time.Duration }

func (e companyDomainLimitError) Error() string {
	return fmt.Sprintf("stopped at the %d minute limit", int(e.limit.Minutes()))
}

// runCompanyDomainTool runs one domain's command. It is a variable so tests can stand in for the
// tool container.
var runCompanyDomainTool = func(ctx context.Context, scanID string, limit time.Duration, argv []string, stdin string) companyDomainRun {
	runCtx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	cmd, stopWatch := NewTaggedDockerCommand(runCtx, scanID, argv)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	err := cmd.Run()
	stopWatch()
	if err != nil && ctx.Err() == nil && errors.Is(runCtx.Err(), context.DeadlineExceeded) {
		err = companyDomainLimitError{limit: limit}
	}
	return companyDomainRun{Stdout: stdout.String(), Stderr: stderr.String(), Command: cmd.String(), Err: err}
}

type companyDomainFailure struct {
	Domain string
	Reason string
}

// companyDomainOutcome turns the failed domains of a finished run into its status and error text.
// Earlier results of a failed domain are still stored, so the text says so.
func companyDomainOutcome(toolName string, failures []companyDomainFailure, total int) (status, errText string) {
	if len(failures) == 0 {
		return "success", ""
	}
	names := make([]string, 0, len(failures))
	for _, f := range failures {
		names = append(names, fmt.Sprintf("%s (%s)", f.Domain, f.Reason))
	}
	status, scope := "success", fmt.Sprintf("%d of %d domains", len(failures), total)
	if len(failures) >= total {
		status, scope = "error", "every domain"
	}
	return status, fmt.Sprintf("%s failed for %s: %s. Results from earlier scans of these domains were kept. Run the scan again for them.",
		toolName, scope, strings.Join(names, ", "))
}

// replaceCompanyDomainRows runs one domain's delete and inserts in one transaction, so a domain
// always holds either its old rows or its new ones.
func replaceCompanyDomainRows(ctx context.Context, store func(tx pgx.Tx) error) error {
	tx, err := dbPool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if err := store(tx); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// storeCompanyDomain wraps replaceCompanyDomainRows with the logging every runner needs and returns
// the reason to report when the rows could not be saved.
func storeCompanyDomain(logTag, domain string, store func(tx pgx.Tx) error) (reason string, ok bool) {
	if err := replaceCompanyDomainRows(context.Background(), store); err != nil {
		log.Printf("[%s] [ERROR] Failed to save results for domain %s: %v", logTag, domain, err)
		return "the results could not be saved", false
	}
	return "", true
}

// companyDomainText drops the bytes Postgres refuses in a text column. One such byte would otherwise
// roll back everything found for the domain.
func companyDomainText(s string) string {
	return strings.ReplaceAll(strings.ToValidUTF8(s, ""), "\x00", "")
}

// companyDomainFailureReason is the short reason shown next to a failed domain.
func companyDomainFailureReason(run companyDomainRun) string {
	var limit companyDomainLimitError
	if errors.As(run.Err, &limit) {
		return limit.Error()
	}
	reason := run.Err.Error()
	if line := lastNonEmptyLine(run.Stderr); line != "" {
		reason += ": " + line
	}
	if r := []rune(reason); len(r) > 200 {
		reason = string(r[:200]) + "..."
	}
	return reason
}

func lastNonEmptyLine(s string) string {
	lines := strings.Split(s, "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		if line := strings.TrimSpace(ansiEscapes.ReplaceAllString(lines[i], "")); line != "" {
			return line
		}
	}
	return ""
}
