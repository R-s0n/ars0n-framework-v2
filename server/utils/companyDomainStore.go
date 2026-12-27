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

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Amass Enum, DNSx and Katana each run once per selected domain. What they share lives here: running
// the tool, replacing one domain's stored rows, and saying which domains failed.

var ansiEscapes = regexp.MustCompile(`\x1b\[[0-9;]*m`)

type companyDomainRun struct {
	Stdout  string
	Stderr  string
	Command string
	Elapsed time.Duration
	Err     error
}

// companyDomainLimitError marks a domain that a time limit stopped: the runner's, or the tool's own.
type companyDomainLimitError struct{ limit time.Duration }

func (e companyDomainLimitError) Error() string {
	if e.limit%time.Minute != 0 {
		return fmt.Sprintf("stopped at the %d second limit", int(e.limit.Seconds()))
	}
	return fmt.Sprintf("stopped at the %d minute limit", int(e.limit.Minutes()))
}

// runCompanyDomainTool runs one domain's command. It is a variable so tests can stand in for the
// tool container. Domains of one scan can run at the same time, so each command gets a part id and
// reaching the limit stops only that domain.
var runCompanyDomainTool = func(ctx context.Context, scanID string, limit time.Duration, argv []string, stdin string) companyDomainRun {
	runCtx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	cmd, stopWatch := NewTaggedDockerPartCommand(runCtx, scanID, uuid.New().String(), argv)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	startTime := time.Now()
	err := cmd.Run()
	stopWatch()
	if err != nil && ctx.Err() == nil && errors.Is(runCtx.Err(), context.DeadlineExceeded) {
		err = companyDomainLimitError{limit: limit}
	}
	return companyDomainRun{Stdout: stdout.String(), Stderr: stderr.String(), Command: MaskedCommand(cmd.Args), Elapsed: time.Since(startTime), Err: err}
}

// companyDomainOutput returns the part of a run's output that can be stored. partial is true when the
// domain was stopped at a time limit: the tool can have been killed, so a last line that is cut short is
// left out. ok is false when the run failed.
func companyDomainOutput(run companyDomainRun) (output string, partial, ok bool) {
	if run.Err == nil {
		return run.Stdout, false, true
	}
	var limit companyDomainLimitError
	if !errors.As(run.Err, &limit) {
		return "", false, false
	}
	return run.Stdout[:strings.LastIndexByte(run.Stdout, '\n')+1], true, true
}

type companyDomainFailure struct {
	Domain string
	Reason string
	// Partial marks a domain that was stopped at its time limit and whose results so far were added.
	Partial bool
}

// companyDomainsStored is how many domains of a finished run have results in it.
func companyDomainsStored(failures []companyDomainFailure, total int) int {
	for _, f := range failures {
		if !f.Partial {
			total--
		}
	}
	return total
}

// companyDomainOutcome turns the failed and incomplete domains of a finished run into its status and
// error text. Earlier results of these domains are still stored, so the text says so.
func companyDomainOutcome(toolName string, failures []companyDomainFailure, total int) (status, errText string) {
	var failed, partial, sentences []string
	for _, f := range failures {
		name := fmt.Sprintf("%s (%s)", f.Domain, f.Reason)
		if f.Partial {
			partial = append(partial, name)
		} else {
			failed = append(failed, name)
		}
	}
	status = "success"
	if len(failed) > 0 {
		scope := fmt.Sprintf("%d of %d domains", len(failed), total)
		if len(failed) >= total {
			status, scope = "error", "every domain"
		}
		sentences = append(sentences, fmt.Sprintf("%s failed for %s: %s. Results from earlier scans of these domains were kept. Run the scan again for them.",
			toolName, scope, strings.Join(failed, ", ")))
	}
	if len(partial) > 0 {
		sentences = append(sentences, fmt.Sprintf("%s did not finish %d of %d domains: %s. What it found was added to the earlier results, but these domains are incomplete. Choose a smaller scan in the tool's settings to finish them.",
			toolName, len(partial), total, strings.Join(partial, ", ")))
	}
	return status, strings.Join(sentences, " ")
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
