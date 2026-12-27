package utils

import (
	"context"
	"regexp"
	"strings"
)

// What one run of an attack tool proves.
//
// A run that tested nothing and a run that tested everything and found nothing both store zero
// findings, and an operator acts on the second. So the answer is worked out here, once, from the
// per vector rows, and the cards, the history, the activity list, the hunt coverage and the
// assistant's tools all read it. It is SQL because the history filters and pages on it.
const (
	verdictRunning       = "running"
	verdictNothingTested = "nothing_tested"
	verdictUnverified    = "unverified"
	verdictClean         = "clean"
)

// controlURLSQL is findingIsCanary in SQL: is the URL in this column on the positive control's host.
func controlURLSQL(column string) string {
	host := hostWithoutPort(canaryHost())
	if host == "" {
		return "FALSE"
	}
	host = strings.ReplaceAll(regexp.QuoteMeta(host), "'", "''")
	return `COALESCE(` + column + `, '') ~* '^\s*[a-z][a-z0-9+.-]*://([^/?#]*@)?` + host + `(:[0-9]*)?([/?#]|\s*$)'`
}

// vectorRowsSQL selects the rows of the run in alias that have one of the statuses, without the
// positive control's own row.
func vectorRowsSQL(alias, statuses string) string {
	return `FROM vector_scan_vectors sv WHERE sv.scan_id = ` + alias + `.id AND sv.status IN (` + statuses +
		`) AND NOT (` + controlURLSQL("sv.target_url") + `)`
}

// vectorVerdictSQL gives the verdict for the vector_scans row in alias. "clean" means the run finished,
// tested at least one vector and left none unknown; its findings are counted elsewhere.
func vectorVerdictSQL(alias string) string {
	return `CASE
		WHEN ` + alias + `.status IN ('pending', 'running') THEN '` + verdictRunning + `'
		WHEN COALESCE(` + alias + `.finding_count, 0) = 0
			AND NOT EXISTS (SELECT 1 ` + vectorRowsSQL(alias, "'clean', 'findings'") + `) THEN '` + verdictNothingTested + `'
		WHEN ` + alias + `.status <> 'completed' OR COALESCE(` + alias + `.error, '') ~ '\S'
			OR EXISTS (SELECT 1 ` + vectorRowsSQL(alias, "'error'") + `) THEN '` + verdictUnverified + `'
		ELSE '` + verdictClean + `' END`
}

// vectorVerdictReasonSQL says why a run is not clean, or an empty string when it is: what stopped the
// run, else the most common reason a vector was left untested, else the most common reason one was
// skipped.
func vectorVerdictReasonSQL(alias string) string {
	mostCommon := func(status string) string {
		return `(SELECT sv.reason ` + vectorRowsSQL(alias, status) + ` AND sv.reason <> ''
			GROUP BY sv.reason ORDER BY COUNT(*) DESC, sv.reason LIMIT 1)`
	}
	return `CASE WHEN ` + vectorVerdictSQL(alias) + ` IN ('` + verdictNothingTested + `', '` + verdictUnverified + `')
		THEN REGEXP_REPLACE(BTRIM(COALESCE(NULLIF(BTRIM(` + alias + `.error), ''), ` + mostCommon("'error'") + `, ` +
		mostCommon("'skipped'") + `, 'This target had nothing for the tool to test.')), '^(UNTESTED|Not tested)[^:.]{0,40}: *', '')
		ELSE '' END`
}

// The activity list and its history know one word for "it ended, but do not trust it as a whole":
// partial. A cancelled run keeps its own state.
var (
	vectorRawStatusSQL = `CASE WHEN t.status = 'completed' AND NOT COALESCE(t.cancel_requested, FALSE)
		AND ` + vectorVerdictSQL("t") + ` <> '` + verdictClean + `' THEN 'partial' ELSE t.status END`
	vectorRunErrorSQL = `CASE WHEN t.status = 'completed' THEN ` + vectorVerdictReasonSQL("t") + ` ELSE t.error END`
)

// readVectorVerdict reads both for one run.
func readVectorVerdict(ctx context.Context, scanID string) (verdict, reason string, err error) {
	err = dbPool.QueryRow(ctx, `SELECT `+vectorVerdictSQL("s")+`, `+vectorVerdictReasonSQL("s")+`
		FROM vector_scans s WHERE s.id = $1`, scanID).Scan(&verdict, &reason)
	return verdict, reason, err
}
