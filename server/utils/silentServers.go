package utils

import (
	"context"
	"fmt"
	"log"
	"strings"
	"time"
)

// noteSilentServers marks the servers that a Metadata run asked and that did not answer it, and takes the mark
// from those that did. A silent server keeps its earlier results, so without the mark they read as new. The
// returned sentence is for the run, "" when every server answered.
func noteSilentServers(ctx context.Context, scopeTargetID string, urls []string, answered map[string]bool, startedAt time.Time) string {
	heard := make([]string, 0, len(answered))
	for address := range answered {
		heard = append(heard, address)
	}
	// A picture counts as an answer: some servers talk to a browser and to nothing else.
	rows, err := dbPool.Query(context.WithoutCancel(ctx), `
		UPDATE target_urls SET metadata_missed_at = CASE
		       WHEN url = ANY($3::text[]) OR EXISTS (SELECT 1 FROM target_url_screenshots s
		            WHERE s.target_url_id = target_urls.id AND s.updated_at::timestamptz >= $4) THEN NULL
		       ELSE $4::timestamptz END
		 WHERE scope_target_id = $1 AND url = ANY($2::text[])
		RETURNING url, metadata_missed_at IS NOT NULL`, scopeTargetID, urls, heard, startedAt)
	if err != nil {
		log.Printf("[ERROR] Failed to mark the servers of %s that did not answer: %v", scopeTargetID, err)
		return ""
	}
	defer rows.Close()
	missed := map[string]bool{}
	for rows.Next() {
		var address string
		var silent bool
		if err := rows.Scan(&address, &silent); err != nil {
			log.Printf("[ERROR] Failed to read the servers of %s that did not answer: %v", scopeTargetID, err)
			return ""
		}
		missed[address] = silent
	}
	if err := rows.Err(); err != nil {
		log.Printf("[ERROR] Failed to mark the servers of %s that did not answer: %v", scopeTargetID, err)
		return ""
	}
	var silent []string
	for _, address := range urls {
		if missed[address] {
			silent = append(silent, address)
		}
	}
	return silentServersNote(silent, len(urls))
}

// The card reads the start of this sentence (client/src/scan/scanErrors.js).
func silentServersNote(silent []string, total int) string {
	if len(silent) == 0 {
		return ""
	}
	const shown = 5
	names := strings.Join(silent[:min(shown, len(silent))], ", ")
	if more := len(silent) - shown; more > 0 {
		names += fmt.Sprintf(" and %d more", more)
	}
	return fmt.Sprintf("%d of %d web servers did not answer: %s. What you see for them is from before.", len(silent), total, names)
}
