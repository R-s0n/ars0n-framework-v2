package utils

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// announcedRangesSource is the scan type of a range that came from RIPEstat and not from the tool.
const announcedRangesSource = "ripestat"

const (
	ripeStatAtOnce    = 4 // RIPEstat allows 8
	ripeStatAttempts  = 3
	ripeStatTimeLimit = 5 * time.Minute // for all networks of a scan
	ripeStatMaxAnswer = 32 << 20
)

var (
	ripeStatAPIBase   = "https://stat.ripe.net"
	ripeStatRetryWait = 2 * time.Second
)

// addAnnouncedRanges asks RIPEstat which ranges the networks of a scan announce, and stores the ones
// the tool did not find with that scan. The lists the tools work from are older and leave ranges out.
// It returns a note when a network got no answer, because its ranges can then be missing.
func addAnnouncedRanges(ctx context.Context, src networkRangeSource, scanID string, keepIPv6 bool) []string {
	rows, err := dbPool.Query(ctx, `
		SELECT DISTINCT ON (number) id::text, number
		FROM (SELECT id, regexp_replace(asn_number, '\D', '', 'g') AS number FROM `+src.asns+` WHERE scan_id = $1) a
		WHERE number ~ '[1-9]' ORDER BY number`, scanID)
	type network struct{ RowID, Number string }
	var networks []network
	if err == nil {
		networks, err = pgx.CollectRows(rows, pgx.RowToStructByPos[network])
	}
	if err != nil {
		log.Printf("[ANNOUNCED-RANGES] [ERROR] Failed to read the networks of scan %s: %v", scanID, err)
		return []string{"The ranges announced today could not be looked up, so the list can be incomplete."}
	}

	type answer struct {
		ranges []string
		err    error
	}
	answers, indexes := make([]answer, len(networks)), make([]int, len(networks))
	for i := range networks {
		answers[i].err, indexes[i] = errors.New("not asked, because the lookup took too long"), i
	}
	askCtx, cancel := context.WithTimeout(ctx, ripeStatTimeLimit)
	defer cancel()
	eachAtOnce(askCtx, indexes, ripeStatAtOnce, func(i int) {
		answers[i].ranges, answers[i].err = fetchAnnouncedRanges(askCtx, networks[i].Number)
	})
	if ctx.Err() != nil {
		return nil
	}

	var added int64
	var missing []string
	for i, network := range networks {
		found, err := answers[i].ranges, answers[i].err
		if !keepIPv6 {
			found = slices.DeleteFunc(found, isIPv6CIDR)
		}
		if err == nil {
			var n int64
			n, err = storeAnnouncedRanges(ctx, src, network.RowID, "AS"+network.Number, found)
			added += n
		}
		if err != nil {
			log.Printf("[ANNOUNCED-RANGES] [ERROR] AS%s of scan %s: %v", network.Number, scanID, err)
			missing = append(missing, "AS"+network.Number)
		}
	}
	log.Printf("[ANNOUNCED-RANGES] [INFO] Scan %s: %d networks, %d ranges added", scanID, len(networks), added)
	if len(missing) == 0 {
		return nil
	}
	names := strings.Join(missing[:min(len(missing), 10)], ", ")
	if more := len(missing) - 10; more > 0 {
		names += fmt.Sprintf(" and %d more", more)
	}
	return []string{"RIPEstat gave no answer for " + names + ", so ranges announced today can be missing. Run the scan again to get them."}
}

// storeAnnouncedRanges stores the ranges that the scan does not have yet, with the owner that the tool
// named for the network.
func storeAnnouncedRanges(ctx context.Context, src networkRangeSource, asnRowID, asn string, ranges []string) (int64, error) {
	stored, err := dbPool.Exec(ctx, `
		INSERT INTO `+src.ranges+` (scan_id, cidr_block, asn, scan_type, `+src.owner+`)
		SELECT a.scan_id, found.cidr, $2, $3, `+src.owner+`
		FROM `+src.asns+` a CROSS JOIN unnest($4::text[]) AS found(cidr)
		WHERE a.id = $1 AND NOT EXISTS (
			SELECT 1 FROM `+src.ranges+` r WHERE r.scan_id = a.scan_id AND r.cidr_block = found.cidr AND r.asn = $2)`,
		asnRowID, asn, announcedRangesSource, ranges)
	return stored.RowsAffected(), err
}

// fetchAnnouncedRanges returns the ranges that a network announced in the last two weeks.
func fetchAnnouncedRanges(ctx context.Context, asn string) (ranges []string, err error) {
	for attempt := range ripeStatAttempts {
		if waitErr := sleepCtx(ctx, time.Duration(attempt)*ripeStatRetryWait); waitErr != nil {
			return nil, errors.Join(err, waitErr)
		}
		if ranges, err = askRIPEstat(ctx, asn); err == nil {
			return ranges, nil
		}
	}
	return nil, err
}

func askRIPEstat(ctx context.Context, asn string) ([]string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet,
		ripeStatAPIBase+"/data/announced-prefixes/data.json?resource=AS"+url.QueryEscape(asn), nil)
	if err != nil {
		return nil, err
	}
	// Most answers take a second, some half a minute.
	resp, err := (&http.Client{Timeout: time.Minute}).Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("RIPEstat answered with status %d", resp.StatusCode)
	}
	var body struct {
		Status string `json:"status"`
		Data   struct {
			Prefixes []struct {
				Prefix string `json:"prefix"`
			} `json:"prefixes"`
		} `json:"data"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, ripeStatMaxAnswer)).Decode(&body); err != nil {
		return nil, fmt.Errorf("read the answer of RIPEstat: %w", err)
	}
	if body.Status != "ok" {
		return nil, fmt.Errorf("RIPEstat answered with status %q", body.Status)
	}
	var found []netip.Prefix
	for _, p := range body.Data.Prefixes {
		if prefix, err := netip.ParsePrefix(p.Prefix); err == nil {
			found = append(found, prefix.Masked())
		}
	}
	slices.SortFunc(found, func(a, b netip.Prefix) int {
		if c := a.Addr().Compare(b.Addr()); c != 0 {
			return c
		}
		return a.Bits() - b.Bits()
	})
	ranges := []string{}
	for _, prefix := range slices.Compact(found) {
		ranges = append(ranges, prefix.String())
	}
	return ranges, nil
}
