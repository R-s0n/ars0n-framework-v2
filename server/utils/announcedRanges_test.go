package utils

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
)

// ripeStatStub answers for the given networks. A network without an answer gets a 503.
func ripeStatStub(t *testing.T, answers map[string][]string) *atomic.Int64 {
	t.Helper()
	var asked atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked.Add(1)
		ranges, known := answers[r.URL.Query().Get("resource")]
		if r.URL.Path != "/data/announced-prefixes/data.json" || !known {
			http.Error(w, "down", http.StatusServiceUnavailable)
			return
		}
		prefixes := []string{}
		for _, cidr := range ranges {
			prefixes = append(prefixes, fmt.Sprintf(`{"prefix":%q,"timelines":[]}`, cidr))
		}
		fmt.Fprintf(w, `{"status":"ok","status_code":200,"data":{"prefixes":[%s]}}`, strings.Join(prefixes, ","))
	}))
	base, wait := ripeStatAPIBase, ripeStatRetryWait
	ripeStatAPIBase, ripeStatRetryWait = server.URL, time.Millisecond
	t.Cleanup(func() {
		server.Close()
		ripeStatAPIBase, ripeStatRetryWait = base, wait
	})
	return &asked
}

func TestFetchAnnouncedRanges(t *testing.T) {
	asked := ripeStatStub(t, map[string][]string{
		"AS64500": {"203.0.113.0/24", "2001:db8::/32", "not a range", "192.0.2.128/25", "192.0.2.0/24", "192.0.2.0/24", "192.0.2.5/25"},
		"AS64501": {},
	})
	got, err := fetchAnnouncedRanges(context.Background(), "64500")
	if err != nil {
		t.Fatal(err)
	}
	assertStrings(t, got, []string{"192.0.2.0/24", "192.0.2.0/25", "192.0.2.128/25", "203.0.113.0/24", "2001:db8::/32"}, "ranges")
	if got, err := fetchAnnouncedRanges(context.Background(), "64501"); err != nil || len(got) != 0 {
		t.Errorf("a network that announces nothing: %v, %v", got, err)
	}
	asked.Store(0)
	if _, err := fetchAnnouncedRanges(context.Background(), "64502"); err == nil || asked.Load() != ripeStatAttempts {
		t.Errorf("no answer: error %v after %d attempts", err, asked.Load())
	}
	stopped, cancel := context.WithCancel(context.Background())
	cancel()
	asked.Store(0)
	if _, err := fetchAnnouncedRanges(stopped, "64500"); err == nil || asked.Load() != 0 {
		t.Errorf("a stopped scan: error %v after %d requests", err, asked.Load())
	}
}

func TestAnnouncedRangesJoinTheRangesOfTheTools(t *testing.T) {
	ctx := companyTestDB(t)
	target := companyTestTarget(t, ctx)
	ripeStatStub(t, map[string][]string{
		"AS64500": {"192.0.2.0/24", "192.0.2.0/25", "2001:db8::/32"},
		"AS64501": {"203.0.113.0/24"},
	})

	amassScan, metabigorScan := uuid.New().String(), uuid.New().String()
	companyMustExec(t, ctx, `INSERT INTO amass_intel_scans (scan_id, scope_target_id, company_name, status) VALUES ($1, $2, 'Example', 'success')`, amassScan, target)
	companyMustExec(t, ctx, `INSERT INTO metabigor_company_scans (scan_id, scope_target_id, company_name, status) VALUES ($1, $2, 'Example', 'success')`, metabigorScan, target)
	ParseAndStoreIntelNetworkResults(amassScan, "Example", "ASN: 64500 - EXAMPLE - Example Org\n\t192.0.2.0/25\n")
	ParseAndStoreMetabigorResults(metabigorScan, "Example", strings.Join([]string{
		"64500 - 192.0.2.0/25 - EXAMPLE - US",
		"64501 - 203.0.113.0/28 - Example Shop - NL",
		"64502 - 198.51.100.0/24 - Example Other - US",
	}, "\n"), "net")

	if notes := addAnnouncedRanges(ctx, amassIntelRangeSource, amassScan, false); len(notes) != 0 {
		t.Errorf("notes of a complete lookup: %q", notes)
	}
	notes := addAnnouncedRanges(ctx, metabigorRangeSource, metabigorScan, true)
	if len(notes) != 1 || !strings.Contains(notes[0], "AS64502") || strings.Contains(notes[0], "AS64501") {
		t.Errorf("the note must name the network without an answer: %q", notes)
	}

	assertStrings(t, companyColumn(t, ctx, `SELECT concat_ws(' ', cidr_block, asn, organization, description, scan_type)
		FROM intel_network_ranges WHERE scan_id = $1 ORDER BY 1`, amassScan), []string{
		"192.0.2.0/24 AS64500 Example Org EXAMPLE ripestat",
		"192.0.2.0/25 AS64500 Example Org EXAMPLE ",
	}, "Amass Intel, without IPv6")
	assertStrings(t, companyColumn(t, ctx, `SELECT concat_ws(' ', cidr_block, asn, organization, country, scan_type)
		FROM metabigor_network_ranges WHERE scan_id = $1 ORDER BY 1`, metabigorScan), []string{
		"192.0.2.0/24 AS64500 EXAMPLE US ripestat",
		"192.0.2.0/25 AS64500 EXAMPLE US net",
		"198.51.100.0/24 AS64502 Example Other US net",
		"2001:db8::/32 AS64500 EXAMPLE US ripestat",
		"203.0.113.0/24 AS64501 Example Shop NL ripestat",
		"203.0.113.0/28 AS64501 Example Shop NL net",
	}, "Metabigor")

	if _, err := ConsolidateNetworkRanges(target); err != nil {
		t.Fatal(err)
	}
	sources := func() []string {
		return companyColumn(t, ctx, `SELECT cidr_block || ' ' || source FROM consolidated_network_ranges WHERE scope_target_id = $1 ORDER BY 1`, target)
	}
	assertStrings(t, sources(), []string{
		"192.0.2.0/24 ripestat",
		"192.0.2.0/25 amass_intel, metabigor",
		"198.51.100.0/24 metabigor",
		"2001:db8::/32 ripestat",
		"203.0.113.0/24 ripestat",
		"203.0.113.0/28 metabigor",
	}, "consolidated")

	// Both scans hold the announced range, so it goes when it is removed from both.
	remove := func(src networkRangeSource) {
		t.Helper()
		id := companyColumn(t, ctx, `SELECT r.id::text FROM `+src.ranges+` r JOIN `+src.scans+` s USING (scan_id)
			WHERE s.scope_target_id = $1 AND r.cidr_block = '192.0.2.0/24'`, target)
		if n, err := trimNetworkRange(ctx, src, id[0]); err != nil || n != 1 {
			t.Fatalf("remove: %d, %v", n, err)
		}
	}
	remove(amassIntelRangeSource)
	if got := sources(); len(got) != 6 {
		t.Errorf("Metabigor still holds the range: %q", got)
	}
	remove(metabigorRangeSource)
	if got := sources(); len(got) != 5 || strings.HasPrefix(got[0], "192.0.2.0/24") {
		t.Errorf("the range is gone from both scans: %q", got)
	}

	// A newer Metabigor scan replaces the older Metabigor scan's share in Consolidate (section 2b).
	again := uuid.New().String()
	companyMustExec(t, ctx, `INSERT INTO metabigor_company_scans (scan_id, scope_target_id, company_name, status, created_at) VALUES ($1, $2, 'Example', 'success', now() + interval '1 hour')`, again, target)
	companyMustExec(t, ctx, `INSERT INTO metabigor_network_ranges (scan_id, cidr_block, asn, scan_type) VALUES
		($1, '203.0.113.0/28', 'AS64501', 'ripestat'), ($1, '198.51.100.0/24', 'AS64502', 'net')`, again)
	if _, err := ConsolidateNetworkRanges(target); err != nil {
		t.Fatal(err)
	}
	assertStrings(t, sources(), []string{
		"192.0.2.0/25 amass_intel",
		"198.51.100.0/24 metabigor",
		"203.0.113.0/28 ripestat",
	}, "consolidated after newer Metabigor scan")
}
