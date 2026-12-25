package utils

import (
	"regexp"
	"strings"
	"testing"
)

func TestScanKindByKeyAcceptsEveryAlias(t *testing.T) {
	cases := []struct {
		input string
		want  string
	}{
		{"amass-intel", "amass_intel"},
		{"amass_intel", "amass_intel"},
		{" AMASS_INTEL ", "amass_intel"},
		{"ip-port", "ip_port_scan"},
		{"ip_port", "ip_port_scan"},
		{"ip-port-scan", "ip_port_scan"},
		{"ip_port_scan", "ip_port_scan"},
		{"shuffledns_custom", "shufflednscustom"},
		{"shufflednscustom", "shufflednscustom"},
		{"nuclei-screenshot", "nuclei_screenshot"},
		{"nuclei_screenshot", "nuclei_screenshot"},
		{"katana-url", "katana_url"},
		{"company-metadata", "company_metadata"},
	}
	for _, tc := range cases {
		got, ok := ScanKindByKey(tc.input)
		if !ok {
			t.Errorf("ScanKindByKey(%q) = false, want %q", tc.input, tc.want)
			continue
		}
		if got.Key != tc.want {
			t.Errorf("ScanKindByKey(%q).Key = %q, want %q", tc.input, got.Key, tc.want)
		}
	}

	for _, bad := range []string{"nope", "any", "ANY", " any ", ""} {
		if got, ok := ScanKindByKey(bad); ok {
			t.Errorf("ScanKindByKey(%q) = %+v, want false", bad, got)
		}
	}
}

func TestScanKindsCoverEveryToolScanKey(t *testing.T) {
	kinds := ScanKinds()
	if len(kinds) != 39 {
		t.Fatalf("len(ScanKinds()) = %d, want 39", len(kinds))
	}

	identRE := regexp.MustCompile(`^[a-z0-9_]+$`)
	seenKeys := map[string]string{}
	for _, k := range kinds {
		if !identRE.MatchString(k.Table) {
			t.Errorf("%s: invalid Table %q", k.Key, k.Table)
		}
		if !identRE.MatchString(k.idCol()) {
			t.Errorf("%s: invalid IDColumn %q", k.Key, k.idCol())
		}
		if !identRE.MatchString(k.targetCol()) {
			t.Errorf("%s: invalid TargetColumn %q", k.Key, k.targetCol())
		}
		lowKey := strings.ToLower(k.Key)
		if prev, dup := seenKeys[lowKey]; dup {
			t.Errorf("duplicate key %q (already owned by %s)", lowKey, prev)
		}
		seenKeys[lowKey] = k.Key
		for _, alias := range k.Aliases {
			lowAlias := strings.ToLower(alias)
			if prev, dup := seenKeys[lowAlias]; dup {
				t.Errorf("duplicate alias %q on %s (already owned by %s)", lowAlias, k.Key, prev)
			}
			seenKeys[lowAlias] = k.Key
		}
	}

	for key, src := range discoveryToolOutputSources {
		got, ok := ScanKindByKey(key)
		if !ok {
			t.Errorf("discoveryToolOutputSources key %q not in ScanKinds", key)
			continue
		}
		if got.Table != src.Table {
			t.Errorf("discoveryToolOutputSources[%q]: ScanKind.Table = %q, want %q", key, got.Table, src.Table)
		}
	}

	for key, dk := range discoveryScanKinds {
		got, ok := ScanKindByKey(key)
		if !ok {
			t.Errorf("discoveryScanKinds key %q not in ScanKinds", key)
			continue
		}
		if got.Table != dk.table {
			t.Errorf("discoveryScanKinds[%q]: ScanKind.Table = %q, want %q", key, got.Table, dk.table)
		}
	}

	// All 38 hyphen/canonical spellings that the deleted discovery target resolver held.
	legacyToolTables := map[string]string{
		"amass":                  "amass_scans",
		"amass-intel":            "amass_intel_scans",
		"amass-enum-company":     "amass_enum_company_scans",
		"assetfinder":            "assetfinder_scans",
		"gau":                    "gau_scans",
		"ctl":                    "ctl_scans",
		"ctl-company":            "ctl_company_scans",
		"subfinder":              "subfinder_scans",
		"sublist3r":              "sublist3r_scans",
		"httpx":                  "httpx_scans",
		"shuffledns":             "shuffledns_scans",
		"shufflednscustom":       "shufflednscustom_scans",
		"cewl":                   "cewl_scans",
		"gospider":               "gospider_scans",
		"subdomainizer":          "subdomainizer_scans",
		"nuclei-screenshot":      "nuclei_screenshots",
		"nuclei":                 "nuclei_scans",
		"metadata":               "metadata_scans",
		"company-metadata":       "company_metadata_scans",
		"investigate":            "investigate_scans",
		"metabigor-company":      "metabigor_company_scans",
		"cloud-enum":             "cloud_enum_scans",
		"securitytrails-company": "securitytrails_company_scans",
		"censys-company":         "censys_company_scans",
		"shodan-company":         "shodan_company_scans",
		"github-recon":           "github_recon_scans",
		"ip-port":                "ip_port_scans",
		"dnsx-company":           "dnsx_company_scans",
		"katana-company":         "katana_company_scans",
		"katana-url":             "katana_url_scans",
		"linkfinder-url":         "linkfinder_url_scans",
		"waybackurls":            "waybackurls_scans",
		"gau-url":                "gau_url_scans",
		"gospider-url":           "gospider_url_scans",
		"ffuf-url":               "ffuf_url_scans",
		"waf-probe":              "waf_probe_scans",
		"arjun":                  "arjun_scans",
		"x8":                     "x8_scans",
	}
	if len(legacyToolTables) != 38 {
		t.Fatalf("legacyToolTables count = %d, want 38", len(legacyToolTables))
	}
	for spelling, wantTable := range legacyToolTables {
		got, ok := ScanKindByKey(spelling)
		if !ok {
			t.Errorf("legacy spelling %q did not resolve via ScanKindByKey", spelling)
			continue
		}
		if got.Table != wantTable {
			t.Errorf("legacy spelling %q resolved to table %q, want %q", spelling, got.Table, wantTable)
		}
	}
}
