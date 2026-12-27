package utils

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/uuid"
)

func TestCloudEnumDoesNotRunWithoutItsUploadedList(t *testing.T) {
	ctx := wildcardTestDB(t)
	useFakeDocker(t, "", 0)
	list := filepath.Join(t.TempDir(), "mine.txt")
	if err := os.WriteFile(list, []byte("dev\nprod\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	scan := func(column, path, resolvers string) (log, problem string) {
		t.Helper()
		target := companyTestTarget(t, ctx)
		companyMustExec(t, ctx, `INSERT INTO cloud_enum_configs (scope_target_id, keywords, threads, enabled_platforms, custom_dns_server,
			dns_resolver_mode, resolver_config, additional_resolvers, mutations_file_path, brute_file_path, resolver_file_path, selected_services, selected_regions)
			VALUES ($1, '{acme}', 5, '{}', '', 'multiple', $2, '', '', '', '', '{}', '{}')`, target, resolvers)
		if column != "" {
			companyMustExec(t, ctx, `UPDATE cloud_enum_configs SET `+column+` = $2 WHERE scope_target_id = $1`, target, path)
		}
		id := uuid.New().String()
		companyMustExec(t, ctx, `INSERT INTO cloud_enum_scans (scan_id, company_name, status, scope_target_id) VALUES ($1, 'acme', 'pending', $2)`, id, target)
		log = dockerCommands(t, func() { ExecuteAndParseCloudEnumScan(id, "acme") })
		return log, strings.Join(companyColumn(t, ctx, `SELECT COALESCE(error, '') FROM cloud_enum_scans WHERE scan_id = $1`, id), "")
	}
	log, _ := scan("mutations_file_path", list, "default")
	argv := commandWith(t, log, " cloud_enum.py ")
	if copied := argvValue(argv, "-m"); copied == "" || !strings.Contains(log, `_ `+copied+"\ndev\nprod\n") {
		t.Errorf("the list did not reach the container:\n%s", log)
	}
	for name, test := range map[string][3]string{
		"a list that is gone":            {"mutations_file_path", list + ".gone", "default"},
		"own resolvers without a file":   {"", "", "custom"},
		"own resolvers that disappeared": {"resolver_file_path", list + ".gone", "custom"},
	} {
		log, problem := scan(test[0], test[1], test[2])
		if strings.Contains(log, " cloud_enum.py ") || !strings.HasPrefix(problem, "Cloud Enum did not run") {
			t.Errorf("%s: ran anyway or said nothing: %q\n%s", name, problem, log)
		}
	}
}
