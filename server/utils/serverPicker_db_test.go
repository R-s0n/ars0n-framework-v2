package utils

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/gorilla/mux"
)

type pickerRow struct {
	Name     string           `json:"name"`
	ItemKey  string           `json:"item_key"`
	TargetID *string          `json:"target_id"`
	Server   *foundServerInfo `json:"server"`
}

func pickerRows(t *testing.T, parent string) map[string]pickerRow {
	t.Helper()
	req := mux.SetURLVars(httptest.NewRequest(http.MethodGet, "/?type=URL", nil), map[string]string{"id": parent})
	rec := httptest.NewRecorder()
	HandleGetScopeTargetChildren(rec, req)
	var answer struct {
		Items []pickerRow `json:"items"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &answer); err != nil || rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body)
	}
	rows := map[string]pickerRow{}
	for _, item := range answer.Items {
		if _, twice := rows[item.ItemKey]; twice {
			t.Errorf("%s is listed twice", item.ItemKey)
		}
		rows[item.ItemKey] = item
	}
	return rows
}

func addPicked(t *testing.T, parent string, values ...string) []childCreateResult {
	t.Helper()
	body, _ := json.Marshal(map[string]any{"type": "URL", "values": values})
	req := mux.SetURLVars(httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(body)), map[string]string{"id": parent})
	rec := httptest.NewRecorder()
	HandleCreateScopeTargetChildren(rec, req)
	var answer struct {
		Items []childCreateResult `json:"items"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &answer); err != nil || rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body)
	}
	for _, item := range answer.Items {
		t.Cleanup(func() {
			_, _ = dbPool.Exec(context.Background(), `DELETE FROM scope_targets WHERE id = $1`, item.ID)
		})
	}
	return answer.Items
}

// A person sees a list of addresses and has to know which server is which, and what to test it at.
func TestAFoundServerBecomesOneTargetWithAllItsAddresses(t *testing.T) {
	ctx := wildcardTestDB(t)
	parent := companyTestTarget(t, ctx)
	run := uuid.New().String()[:8]
	portal, vpn, login := "portal-"+run+".northwind.example", "vpn-"+run+".northwind.example", "login-"+run+".northwind.example"
	const named, hidden, plain = "https://203.0.113.123", "https://203.0.113.27", "https://203.0.113.26:8443"

	scan := uuid.New().String()
	companyMustExec(t, ctx, `INSERT INTO ip_port_scans (scan_id, scope_target_id, status) VALUES ($1, $2, 'success')`, scan, parent)
	for _, address := range []string{named, hidden, plain} {
		companyMustExec(t, ctx, `INSERT INTO live_web_servers (scan_id, ip_address, port, protocol, url) VALUES ($1, $2, 443, 'https', $3)`,
			scan, hostFromURL(address), address)
		companyMustExec(t, ctx, `INSERT INTO target_urls (scope_target_id, url, status_code, title) VALUES ($1, $2, 404, 'Not found')`, parent, address)
	}

	// Before anybody looked at the servers they are plain addresses, in their own network.
	before := pickerRows(t, parent)
	if len(before) != 3 {
		t.Fatalf("%d rows, want 3: %+v", len(before), before)
	}
	for key, row := range before {
		if row.Server == nil || row.Server.IP == "" || len(row.Server.Clues) != 1 || row.Server.Clues[0].ID != "own_network" {
			t.Errorf("%s: %+v", key, row.Server)
		}
	}
	// This one was made by hand from the address, before its name was known.
	old := addPicked(t, parent, named)[0]
	if old.ScopeTarget != named {
		t.Fatalf("made for %s", old.ScopeTarget)
	}

	now := time.Now().UTC()
	known := map[string]*serverIdentity{
		named: {IP: "203.0.113.123", CertNames: []string{portal}, SignIn: true, Gateway: "NetScaler", NextHost: login, SignsInThere: true, CheckedAt: now,
			Names: []serverName{{Name: portal, Source: "certificate", LeadTo: []string{"203.0.113.123"}, LeadsHere: true}}},
		hidden: {IP: "203.0.113.27", CertNames: []string{vpn}, SignIn: true, CheckedAt: now,
			Names:  []serverName{{Name: vpn, Source: "certificate", LeadTo: []string{"203.0.113.99"}}},
			ByName: &namedPage{Name: vpn, Status: 200, Title: "VPN", Body: testSignInPage, Headers: map[string][]string{"Server": {"x"}}}},
	}
	for address, id := range known {
		if err := storeServerIdentity(parent, address, id); err != nil {
			t.Fatal(err)
		}
	}
	if err := linkTargetAddresses(ctx, parent, known); err != nil {
		t.Fatal(err)
	}
	RecalculateROIScoresForScopeTarget(ctx, parent)

	rows := pickerRows(t, parent)
	if len(rows) != 3 {
		t.Fatalf("%d rows, want 3: %+v", len(rows), rows)
	}
	key := func(address string) string { return normalizeURLMatchKey(address) }
	if s := rows[key(named)].Server; s.Name != portal || !s.OwnName || s.TestURL != named || s.SignInAt != login {
		t.Errorf("a target that was made from the address is described as %+v", s)
	}
	secret := rows[key(hidden)].Server
	if secret.Name != vpn || secret.OwnName || secret.TestURL != hidden || secret.AskFor != vpn || secret.ByName == nil || secret.Status != 404 {
		t.Errorf("the hidden server is described as %+v", secret)
	}
	sum := secret.Other
	for _, c := range secret.Clues {
		sum += c.Points
	}
	if sum != secret.Points || secret.Points <= rows[key(plain)].Server.Points {
		t.Errorf("the hidden server has %d points, its parts add up to %d, a plain one has %d", secret.Points, sum, rows[key(plain)].Server.Points)
	}

	// The target that was made from the address now also knows its name.
	hosts := func(id string) (address string, others []string, ask, signIn string) {
		if err := dbPool.QueryRow(ctx, `SELECT scope_target, other_hosts, ask_for_host, sign_in_host FROM scope_targets WHERE id = $1`, id).
			Scan(&address, &others, &ask, &signIn); err != nil {
			t.Fatal(err)
		}
		return
	}
	if address, others, _, signIn := hosts(old.ID); address != named || !slices.Equal(others, []string{portal}) || signIn != login {
		t.Errorf("the old target has %s, %v, %s", address, others, signIn)
	}
	if again := addPicked(t, parent, named); again[0].Created || again[0].ID != old.ID {
		t.Errorf("the same server was added a second time: %+v", again)
	}

	// Made now, it gets the name, and the address stays one of its hosts.
	companyMustExec(t, ctx, `DELETE FROM scope_targets WHERE id = $1`, old.ID)
	made := addPicked(t, parent, named, hidden)
	if made[0].ScopeTarget != "https://"+portal || made[1].ScopeTarget != hidden {
		t.Fatalf("made %+v", made)
	}
	if _, others, ask, signIn := hosts(made[0].ID); !slices.Equal(others, []string{"203.0.113.123"}) || ask != "" || signIn != login {
		t.Errorf("the new target has %v, asks for %q, signs in on %q", others, ask, signIn)
	}
	rows = pickerRows(t, parent)
	if row := rows[key(named)]; len(rows) != 3 || row.TargetID == nil || *row.TargetID != made[0].ID || row.Server == nil {
		t.Errorf("the server and its target are not one row: %+v", rows)
	}

	scope := LoadScanScope(made[0].ID)
	for host, want := range map[string]string{portal: hostStateOwn, "203.0.113.123": hostStateOwn, login: hostStateSignIn, "203.0.113.27": hostStateWaiting} {
		if got := scope.HostState(host); got != want {
			t.Errorf("%s is %s for the new target, want %s", host, got, want)
		}
	}

	// Every tool asks the hidden server for its name, and no other server.
	target, err := LoadTargetHTTP(made[1].ID)
	if err != nil {
		t.Fatal(err)
	}
	if target.AskFor != vpn || target.AskAt != "203.0.113.27" {
		t.Errorf("asks %q for %q", target.AskAt, target.AskFor)
	}

	// The progress of the Company counts the same three, whatever name a target has.
	batch, err := loadProgressBatch(ctx, []string{parent}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if children := batch.resolveChildrenForParent(batch.targetsByID[parent], "URL"); len(children) != 3 {
		t.Errorf("the progress counts %d servers, want 3: %+v", len(children), children)
	}
}

// The whole Company scan on a server that answers 404 until it is asked for its name.
func TestCompanyMetadataLooksAtAHiddenServerByName(t *testing.T) {
	ctx := wildcardTestDB(t)
	useFakeDocker(t, "", 0)
	const name = "vpn.northwind.example"
	srv := certifiedServer(t, func(w http.ResponseWriter, r *http.Request) {
		if askedFor(r) != name {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(testSignInPage))
	}, name)
	useNames(t, nil, nil)
	page := namedAddress(srv.URL, name)

	target := companyTestTarget(t, ctx)
	portScan, scan := uuid.New().String(), uuid.New().String()
	companyMustExec(t, ctx, `INSERT INTO ip_port_scans (scan_id, scope_target_id, status) VALUES ($1, $2, 'success')`, portScan, target)
	companyMustExec(t, ctx, `INSERT INTO live_web_servers (scan_id, ip_address, port, protocol, url) VALUES ($1, '127.0.0.1', 443, 'https', $2)`, portScan, srv.URL)
	companyMustExec(t, ctx, `INSERT INTO company_metadata_scans (scan_id, scope_target_id, ip_port_scan_id, status) VALUES ($1, $2, $3, 'pending')`, scan, target, portScan)
	answerDocker(t,
		dockerReply{When: "ls -1", Out: screenshotFileName(page) + "\n"},
		dockerReply{When: "cat /app/screenshots/", Out: "image"},
		dockerReply{When: "cat /tmp/meta-ffuf-", Out: `{"results":[]}`},
	)
	log := dockerCommands(t, func() { ExecuteAndParseCompanyMetaDataScan(scan, target, portScan) })

	// The name is only on the certificate, so the picture needs the template that reads a hosts file.
	for _, want := range []string{"settle=4", screenshotByNameTemplate, "HOSTS_PATH=/tmp/metadata_hosts_" + scan + ".txt", "\n127.0.0.1 " + name + "\n", "Host: " + name} {
		if !strings.Contains(log, want) {
			t.Errorf("no command has %q:\n%s", want, log)
		}
	}
	for _, tool := range []string{" katana ", " ffuf "} {
		i := strings.Index(log, tool)
		line, _, _ := strings.Cut(log[max(i, 0):], "\n")
		if i < 0 || !strings.Contains(line, "Host: "+name) {
			t.Errorf("%s does not ask for the name: %s", tool, line)
		}
	}
	var rows int
	var status int
	var shot, mismatched bool
	if err := dbPool.QueryRow(ctx, `SELECT count(*) OVER (), status_code, has_mismatched_ssl,
			EXISTS (SELECT 1 FROM target_url_screenshots s WHERE s.target_url_id = target_urls.id)
		FROM target_urls WHERE scope_target_id = $1 AND url = $2`, target, srv.URL).Scan(&rows, &status, &mismatched, &shot); err != nil {
		t.Fatal(err)
	}
	if rows != 1 || status != 404 || !mismatched || !shot {
		t.Errorf("%d rows, status %d, mismatched %v, picture %v", rows, status, mismatched, shot)
	}
	server := pickerRows(t, target)[normalizeURLMatchKey(srv.URL)].Server
	if server == nil || server.AskFor != name || server.Image == "" || server.Points < 60 {
		t.Errorf("the list shows %+v", server)
	}
}

func TestTheSignInMarkLeavesADecisionAlone(t *testing.T) {
	ctx := wildcardTestDB(t)
	target := typedTestTarget(t, ctx, "URL")
	companyMustExec(t, ctx, `INSERT INTO scope_target_scope_hosts (scope_target_id, host, in_scope) VALUES ($1, 'login.northwind.example', TRUE)`, target)
	if err := markSignInHost(ctx, dbPool, target, "login.northwind.example"); err != nil {
		t.Fatal(err)
	}
	var inScope, auth bool
	if err := dbPool.QueryRow(ctx, `SELECT in_scope, auth_host FROM scope_target_scope_hosts WHERE scope_target_id = $1`, target).Scan(&inScope, &auth); err != nil {
		t.Fatal(err)
	}
	if !inScope || auth {
		t.Errorf("in scope %v, sign-in only %v; the user had allowed this host", inScope, auth)
	}
}
