package utils

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// unguardedOK lists the code that may connect without the guard, as "file" or "file function", and why.
// Anything that connects to an address from a target, a scan result or a person does not belong here:
// give its transport DialContext: TargetEgressDialContext(nil), or build it with NewNoFollowClient.
var unguardedOK = map[string]string{
	"utils/safeHTTP.go":     "the guard itself",
	"utils/httpNoFollow.go": "NewNoFollowClient puts the guard on every client it is given",

	"cmd/docker-shim/main.go":                  "only calls the docker-broker, from ARS0N_BROKER_URL",
	"utils/customToolBroker.go":                "only calls the docker-broker, from ARS0N_BROKER_URL",
	"main.go getMcpHealth":                     "only calls the mcp-server, from MCP_INTERNAL_HEALTH_URL",
	"utils/vectorCanary.go canaryServes":       "only calls the oracle, from ARS0N_CANARY_HOST",
	"utils/ipPortScanUtils.go resolveHostname": "only calls the DNS server of the container",
	"utils/scanConnections.go viaProxy":        "only calls the proxy of Docker Desktop, and connectThrough gives it public addresses only",
	"utils/metaDataUtils.go PerformDNSLookups": "only calls the DNS server of the container, or 8.8.8.8",

	"utils/announcedRanges.go askRIPEstat":             "only calls RIPEstat",
	"utils/censysCompanyUtils.go":                      "only calls Censys",
	"utils/companyDomainUtils.go":                      "only calls crt.sh",
	"utils/consolidateAttackSurface.go getASNInfoFast": "only calls ipapi.co",
	"utils/domainRecords.go fetchIANARDAPBootstrap":    "only calls data.iana.org for the RDAP registry list",
	"utils/githubReconUtils.go askGitHub":              "only calls GitHub",
	"utils/hackeroneProxyUtils.go":                     "only calls HackerOne",
	"utils/investigateUtils.go getASNInfoForIP":        "only calls ipapi.co and ip-api.com",
	"utils/securitytrailsCompanyUtils.go":              "only calls SecurityTrails",
	"utils/shodanCompanyUtils.go":                      "only calls Shodan",
	"utils/subdomainScrapingUtils.go":                  "only calls RapidDNS, urlscan.io, HackerTarget, crt.sh and Cert Spotter",
}

// dialingNames are the parts of the standard library that open a connection without the guard.
var dialingNames = map[string][]string{
	"net":        {"Dialer", "Dial", "DialTimeout", "DialTCP", "DialUDP", "DialIP", "DialUnix"},
	"crypto/tls": {"Dialer", "Dial", "DialWithDialer"},
	"net/http":   {"Client", "Transport", "DefaultClient", "DefaultTransport", "Get", "Head", "Post", "PostForm"},
}

// dialingPackages open connections of their own.
var dialingPackages = []string{"net/smtp", "net/rpc", "golang.org/x/net/", "golang.org/x/crypto/ssh", "github.com/gorilla/websocket"}

// guardCalls put the guard on what they are given. A transport that already has a way to dial, like
// http.DefaultTransport, keeps it, so that one is not in the list.
var guardCalls = map[string][]string{
	"TargetEgressDialContext":      {"Dialer"},
	"WrapTransportWithEgressGuard": {"Transport"},
	"NewNoFollowClient":            {"Client", "Transport"},
}

func calledName(e ast.Expr) string {
	if call, ok := e.(*ast.CallExpr); ok {
		switch f := call.Fun.(type) {
		case *ast.Ident:
			return f.Name
		case *ast.SelectorExpr:
			return f.Sel.Name
		}
	}
	return ""
}

func fieldValue(lit *ast.CompositeLit, name string) ast.Expr {
	for _, elt := range lit.Elts {
		if kv, ok := elt.(*ast.KeyValueExpr); ok {
			if key, ok := kv.Key.(*ast.Ident); ok && key.Name == name {
				return kv.Value
			}
		}
	}
	return nil
}

// unguardedDials returns "function: package.Name" for each connection in src that skips the guard.
func unguardedDials(name string, src any) ([]string, error) {
	file, err := parser.ParseFile(token.NewFileSet(), name, src, 0)
	if err != nil {
		return nil, err
	}
	var found []string
	names := map[string][]string{}
	for _, imp := range file.Imports {
		path, _ := strconv.Unquote(imp.Path.Value)
		for _, p := range dialingPackages {
			if path == p || strings.HasSuffix(p, "/") && strings.HasPrefix(path, p) {
				found = append(found, "import: "+path)
			}
		}
		local := path[strings.LastIndex(path, "/")+1:]
		if imp.Name != nil {
			local = imp.Name.Name
		}
		if dialingNames[path] != nil {
			names[local] = dialingNames[path]
		}
	}

	var stack []ast.Node
	ast.Inspect(file, func(n ast.Node) bool {
		if n == nil {
			stack = stack[:len(stack)-1]
			return true
		}
		stack = append(stack, n)
		sel, ok := n.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		pkg, ok := sel.X.(*ast.Ident)
		if !ok {
			return true
		}
		if !slices.Contains(names[pkg.Name], sel.Sel.Name) {
			return true
		}
		function := "package level"
		for i, parent := range stack[:len(stack)-1] {
			switch p := parent.(type) {
			case *ast.FuncDecl:
				function = p.Name.Name
			case *ast.StarExpr, *ast.Field:
				return true // The name of a type. Whoever makes the value is checked.
			case *ast.CallExpr:
				if slices.Contains(guardCalls[calledName(p)], sel.Sel.Name) {
					return true
				}
			case *ast.CompositeLit:
				if i != len(stack)-2 || p.Type != ast.Expr(sel) {
					continue
				}
				// A client is as good as its transport, which is checked where it is made.
				if sel.Sel.Name == "Client" && fieldValue(p, "Transport") != nil {
					return true
				}
				if sel.Sel.Name == "Transport" && calledName(fieldValue(p, "DialContext")) == "TargetEgressDialContext" {
					return true
				}
			}
		}
		found = append(found, function+": "+pkg.Name+"."+sel.Sel.Name)
		return true
	})
	return found, nil
}

func TestEveryConnectionToATargetIsGuarded(t *testing.T) {
	root := os.DirFS("..")
	used := map[string]bool{}
	err := fs.WalkDir(root, ".", func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return err
		}
		src, err := fs.ReadFile(root, path)
		if err != nil {
			return err
		}
		found, err := unguardedDials(path, src)
		if err != nil {
			return err
		}
		for _, f := range found {
			function, what, _ := strings.Cut(f, ": ")
			if key := path + " " + function; unguardedOK[key] != "" {
				used[key] = true
			} else if unguardedOK[path] != "" {
				used[path] = true
			} else {
				t.Errorf("%s: %s uses %s without the guard, so a target could be the framework itself. "+
					"Set DialContext: TargetEgressDialContext(nil), or see unguardedOK.", path, function, what)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for key := range unguardedOK {
		if !used[key] {
			t.Errorf("%s no longer connects without the guard. Take it out of unguardedOK.", key)
		}
	}
}

func TestUnguardedDialsAreRecognised(t *testing.T) {
	const imports = "package x\nimport (\n\"net\"\n\"net/http\"\nweb \"net/http\"\n\"crypto/tls\"\n)\n"
	cases := map[string]int{
		`func f() { c := &http.Client{Timeout: 1}; _ = c }`:                                                                              1,
		`func f() { c := web.Client{}; _ = c }`:                                                                                          1,
		`func f() { var c http.Client; _ = c }`:                                                                                          1,
		`func f() { c := new(http.Transport); _ = c }`:                                                                                   1,
		`func f() { c := &http.Client{Transport: &http.Transport{}}; _ = c }`:                                                            1,
		`func f() { c := &http.Client{Transport: http.DefaultTransport}; _ = c }`:                                                        1,
		`func f() { t := &http.Transport{DialContext: (&net.Dialer{}).DialContext}; _ = t }`:                                             2,
		`func f() { http.Get("http://a.test") }`:                                                                                         1,
		`func f() { http.DefaultClient.Do(nil) }`:                                                                                        1,
		`func f() { net.DialTimeout("tcp", "a.test:80", 1) }`:                                                                            1,
		`func f() { tls.Dial("tcp", "a.test:443", nil) }`:                                                                                1,
		`func f() { d := tls.Dialer{NetDialer: &net.Dialer{}}; _ = d }`:                                                                  2,
		`func f() { c := &http.Client{Transport: &http.Transport{DialContext: TargetEgressDialContext(nil)}}; _ = c }`:                   0,
		`func f() { c := NewNoFollowClient(&http.Client{Transport: &http.Transport{}}); _ = c }`:                                         0,
		`func f() { c := &http.Client{Transport: WrapTransportWithEgressGuard(nil)}; _ = c }`:                                            0,
		`func f() { c := NewNoFollowClient(&http.Client{Transport: http.DefaultTransport}); _ = c }`:                                     1,
		`func f() { c := NewNoFollowClient(&http.Client{Transport: &http.Transport{DialContext: (&net.Dialer{}).DialContext}}); _ = c }`: 1,
		`func f() { d := TargetEgressDialContext(&net.Dialer{Timeout: 1}); _ = d }`:                                                      0,
		`func f(c *http.Client, r *http.Request) *http.Transport { return nil }`:                                                         0,
	}
	for src, want := range cases {
		got, err := unguardedDials("x.go", imports+src)
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != want {
			t.Errorf("%s\n\tfound %s, want %d", src, fmt.Sprint(got), want)
		}
	}
	if got, err := unguardedDials("x.go", "package x\nimport _ \"golang.org/x/net/websocket\""); err != nil || len(got) != 1 {
		t.Errorf("an import of another client: %v %v", got, err)
	}
}
