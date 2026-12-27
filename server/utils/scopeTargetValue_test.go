package utils

import "testing"

func TestNormalizeChildValue(t *testing.T) {
	for _, tc := range []struct{ kind, in, want string }{
		{"Wildcard", "northwind.example", "*.northwind.example"},
		{"Wildcard", "*.https://Admin.Northwind.Example/path?x=1", "*.admin.northwind.example"},
		{"Wildcard", "https://*.northwind.example:8443/", "*.northwind.example"},
		{"Wildcard", "a.northwind.example,b.northwind.example", ""},
		{"Wildcard", "*.https:", ""},
		{"Wildcard", "not a domain", ""},
		{"URL", "https://app.northwind.example:443", "https://app.northwind.example"},
		{"URL", "https://a.northwind.example,b.northwind.example", ""},
	} {
		got, ok := normalizeChildValue(tc.kind, tc.in)
		if got != tc.want || ok != (tc.want != "") {
			t.Errorf("%s %q = %q, %v; want %q", tc.kind, tc.in, got, ok, tc.want)
		}
	}
}

func TestNormalizeScopeTargetValue(t *testing.T) {
	for _, tc := range []struct{ kind, in, want string }{
		{"Company", " Northwind Group ", "Northwind Group"},
		{"Company", "Smith & Söhne, Inc. (EU)", "Smith & Söhne, Inc. (EU)"},
		{"Company", "-oProxyCommand", ""},
		{"Company", "Acme; id", ""},
		{"Wildcard", "northwind.example", "*.northwind.example"},
		{"Wildcard", "*.Northwind.Example.", "*.northwind.example"},
		{"Wildcard", "*.northwind.example;id", ""},
		{"Wildcard", "https://northwind.example", ""},
		{"Wildcard", "*.one.example,*.two.example", ""},
		{"Wildcard", "*.northwind.example/api/*", ""},
		{"Wildcard", "northwind*.example.com", ""},
		{"Wildcard", "*.10.0.0.1", ""},
		{"Wildcard", "-h", ""},
		{"URL", "https://app.northwind.example:8443/a?b=c", "https://app.northwind.example:8443/a?b=c"},
		{"URL", "http://192.0.2.10:3000", "http://192.0.2.10:3000"},
		{"URL", "http://[2001:db8::1]:3000/", "http://[2001:db8::1]:3000/"},
		{"URL", "app.northwind.example", "https://app.northwind.example"},
		{"URL", "HTTPS://App.Northwind.Example:443/A%2Fb?C=d", "https://app.northwind.example/A%2Fb?C=d"},
		{"URL", "http://app.northwind.example:80", "http://app.northwind.example"},
		{"URL", "http://app.northwind.example:443", "http://app.northwind.example:443"},
		{"URL", "https://[2001:db8::443]", "https://[2001:db8::443]"},
		{"URL", "https://one.northwind.example, two.northwind.example", ""},
		{"URL", "https://one.northwind.example,two.northwind.example", ""},
		{"URL", "https://*.northwind.example", ""},
		{"URL", "javascript:alert(1)", ""},
		{"URL", "file:///etc/passwd", ""},
		{"URL", "https://user:pw@northwind.example", ""},
		{"URL", "https://northwind.example:99999", ""},
		{"URL", "https://-northwind.example", ""},
		{"URL", "https://northwind.example/\nx", ""},
		{"URL", "-h", ""},
		{"URL", "", ""},
	} {
		got, err := NormalizeScopeTargetValue(tc.kind, tc.in)
		if got != tc.want || (err == nil) != (tc.want != "") {
			t.Errorf("%s %q = %q, %v; want %q", tc.kind, tc.in, got, err, tc.want)
		}
	}
}
