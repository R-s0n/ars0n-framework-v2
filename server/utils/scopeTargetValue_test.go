package utils

import "testing"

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
		{"Wildcard", "*.10.0.0.1", ""},
		{"Wildcard", "-h", ""},
		{"URL", "https://app.northwind.example:8443/a?b=c", "https://app.northwind.example:8443/a?b=c"},
		{"URL", "http://192.0.2.10:3000", "http://192.0.2.10:3000"},
		{"URL", "http://[2001:db8::1]:3000/", "http://[2001:db8::1]:3000/"},
		{"URL", "app.northwind.example", "app.northwind.example"},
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
