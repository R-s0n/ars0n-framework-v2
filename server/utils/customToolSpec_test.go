package utils

import (
	"bytes"
	"strings"
	"testing"
)

const testPinnedTLSX = "docker.io/projectdiscovery/tlsx:v1.5.0@sha256:6ee6a07c5a633149d5e0482c6df654c9975be97bb7733ec91faaa72a7940295b"

func TestCommandSplittingQuotesOptionalGroupsAndInjectionSafety(t *testing.T) {
	specJSON := `{
		"format": "ars0n-tool",
		"version": 1,
		"name": "tlsx",
		"about": "Reads the names on each server's certificate.",
		"image": "` + testPinnedTLSX + `",
		"takes": "subdomains",
		"gives": "subdomains",
		"feed": "file",
		"command": "-l {targets} -san -ro [-H {header}] [-rl {rate}] -tag 'hello world' -re [a-z]+ -p {port} {verbose}",
		"settings": [
			{"key": "port", "label": "Port", "kind": "text", "default": "443"},
			{"key": "verbose", "label": "Verbose", "kind": "switch", "default": false, "adds": "-v -debug"}
		],
		"read": {"mode": "lines"},
		"minutes": 30
	}`

	spec, argv, pinned, err := DecodeStrictCustomToolSpec([]byte(specJSON))
	if err != nil {
		t.Fatalf("DecodeStrictCustomToolSpec failed: %v", err)
	}
	if pinned != "docker.io/projectdiscovery/tlsx@sha256:6ee6a07c5a633149d5e0482c6df654c9975be97bb7733ec91faaa72a7940295b" {
		t.Fatalf("pinned = %q", pinned)
	}

	// 1. No header, no rate, switch off: optional groups disappear, [a-z]+ stays literal, quoted literal stays one arg.
	baseVals, err := ValidateCustomToolSettingValues(spec, nil)
	if err != nil {
		t.Fatal(err)
	}
	gotBase, err := RenderCommandArgs(argv, spec.Settings, baseVals, CommandRenderVars{
		TargetsFile: "/ars0n/targets.txt",
	})
	if err != nil {
		t.Fatal(err)
	}
	wantBase := []string{"-l", "/ars0n/targets.txt", "-san", "-ro", "-tag", "hello world", "-re", "[a-z]+", "-p", "443"}
	if strings.Join(gotBase, "\x00") != strings.Join(wantBase, "\x00") {
		t.Fatalf("gotBase = %#v\nwant    = %#v", gotBase, wantBase)
	}

	// 2. Hostile setting values (spaces, quotes, ;, $(...), leading '-') MUST stay one single argument -> exact same arg count!
	hostileValues := []string{
		"",
		"443 8443 --privileged",
		`"443" '8443'`,
		"443; rm -rf /",
		"$(id) `whoami` $HOME",
		"-evil --flag=1",
	}
	for _, hv := range hostileValues {
		vals, err := ValidateCustomToolSettingValues(spec, map[string]interface{}{"port": hv})
		if err != nil {
			t.Fatalf("ValidateCustomToolSettingValues(%q): %v", hv, err)
		}
		got, err := RenderCommandArgs(argv, spec.Settings, vals, CommandRenderVars{
			TargetsFile: "/ars0n/targets.txt",
		})
		if err != nil {
			t.Fatalf("RenderCommandArgs(%q): %v", hv, err)
		}
		if len(got) != len(wantBase) {
			t.Fatalf("hostile value %q changed arg count from %d to %d: %#v", hv, len(wantBase), len(got), got)
		}
		if got[len(got)-1] != hv {
			t.Fatalf("hostile value %q mutated to %q", hv, got[len(got)-1])
		}
	}

	// 3. Header + rate + switch on: optional groups appear, switch expands pre-split parts, RedactHeader keeps {header}.
	valsOn, _ := ValidateCustomToolSettingValues(spec, map[string]interface{}{"verbose": true})
	gotFull, err := RenderCommandArgs(argv, spec.Settings, valsOn, CommandRenderVars{
		TargetsFile: "/ars0n/targets.txt",
		HeaderLine:  "X-Scope-Token: secret-value",
		RateRPS:     25,
	})
	if err != nil {
		t.Fatal(err)
	}
	wantFull := []string{
		"-l", "/ars0n/targets.txt", "-san", "-ro",
		"-H", "X-Scope-Token: secret-value",
		"-rl", "25",
		"-tag", "hello world", "-re", "[a-z]+", "-p", "443",
		"-v", "-debug",
	}
	if strings.Join(gotFull, "\x00") != strings.Join(wantFull, "\x00") {
		t.Fatalf("gotFull = %#v\nwant    = %#v", gotFull, wantFull)
	}

	gotRedacted, err := RenderCommandArgs(argv, spec.Settings, valsOn, CommandRenderVars{
		TargetsFile:  "/ars0n/targets.txt",
		HeaderLine:   "X-Scope-Token: secret-value",
		RateRPS:      25,
		RedactHeader: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.Join(gotRedacted, " "), "secret-value") {
		t.Fatalf("redacted command leaked secret header: %#v", gotRedacted)
	}
	if !strings.Contains(strings.Join(gotRedacted, " "), "{header}") {
		t.Fatalf("redacted command missing {header} placeholder: %#v", gotRedacted)
	}
}

func TestCustomToolSpecRejectsInvalidFieldsAndPlaceholders(t *testing.T) {
	badSpecs := []struct {
		name string
		raw  string
	}{
		{"unknown field", `{"name":"x","image":"` + testPinnedTLSX + `","takes":"subdomains","gives":"subdomains","command":"-l {targets}","read":{"mode":"lines"},"extra":1}`},
		{"unknown placeholder", `{"name":"x","image":"` + testPinnedTLSX + `","takes":"subdomains","gives":"subdomains","command":"-l {targets} {ghost}","read":{"mode":"lines"}}`},
		{"missing targets for file feed", `{"name":"x","image":"` + testPinnedTLSX + `","takes":"subdomains","gives":"subdomains","feed":"file","command":"-u {target}","read":{"mode":"lines"}}`},
		{"attack vectors refused", `{"name":"x","image":"` + testPinnedTLSX + `","takes":"attack_vectors","gives":"findings","command":"-l {targets}","read":{"mode":"lines"}}`},
		{"gives target refused", `{"name":"x","image":"` + testPinnedTLSX + `","takes":"subdomains","gives":"target","command":"-l {targets}","read":{"mode":"lines"}}`},
		{"company live web servers refused", `{"name":"x","image":"` + testPinnedTLSX + `","takes":"network_ranges","gives":"live_web_servers","command":"-l {targets}","read":{"mode":"lines"}}`},
		{"reserved setting key", `{"name":"x","image":"` + testPinnedTLSX + `","takes":"subdomains","gives":"subdomains","command":"-l {targets}","settings":[{"key":"header","label":"H","kind":"text","default":"a"}],"read":{"mode":"lines"}}`},
		{"bad regex", `{"name":"x","image":"` + testPinnedTLSX + `","takes":"subdomains","gives":"subdomains","command":"-l {targets}","read":{"mode":"pattern","pattern":"[unclosed"}}`},
		{"unpinned image", `{"name":"x","image":"docker.io/projectdiscovery/tlsx:v1.5.0","takes":"subdomains","gives":"subdomains","command":"-l {targets}","read":{"mode":"lines"}}`},
		{"unclosed quote", `{"name":"x","image":"` + testPinnedTLSX + `","takes":"subdomains","gives":"subdomains","command":"-l {targets} \"oops","read":{"mode":"lines"}}`},
		{"bad program", `{"name":"x","image":"` + testPinnedTLSX + `","program":"--evil","takes":"subdomains","gives":"subdomains","command":"-l {targets}","read":{"mode":"lines"}}`},
	}
	for _, tc := range badSpecs {
		if _, _, _, err := DecodeStrictCustomToolSpec([]byte(tc.raw)); err == nil {
			t.Errorf("%s: expected validation error, got nil", tc.name)
		}
	}
}

func TestCustomOutputReaderModesEdgeCasesAndLimits(t *testing.T) {
	// 1. lines mode: Windows CRLF, blank lines, duplicates, no trailing newline.
	var got []string
	r, err := NewCustomOutputReader(CustomToolReadSpec{Mode: "lines"}, func(v string) { got = append(got, v) }, nil)
	if err != nil {
		t.Fatal(err)
	}
	r.WriteStdout([]byte("a.northwind.example\r\n\r\nb.northwind.example\r\na.northwind.example\nc.northwind.example"))
	r.Flush()
	if strings.Join(got, ",") != "a.northwind.example,b.northwind.example,c.northwind.example" {
		t.Fatalf("lines mode got %v", got)
	}

	// 2. json mode: dotted field, array values, broken JSON line skipped safely.
	got = nil
	rj, err := NewCustomOutputReader(CustomToolReadSpec{Mode: "json", Field: "tls.san"}, func(v string) { got = append(got, v) }, nil)
	if err != nil {
		t.Fatal(err)
	}
	rj.WriteStdout([]byte("not json at all\n{\"tls\":{\"san\":[\"api.northwind.example\",\"www.northwind.example\"]}}\n{\"tls\":{\"san\":\"vpn.northwind.example\"}}"))
	rj.Flush()
	if strings.Join(got, ",") != "api.northwind.example,www.northwind.example,vpn.northwind.example" {
		t.Fatalf("json mode got %v", got)
	}

	// 3. pattern mode with capturing group 1 and without capturing group.
	got = nil
	rp, err := NewCustomOutputReader(CustomToolReadSpec{Mode: "pattern", Pattern: `host=([a-z0-9.-]+)`}, func(v string) { got = append(got, v) }, nil)
	if err != nil {
		t.Fatal(err)
	}
	rp.WriteStdout([]byte("junk\nfound host=app.northwind.example ok\n"))
	rp.Flush()
	if strings.Join(got, ",") != "app.northwind.example" {
		t.Fatalf("pattern group1 got %v", got)
	}

	got = nil
	rp2, err := NewCustomOutputReader(CustomToolReadSpec{Mode: "pattern", Pattern: `[a-z0-9.-]+\.northwind\.example`}, func(v string) { got = append(got, v) }, nil)
	if err != nil {
		t.Fatal(err)
	}
	rp2.WriteStdout([]byte("hit shop.northwind.example now"))
	rp2.Flush()
	if strings.Join(got, ",") != "shop.northwind.example" {
		t.Fatalf("pattern whole match got %v", got)
	}

	// 4. Line > 64 KB limit.
	limitTriggered := ""
	rLine, _ := NewCustomOutputReader(CustomToolReadSpec{Mode: "lines"}, nil, func(reason string) { limitTriggered = reason })
	rLine.WriteStdout(bytes.Repeat([]byte("a"), maxCustomLineBytes+10))
	if !rLine.LimitHit || !strings.Contains(limitTriggered, "64 KB") {
		t.Fatalf("64 KB line limit not tripped: hit=%v reason=%q", rLine.LimitHit, limitTriggered)
	}

	// 5. Stderr > 1 MB limit.
	limitTriggered = ""
	rErr, _ := NewCustomOutputReader(CustomToolReadSpec{Mode: "lines"}, nil, func(reason string) { limitTriggered = reason })
	rErr.WriteStderr(bytes.Repeat([]byte("e"), maxCustomStderrBytes+100))
	if !rErr.LimitHit || !strings.Contains(limitTriggered, "1 MB") {
		t.Fatalf("1 MB stderr limit not tripped: hit=%v reason=%q", rErr.LimitHit, limitTriggered)
	}

	// 6. Stdout > 20 MB limit.
	limitTriggered = ""
	rOut, _ := NewCustomOutputReader(CustomToolReadSpec{Mode: "lines"}, nil, func(reason string) { limitTriggered = reason })
	chunk := bytes.Repeat([]byte("x\n"), 500000) // 1 MB per write
	for i := 0; i < 22 && !rOut.LimitHit; i++ {
		rOut.WriteStdout(chunk)
	}
	if !rOut.LimitHit || !strings.Contains(limitTriggered, "20 MB") {
		t.Fatalf("20 MB stdout limit not tripped: hit=%v reason=%q", rOut.LimitHit, limitTriggered)
	}

	// 7. Result count > 50,000 limit.
	limitTriggered = ""
	rCount, _ := NewCustomOutputReader(CustomToolReadSpec{Mode: "lines"}, nil, func(reason string) { limitTriggered = reason })
	var sb strings.Builder
	for i := 0; i < maxCustomResultsPerRun+5; i++ {
		sb.WriteString("s")
		sb.WriteString(formatNumberSetting(float64(i)))
		sb.WriteByte('\n')
	}
	rCount.WriteStdout([]byte(sb.String()))
	if !rCount.LimitHit || rCount.ItemCount != maxCustomResultsPerRun || !strings.Contains(limitTriggered, "50,000") {
		t.Fatalf("50,000 results limit: hit=%v count=%d reason=%q", rCount.LimitHit, rCount.ItemCount, limitTriggered)
	}
}
