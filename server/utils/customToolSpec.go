package utils

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"regexp"
	"strconv"
	"strings"
)

const (
	maxCustomToolSpecBytes  = 64 * 1024
	maxCustomToolNameRunes  = 40
	maxCustomToolAboutRunes = 200
	maxCustomToolSettings   = 30
	maxCustomCommandChars   = 4096
	maxCustomCommandParts   = 64
	maxCustomMinutes        = 360
	maxCustomStepTitleRunes = 36
	maxCustomStepTools      = 20
	maxCustomResultsPerRun  = 50000
	maxCustomStdoutBytes    = 20 * 1024 * 1024
	maxCustomStderrBytes    = 1 * 1024 * 1024
	maxCustomLineBytes      = 64 * 1024
)

var (
	customSettingKeyRe  = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)
	customToolProgramRe = regexp.MustCompile(`^[A-Za-z0-9._/-]{1,128}$`)
	customToolSlugRe    = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)
	customPlaceholderRe = regexp.MustCompile(`\{([A-Za-z0-9_]+)\}`)
	customDigestHexRe   = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	customTagValRe      = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]{0,127}$`)
	customRepoPartRe    = regexp.MustCompile(`^[a-z0-9]+(?:[._-][a-z0-9]+)*$`)

	customReservedWords = map[string]bool{
		"targets": true,
		"target":  true,
		"header":  true,
		"rate":    true,
	}

	customAllowedRegistries = map[string]bool{
		"docker.io": true,
		"ghcr.io":   true,
		"quay.io":   true,
	}
)

// CustomToolSetting defines one author-declared user option on a custom tool.
type CustomToolSetting struct {
	Key     string      `json:"key"`
	Label   string      `json:"label"`
	Kind    string      `json:"kind"` // number | text | choice | switch
	Default interface{} `json:"default"`
	Min     *float64    `json:"min,omitempty"`
	Max     *float64    `json:"max,omitempty"`
	Options []string    `json:"options,omitempty"`
	Adds    string      `json:"adds,omitempty"`
	// Pre-split tokens for Kind == "switch", computed once on save.
	AddsParts []string `json:"adds_parts,omitempty"`
}

// CustomToolReadSpec describes how to extract result values from stdout.
type CustomToolReadSpec struct {
	Mode    string `json:"mode"` // lines | json | pattern
	Field   string `json:"field,omitempty"`
	Pattern string `json:"pattern,omitempty"`
}

// CustomToolSpec is the JSON wire/storage format of an ars0n-tool document.
type CustomToolSpec struct {
	Format   string              `json:"format,omitempty"`
	Version  int                 `json:"version,omitempty"`
	Name     string              `json:"name"`
	About    string              `json:"about,omitempty"`
	Image    string              `json:"image"`
	Program  string              `json:"program,omitempty"`
	Takes    string              `json:"takes"`
	Gives    string              `json:"gives"`
	Feed     string              `json:"feed,omitempty"` // file | each
	Command  string              `json:"command"`
	Settings []CustomToolSetting `json:"settings,omitempty"`
	Read     CustomToolReadSpec  `json:"read"`
	Minutes  int                 `json:"minutes,omitempty"`
	// Optional image metadata remembered from lookup (not required on import).
	SizeBytes int64 `json:"size_bytes,omitempty"`
}

// CommandPart is one pre-split argument or optional [header/rate] group stored in custom_tools.argv.
type CommandPart struct {
	Literal    string   `json:"lit,omitempty"`
	OptionalOn string   `json:"opt,omitempty"` // "" | "header" | "rate"
	GroupParts []string `json:"group,omitempty"`
}

// CustomToolWorkflows returns which workflow base types (company, wildcard, url) a (takes, gives) pair fits,
// or an error if the combination is not supported in this version.
func CustomToolWorkflows(takes, gives string) ([]string, error) {
	t := strings.ToLower(strings.TrimSpace(takes))
	g := strings.ToLower(strings.TrimSpace(gives))

	validTakes := map[string]bool{
		"target":           true,
		"company_name":     true,
		"network_ranges":   true,
		"root_domains":     true,
		"subdomains":       true,
		"live_web_servers": true,
		"endpoints":        true,
	}
	validGives := map[string]bool{
		"network_ranges":   true,
		"root_domains":     true,
		"subdomains":       true,
		"live_web_servers": true,
		"endpoints":        true,
		"findings":         true,
	}
	if !validTakes[t] {
		return nil, fmt.Errorf("unsupported takes kind %q", takes)
	}
	if !validGives[g] {
		return nil, fmt.Errorf("unsupported gives kind %q", gives)
	}

	takesWfs := map[string][]string{
		"target":           {"company", "wildcard", "url"},
		"company_name":     {"company"},
		"network_ranges":   {"company"},
		"root_domains":     {"company", "wildcard"},
		"subdomains":       {"wildcard"},
		"live_web_servers": {"company", "wildcard", "url"},
		"endpoints":        {"url"},
	}[t]

	givesWfs := map[string][]string{
		"network_ranges":   {"company"},
		"root_domains":     {"company"},
		"subdomains":       {"wildcard"},
		"live_web_servers": {"wildcard"}, // Company live_web_servers requires IP + port scan
		"endpoints":        {"url"},
		"findings":         {"company", "wildcard", "url"},
	}[g]

	gSet := make(map[string]bool, len(givesWfs))
	for _, w := range givesWfs {
		gSet[w] = true
	}
	var out []string
	for _, w := range takesWfs {
		if gSet[w] {
			out = append(out, w)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("takes %q and gives %q do not belong to the same workflow type", t, g)
	}
	return out, nil
}

// ParsePinnedImageSpec validates an image string in a tool spec.
// It accepts host/repo[:tag]@sha256:<64 hex> from docker.io, ghcr.io, or quay.io and returns
// both the normalized display reference (keeping tag if given) and the strict broker pinned ref
// (host/repo@sha256:<64 hex>, no tag).
func ParsePinnedImageSpec(raw string) (displayRef, pinnedRef, registry, digest string, err error) {
	s := strings.TrimSpace(raw)
	if s == "" || len(s) > 512 {
		return "", "", "", "", errors.New("image is required and must be at most 512 characters")
	}
	if strings.HasPrefix(s, "-") || strings.Contains(s, "://") {
		return "", "", "", "", errors.New("image must be a registry reference without a URL scheme or leading '-'")
	}
	for _, r := range s {
		if r <= 0x20 || r == 0x7f {
			return "", "", "", "", errors.New("image contains invalid whitespace or control characters")
		}
	}
	atIdx := strings.IndexByte(s, '@')
	if atIdx < 0 {
		return "", "", "", "", errors.New("image must be pinned with @sha256:<64 hex>; look it up first")
	}
	namePart := s[:atIdx]
	digest = s[atIdx+1:]
	if !customDigestHexRe.MatchString(digest) {
		return "", "", "", "", errors.New("image digest must be sha256:<64 lowercase hex>")
	}
	slashIdx := strings.IndexByte(namePart, '/')
	var host, pathAndTag string
	if slashIdx < 0 {
		host = "docker.io"
		pathAndTag = "library/" + namePart
	} else {
		first := namePart[:slashIdx]
		rest := namePart[slashIdx+1:]
		if first == "" || rest == "" {
			return "", "", "", "", errors.New("invalid image path")
		}
		if strings.Contains(first, ":") {
			return "", "", "", "", errors.New("registry ports are not allowed")
		}
		if net.ParseIP(strings.Trim(first, "[]")) != nil {
			return "", "", "", "", errors.New("IP address registries are not allowed")
		}
		if strings.Contains(first, ".") || first == "localhost" {
			host = strings.ToLower(first)
			pathAndTag = rest
		} else {
			host = "docker.io"
			pathAndTag = namePart
		}
	}
	if !customAllowedRegistries[host] {
		return "", "", "", "", fmt.Errorf("registry %q is not allowed; only docker.io, ghcr.io and quay.io are permitted", host)
	}
	repoPart := pathAndTag
	tag := ""
	if colonIdx := strings.IndexByte(pathAndTag, ':'); colonIdx >= 0 {
		repoPart = pathAndTag[:colonIdx]
		tag = pathAndTag[colonIdx+1:]
		if !customTagValRe.MatchString(tag) {
			return "", "", "", "", errors.New("invalid image tag")
		}
	}
	segs := strings.Split(repoPart, "/")
	if len(segs) == 0 || len(segs) > 6 {
		return "", "", "", "", errors.New("invalid image repository path")
	}
	for _, seg := range segs {
		if !customRepoPartRe.MatchString(seg) {
			return "", "", "", "", fmt.Errorf("invalid image repository segment %q", seg)
		}
	}
	if host == "docker.io" && len(segs) == 1 {
		repoPart = "library/" + repoPart
	}
	pinnedRef = host + "/" + repoPart + "@" + digest
	if tag != "" {
		displayRef = host + "/" + repoPart + ":" + tag + "@" + digest
	} else {
		displayRef = pinnedRef
	}
	return displayRef, pinnedRef, host, digest, nil
}

// splitSimpleArgs splits a command string on ASCII spaces/tabs while grouping single- and double-quoted
// stretches. Nothing else is special (no $, no backticks, no escapes, no shell).
func splitSimpleArgs(raw string) ([]string, error) {
	if len(raw) > maxCustomCommandChars {
		return nil, fmt.Errorf("command exceeds %d characters", maxCustomCommandChars)
	}
	var out []string
	var cur strings.Builder
	inToken := false
	var quote byte
	for i := 0; i < len(raw); i++ {
		ch := raw[i]
		if ch == 0 || ch == '\r' || ch == '\n' {
			return nil, errors.New("command cannot contain newlines or NUL bytes")
		}
		if quote != 0 {
			if ch == quote {
				quote = 0
			} else {
				cur.WriteByte(ch)
			}
			continue
		}
		if ch == '\'' || ch == '"' {
			quote = ch
			inToken = true
			continue
		}
		if ch == ' ' || ch == '\t' {
			if inToken {
				out = append(out, cur.String())
				cur.Reset()
				inToken = false
			}
			continue
		}
		cur.WriteByte(ch)
		inToken = true
	}
	if quote != 0 {
		return nil, errors.New("command has an unclosed quote")
	}
	if inToken {
		out = append(out, cur.String())
	}
	return out, nil
}

// SplitCommandTemplate parses raw command text into pre-split CommandParts, extracting optional
// [...] groups ONLY when the bracketed slice contains {header} or {rate}.
func SplitCommandTemplate(raw string) ([]CommandPart, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, errors.New("command is required")
	}
	if len(s) > maxCustomCommandChars {
		return nil, fmt.Errorf("command exceeds %d characters", maxCustomCommandChars)
	}

	var parts []CommandPart
	totalParts := 0

	// Walk raw string to isolate [...] spans outside quotes that contain {header} or {rate}.
	var seg strings.Builder
	flushSeg := func() error {
		text := strings.TrimSpace(seg.String())
		seg.Reset()
		if text == "" {
			return nil
		}
		toks, err := splitSimpleArgs(text)
		if err != nil {
			return err
		}
		for _, tok := range toks {
			parts = append(parts, CommandPart{Literal: tok})
			totalParts++
		}
		return nil
	}

	var quote byte
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if quote != 0 {
			seg.WriteByte(ch)
			if ch == quote {
				quote = 0
			}
			continue
		}
		if ch == '\'' || ch == '"' {
			quote = ch
			seg.WriteByte(ch)
			continue
		}
		if ch == '[' {
			// Look ahead for matching ']' outside quotes.
			closeIdx := -1
			var innerQuote byte
			for j := i + 1; j < len(s); j++ {
				c2 := s[j]
				if innerQuote != 0 {
					if c2 == innerQuote {
						innerQuote = 0
					}
					continue
				}
				if c2 == '\'' || c2 == '"' {
					innerQuote = c2
					continue
				}
				if c2 == ']' {
					closeIdx = j
					break
				}
			}
			if closeIdx > i+1 {
				inner := s[i+1 : closeIdx]
				hasHeader := strings.Contains(inner, "{header}")
				hasRate := strings.Contains(inner, "{rate}")
				if hasHeader && hasRate {
					return nil, errors.New("an optional [ ... ] group cannot mix {header} and {rate}; use two separate groups")
				}
				if hasHeader || hasRate {
					if err := flushSeg(); err != nil {
						return nil, err
					}
					gToks, err := splitSimpleArgs(inner)
					if err != nil {
						return nil, err
					}
					if len(gToks) > 0 {
						optKey := "header"
						if hasRate {
							optKey = "rate"
						}
						parts = append(parts, CommandPart{OptionalOn: optKey, GroupParts: gToks})
						totalParts += len(gToks)
					}
					i = closeIdx
					continue
				}
			}
		}
		seg.WriteByte(ch)
	}
	if quote != 0 {
		return nil, errors.New("command has an unclosed quote")
	}
	if err := flushSeg(); err != nil {
		return nil, err
	}

	if totalParts == 0 {
		return nil, errors.New("command has no arguments")
	}
	if totalParts > maxCustomCommandParts {
		return nil, fmt.Errorf("command has %d parts; limit is %d", totalParts, maxCustomCommandParts)
	}
	return parts, nil
}

// DecodeStrictCustomToolSpec parses JSON with DisallowUnknownFields and validates every rule in Section 2.
func DecodeStrictCustomToolSpec(raw []byte) (CustomToolSpec, []CommandPart, string, error) {
	if len(raw) == 0 || len(raw) > maxCustomToolSpecBytes {
		return CustomToolSpec{}, nil, "", fmt.Errorf("tool document must be between 1 and %d bytes", maxCustomToolSpecBytes)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var spec CustomToolSpec
	if err := dec.Decode(&spec); err != nil {
		return CustomToolSpec{}, nil, "", fmt.Errorf("invalid tool document: %w", err)
	}
	var trailing interface{}
	if err := dec.Decode(&trailing); err != io.EOF {
		return CustomToolSpec{}, nil, "", errors.New("unexpected trailing data in tool document")
	}
	return ValidateCustomToolSpec(spec)
}

// ValidateCustomToolSpec validates and normalizes a CustomToolSpec, returning the cleaned spec,
// its pre-split CommandParts, and its broker pinned image ref (host/repo@sha256:...).
func ValidateCustomToolSpec(spec CustomToolSpec) (CustomToolSpec, []CommandPart, string, error) {
	if spec.Format != "" && spec.Format != "ars0n-tool" {
		return CustomToolSpec{}, nil, "", fmt.Errorf("unsupported format %q (expected ars0n-tool)", spec.Format)
	}
	spec.Format = "ars0n-tool"
	if spec.Version == 0 {
		spec.Version = 1
	}
	if spec.Version != 1 {
		return CustomToolSpec{}, nil, "", fmt.Errorf("unsupported tool document version %d", spec.Version)
	}

	spec.Name = cleanPlainText(spec.Name, false)
	if n := len([]rune(spec.Name)); n < 1 || n > maxCustomToolNameRunes {
		return CustomToolSpec{}, nil, "", fmt.Errorf("name must be between 1 and %d characters", maxCustomToolNameRunes)
	}
	spec.About = cleanPlainText(spec.About, false)
	if len([]rune(spec.About)) > maxCustomToolAboutRunes {
		return CustomToolSpec{}, nil, "", fmt.Errorf("about cannot exceed %d characters", maxCustomToolAboutRunes)
	}

	displayImg, pinnedImg, _, _, err := ParsePinnedImageSpec(spec.Image)
	if err != nil {
		return CustomToolSpec{}, nil, "", err
	}
	spec.Image = displayImg

	spec.Program = strings.TrimSpace(spec.Program)
	if spec.Program != "" {
		if strings.HasPrefix(spec.Program, "-") || strings.Contains(spec.Program, "..") || !customToolProgramRe.MatchString(spec.Program) {
			return CustomToolSpec{}, nil, "", errors.New("program must match ^[A-Za-z0-9._/-]{1,128}$ and cannot start with '-' or contain '..'")
		}
	}

	spec.Takes = strings.ToLower(strings.TrimSpace(spec.Takes))
	spec.Gives = strings.ToLower(strings.TrimSpace(spec.Gives))
	if _, err := CustomToolWorkflows(spec.Takes, spec.Gives); err != nil {
		return CustomToolSpec{}, nil, "", err
	}

	spec.Feed = strings.ToLower(strings.TrimSpace(spec.Feed))
	if spec.Feed == "" {
		spec.Feed = "file"
	}
	if spec.Feed != "file" && spec.Feed != "each" {
		return CustomToolSpec{}, nil, "", fmt.Errorf("feed must be 'file' or 'each', got %q", spec.Feed)
	}

	if spec.Minutes == 0 {
		spec.Minutes = 30
	}
	if spec.Minutes < 1 || spec.Minutes > maxCustomMinutes {
		return CustomToolSpec{}, nil, "", fmt.Errorf("minutes must be between 1 and %d", maxCustomMinutes)
	}

	// Read spec validation.
	spec.Read.Mode = strings.ToLower(strings.TrimSpace(spec.Read.Mode))
	if spec.Read.Mode == "" {
		spec.Read.Mode = "lines"
	}
	switch spec.Read.Mode {
	case "lines":
		spec.Read.Field = ""
		spec.Read.Pattern = ""
	case "json":
		spec.Read.Field = strings.TrimSpace(spec.Read.Field)
		if spec.Read.Field == "" || len(spec.Read.Field) > 128 {
			return CustomToolSpec{}, nil, "", errors.New("read.field is required when read.mode is 'json'")
		}
		spec.Read.Pattern = ""
	case "pattern":
		if strings.TrimSpace(spec.Read.Pattern) == "" || len(spec.Read.Pattern) > 512 {
			return CustomToolSpec{}, nil, "", errors.New("read.pattern is required when read.mode is 'pattern'")
		}
		if _, rerr := regexp.Compile(spec.Read.Pattern); rerr != nil {
			return CustomToolSpec{}, nil, "", fmt.Errorf("read.pattern is not a valid regular expression: %w", rerr)
		}
		spec.Read.Field = ""
	default:
		return CustomToolSpec{}, nil, "", fmt.Errorf("read.mode must be 'lines', 'json' or 'pattern', got %q", spec.Read.Mode)
	}

	// Settings validation.
	if len(spec.Settings) > maxCustomToolSettings {
		return CustomToolSpec{}, nil, "", fmt.Errorf("settings has %d entries; limit is %d", len(spec.Settings), maxCustomToolSettings)
	}
	settingByKey := make(map[string]CustomToolSetting, len(spec.Settings))
	cleanedSettings := make([]CustomToolSetting, 0, len(spec.Settings))
	for _, st := range spec.Settings {
		key := strings.TrimSpace(st.Key)
		if !customSettingKeyRe.MatchString(key) {
			return CustomToolSpec{}, nil, "", fmt.Errorf("setting key %q must match ^[a-z][a-z0-9_]{0,31}$", st.Key)
		}
		if customReservedWords[key] {
			return CustomToolSpec{}, nil, "", fmt.Errorf("setting key %q is a reserved built-in word", key)
		}
		if _, dup := settingByKey[key]; dup {
			return CustomToolSpec{}, nil, "", fmt.Errorf("duplicate setting key %q", key)
		}
		label := cleanPlainText(st.Label, false)
		if len([]rune(label)) < 1 || len([]rune(label)) > 80 {
			return CustomToolSpec{}, nil, "", fmt.Errorf("setting %q requires a label between 1 and 80 characters", key)
		}
		kind := strings.ToLower(strings.TrimSpace(st.Kind))
		cs := CustomToolSetting{
			Key:   key,
			Label: label,
			Kind:  kind,
		}
		if st.Default == nil {
			return CustomToolSpec{}, nil, "", fmt.Errorf("setting %q must have a default value", key)
		}
		switch kind {
		case "number":
			num, ok := toFiniteFloat(st.Default)
			if !ok {
				return CustomToolSpec{}, nil, "", fmt.Errorf("number setting %q default must be a finite number", key)
			}
			if st.Min != nil {
				if math.IsNaN(*st.Min) || math.IsInf(*st.Min, 0) {
					return CustomToolSpec{}, nil, "", fmt.Errorf("number setting %q min must be finite", key)
				}
				v := *st.Min
				cs.Min = &v
			}
			if st.Max != nil {
				if math.IsNaN(*st.Max) || math.IsInf(*st.Max, 0) {
					return CustomToolSpec{}, nil, "", fmt.Errorf("number setting %q max must be finite", key)
				}
				v := *st.Max
				cs.Max = &v
			}
			if cs.Min != nil && cs.Max != nil && *cs.Min > *cs.Max {
				return CustomToolSpec{}, nil, "", fmt.Errorf("number setting %q min exceeds max", key)
			}
			if cs.Min != nil && num < *cs.Min {
				return CustomToolSpec{}, nil, "", fmt.Errorf("number setting %q default is below min", key)
			}
			if cs.Max != nil && num > *cs.Max {
				return CustomToolSpec{}, nil, "", fmt.Errorf("number setting %q default is above max", key)
			}
			cs.Default = num

		case "text":
			sv, ok := st.Default.(string)
			if !ok {
				return CustomToolSpec{}, nil, "", fmt.Errorf("text setting %q default must be a string", key)
			}
			if len(sv) > 1024 || strings.IndexByte(sv, 0) >= 0 {
				return CustomToolSpec{}, nil, "", fmt.Errorf("text setting %q default is invalid", key)
			}
			cs.Default = sv

		case "choice":
			if len(st.Options) == 0 || len(st.Options) > 50 {
				return CustomToolSpec{}, nil, "", fmt.Errorf("choice setting %q must declare 1 to 50 options", key)
			}
			opts := make([]string, 0, len(st.Options))
			optSet := make(map[string]bool, len(st.Options))
			for _, o := range st.Options {
				oc := cleanPlainText(o, false)
				if oc == "" || len(oc) > 128 {
					return CustomToolSpec{}, nil, "", fmt.Errorf("choice setting %q has an invalid option", key)
				}
				if !optSet[oc] {
					optSet[oc] = true
					opts = append(opts, oc)
				}
			}
			sv, ok := st.Default.(string)
			if !ok || !optSet[sv] {
				return CustomToolSpec{}, nil, "", fmt.Errorf("choice setting %q default must match one of its options", key)
			}
			cs.Options = opts
			cs.Default = sv

		case "switch":
			bv, ok := st.Default.(bool)
			if !ok {
				return CustomToolSpec{}, nil, "", fmt.Errorf("switch setting %q default must be true or false", key)
			}
			adds := strings.TrimSpace(st.Adds)
			if adds == "" {
				return CustomToolSpec{}, nil, "", fmt.Errorf("switch setting %q requires non-empty adds text", key)
			}
			addsParts, aerr := splitSimpleArgs(adds)
			if aerr != nil || len(addsParts) == 0 || len(addsParts) > 16 {
				return CustomToolSpec{}, nil, "", fmt.Errorf("switch setting %q has invalid adds text", key)
			}
			cs.Default = bv
			cs.Adds = adds
			cs.AddsParts = addsParts

		default:
			return CustomToolSpec{}, nil, "", fmt.Errorf("setting %q has unsupported kind %q (must be number, text, choice or switch)", key, st.Kind)
		}
		settingByKey[key] = cs
		cleanedSettings = append(cleanedSettings, cs)
	}
	spec.Settings = cleanedSettings

	// Split command and verify all {word} placeholders.
	argv, err := SplitCommandTemplate(spec.Command)
	if err != nil {
		return CustomToolSpec{}, nil, "", err
	}

	targetsCount := 0
	targetCount := 0
	checkToken := func(tok string) error {
		// Reject malformed unclosed/nested braces only when naming words, and check all {word} matches.
		matches := customPlaceholderRe.FindAllStringSubmatch(tok, -1)
		for _, m := range matches {
			word := m[1]
			switch word {
			case "targets":
				targetsCount++
			case "target":
				targetCount++
			case "header", "rate":
				// Built-in optional words.
			default:
				if _, ok := settingByKey[word]; !ok {
					return fmt.Errorf("command references unknown word {%s}", word)
				}
			}
		}
		return nil
	}

	for _, p := range argv {
		if p.OptionalOn != "" {
			for _, gp := range p.GroupParts {
				if err := checkToken(gp); err != nil {
					return CustomToolSpec{}, nil, "", err
				}
			}
		} else {
			if err := checkToken(p.Literal); err != nil {
				return CustomToolSpec{}, nil, "", err
			}
		}
	}

	if spec.Feed == "file" {
		if targetsCount != 1 {
			return CustomToolSpec{}, nil, "", errors.New("command with feed 'file' must include {targets} exactly once")
		}
		if targetCount > 0 {
			return CustomToolSpec{}, nil, "", errors.New("command with feed 'file' cannot use {target}; use {targets} or change feed to 'each'")
		}
	} else {
		if targetCount < 1 {
			return CustomToolSpec{}, nil, "", errors.New("command with feed 'each' must include {target}")
		}
		if targetsCount > 0 {
			return CustomToolSpec{}, nil, "", errors.New("command with feed 'each' cannot use {targets}; use {target} or change feed to 'file'")
		}
	}

	return spec, argv, pinnedImg, nil
}

func toFiniteFloat(v interface{}) (float64, bool) {
	switch x := v.(type) {
	case float64:
		return x, !math.IsNaN(x) && !math.IsInf(x, 0)
	case int:
		return float64(x), true
	case int64:
		return float64(x), true
	case json.Number:
		f, err := x.Float64()
		return f, err == nil && !math.IsNaN(f) && !math.IsInf(f, 0)
	case string:
		f, err := strconv.ParseFloat(strings.TrimSpace(x), 64)
		return f, err == nil && !math.IsNaN(f) && !math.IsInf(f, 0)
	default:
		return 0, false
	}
}

func formatNumberSetting(f float64) string {
	if math.Trunc(f) == f && math.Abs(f) < 1e15 {
		return strconv.FormatInt(int64(f), 10)
	}
	return strconv.FormatFloat(f, 'f', -1, 64)
}

// ValidateCustomToolSettingValues checks user-supplied setting overrides against the tool spec
// and returns normalized values merged with defaults.
func ValidateCustomToolSettingValues(spec CustomToolSpec, overrides map[string]interface{}) (map[string]interface{}, error) {
	out := make(map[string]interface{}, len(spec.Settings))
	byKey := make(map[string]CustomToolSetting, len(spec.Settings))
	for _, st := range spec.Settings {
		byKey[st.Key] = st
		out[st.Key] = st.Default
	}
	for k, raw := range overrides {
		st, ok := byKey[k]
		if !ok {
			return nil, fmt.Errorf("unknown setting %q", k)
		}
		if raw == nil {
			continue
		}
		switch st.Kind {
		case "number":
			f, ok := toFiniteFloat(raw)
			if !ok {
				return nil, fmt.Errorf("%s must be a number", k)
			}
			if st.Min != nil && f < *st.Min {
				return nil, fmt.Errorf("%s must be at least %s", k, formatNumberSetting(*st.Min))
			}
			if st.Max != nil && f > *st.Max {
				return nil, fmt.Errorf("%s must be at most %s", k, formatNumberSetting(*st.Max))
			}
			out[k] = f
		case "text":
			sv, ok := raw.(string)
			if !ok {
				return nil, fmt.Errorf("%s must be text", k)
			}
			if len(sv) > 1024 || strings.IndexByte(sv, 0) >= 0 {
				return nil, fmt.Errorf("%s is too long or contains a NUL byte", k)
			}
			out[k] = sv
		case "choice":
			sv, ok := raw.(string)
			if !ok {
				return nil, fmt.Errorf("%s must be one of %s", k, strings.Join(st.Options, ", "))
			}
			found := false
			for _, o := range st.Options {
				if o == sv {
					found = true
					break
				}
			}
			if !found {
				return nil, fmt.Errorf("%s must be one of %s", k, strings.Join(st.Options, ", "))
			}
			out[k] = sv
		case "switch":
			switch b := raw.(type) {
			case bool:
				out[k] = b
			case string:
				if b == "true" {
					out[k] = true
				} else if b == "false" {
					out[k] = false
				} else {
					return nil, fmt.Errorf("%s must be true or false", k)
				}
			default:
				return nil, fmt.Errorf("%s must be true or false", k)
			}
		}
	}
	return out, nil
}

// SavedCustomToolSettings keeps the values saved on a step that the tool still accepts. A tool can be
// changed after a step was set up, so a setting may be gone or have new limits by now. Those fall back to
// the tool's default instead of blocking the run and every later save of the workflow.
func SavedCustomToolSettings(spec CustomToolSpec, saved map[string]interface{}) map[string]interface{} {
	out := make(map[string]interface{}, len(saved))
	for k, v := range saved {
		if v == nil {
			continue
		}
		if _, err := ValidateCustomToolSettingValues(spec, map[string]interface{}{k: v}); err == nil {
			out[k] = v
		}
	}
	return out
}

// CommandRenderVars carries per-run built-in substitution values.
type CommandRenderVars struct {
	TargetsFile  string // "/ars0n/targets.txt"
	SingleTarget string
	HeaderLine   string // empty when no header
	RateRPS      int    // 0 when no rate limit
	RedactHeader bool   // true when building stored history copy so secrets are never persisted
}

// RenderCommandArgs fills placeholders inside pre-split CommandParts without ever re-splitting
// user-supplied values. Setting values with spaces, quotes, ;, $(...) or leading '-' remain one
// single argument in the returned argv slice.
func RenderCommandArgs(
	argv []CommandPart,
	settings []CustomToolSetting,
	values map[string]interface{},
	vars CommandRenderVars,
) ([]string, error) {
	byKey := make(map[string]CustomToolSetting, len(settings))
	for _, st := range settings {
		byKey[st.Key] = st
	}

	fillToken := func(tok string) ([]string, error) {
		// Special case: a token that is purely {switch_key} expands to that switch's pre-split adds_parts (or nothing if off).
		if strings.HasPrefix(tok, "{") && strings.HasSuffix(tok, "}") && strings.Count(tok, "{") == 1 && strings.Count(tok, "}") == 1 {
			key := tok[1 : len(tok)-1]
			if st, ok := byKey[key]; ok && st.Kind == "switch" {
				on, _ := values[key].(bool)
				if !on {
					return nil, nil
				}
				parts := st.AddsParts
				if len(parts) == 0 && st.Adds != "" {
					var err error
					parts, err = splitSimpleArgs(st.Adds)
					if err != nil {
						return nil, err
					}
				}
				cp := make([]string, len(parts))
				copy(cp, parts)
				return cp, nil
			}
		}

		var renderErr error
		replaced := customPlaceholderRe.ReplaceAllStringFunc(tok, func(match string) string {
			word := match[1 : len(match)-1]
			switch word {
			case "targets":
				if vars.TargetsFile != "" {
					return vars.TargetsFile
				}
				return "/ars0n/targets.txt"
			case "target":
				return vars.SingleTarget
			case "header":
				if vars.RedactHeader {
					return "{header}"
				}
				return vars.HeaderLine
			case "rate":
				if vars.RateRPS > 0 {
					return strconv.Itoa(vars.RateRPS)
				}
				return ""
			default:
				st, ok := byKey[word]
				if !ok {
					renderErr = fmt.Errorf("unknown placeholder {%s}", word)
					return ""
				}
				v := values[word]
				switch st.Kind {
				case "number":
					f, _ := toFiniteFloat(v)
					return formatNumberSetting(f)
				case "text", "choice":
					sv, _ := v.(string)
					return sv
				case "switch":
					on, _ := v.(bool)
					if on {
						return st.Adds
					}
					return ""
				}
				return ""
			}
		})
		if renderErr != nil {
			return nil, renderErr
		}
		return []string{replaced}, nil
	}

	out := make([]string, 0, len(argv))
	for _, p := range argv {
		if p.OptionalOn != "" {
			if p.OptionalOn == "header" && vars.HeaderLine == "" {
				continue
			}
			if p.OptionalOn == "rate" && vars.RateRPS <= 0 {
				continue
			}
			for _, gp := range p.GroupParts {
				filled, err := fillToken(gp)
				if err != nil {
					return nil, err
				}
				out = append(out, filled...)
			}
			continue
		}
		filled, err := fillToken(p.Literal)
		if err != nil {
			return nil, err
		}
		out = append(out, filled...)
	}
	return out, nil
}

// MakeCustomToolSlug turns a tool name into a clean lowercase slug.
func MakeCustomToolSlug(name string) string {
	var b strings.Builder
	lastDash := false
	for _, r := range strings.ToLower(strings.TrimSpace(name)) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			lastDash = false
		} else if !lastDash && b.Len() > 0 {
			b.WriteByte('-')
			lastDash = true
		}
		if b.Len() >= 48 {
			break
		}
	}
	s := strings.Trim(b.String(), "-")
	if s == "" {
		return "tool"
	}
	return s
}

// CustomOutputReader parses streamed tool stdout according to lines, json, or pattern mode while
// enforcing the output, error, line-length, and result-count ceilings.
type CustomOutputReader struct {
	mode       string
	fieldPath  []string
	re         *regexp.Regexp
	onLimit    func(reason string)
	onItem     func(val string)
	seen       map[string]struct{}
	lineBuf    bytes.Buffer
	lineTooBig bool

	StdoutBuf   bytes.Buffer
	StderrBuf   bytes.Buffer
	StdoutBytes int
	StderrBytes int
	ItemCount   int
	LimitReason string
	LimitHit    bool
}

func NewCustomOutputReader(readSpec CustomToolReadSpec, onItem func(string), onLimit func(string)) (*CustomOutputReader, error) {
	r := &CustomOutputReader{
		mode:    readSpec.Mode,
		onItem:  onItem,
		onLimit: onLimit,
		seen:    make(map[string]struct{}),
	}
	if r.mode == "" {
		r.mode = "lines"
	}
	if r.mode == "json" {
		for _, part := range strings.Split(strings.TrimSpace(readSpec.Field), ".") {
			if p := strings.TrimSpace(part); p != "" {
				r.fieldPath = append(r.fieldPath, p)
			}
		}
		if len(r.fieldPath) == 0 {
			return nil, errors.New("json mode requires a field name")
		}
	}
	if r.mode == "pattern" {
		compiled, err := regexp.Compile(readSpec.Pattern)
		if err != nil {
			return nil, err
		}
		r.re = compiled
	}
	return r, nil
}

func (r *CustomOutputReader) tripLimit(reason string) {
	if r.LimitHit {
		return
	}
	r.LimitHit = true
	r.LimitReason = reason
	if r.onLimit != nil {
		r.onLimit(reason)
	}
}

func (r *CustomOutputReader) WriteStderr(chunk []byte) {
	if len(chunk) == 0 {
		return
	}
	rem := maxCustomStderrBytes - r.StderrBytes
	if rem > 0 {
		take := len(chunk)
		if take > rem {
			take = rem
		}
		r.StderrBuf.Write(chunk[:take])
		r.StderrBytes += take
	}
	if r.StderrBytes >= maxCustomStderrBytes && len(chunk) > rem {
		r.tripLimit("Stopped because the tool wrote more than 1 MB of error text.")
	}
}

func (r *CustomOutputReader) WriteStdout(chunk []byte) {
	if len(chunk) == 0 || r.LimitHit {
		return
	}
	rem := maxCustomStdoutBytes - r.StdoutBytes
	if rem <= 0 {
		r.tripLimit("Stopped because the tool printed more than 20 MB of output.")
		return
	}
	overCap := false
	if len(chunk) > rem {
		chunk = chunk[:rem]
		overCap = true
	}
	r.StdoutBuf.Write(chunk)
	r.StdoutBytes += len(chunk)

	for _, b := range chunk {
		if b == '\n' {
			if !r.lineTooBig {
				r.processLine(r.lineBuf.String())
			}
			r.lineBuf.Reset()
			r.lineTooBig = false
			if r.LimitHit {
				return
			}
			continue
		}
		if r.lineTooBig {
			continue
		}
		if r.lineBuf.Len() >= maxCustomLineBytes {
			r.lineTooBig = true
			r.lineBuf.Reset()
			r.tripLimit("Stopped because the tool printed a line longer than 64 KB.")
			return
		}
		r.lineBuf.WriteByte(b)
	}

	if overCap {
		r.tripLimit("Stopped because the tool printed more than 20 MB of output.")
	}
}

func (r *CustomOutputReader) Flush() {
	if r.lineBuf.Len() > 0 && !r.lineTooBig && !r.LimitHit {
		r.processLine(r.lineBuf.String())
	}
	r.lineBuf.Reset()
	r.lineTooBig = false
}

func (r *CustomOutputReader) emit(raw string) {
	v := strings.TrimSpace(storableText(raw))
	if v == "" {
		return
	}
	if _, dup := r.seen[v]; dup {
		return
	}
	if r.ItemCount >= maxCustomResultsPerRun {
		r.tripLimit("Stopped after keeping 50,000 results.")
		return
	}
	r.seen[v] = struct{}{}
	r.ItemCount++
	if r.onItem != nil {
		r.onItem(v)
	}
}

func (r *CustomOutputReader) processLine(rawLine string) {
	line := strings.TrimRight(rawLine, "\r")
	trimmed := strings.TrimSpace(line)
	if trimmed == "" {
		return
	}

	switch r.mode {
	case "lines":
		r.emit(trimmed)

	case "json":
		var obj interface{}
		if err := json.Unmarshal([]byte(trimmed), &obj); err != nil {
			return // Broken JSON line: skip cleanly without crashing.
		}
		cur := obj
		for _, key := range r.fieldPath {
			m, ok := cur.(map[string]interface{})
			if !ok {
				return
			}
			cur, ok = m[key]
			if !ok || cur == nil {
				return
			}
		}
		switch val := cur.(type) {
		case string:
			r.emit(val)
		case []interface{}:
			for _, elem := range val {
				if s, ok := elem.(string); ok {
					r.emit(s)
					if r.LimitHit {
						return
					}
				}
			}
		case float64:
			r.emit(formatNumberSetting(val))
		}

	case "pattern":
		m := r.re.FindStringSubmatch(trimmed)
		if len(m) == 0 {
			return
		}
		if len(m) > 1 {
			r.emit(m[1])
		} else {
			r.emit(m[0])
		}
	}
}
