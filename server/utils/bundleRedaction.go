package utils

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strings"
)

const (
	redactedPlaceholder = "[REDACTED]"
	// Exports write [REDACTED-1a2b3c4d5e]. See exportRedactor.mark.
	redactedMarkPrefix = "[REDACTED"
)

// shouldRedactSecrets defaults to true when the caller omits redact_secrets.
func shouldRedactSecrets(flag *bool) bool {
	return flag == nil || *flag
}

var (
	// HTTP header lines carrying auth credentials or session cookies.
	reSensitiveHeaderLine = regexp.MustCompile(`(?im)^([ \t]*(?:authorization|proxy-authorization|cookie|set-cookie|x-api-key|x-auth-token|x-csrf-token|x-xsrf-token|x-session-token|api-key)[ \t]*:[ \t]*)(.+)$`)
	// CLI flags carrying auth headers, cookies, or credentials in stored tool commands.
	reSensitiveCLIFlag = regexp.MustCompile(`(?i)(-(?:H|-header|b|-cookie|-auth|-token|-api-key)\s+["']?(?:(?:authorization|proxy-authorization|cookie|x-api-key|x-auth-token)\s*:\s*)?)([^"'\r\n]+)`)
	// Raw Bearer tokens and JWTs embedded in strings, commands, or request/response blobs.
	reBearerToken = regexp.MustCompile(`(?i)\b(Bearer\s+)[A-Za-z0-9._~+/=-]{12,}`)
	reJWTToken    = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b`)
)

// RedactCommandSecrets scrubs CLI auth flags (-H, --cookie, --auth, --token), Bearer tokens, and
// JWTs from a command string before persisting it to a scan status table or log.
func RedactCommandSecrets(cmd string) string {
	return scrubSecretString(cmd)
}

const credentialWords = `auth|cookie|token|secret|api-?key|session|csrf|xsrf|passw`

var (
	reCredentialName = regexp.MustCompile(`(?i)` + credentialWords)
	// A header with such a name that starts a line, to the end of that line.
	reCredentialLine = regexp.MustCompile(`(?im)^([ \t]*[a-z0-9_-]*(?:` + credentialWords +
		`)[a-z0-9_-]*[ \t]*:[ \t]*)(.+)$`)
	// The same inside quotes or a list, up to the closing quote or the end of the line.
	reCredentialPair = regexp.MustCompile(`(?im)([\s,'"{([][a-z0-9_-]*(?:` + credentialWords +
		`)[a-z0-9_-]*["']?[ \t]*:[ \t]*["']?)((?:\\.|[^'"\r\n\\])+)`)
	// The Name=value form one tool takes after its header flag.
	reCredentialEquals = regexp.MustCompile(`(?i)^([a-z0-9_-]*(?:` + credentialWords + `)[a-z0-9_-]*=)(.+)$`)
	// Flags whose whole value is a credential, in every tool that has them.
	reCredentialFlag = regexp.MustCompile(`(?i)^--?(?:cookies?|auth-cred|token|api-key)$`)
)

// maskedValueMin is the shortest saved value that is looked for inside other text. A shorter one, such as a
// cookie worth "1", would blank unrelated parts of a command.
const maskedValueMin = 8

// MaskedCommand joins a command line for storage, with the credentials in it taken out. A stored command
// is read by the page, the assistant and an export, and none of them needs the session to explain a run.
//
// It works on the separate arguments, because once they are joined nothing shows where a value ends. On a
// loaded context it also takes out the target's saved session values, wherever they stand. cookieFlags are
// the tool's own flags for a cookie, when they are short ones that mean something else in another tool.
func (c *ScopedAuthContext) MaskedCommand(args []string, cookieFlags ...string) string {
	var pairs []string
	for _, s := range c.savedValues() {
		if len(s[0]) >= maskedValueMin {
			pairs = append(pairs, s[0], s[1])
		}
	}
	saved := strings.NewReplacer(pairs...)

	out := make([]string, len(args))
	for i, arg := range args {
		if i > 0 && (reCredentialFlag.MatchString(args[i-1]) || slices.Contains(cookieFlags, args[i-1])) &&
			!strings.HasPrefix(arg, "-") {
			out[i] = redactedPlaceholder
			continue
		}
		arg = reCredentialLine.ReplaceAllString(saved.Replace(arg), "${1}"+redactedPlaceholder)
		arg = reCredentialPair.ReplaceAllString(arg, "${1}"+redactedPlaceholder)
		if i > 0 && args[i-1] == "-H" {
			arg = reCredentialEquals.ReplaceAllString(arg, "${1}"+redactedPlaceholder)
		}
		out[i] = RedactCommandSecrets(arg)
	}
	return strings.Join(out, " ")
}

// MaskedCommand is the same for a tool that never carries the target's session.
func MaskedCommand(args []string) string { return (*ScopedAuthContext)(nil).MaskedCommand(args) }

// maskedSetting is a tool setting as a run's own output may show it.
func maskedSetting(key string, value any) string {
	text := fmt.Sprintf("%v", value)
	if _, on := value.(bool); on || !reCredentialName.MatchString(key) {
		return MaskedCommand([]string{text})
	}
	return redactedPlaceholder
}

// savedValues lists every saved credential of the target with the text that stands in for it, the longest
// first, so a whole Cookie header is not cut up by one of its parts.
func (c *ScopedAuthContext) savedValues() [][2]string {
	if c == nil {
		return nil
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	var out [][2]string
	add := func(material *ScopedAuthMaterial, everyHeader bool) {
		out = append(out, cookieMasks(material.Cookies)...)
		for name, value := range material.Headers {
			if !everyHeader && !reCredentialName.MatchString(name) {
				continue
			}
			out = append(out, [2]string{value, redactedPlaceholder})
			if _, token, ok := strings.Cut(value, " "); ok {
				out = append(out, [2]string{token, redactedPlaceholder})
			}
		}
		for name, value := range material.QueryParams {
			for _, v := range []string{value, url.QueryEscape(value)} {
				out = append(out, [2]string{name + "=" + v, name + "=" + redactedPlaceholder})
			}
		}
	}
	for _, layer := range []map[string]*ScopedAuthMaterial{c.byHost, c.byDomain} {
		for _, material := range layer {
			add(material, false)
		}
	}
	for _, layer := range []map[string]*ScopedAuthMaterial{c.tokensByHost, c.tokensByDomain} {
		for _, material := range layer {
			add(material, true)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return len(out[i][0]) > len(out[j][0]) })
	return out
}

// cookieMasks is a Cookie header value as a whole and cookie by cookie. A single cookie is matched with
// its name, because a value on its own can be a word such as the target's host.
func cookieMasks(cookies string) [][2]string {
	if cookies = strings.TrimSpace(cookies); cookies == "" {
		return nil
	}
	out := [][2]string{{cookies, redactedPlaceholder}}
	for _, part := range strings.Split(cookies, ";") {
		part = strings.TrimSpace(part)
		if name, value, ok := strings.Cut(part, "="); ok && value != "" {
			out = append(out, [2]string{part, name + "=" + redactedPlaceholder})
		}
	}
	return out
}

// sensitiveJSONKey returns true when a table column is one that only ever holds a secret, credential,
// cookie, or authorization header value.
func sensitiveJSONKey(k string) bool {
	lk := strings.ToLower(strings.TrimSpace(k))
	switch lk {
	case "authorization", "proxy-authorization", "cookie", "set-cookie",
		"x-api-key", "x-auth-token", "x-csrf-token", "x-xsrf-token", "x-session-token",
		"password", "passwd", "pass", "secret", "client_secret", "api_key", "apikey",
		"access_token", "refresh_token", "id_token", "session_token", "token_value",
		"login_password", "login_password_enc", "private_key", "custom_header_value",
		"captured_token", "captured_cookies", "bearer", "bearer_token", "auth_header":
		return true
	}
	if strings.HasSuffix(lk, "_secret") ||
		strings.HasSuffix(lk, "_password") ||
		strings.HasSuffix(lk, "_password_enc") ||
		strings.HasSuffix(lk, "_api_key") ||
		strings.HasSuffix(lk, "_token_value") {
		return true
	}
	return false
}

// scrubSecretString redacts sensitive HTTP headers, CLI auth flags, Bearer tokens, and JWTs
// from an arbitrary text string. Binary Postgres bytea hex strings (\x...) are returned unchanged
// so binary images and content-addressed blobs are never corrupted.
func scrubSecretString(s string) string {
	if s == "" || strings.HasPrefix(s, `\x`) {
		return s
	}
	out := reSensitiveHeaderLine.ReplaceAllString(s, "${1}"+redactedPlaceholder)
	out = reSensitiveCLIFlag.ReplaceAllString(out, "${1}"+redactedPlaceholder)
	out = reBearerToken.ReplaceAllString(out, "${1}"+redactedPlaceholder)
	out = reJWTToken.ReplaceAllString(out, redactedPlaceholder)
	return out
}

// tableDirectRedactColumns are table-specific columns whose entire non-empty value is always a secret
// when redact_secrets is enabled. The value is what is written instead: redactedPlaceholder stands for
// a mark, and "" is used where the column has to stay empty or valid bytes.
var tableDirectRedactColumns = map[string]map[string]string{
	"session_tokens": {
		"token_value": redactedPlaceholder,
	},
	"session_keepers": {
		"login_password_enc": "",
		"login_username":     redactedPlaceholder,
	},
	"scope_target_engagement_config": {
		"custom_header_value": redactedPlaceholder,
	},
	"session_refresh_runs": {
		"captured":    redactedPlaceholder,
		"provided":    redactedPlaceholder,
		"set_cookies": redactedPlaceholder,
	},
}

// bundleBodyColumns are the tables that store a body under its own hash. The hash stays, so rows that
// point at the body still find it, and the other columns go with the body they describe.
var bundleBodyColumns = map[string]string{
	"triage_bodies":           "body",
	"manual_crawl_body_blobs": "content",
}

// Rows that keep a field name in one column and its value in another.
var (
	rowNameColumns  = []string{"param_name", "parameter_name", "identifier_name", "metadata_key", "name"}
	rowValueColumns = map[string]bool{"example_value": true, "example_values": true, "identifier_value": true,
		"metadata_value": true, "observed_value": true}
)

// exportRedactor takes the secrets out of exported rows, one row at a time.
type exportRedactor struct {
	tagKey []byte
	known  *knownSecrets
	// maxLen has the length limit of each varchar column, because a mark can be longer than what it
	// replaces and a value over the limit could not be imported.
	maxLen map[string]map[string]int
	// found is set while secrets are being collected. It is told every value that was hidden.
	found func(name, value string)
	kinds map[string]secretNameKind
}

func newExportRedactor(maxLen map[string]map[string]int) (*exportRedactor, error) {
	r := &exportRedactor{tagKey: make([]byte, 32), known: newKnownSecrets(), maxLen: maxLen, kinds: map[string]secretNameKind{}}
	if _, err := rand.Read(r.tagKey); err != nil {
		return nil, fmt.Errorf("prepare the secret marks: %w", err)
	}
	return r, nil
}

// mark is what stands in for one secret. The same secret always gets the same mark and two different
// secrets get different ones, so rows that are unique because of a token in their URL stay unique and
// can be imported. The key is random and thrown away after the export, so a mark cannot be used to
// test guesses at the secret.
func (r *exportRedactor) mark(secret string) string {
	mac := hmac.New(sha256.New, r.tagKey)
	mac.Write([]byte(secret))
	return redactedMarkPrefix + "-" + hex.EncodeToString(mac.Sum(nil)[:5]) + "]"
}

// kindOf is classifySecretName with a memory, because the same few names come back in every row.
func (r *exportRedactor) kindOf(name string) secretNameKind {
	kind, ok := r.kinds[name]
	if !ok {
		kind = classifySecretName(name)
		if len(r.kinds) < 10000 {
			r.kinds[strings.Clone(name)] = kind
		}
	}
	return kind
}

func (r *exportRedactor) hide(name, value string) string {
	if nothingToHide(value) {
		return value
	}
	if r.found != nil {
		r.found(name, value)
	}
	return r.mark(value)
}

// hideNamed hides the value of a field whose name says it is, or may be, a secret. The parts that are
// not secret stay readable: the scheme of an Authorization header, and the names of cookies.
func (r *exportRedactor) hideNamed(name string, kind secretNameKind, value string) string {
	if nothingToHide(value) {
		return value
	}
	trimmed := strings.TrimSpace(value)
	if kind == maybeSecretName {
		// A one-time code is often sent as a plain "code".
		oneTimeCode := strings.EqualFold(name, "code") && len(trimmed) >= 6 && len(trimmed) <= 8 && strings.Trim(trimmed, "0123456789") == ""
		if scheme := reCredentialScheme.FindString(trimmed); !oneTimeCode && !looksSecret(trimmed[len(scheme):]) {
			return value
		}
	}
	lower := strings.ToLower(name)
	if strings.Contains(lower, "cookie") && strings.Contains(value, "=") {
		return r.hideCookies(value, strings.Contains(lower, "set"))
	}
	if scheme := reCredentialScheme.FindString(value); scheme != "" {
		return scheme + r.hide(name, value[len(scheme):])
	}
	return r.hide(name, value)
}

func (r *exportRedactor) hideCookies(value string, setCookie bool) string {
	lines := strings.Split(value, "\n")
	for i, line := range lines {
		parts := strings.Split(line, ";")
		for j, part := range parts {
			name, v, ok := strings.Cut(part, "=")
			if !ok || setCookie && cookieAttributes[strings.ToLower(strings.TrimSpace(name))] {
				continue
			}
			clean := strings.Trim(strings.TrimSpace(v), `"`)
			if clean != "" {
				parts[j] = name + "=" + strings.Replace(v, clean, r.hide("cookie", clean), 1)
			}
		}
		lines[i] = strings.Join(parts, ";")
	}
	return strings.Join(lines, "\n")
}

// text hides every secret in one stored string.
func (r *exportRedactor) text(s string) string {
	if len(s) < 4 || strings.HasPrefix(s, "data:image/") {
		return s
	}
	if body, ok := byteaText(s); ok {
		if clean := r.text(body); clean != body {
			return `\x` + hex.EncodeToString([]byte(clean))
		}
		return s
	}
	s = r.hideFields(r.known.replace(s))
	if strings.Contains(s, "earer ") || strings.Contains(s, "EARER ") {
		s = r.hideMatches(reBearerToken, s)
	}
	if strings.Contains(s, "eyJ") {
		s = r.hideMatches(reJWTToken, s)
	}
	if strings.Contains(s, "://") && strings.Contains(s, "@") {
		s = reURLPassword.ReplaceAllStringFunc(s, func(m string) string {
			g := reURLPassword.FindStringSubmatch(m)
			if hidden := r.hide("password", g[2]); hidden != g[2] {
				// Brackets are not allowed in this part of a URL.
				return g[1] + "%5B" + strings.Trim(hidden, "[]") + "%5D@"
			}
			return m
		})
	}
	return s
}

// hideMatches hides what a pattern matched, after the part its first group holds.
func (r *exportRedactor) hideMatches(re *regexp.Regexp, s string) string {
	return re.ReplaceAllStringFunc(s, func(m string) string {
		keep := ""
		if re.NumSubexp() > 0 {
			keep = re.FindStringSubmatch(m)[1]
		}
		return keep + r.hide("token", m[len(keep):])
	})
}

// byteaText returns the bytes of a bytea value, which a JSON row carries as \x and hex digits.
func byteaText(s string) (string, bool) {
	if !strings.HasPrefix(s, `\x`) {
		return "", false
	}
	b, err := hex.DecodeString(s[2:])
	return string(b), err == nil
}

// value hides secrets in a decoded JSON value, by key and by content, and keeps its shape.
func (r *exportRedactor) value(v interface{}) interface{} {
	switch t := v.(type) {
	case string:
		return r.text(t)
	case []interface{}:
		for i := range t {
			t[i] = r.value(t[i])
		}
	case map[string]interface{}:
		pairName, pairKind := secretPairIn(t)
		out := make(map[string]interface{}, len(t))
		for k, val := range t {
			name, kind := k, r.kindOf(k)
			if kind != secretName && pairKind != notSecretName && secretPairValues[strings.ToLower(k)] {
				name, kind = pairName, pairKind
			}
			if kind == maybeSecretName && strings.EqualFold(k, "key") {
				kind = notSecretName
			}
			// A key can be a URL with a token in it.
			out[r.text(k)] = r.member(name, kind, val)
		}
		return out
	}
	return v
}

func (r *exportRedactor) member(name string, kind secretNameKind, v interface{}) interface{} {
	if kind == notSecretName {
		return r.value(v)
	}
	switch t := v.(type) {
	case string:
		// session_id and the like are often the framework's own row ids.
		if kind == maybeSecretName && reUUIDSeg.MatchString(t) {
			return t
		}
		if hidden := r.hideNamed(name, kind, t); hidden != t {
			return hidden
		}
		return r.text(t)
	case json.Number:
		// {"tokens": 4096} is a count.
		if lower := strings.ToLower(name); kind == secretName && len(t) >= 4 && !strings.HasSuffix(lower, "s") {
			return r.hide(name, t.String())
		}
	case []interface{}:
		for i := range t {
			t[i] = r.member(name, kind, t[i])
		}
	case map[string]interface{}:
		// {"token": {"value": "x", "domain": "example.com"}}
		out := make(map[string]interface{}, len(t))
		for k, val := range t {
			inner := r.kindOf(k)
			if secretPairValues[strings.ToLower(k)] {
				inner = kind
			} else if inner == notSecretName && !secretPairNames[strings.ToLower(k)] && !cookieAttributes[strings.ToLower(k)] {
				inner = maybeSecretName
			}
			out[r.text(k)] = r.member(k, inner, val)
		}
		return out
	}
	return v
}

// secretPairIn finds the field name in {"name": "password", "value": "x"}. Every value a flow captured
// counts too: captures exist to carry tokens from one step to the next.
func secretPairIn(m map[string]interface{}) (string, secretNameKind) {
	if _, ok := m["matched"]; ok && m["name"] != nil && m["value"] != nil {
		return "token", secretName
	}
	name, kind := "", notSecretName
	for k, v := range m {
		if s, ok := v.(string); ok && len(s) <= maxSecretFieldName && secretPairNames[strings.ToLower(k)] {
			// {"id": "session", "name": "password"}: the surer name decides.
			if found := classifySecretName(s); found > kind {
				name, kind = s, found
			}
		}
	}
	return name, kind
}

// row hides the secrets in one exported row. Keys, ids and column types stay as they are, so the file
// can be imported. A row that cannot be read is an error: writing it as it is could leak a secret.
func (r *exportRedactor) row(table string, raw json.RawMessage) (json.RawMessage, error) {
	if table == "target_url_screenshots" || len(raw) == 0 {
		return raw, nil
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var m map[string]interface{}
	if err := dec.Decode(&m); err != nil {
		return nil, fmt.Errorf("read a row of %s: %w", table, err)
	}
	if mime, _ := m["mime_type"].(string); table == "manual_crawl_body_blobs" && servableBlobContentType(mime) != "application/octet-stream" {
		return raw, nil // An image, a video or a font.
	}

	rowName, rowKind := "", notSecretName
	for _, col := range rowNameColumns {
		if s, ok := m[col].(string); ok && s != "" {
			rowName, rowKind = s, classifySecretName(s)
			break
		}
	}
	if isCred, _ := m["is_credential"].(bool); isCred && table == "triage_slots" {
		rowName, rowKind = "token", secretName
	}

	for col, val := range m {
		if val == nil {
			continue
		}
		if blank, ok := tableDirectRedactColumns[table][col]; ok {
			if blank == "" {
				m[col] = ""
			} else {
				m[col] = r.hideAll(val)
			}
			continue
		}
		s, isText := val.(string)
		switch {
		case table == "nuclei_configs" && col == "uploaded_templates":
			// "password: admin" in a template is a payload. Hiding it would break the template.
			m[col] = r.knownOnly(val)
		case isText && sensitiveJSONKey(col):
			m[col] = r.hide(col, s)
		case rowValueColumns[col]:
			m[col] = r.member(rowName, rowKind, val)
		default:
			m[col] = r.value(val)
		}
		if s, ok := m[col].(string); ok {
			if limit := r.maxLen[table][col]; limit > 0 && len(s) > limit {
				m[col] = strings.ToValidUTF8(s[:limit], "")
			}
		}
	}
	if table == "triage_bodies" {
		// The table checks that body_len is the length of the body.
		if s, ok := m["body"].(string); ok {
			m["body_len"] = max(0, len(s)-2) / 2
		}
	}
	return json.Marshal(m)
}

func (r *exportRedactor) knownOnly(v interface{}) interface{} {
	switch t := v.(type) {
	case string:
		return r.known.replace(t)
	case []interface{}:
		for i := range t {
			t[i] = r.knownOnly(t[i])
		}
	case map[string]interface{}:
		for k := range t {
			t[k] = r.knownOnly(t[k])
		}
	}
	return v
}

// hideAll hides every string under a value that holds nothing but secrets, whatever its keys are.
func (r *exportRedactor) hideAll(v interface{}) interface{} {
	switch t := v.(type) {
	case string:
		if strings.Contains(t, "=") && strings.Contains(t, ";") {
			return r.hideCookies(t, true)
		}
		return r.hide("token", t)
	case json.Number:
		return r.hide("token", t.String())
	case []interface{}:
		for i := range t {
			t[i] = r.hideAll(t[i])
		}
	case map[string]interface{}:
		out := make(map[string]interface{}, len(t))
		for k, item := range t {
			out[r.text(k)] = r.hideAll(item)
		}
		return out
	}
	return v
}

// bundleConflictSet returns the SET expression for one column when an imported row already exists.
// Exports leave secrets out, so a file that comes back to the install it was made on must not replace
// a saved token, cookie, password or request with the mark that stands in for it.
func bundleConflictSet(table, col, quotedTable, quotedCol string) string {
	marked := quotedCol
	if body, ok := bundleBodyColumns[table]; ok {
		marked = `"` + body + `"`
	}
	// The last form is "[REDACTED" in a bytea, which reads as hex.
	keepWhen := fmt.Sprintf(`EXCLUDED.%s::text ~ '(\[|%%5B)REDACTED|%s'`, marked, hex.EncodeToString([]byte(redactedMarkPrefix)))
	if blank, ok := tableDirectRedactColumns[table][col]; ok && blank == "" {
		// An empty text or an empty bytea.
		keepWhen = fmt.Sprintf(`EXCLUDED.%s::text IN ('', '\x')`, quotedCol)
	}
	return fmt.Sprintf("%s = CASE WHEN %s THEN %s.%s ELSE EXCLUDED.%s END",
		quotedCol, keepWhen, quotedTable, quotedCol, quotedCol)
}
