package utils

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strings"
)

const redactedPlaceholder = "[REDACTED]"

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

// sensitiveJSONKey returns true when a JSON map key name indicates a secret, credential,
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

// scrubJSONValue recursively scrubs secret keys and credential strings inside decoded JSONB objects/arrays.
func scrubJSONValue(v interface{}) interface{} {
	switch t := v.(type) {
	case map[string]interface{}:
		out := make(map[string]interface{}, len(t))
		for k, val := range t {
			if sensitiveJSONKey(k) {
				if val == nil {
					out[k] = nil
				} else if s, ok := val.(string); ok && s == "" {
					out[k] = ""
				} else {
					out[k] = redactedPlaceholder
				}
				continue
			}
			out[k] = scrubJSONValue(val)
		}
		return out
	case []interface{}:
		out := make([]interface{}, len(t))
		for i, item := range t {
			out[i] = scrubJSONValue(item)
		}
		return out
	case string:
		return scrubSecretString(t)
	default:
		return v
	}
}

// tableDirectRedactColumns are table-specific columns whose entire non-empty value is always a secret
// when redact_secrets is enabled.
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
		"captured_token":   redactedPlaceholder,
		"captured_cookies": redactedPlaceholder,
	},
}

// textScrubColumns are column names across scan, crawl, replay, flow, and finding tables that may
// contain inline HTTP headers, cookies, Bearer tokens, JWTs, or auth CLI arguments.
var textScrubColumns = map[string]bool{
	"command":                  true,
	"stdout":                   true,
	"stderr":                   true,
	"raw_request":              true,
	"raw_response":             true,
	"http_request":             true,
	"http_response":            true,
	"request_headers":          true,
	"response_headers":         true,
	"http_response_headers":    true,
	"headers":                  true,
	"cookies":                  true,
	"request_body":             true,
	"response_body":            true,
	"body":                     true,
	"evidence":                 true,
	"last_validation_evidence": true,
	"login_config":             true,
	"request_template":         true,
	"curl_command":             true,
}

// redactRowForExport scrubs credentials, cookies, auth headers, and session secrets from one
// exported JSON row while preserving row structure, column types, and primary/foreign keys.
// Content-addressed body blobs and binary screenshots are left intact so checksums and image bytes
// are never corrupted.
func redactRowForExport(table string, raw json.RawMessage) json.RawMessage {
	if table == "manual_crawl_body_blobs" || table == "target_url_screenshots" || len(raw) == 0 {
		return raw
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var m map[string]interface{}
	if err := dec.Decode(&m); err != nil {
		return raw
	}

	changed := false
	directCols := tableDirectRedactColumns[table]
	for col, val := range m {
		if val == nil {
			continue
		}
		if replacement, ok := directCols[col]; ok {
			if s, isStr := val.(string); !isStr || s != "" {
				m[col] = replacement
				changed = true
			}
			continue
		}
		if table == "triage_slots" && col == "observed_value" {
			if isCred, ok := m["is_credential"].(bool); ok && isCred {
				if s, isStr := val.(string); !isStr || s != "" {
					m[col] = redactedPlaceholder
					changed = true
				}
				continue
			}
		}
		if textScrubColumns[col] || sensitiveJSONKey(col) {
			if sensitiveJSONKey(col) {
				if s, isStr := val.(string); isStr {
					if s != "" {
						m[col] = redactedPlaceholder
						changed = true
					}
					continue
				}
			}
			switch tv := val.(type) {
			case string:
				scrubbed := scrubSecretString(tv)
				if scrubbed != tv {
					m[col] = scrubbed
					changed = true
				}
			case map[string]interface{}, []interface{}:
				m[col] = scrubJSONValue(tv)
				changed = true
			}
		}
	}

	if !changed {
		return raw
	}
	encoded, err := json.Marshal(m)
	if err != nil {
		return raw
	}
	return encoded
}

// bundleConflictSet returns the SET expression for one column when an imported row already exists.
// Exports leave secrets out, so a file that comes back to the install it was made on must not replace
// a saved token, cookie, password or request with the blank that stands in for it.
func bundleConflictSet(table, col, quotedTable, quotedCol string) string {
	take := fmt.Sprintf("%s = EXCLUDED.%s", quotedCol, quotedCol)
	keepWhen := fmt.Sprintf("position('%s' in EXCLUDED.%s::text) > 0", redactedPlaceholder, quotedCol)
	if blank, ok := tableDirectRedactColumns[table][col]; ok {
		if blank == "" {
			// An empty text or an empty bytea.
			keepWhen = fmt.Sprintf(`EXCLUDED.%s::text IN ('', '\x')`, quotedCol)
		}
	} else if !textScrubColumns[col] && !sensitiveJSONKey(col) && !(table == "triage_slots" && col == "observed_value") {
		return take
	}
	return fmt.Sprintf("%s = CASE WHEN %s THEN %s.%s ELSE EXCLUDED.%s END",
		quotedCol, keepWhen, quotedTable, quotedCol, quotedCol)
}
