package utils

import (
	"encoding/json"
	"html"
	"net/url"
	"regexp"
	"sort"
	"strings"
)

// Finding secrets inside stored text, for an export without secrets.
//
// Two methods, because each one misses what the other sees. A field is hidden when its NAME says it
// holds a secret, in JSON at any nesting depth, forms, query strings, headers, multipart parts, XML
// and HTML inputs. A value the framework already knows to be secret is hidden wherever it appears,
// whatever stands in front of it.

type secretNameKind int

const (
	notSecretName secretNameKind = iota
	// maybeSecretName is a word that also has ordinary uses, such as "code". The value decides.
	maybeSecretName
	secretName
)

var (
	secretLastWords = wordSet(`password passwords passwd passphrase passcode pwd pass secret secrets token tokens
		jwt otp totp pin apikey apikeys cookie cookies authorization bearer csrf xsrf credential`)
	maybeSecretLastWords = wordSet(`auth credentials session sid sig signature access refresh assertion ticket`)
	// Lower-case names often run together: csrfmiddlewaretoken, userpassword.
	secretSuffixes = []string{"password", "passwd", "secret", "token", "apikey", "passcode", "passphrase", "pwd"}
	secretKeyOf    = wordSet(`api secret private access auth signing encryption shared subscription functions master account`)
	secretCodeOf   = wordSet(`verification otp mfa fa totp auth authorization authentication sms security backup recovery
		access login time confirm confirmation activation reset invite pair device passcode`)
	// Words that may follow the telling word without changing what the field holds: password_confirm.
	secretQualifiers = wordSet(`value val plain plaintext raw confirm confirmation confirmed repeat again verify hash
		enc encrypted header new old current base b`)
	// A token that only says where a list continues, or the framework's own fuzz position marker.
	harmlessTokenOf = wordSet(`next previous page continuation cursor position`)

	secretPairNames  = wordSet(`name key id header field param parameter property selector`)
	secretPairValues = wordSet(`value values val content text literal`)

	trivialSecretValues = wordSet(`true false null nil none undefined yes no on off 0 1 -`)
	cookieAttributes    = wordSet(`path domain expires max-age samesite secure httponly priority partitioned`)

	reTemplateValue    = regexp.MustCompile(`\{\{[^{}]*\}\}|\$\{[^{}]*\}`)
	reCredentialScheme = regexp.MustCompile(`(?i)^\s*(?:bearer|basic|token|digest|negotiate|apikey|api-key|jwt)\s+`)
	reURLPassword      = regexp.MustCompile(`(://[^/\s:@"'<>]+:)([^/\s@"'<>]+)@`)
	reMultipartBlank   = regexp.MustCompile(`^[^\r\n]*(?:\r?\n[^\r\n]+)*\r?\n\r?\n`)
	reHostLike         = regexp.MustCompile(`^(?i:[a-z0-9-]+\.)+[a-z]{2,12}(?::\d+)?$`)
	reDateLike         = regexp.MustCompile(`^\d{4}-\d\d-\d\d`)
)

func wordSet(list string) map[string]bool {
	out := map[string]bool{}
	for _, w := range strings.Fields(list) {
		out[w] = true
	}
	return out
}

// secretNameWords splits a field name into lower-case words: user[newPassword2] is user, new, password.
func secretNameWords(name string) []string {
	if strings.Contains(name, "%") {
		if plain, err := url.PathUnescape(name); err == nil {
			name = plain
		}
	}
	var words []string
	start := -1
	flush := func(end int) {
		if start >= 0 {
			words = append(words, strings.ToLower(name[start:end]))
			start = -1
		}
	}
	upper := func(i int) bool { return i >= 0 && i < len(name) && name[i] >= 'A' && name[i] <= 'Z' }
	lower := func(i int) bool { return i >= 0 && i < len(name) && name[i] >= 'a' && name[i] <= 'z' }
	for i := 0; i < len(name); i++ {
		if !upper(i) && !lower(i) {
			flush(i)
			continue
		}
		if start >= 0 && upper(i) && (lower(i-1) || lower(i+1)) {
			flush(i)
		}
		if start < 0 {
			start = i
		}
	}
	flush(len(name))
	return words
}

// classifySecretName reports whether a field of this name holds a password, token, secret, API key or
// one-time code.
func classifySecretName(name string) secretNameKind {
	words := secretNameWords(name)
	for len(words) > 1 && secretQualifiers[words[len(words)-1]] {
		words = words[:len(words)-1]
		if words[len(words)-1] == "auth" {
			return secretName // auth_header, resultsAuthHeader
		}
	}
	if len(words) == 0 {
		return notSecretName
	}
	last, before := words[len(words)-1], ""
	if len(words) > 1 {
		before = words[len(words)-2]
	}
	switch last {
	case "token", "tokens":
		if harmlessTokenOf[before] {
			return notSecretName
		}
	case "key", "keys":
		if secretKeyOf[before] {
			return secretName
		}
		if before == "" && last == "key" {
			return maybeSecretName
		}
		return notSecretName
	case "code", "codes":
		if secretCodeOf[before] {
			return secretName
		}
		if before == "" {
			return maybeSecretName
		}
		return notSecretName
	case "id":
		if before == "session" || before == "sess" {
			return maybeSecretName
		}
		return notSecretName
	}
	if secretLastWords[last] {
		return secretName
	}
	if maybeSecretLastWords[last] || strings.HasSuffix(last, "sessionid") || strings.HasSuffix(last, "sessid") {
		return maybeSecretName
	}
	for _, suffix := range secretSuffixes {
		if strings.HasSuffix(last, suffix) {
			return secretName
		}
	}
	return notSecretName
}

// looksSecret is the test for a value whose name does not settle it: long enough, mixed like
// something generated, and not a URL, a host name, a date or a sentence.
func looksSecret(v string) bool {
	v = strings.TrimSpace(v)
	if len(v) < 10 || isPlainData(v) {
		return false
	}
	digit, letter := false, false
	for i := 0; i < len(v); i++ {
		switch c := v[i]; {
		case c >= '0' && c <= '9':
			digit = true
		case c|0x20 >= 'a' && c|0x20 <= 'z':
			letter = true
		}
	}
	return letter && (digit || (len(v) >= 24 && !strings.ContainsAny(v, "/.-_")))
}

func isPlainData(v string) bool {
	return strings.ContainsAny(v, " \t\r\n") || strings.Contains(v, "://") || strings.HasPrefix(v, "/") ||
		strings.Contains(strings.ToLower(v), "%3a%2f%2f") || reHostLike.MatchString(v) || reDateLike.MatchString(v) ||
		reHostLike.MatchString(v[strings.LastIndexByte(v, '@')+1:])
}

// nothingToHide is true for a value that is empty, a flag, a flow variable, a fuzz marker, or
// already hidden. Variables have to survive, or an imported flow could no longer run.
func nothingToHide(v string) bool {
	v = strings.TrimSpace(v)
	if v == "" || trivialSecretValues[strings.ToLower(v)] || strings.Trim(v, "*") == "" ||
		strings.Contains(v, redactedMarkPrefix) || strings.Contains(v, "%5BREDACTED") ||
		strings.HasPrefix(v, "FUZZ") || strings.HasPrefix(v, "$") && !strings.ContainsAny(v[1:], "$/.") {
		return true
	}
	if rest := reTemplateValue.ReplaceAllString(v, ""); rest != v {
		return strings.TrimSpace(reCredentialScheme.ReplaceAllString(rest+" ", "")) == ""
	}
	return false
}

// ---------------------------------------------------------------------------
// Known values
// ---------------------------------------------------------------------------

const (
	minKnownSecret = 6
	// A short secret is only replaced as a whole word, so a six letter password does not cut up
	// longer words that happen to contain it.
	wholeWordBelow      = 12
	maxKnownSecret      = 16 << 10
	maxKnownSecretBytes = 32 << 20
)

type knownSecret struct {
	text, mark string
	wholeWord  bool
}

// knownSecrets replaces many fixed strings in one pass over the text, looked up by their first bytes.
type knownSecrets struct {
	first    [1 << 16]bool
	byPrefix map[string][]knownSecret
	seen     map[string]bool
	bytes    int
}

func newKnownSecrets() *knownSecrets {
	return &knownSecrets{byPrefix: map[string][]knownSecret{}, seen: map[string]bool{}}
}

func (k *knownSecrets) full() bool { return k.bytes >= maxKnownSecretBytes }

// add takes one secret in every form it can have in stored text: as it is, percent-encoded once or
// twice, JSON-escaped and HTML-escaped. All forms share one mark.
func (k *knownSecrets) add(value, mark string) {
	if len(value) < minKnownSecret || len(value) > maxKnownSecret || k.seen[value] || k.full() {
		return
	}
	plain := map[string]bool{value: true}
	if u, err := url.QueryUnescape(value); err == nil {
		plain[u] = true
	}
	if u, err := url.PathUnescape(value); err == nil {
		plain[u] = true
	}
	var unescaped string
	if json.Unmarshal([]byte(`"`+value+`"`), &unescaped) == nil {
		plain[unescaped] = true
	}
	forms := map[string]bool{}
	for v := range plain {
		k.seen[v] = true
		once := url.QueryEscape(v)
		for _, f := range []string{v, once, url.PathEscape(v), url.QueryEscape(once), html.EscapeString(v)} {
			forms[f] = true
			forms[lowerPercentHex(f)] = true
		}
		// JSON writers differ in whether they escape <, > and &, and in the slash.
		level := []string{v}
		for depth := 0; depth < 2; depth++ {
			var deeper []string
			for _, f := range level {
				quoted, _ := json.Marshal(f)
				escaped := string(quoted[1 : len(quoted)-1])
				deeper = append(deeper, escaped, jsonWithoutHTMLEscapes.Replace(escaped))
			}
			level = deeper
			for _, f := range level {
				forms[f] = true
				forms[strings.ReplaceAll(f, `/`, `\/`)] = true
			}
		}
	}
	for f := range forms {
		if len(f) < minKnownSecret {
			continue
		}
		prefix := f[:minKnownSecret]
		k.first[int(f[0])<<8|int(f[1])] = true
		k.byPrefix[prefix] = append(k.byPrefix[prefix], knownSecret{text: f, mark: mark, wholeWord: len(f) < wholeWordBelow})
		k.bytes += len(f)
	}
}

var jsonWithoutHTMLEscapes = strings.NewReplacer(`\u003c`, `<`, `\u003e`, `>`, `\u0026`, `&`)

// ready puts the longest secret first where several start alike.
func (k *knownSecrets) ready() {
	for _, list := range k.byPrefix {
		sort.Slice(list, func(i, j int) bool { return len(list[i].text) > len(list[j].text) })
	}
}

func (k *knownSecrets) replace(s string) string {
	if k == nil || len(k.byPrefix) == 0 {
		return s
	}
	var out strings.Builder
	done := 0
	for i := 0; i+minKnownSecret <= len(s); i++ {
		if !k.first[int(s[i])<<8|int(s[i+1])] {
			continue
		}
		for _, p := range k.byPrefix[s[i:i+minKnownSecret]] {
			if !strings.HasPrefix(s[i:], p.text) || (p.wholeWord && !isWholeWord(s, i, i+len(p.text))) {
				continue
			}
			out.WriteString(s[done:i])
			out.WriteString(p.mark)
			done = i + len(p.text)
			i = done - 1
			break
		}
	}
	if done == 0 {
		return s
	}
	out.WriteString(s[done:])
	return out.String()
}

func isWordByte(c byte) bool {
	return c >= '0' && c <= '9' || c|0x20 >= 'a' && c|0x20 <= 'z'
}

func isHexByte(c byte) bool {
	return c >= '0' && c <= '9' || c|0x20 >= 'a' && c|0x20 <= 'f'
}

// isWholeWord treats an escape such as %3D, \n or \u0026 right before the word as a border too.
func isWholeWord(s string, start, end int) bool {
	if end < len(s) && isWordByte(s[end]) {
		return false
	}
	if start == 0 || !isWordByte(s[start-1]) {
		return true
	}
	return start >= 3 && s[start-3] == '%' && isHexByte(s[start-2]) && isHexByte(s[start-1]) ||
		start >= 2 && s[start-2] == '\\' && strings.IndexByte("nrtbf", s[start-1]) >= 0 ||
		start >= 6 && s[start-6] == '\\' && s[start-5] == 'u'
}

func lowerPercentHex(s string) string {
	if !strings.Contains(s, "%") {
		return s
	}
	b := []byte(s)
	for i := 0; i+2 < len(b); i++ {
		if b[i] == '%' && isHexByte(b[i+1]) && isHexByte(b[i+2]) {
			b[i+1] |= 0x20
			b[i+2] |= 0x20
			i += 2
		}
	}
	return string(b)
}

// ---------------------------------------------------------------------------
// Named fields in text
// ---------------------------------------------------------------------------

const (
	maxSecretFieldName = 80
	// How far a value may stand from the name it belongs to in {"name":"password","value":"x"}.
	secretPairReach = 400
)

type textEdit struct {
	start, end int
	text       string
}

// hideFields replaces the value of every field whose name says it is secret. It walks from one
// separator to the next and looks at what stands before it, so nested and cut-off JSON, forms and
// raw HTTP are all read by the same code, and everything else is left byte for byte.
func (r *exportRedactor) hideFields(s string) string {
	var edits []textEdit
	hide := func(name string, kind secretNameKind, start, end int) bool {
		if start >= end {
			return false
		}
		old := s[start:end]
		if fresh := r.hideNamed(name, kind, old); fresh != old {
			edits = append(edits, textEdit{start, end, fresh})
			return true
		}
		return false
	}

	pairKind, pairName, pairAt := notSecretName, "", 0
	valueStart, valueEnd := 0, 0
	for i := 0; i < len(s); {
		n := strings.IndexAny(s[i:], ":=%>")
		if n < 0 {
			break
		}
		at := i + n
		next := at + 1
		i = next
		switch s[at] {
		case '%':
			if at+2 >= len(s) || s[at+1] != '3' || (s[at+2]|0x20 != 'd' && s[at+2]|0x20 != 'a') {
				continue
			}
			next = at + 3
			i = next
		case '>':
			if tag := xmlTagBefore(s, at); tag != "" && classifySecretName(tag) == secretName {
				if end := strings.IndexByte(s[next:], '<'); end > 0 && hide(tag, secretName, next, next+end) {
					i = next + end
				}
			}
			continue
		case '=':
			if next < len(s) && (s[next] == '=' || s[next] == '>') {
				i = next + 1
				continue
			}
		}
		name, nameStart, quote := fieldNameBefore(s, at)
		if name == "" {
			continue
		}

		lower := strings.ToLower(name)
		if pairKind != notSecretName && (at-pairAt > secretPairReach || strings.ContainsAny(s[pairAt:at], "<{}")) {
			pairKind = notSecretName
		}
		kind := r.kindOf(name)
		if kind != secretName && secretPairNames[lower] {
			if ranges := secretValueRanges(s, at, next, name, nameStart, quote); len(ranges) == 1 {
				start, end := ranges[0][0], ranges[0][1]
				named := s[start:end]
				if k := classifySecretName(named); len(named) <= maxSecretFieldName && k != notSecretName {
					if k >= pairKind {
						pairKind, pairName = k, named
					}
					pairAt = end
					if valueEnd > 0 && start-valueEnd <= secretPairReach && !strings.ContainsAny(s[valueEnd:start], "<{}") {
						hide(named, k, valueStart, valueEnd)
					}
					if head := reMultipartBlank.FindString(s[end:]); head != "" && strings.Contains(s, "form-data") {
						from := end + len(head)
						to := from + strings.IndexAny(s[from:]+"\n", "\r\n")
						if hide(named, k, from, to) {
							i = to
						}
					}
					continue
				}
			}
		}
		if kind != secretName && secretPairValues[lower] {
			if ranges := secretValueRanges(s, at, next, name, nameStart, quote); len(ranges) > 0 {
				if pairKind == notSecretName {
					valueStart, valueEnd = ranges[0][0], ranges[0][1]
					continue
				}
				for _, rg := range ranges {
					if hide(pairName, pairKind, rg[0], rg[1]) {
						i = rg[1]
					}
				}
				pairKind = notSecretName
			}
			continue
		}
		if kind == notSecretName {
			continue
		}
		// {"token":{"value":"x"}}: the object is about to name its value.
		if rest := strings.TrimLeft(s[next:min(len(s), next+8)], " \t\r\n"); strings.HasPrefix(rest, "{") {
			pairKind, pairName, pairAt = kind, name, next+strings.IndexByte(s[next:], '{')+1
			continue
		}
		if lower == "key" && s[at] == ':' {
			continue // {"key": ...} names a thing far more often than it holds an API key.
		}
		for _, rg := range secretValueRanges(s, at, next, name, nameStart, quote) {
			if hide(name, kind, rg[0], rg[1]) {
				i = rg[1]
				if quote != "" && s[at] == ':' && strings.IndexByte(": \t\r\n", s[rg[0]-1]) >= 0 {
					// A bare JSON number gets the quotes its name has, so the text stays valid JSON.
					edits[len(edits)-1].text = quote + edits[len(edits)-1].text + quote
				}
			}
		}
	}

	if len(edits) == 0 {
		return s
	}
	sort.SliceStable(edits, func(a, b int) bool { return edits[a].start < edits[b].start })
	var out strings.Builder
	done := 0
	for _, e := range edits {
		if e.start < done {
			continue
		}
		out.WriteString(s[done:e.start])
		out.WriteString(e.text)
		done = e.end
	}
	out.WriteString(s[done:])
	return out.String()
}

// xmlTagBefore returns the element name when s[at] closes an opening tag.
func xmlTagBefore(s string, at int) string {
	from := max(0, at-200)
	lt := strings.LastIndexByte(s[from:at], '<')
	if lt < 0 {
		return ""
	}
	tag := s[from+lt+1 : at]
	if end := strings.IndexAny(tag, " \t\r\n"); end >= 0 {
		tag = tag[:end]
	}
	if tag == "" || strings.ContainsAny(tag, "/!?\"'") {
		return ""
	}
	return tag[strings.IndexByte(tag, ':')+1:]
}

// fieldNameBefore reads the field name that ends at the separator, and the quote it stands in.
func fieldNameBefore(s string, at int) (name string, start int, quote string) {
	end := at
	for end > 0 && at-end < 8 && (s[end-1] == ' ' || s[end-1] == '\t') {
		end--
	}
	for _, q := range []string{`"`, `'`, `%22`, `&quot;`, `&#34;`} {
		if strings.HasSuffix(s[:end], q) {
			closed := end
			end -= len(q)
			for end > 0 && s[end-1] == '\\' {
				end--
			}
			quote = s[end:closed]
			break
		}
	}
	start = end
	for start > 0 && end-start < maxSecretFieldName {
		c := s[start-1]
		if !isWordByte(c) && strings.IndexByte("_-.[]$%", c) < 0 {
			break
		}
		start--
	}
	// \nPassword: in escaped text, and %26token%3D in an encoded query.
	if start > 0 && s[start-1] == '\\' && start < end && strings.IndexByte("nrt", s[start]) >= 0 {
		start++
	}
	if amp := strings.LastIndex(strings.ToLower(s[start:end]), "%26"); amp >= 0 {
		start += amp + 3
	}
	return strings.TrimRight(s[start:end], "]"), start, quote
}

// secretValueRanges finds the value after the separator that ends at from. An array gives one range
// for each string in it.
func secretValueRanges(s string, at, from int, name string, nameStart int, nameQuote string) [][2]int {
	quotedName := nameQuote != ""
	p := from
	for p < len(s) && p-from < 200 && (s[p] == ' ' || s[p] == '\t' || quotedName && (s[p] == '\n' || s[p] == '\r')) {
		p++
	}
	if p >= len(s) {
		return nil
	}
	if s[p] == '[' && s[at] != '=' {
		var out [][2]int
		for p++; p < len(s); {
			for p < len(s) && strings.IndexByte(" \t\r\n,", s[p]) >= 0 {
				p++
			}
			start, end, after, ok := quotedValue(s, p)
			if !ok {
				break
			}
			out = append(out, [2]int{start, end})
			p = after
		}
		return out
	}
	if start, end, _, ok := quotedValue(s, p); ok {
		return [][2]int{{start, end}}
	}
	encoded := s[at] == '%'
	if s[at] == '=' || encoded && s[from-1]|0x20 == 'd' {
		return [][2]int{{p, p + bareValueLength(s[p:], encoded)}}
	}
	if quotedName {
		// A bare JSON number. true, false and null never hold a secret.
		end := p
		for end < len(s) && s[end] >= '0' && s[end] <= '9' {
			end++
		}
		// "tokens": 4096 is a count.
		if lower := strings.ToLower(name); end-p >= 4 && !strings.HasSuffix(lower, "s") {
			return [][2]int{{p, end}}
		}
		return nil
	}
	return headerValueRange(s, p, nameStart)
}

// headerValueRange reads "Name: value" to the end of its line, or of the quotes it stands in as in
// curl -H "Name: value". Anywhere else an unquoted name and value are program code.
func headerValueRange(s string, p, nameStart int) [][2]int {
	before := nameStart
	for before > 0 && (s[before-1] == ' ' || s[before-1] == '\t') {
		before--
	}
	stop := "\r\n"
	if before > 0 {
		switch c := s[before-1]; {
		case c == '\n' || c == '\r':
		case (c == '"' || c == '\'') && before == nameStart:
			stop += string(c)
		case before >= 2 && before == nameStart && s[before-2] == '\\' && strings.IndexByte("nr", c) >= 0:
		default:
			return nil
		}
	}
	end := p
	for end < len(s) && strings.IndexByte(stop, s[end]) < 0 {
		if s[end] == '\\' && end+1 < len(s) && strings.IndexByte(`nr"`, s[end+1]) >= 0 {
			break
		}
		end++
	}
	for end > p && (s[end-1] == ' ' || s[end-1] == '\t') {
		end--
	}
	return [][2]int{{p, end}}
}

// quotedValue reads a quoted string at p. Inside JSON that sits in JSON the quotes carry backslashes,
// and only a quote with the same number of them closes the string. A string that was cut off runs to
// the end of the text.
func quotedValue(s string, p int) (start, end, after int, ok bool) {
	for _, q := range []string{`%22`, `&quot;`, `&#34;`} {
		if strings.HasPrefix(s[p:], q) {
			start = p + len(q)
			if n := strings.Index(s[start:], q); n >= 0 {
				return start, start + n, start + n + len(q), true
			}
			return start, len(s), len(s), true
		}
	}
	depth := 0
	for p+depth < len(s) && s[p+depth] == '\\' {
		depth++
	}
	if p+depth >= len(s) || strings.IndexByte("\"'`", s[p+depth]) < 0 {
		return 0, 0, 0, false
	}
	quote := s[p+depth]
	start = p + depth + 1
	slashes := 0
	for j := start; j < len(s); j++ {
		if s[j] == '\\' {
			slashes++
			continue
		}
		if s[j] == quote && slashes >= depth && ((slashes-depth)/(depth+1))%2 == 0 {
			return start, j - depth, j + 1, true
		}
		slashes = 0
	}
	return start, len(s), len(s), true
}

// bareValueLength is the length of an unquoted form or query value.
func bareValueLength(s string, encoded bool) int {
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '&', ' ', '\t', '\r', '\n', '<', '>', '\\', '`':
			return i
		case ';', ',':
			if i+1 == len(s) || strings.IndexByte(" \t\r\n", s[i+1]) >= 0 {
				return i
			}
		case '\'', '"':
			// A browser leaves an apostrophe in a password as it is, so only one that ends a word closes.
			if i+1 == len(s) || !isWordByte(s[i+1]) {
				return i
			}
		case '%':
			if encoded && i+2 < len(s) {
				switch strings.ToLower(s[i : i+3]) {
				case "%26", "%22", "%23", "%20", "%0a", "%0d":
					return i
				}
			}
		}
	}
	return len(s)
}
