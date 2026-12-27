package utils

import (
	"errors"
	"net/url"
	"sort"
	"strings"
)

// Credentials that travel in the address: ?api_key=... instead of a header or a cookie.
//
// They are part of the URL every tool is given, so TargetURL adds them. For the same reason they turn
// up in everything a tool prints, so what a scan stores has them taken out again.

// withQueryCredentials adds this vector's query credentials to an address, replacing an older value
// of the same name. Edited as text, because re-encoding the query changes bytes that were observed.
func (v VectorInput) withQueryCredentials(rawURL string) string {
	names := make([]string, 0, len(v.QueryCredentials))
	for name := range v.QueryCredentials {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		rawURL = setQueryText(rawURL, name, url.QueryEscape(v.QueryCredentials[name]))
	}
	return rawURL
}

// setQueryText gives one query parameter an already encoded value and leaves the rest as written.
func setQueryText(rawURL, name, value string) string {
	rest, fragment, hasFragment := strings.Cut(rawURL, "#")
	base, query, _ := strings.Cut(rest, "?")
	pair := url.QueryEscape(name) + "=" + value

	var pairs []string
	placed := false
	for _, existing := range strings.Split(query, "&") {
		if existing == "" {
			continue
		}
		key, _, _ := strings.Cut(existing, "=")
		if decoded, err := url.QueryUnescape(key); err != nil || decoded != name {
			pairs = append(pairs, existing)
		} else if !placed {
			pairs, placed = append(pairs, pair), true
		}
	}
	if !placed {
		pairs = append(pairs, pair)
	}
	out := base + "?" + strings.Join(pairs, "&")
	if hasFragment {
		out += "#" + fragment
	}
	return out
}

// withoutQueryCredentials takes the values of this vector's query credentials out of a text.
func (v VectorInput) withoutQueryCredentials(text string) string {
	var pairs []string
	for name, value := range v.QueryCredentials {
		if value == "" {
			continue
		}
		for _, written := range []string{value, url.QueryEscape(value), url.PathEscape(value)} {
			pairs = append(pairs, name+"="+written, name+"="+redactedPlaceholder)
			// A short value on its own is an ordinary word or number that belongs in the text.
			if len(value) >= 8 {
				pairs = append(pairs, written, redactedPlaceholder)
			}
		}
	}
	if len(pairs) == 0 {
		return text
	}
	return strings.NewReplacer(pairs...).Replace(text)
}

// hideQueryCredentials does the same for everything one tool run returns.
func hideQueryCredentials(v VectorInput, findings []VectorFinding, warnings []string, failed *error) {
	if len(v.QueryCredentials) == 0 {
		return
	}
	for i := range findings {
		f := &findings[i]
		for _, field := range []*string{&f.Param, &f.Payload, &f.URL, &f.Evidence, &f.RawRequest, &f.RawResponse} {
			*field = v.withoutQueryCredentials(*field)
		}
	}
	for i := range warnings {
		warnings[i] = v.withoutQueryCredentials(warnings[i])
	}
	if *failed != nil {
		if text := (*failed).Error(); text != v.withoutQueryCredentials(text) {
			*failed = errors.New(v.withoutQueryCredentials(text))
		}
	}
}
