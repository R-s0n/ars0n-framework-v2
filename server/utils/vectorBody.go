package utils

import (
	"encoding/json"
	"net/url"
	"sort"
	"strconv"
	"strings"
)

// vectorBodyFor returns the body to send for a body vector: the recorded one, with every parameter
// the vector names in it.
func vectorBodyFor(v VectorInput) string {
	body, _ := v.completeBody()
	return body
}

// completeBody adds the parameters the recorded body does not have. A tool only tests what is in the
// body it is given, so a missing one is a parameter reported clean without a single request.
//
// invented holds the default given to each parameter nobody ever saw a value for.
func (v VectorInput) completeBody() (body string, invented map[string]string) {
	body, invented = v.Body, map[string]string{}
	kind := strings.ToLower(v.ContentType)
	text := strings.TrimSpace(body)
	asJSON := strings.Contains(kind, "json") || strings.HasPrefix(text, "{") || strings.HasPrefix(text, "[")
	present := map[string]bool{}
	switch {
	case asJSON:
		if text == "" {
			body, text = "{}", "{}"
		}
		var fields map[string]json.RawMessage
		if json.Unmarshal([]byte(text), &fields) != nil || fields == nil {
			return body, nil
		}
		for name := range fields {
			present[name] = true
		}
	case text == "" || strings.Contains(kind, "urlencoded") || (kind == "" && strings.Contains(text, "=")):
		for _, pair := range strings.Split(text, "&") {
			key, _, _ := strings.Cut(pair, "=")
			if name, err := url.QueryUnescape(key); err == nil {
				present[name] = true
			}
		}
	default:
		return body, nil // multipart, XML and the rest are sent as they were recorded
	}

	for _, name := range v.Parameters {
		if strings.TrimSpace(name) == "" || present[name] {
			continue
		}
		value := v.valueFor(name)
		if value == VectorCanary {
			value = defaultBodyValue(name)
			invented[name] = value
		}
		if asJSON {
			body = jsonWithField(body, name, value)
		} else {
			body = formWithValue(strings.TrimSpace(body), name, value)
		}
	}
	return body, invented
}

// jsonWithField adds one field at the end of a JSON object and leaves the rest as written.
func jsonWithField(document, name, value string) string {
	head := strings.TrimRight(strings.TrimSuffix(strings.TrimRight(document, " \t\r\n"), "}"), " \t\r\n")
	if !strings.HasSuffix(head, "{") {
		head += ","
	}
	literal := []byte(value)
	if _, err := strconv.ParseFloat(value, 64); (err != nil && value != "true" && value != "false") ||
		!json.Valid(literal) {
		literal, _ = triageMarshalJSON(value)
	}
	key, _ := triageMarshalJSON(name)
	return head + string(key) + ":" + string(literal) + "}"
}

// defaultBodyValue is a value of the right type for a parameter nobody saw a value for. Validation
// refuses a word where a number belongs, and then no payload reaches the code behind it.
//
// An identifier gets 0, which belongs to nobody's record.
func defaultBodyValue(name string) string {
	words := strings.FieldsFunc(camelBoundaryPattern.ReplaceAllString(name, "${1}_${2}"), func(r rune) bool {
		return r == '_' || r == '-' || r == '.' || r == '[' || r == ']' || r == ' '
	})
	has := func(options ...string) bool {
		for _, word := range words {
			for _, option := range options {
				if strings.EqualFold(word, option) {
					return true
				}
			}
		}
		return false
	}
	switch {
	case has("email", "mail"):
		return "test@example.com"
	case has("url", "uri", "website", "link", "href", "callback", "redirect", "webhook"):
		return "https://example.com/"
	case has("date", "birthday", "dob"):
		return "2024-01-01"
	case has("phone", "mobile", "tel"):
		return "5550100"
	case has("id", "ids", "uid"):
		return "0"
	case has("count", "qty", "quantity", "amount", "price", "total", "page", "limit", "offset", "size",
		"number", "num", "year", "month", "day", "age", "rating", "score"):
		return "1"
	case has("is", "has", "enabled", "active", "flag"):
		return "true"
	}
	return VectorCanary
}

// defaultsNote says which body values were made up, or "".
func (v VectorInput) defaultsNote() string {
	if v.InsertionPoint != "body" {
		return ""
	}
	var shown []string
	_, invented := v.completeBody()
	for name, value := range invented {
		shown = append(shown, name+" ("+value+")")
	}
	if len(shown) == 0 {
		return ""
	}
	sort.Strings(shown)
	return "No value was ever seen for " + joinAnd(shown) + ", so the default in brackets was sent. " +
		"Paste a real request for this vector if the application refuses it."
}
