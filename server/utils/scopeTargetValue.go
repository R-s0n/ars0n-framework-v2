package utils

import (
	"context"
	"errors"
	"net"
	"net/url"
	"strconv"
	"strings"
	"unicode"

	"github.com/jackc/pgx/v5"
)

// NormalizeScopeTargetValue checks a scope target before it is saved and returns it as it will be
// stored. Every tool later builds a command line or a request from this text, so a value that starts
// with a dash, has another scheme or holds a control character is refused here, once.
func NormalizeScopeTargetValue(targetType, raw string) (string, error) {
	value := strings.TrimSpace(raw)
	if value == "" {
		return "", errors.New("The scope target is empty.")
	}
	if strings.IndexFunc(value, unicode.IsControl) >= 0 {
		return "", errors.New("The scope target contains a line break or another control character.")
	}
	switch targetType {
	case "Company":
		return normalizeCompanyTarget(value)
	case "Wildcard":
		return normalizeWildcardTarget(value)
	default:
		return normalizeURLTarget(value)
	}
}

func normalizeCompanyTarget(value string) (string, error) {
	if len(value) > 200 {
		return "", errors.New("The company name is longer than 200 characters.")
	}
	if first := []rune(value)[0]; !unicode.IsLetter(first) && !unicode.IsDigit(first) {
		return "", errors.New("A company name starts with a letter or a number.")
	}
	if strings.ContainsAny(value, "`$;|<>\"\\{}") {
		return "", errors.New("A company name can hold letters, numbers, spaces and the usual punctuation in a name.")
	}
	return value, nil
}

func normalizeWildcardTarget(value string) (string, error) {
	domain := strings.TrimSuffix(strings.ToLower(strings.TrimPrefix(value, "*.")), ".")
	if !IsValidHostname(domain) || looksLikeIP(domain) {
		return "", errors.New("A Wildcard is *. followed by a domain, for example *.example.com. It takes no scheme, port or path.")
	}
	return "*." + domain, nil
}

// lowercaseWildcardTargets does to imported rows what normalizeWildcardTarget does to typed ones. A
// target that would get the name of another one keeps its own.
func lowercaseWildcardTargets(ctx context.Context, tx pgx.Tx) error {
	_, err := tx.Exec(ctx, `
		UPDATE scope_targets st
		   SET scope_target = LOWER(st.scope_target)
		 WHERE st.type = 'Wildcard'
		   AND st.scope_target <> LOWER(st.scope_target)
		   AND NOT EXISTS (
		       SELECT 1 FROM scope_targets other
		        WHERE other.id <> st.id AND other.type = 'Wildcard'
		          AND LOWER(other.scope_target) = LOWER(st.scope_target))`)
	return err
}

func normalizeURLTarget(value string) (string, error) {
	invalid := errors.New("A URL is a full address, for example https://app.example.com or http://app.example.com:8080/path.")
	withScheme := value
	if !strings.Contains(withScheme, "://") {
		withScheme = "https://" + withScheme
	}
	parsed, err := url.Parse(withScheme)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || strings.ContainsAny(value, " \"'`<>\\") {
		return "", invalid
	}
	if parsed.User != nil {
		return "", errors.New("Leave the user name and password out of the URL. Saved sign-ins belong to the target's session.")
	}
	host := strings.ToLower(parsed.Hostname())
	if net.ParseIP(host) == nil && (looksLikeIP(host) || !IsValidHostname(host)) {
		return "", invalid
	}
	if port := parsed.Port(); port != "" {
		if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
			return "", errors.New("The port must be between 1 and 65535.")
		}
	} else if strings.HasSuffix(parsed.Host, ":") {
		return "", invalid
	}
	// The tools read the host from this text, which needs the scheme. The path stays letter for letter.
	path := withScheme[strings.Index(withScheme, "://")+3:]
	if i := strings.IndexAny(path, "/?#"); i >= 0 {
		path = path[i:]
	} else {
		path = ""
	}
	return parsed.Scheme + "://" + withoutDefaultPort(parsed.Scheme, strings.ToLower(parsed.Host)) + path, nil
}

// withoutDefaultPort drops the port that a scheme uses anyway, so that one site has one address.
func withoutDefaultPort(scheme, host string) string {
	switch scheme {
	case "https":
		return strings.TrimSuffix(host, ":443")
	case "http":
		return strings.TrimSuffix(host, ":80")
	}
	return host
}
