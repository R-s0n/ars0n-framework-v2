package utils

import (
	"context"
	"fmt"
	"slices"
	"strings"
)

// Two accounts that fill the same header.
//
// A request carries one Authorization header and one cookie per name, so when Alice's and Bob's
// sessions are both on, only one of them can be sent. Which one used to depend on row order. Now the
// one switched on last is used, the other is switched off for scans, and the answer says so.

// tokenSlot names the place on the wire a token fills, such as "header:authorization" or "cookie:sid".
// Cookie and parameter names are case sensitive, header names are not. "" means it is never sent.
func tokenSlot(kind, headerName, cookieName, paramName string) string {
	switch kind {
	case tokenTypeCookie:
		if cookieName != "" {
			return "cookie:" + cookieName
		}
		return ""
	case tokenTypeQuery:
		headerName = ""
	case tokenTypeBearer:
		if headerName == "" {
			headerName = "Authorization"
		}
	}
	if headerName != "" {
		return "header:" + strings.ToLower(headerName)
	}
	if paramName != "" {
		return "query:" + paramName
	}
	return ""
}

func (t SessionToken) slot() string {
	return tokenSlot(t.TokenType, t.HeaderName, t.CookieName, t.ParamName)
}

// slotLabel is the slot in words an operator uses.
func (t SessionToken) slotLabel() string {
	kind, _, _ := strings.Cut(t.slot(), ":")
	switch kind {
	case "cookie":
		return "the cookie " + t.CookieName
	case "query":
		return "the parameter " + t.ParamName
	}
	if t.HeaderName == "" {
		return "the Authorization header"
	}
	return "the " + t.HeaderName + " header"
}

// switchOffRivals turns off, for scans, every other active token that fills the same slot on the same
// host as this one, and returns their names. A token that also covers other hosts is left on, because
// switching it off would sign those hosts out. For the shared host the newer token still wins.
//
// The value stays stored, and the token still works for validation, refresh and cross-account tests.
func switchOffRivals(ctx context.Context, tokenID string) ([]string, error) {
	token, err := loadSessionToken(tokenID)
	if err != nil {
		return nil, err
	}
	if !token.IsActive || token.TokenRole == tokenRoleRefresh || token.slot() == "" {
		return nil, nil
	}
	others, err := loadSessionTokensForTarget(ctx, token.ScopeTargetID)
	if err != nil {
		return nil, err
	}
	defaultDomain := RegistrableDomain(scopeTargetHost(token.ScopeTargetID))
	scopes := normaliseTokenScopes(token.ScopeDomains, token.CookieDomain, defaultDomain)

	var off []string
	for _, other := range others {
		if other.ID == token.ID || !other.IsActive || other.TokenRole == tokenRoleRefresh || other.slot() != token.slot() {
			continue
		}
		covered := true
		for _, scope := range normaliseTokenScopes(other.ScopeDomains, other.CookieDomain, defaultDomain) {
			covered = covered && slices.ContainsFunc(scopes, func(s string) bool { return sameTokenScope(s, scope) })
		}
		if !covered {
			continue
		}
		if _, err := dbPool.Exec(ctx,
			`UPDATE session_tokens SET is_active = FALSE, updated_at = NOW() WHERE id = $1`, other.ID); err != nil {
			return off, err
		}
		recordSessionTokenEvent(other.ID, "activate", "deactivated", fmt.Sprintf(
			"Switched off for scans, because %q was switched on and sets %s on the same host.",
			token.Name, token.slotLabel()), nil)
		off = append(off, other.Name)
	}
	return off, nil
}

// sameTokenScope compares two normalised scopes. "example.com" and "*.example.com" are the same place, but
// "app.example.com" is one host and "*.app.example.com" is not.
func sameTokenScope(a, b string) bool {
	plain := strings.TrimPrefix(a, "*.")
	return a == b || (plain == strings.TrimPrefix(b, "*.") && plain == RegistrableDomain(plain))
}

// rivalNote is the sentence shown when switching one token on switched others off.
func rivalNote(token SessionToken, off []string) string {
	if len(off) == 0 {
		return ""
	}
	quoted := make([]string, len(off))
	for i, name := range off {
		quoted[i] = fmt.Sprintf("%q", name)
	}
	verb := "is"
	if len(off) > 1 {
		verb = "are"
	}
	return fmt.Sprintf("Scans now use %q. %s %s off for scans, because only one token can set %s on a host. "+
		"Activate a token to switch to it.", token.Name, strings.Join(quoted, ", "), verb, token.slotLabel())
}
