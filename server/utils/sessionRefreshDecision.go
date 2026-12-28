package utils

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"strings"
	"time"
)

// Whether a value that a replay produced may replace the stored one. Many apps hand an anonymous
// session cookie to every visitor, so a new value alone does not show that the login worked.

// replayLoginFailure reads the answers a replay just stored on its steps and says why the flow did not
// sign in. It returns "" when nothing shows a failure. Only the step that carries the credentials and
// the last step count, because recorded flows often contain harmless 404s.
func replayLoginFailure(flowID string) string {
	steps, err := getStepsByFlow(flowID)
	if err != nil {
		return ""
	}
	_, reason := loginFailureIn(steps)
	return reason
}

// loginFailureIn also says which step shows it.
func loginFailureIn(steps []AuthFlowStep) (int, string) {
	if len(steps) == 0 {
		return 0, ""
	}

	login := -1
	for i, s := range steps {
		if stepSendsCredentials(s.RawRequest) {
			login = i
		}
	}
	if login >= 0 {
		s := steps[login]
		name := stepRequestLine(s)
		switch {
		case s.Error != "":
			return login, stepNotSent(s, s.Error)
		case s.ResponseStatus != nil && *s.ResponseStatus >= 400:
			return login, fmt.Sprintf("%s answered %d.", name, *s.ResponseStatus)
		case s.ResponseStatus != nil && *s.ResponseStatus < 300 && looksLikeLoginBody(s.ResponseBody):
			return login, fmt.Sprintf("%s answered with the login form again.", name)
		}
	}

	last := steps[len(steps)-1]
	if last.ResponseStatus != nil && *last.ResponseStatus >= 300 && *last.ResponseStatus < 400 {
		if location := http.Header(last.ResponseHeaders).Get("Location"); LooksLikeAuthRedirect(location) {
			return len(steps) - 1, fmt.Sprintf("%s was sent back to the login page.", stepRequestLine(last))
		}
	}
	return 0, ""
}

// stepSendsCredentials reports whether a step submits a login: a password, a code, or a stored
// refresh token.
func stepSendsCredentials(raw string) bool {
	req := parseRawRequestParts(raw)
	switch req.Method {
	case "", http.MethodGet, http.MethodHead, http.MethodOptions:
		return false
	}
	return authSecretFieldPattern.MatchString(req.Body) ||
		strings.Contains(strings.ToLower(req.Body), "refresh_token") ||
		strings.Contains(raw, "{{token:")
}

// stepNotSent is one sentence about a step that did not go out, given its error.
func stepNotSent(s AuthFlowStep, why string) string {
	return fmt.Sprintf("%s could not be sent: %s.", stepRequestLine(s),
		strings.TrimSuffix(strings.TrimPrefix(why, replayRefused), "."))
}

func stepRequestLine(s AuthFlowStep) string {
	req := parseRawRequestParts(s.RawRequest)
	return fmt.Sprintf("Step %d (%s %s)", s.StepOrder, req.Method, req.Path)
}

// refusesRefreshedValue asks the target whether a fresh value is signed in, before it replaces the
// stored one. It returns the reason to keep the stored value, or "" when the new one may be stored.
// confirmed is false when the new value is accepted without having been seen to work.
func refusesRefreshedValue(token SessionToken, value string, expires *time.Time, loginFailure string) (reason string, confirmed bool) {
	if value == token.TokenValue {
		return loginFailure, false
	}

	candidate := token
	candidate.TokenValue = value
	candidate.ExpiresAt = DeriveSessionTokenExpiry(value, expires)
	status, detail, evidence := runSessionTokenValidation(candidate)
	// A login often renews several cookies, and this check knows only the one it was given. When the login
	// itself went well, being refused like a stranger can also mean that the others were missing.
	partial := loginFailure == "" && (evidence["session_known_from"] == probeWorkedInFlow ||
		(evidence["session_known_from"] == probeWorkedBefore && evidence["companion_cookies"] != nil))
	switch {
	case status == tokenStatusActive:
		return "", true
	case (status == tokenStatusExpired || status == tokenStatusNotHonoured) && !partial:
		return strings.TrimSpace(loginFailure + " " + detail), false
	}

	// The target could not tell. Then the login steps decide, and after them the stored value: one
	// that still works is never given up for one that nothing has seen work.
	if loginFailure != "" {
		return loginFailure, false
	}
	if strings.TrimSpace(token.TokenValue) != "" {
		if stored, _, _ := runSessionTokenValidation(token); stored == tokenStatusActive {
			return "The stored value still works, and the new one could not be shown to be signed in.", false
		}
	}
	return "", false
}

// seedStoredTokenVars makes the stored credential and its refresh token available to a flow as
// {{token:NAME}}. A missing value is left unset, so the step is refused rather than sent with an
// empty secret.
func seedStoredTokenVars(vars map[string]string, token SessionToken) {
	if strings.TrimSpace(token.TokenValue) != "" {
		vars[tokenVarKeyPrefix+"credential"] = token.TokenValue
		vars[tokenVarKeyPrefix+"access_token"] = token.TokenValue
	}
	if token.RefreshTokenID != "" {
		if rt, err := loadSessionToken(token.RefreshTokenID); err == nil && strings.TrimSpace(rt.TokenValue) != "" {
			vars[tokenVarKeyPrefix+"refresh_token"] = rt.TokenValue
		}
	}
}

// lastTokenResponse finds the last OAuth token endpoint answer that issued an access token. The last
// one wins, because a flow may ask the token endpoint more than once.
func lastTokenResponse(bodies []string) (OAuthTokenResponse, bool) {
	for i := len(bodies) - 1; i >= 0; i-- {
		if p, isToken := ParseOAuthTokenResponse(bodies[i]); isToken && strings.TrimSpace(p.AccessToken) != "" {
			return p, true
		}
	}
	return OAuthTokenResponse{}, false
}

// storeRotatedRefreshToken writes the refresh token an issuer handed out onto the linked refresh row.
// Many issuers cancel the old one at that moment, so this happens whatever becomes of the access token.
// Returns the sentence for the operator, "" when nothing was rotated.
func storeRotatedRefreshToken(token SessionToken, grant OAuthTokenResponse) (note string, stored bool) {
	if strings.TrimSpace(grant.RefreshToken) == "" || token.RefreshTokenID == "" {
		return "", false
	}
	expires := DeriveSessionTokenExpiry(grant.RefreshToken,
		ttlToExpiry(time.Now().UTC(), grant.RefreshTTL, grant.RefreshTTLKnown))
	tag, err := dbPool.Exec(context.Background(), `
		UPDATE session_tokens
		SET token_value = $1, expires_at = $2, updated_at = NOW()
		WHERE id = $3 AND token_role = 'refresh'`, grant.RefreshToken, expires, token.RefreshTokenID)
	// No error with 0 rows means the linked row is gone or is no longer a refresh row, so nothing was
	// stored. The operator has to know, because the next refresh would spend the cancelled token.
	if err != nil || tag.RowsAffected() == 0 {
		log.Printf("[SESSION-REFRESH] the rotated refresh token for %s was not stored on row %s: %v",
			token.ID, token.RefreshTokenID, err)
		return "WARNING: the issuer rotated the refresh token but it could not be stored (the linked refresh " +
			"row is missing or no longer a refresh row), so the next refresh may fail. Re-link or re-capture " +
			"the refresh token.", false
	}
	return "Rotated the stored refresh token.", true
}
