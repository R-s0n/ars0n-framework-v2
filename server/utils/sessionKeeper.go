package utils

// Durable headless session keeper (docs/OAUTH_REFRESH_DESIGN.md, keeper phase).
//
// The problem it solves: a short-lived bearer (the authx example is ~15 min) forces the operator to
// hit browser refresh or paste a token every few minutes, which is not a workflow. The keeper is a
// framework-run HEADLESS browser that holds the IdP session, loads the UNMODIFIED SPA, lets the app
// re-mint its own bearer, harvests the fresh value from its own network, and upserts it into
// session_tokens on a loop - so refresh is hands-free and needs no browser open and no pasting.
//
// THIS FILE is the Go control side. It owns policy (which keepers exist, their scope-derived egress
// allowlist, the cookie seed) and the store writeback. The browser itself lives in a separate
// long-running Puppeteer container (docker/session-keeper). The two talk over the shared temp_data
// volume by a file RECONCILIATION contract, not a network port, matching every other tool:
//
//	/tmp/session-keeper/desired/<id>.json   Go writes the wanted state; deleting it stops the keeper.
//	/tmp/session-keeper/harvest/<id>-<ts>.json  keeper writes a harvested credential; Go stores + deletes.
//	/tmp/session-keeper/status/<id>.json    keeper writes health; Go reads it into the row.
//
// SCOPE SAFETY: the keeper only ever runs the unmodified SPA's own requests (using the IdP, not
// testing it). Its egress allowlist is derived here from the SAME scope the scanners use - KeeperHosts
// over LoadScanScope - so it is {in-scope hosts} UNION {hosts to sign in on} UNION {the target's own
// domain, which its page loads from}, fail-closed. The keeper aborts everything else and never crafts or
// fuzzes a request. The attribution header is attached only on in-scope app requests.
//
// SECURITY NOTE (operator-visible, deliberate v1 choice): the cookie seed can include a long-lived
// IdP refresh cookie, which is an account-takeover-grade credential for the operator's OWN test
// account. It is stored and served like all other captured material (the standing "capture is the
// point" rule), NOT encrypted at rest and NOT redacted from exports. The egress allowlist bounds
// where it can ever be sent (only the in-scope app + classified auth hosts the SPA itself calls).
// Encrypt-at-rest / redact-on-export for refresh-role material is a deliberate follow-up the operator
// decides, because it is a carve-out from a hard standing rule.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

const (
	keeperIPCRoot      = "/tmp/session-keeper"
	keeperDefaultCad   = 600 // seconds; a 10-min reload comfortably re-mints a 15-min bearer
	keeperMinCadence   = 120
	keeperDeadFailures = 5 // consecutive keeper-reported failures before the row is parked as error
	// keeperMaxLoginAttempts caps CONSECUTIVE auto-login attempts before the keeper is parked as error
	// and DISARMED. This is the lockout guard: a bad credential, a changed form, or a CAPTCHA/MFA login
	// prompt must never be retried in a loop against the real account. The keeper enforces a per-episode
	// cap in process; this durable count makes the cap survive a container restart (an in-process
	// counter would reset and could re-hammer the login).
	keeperMaxLoginAttempts = 2
)

// SessionKeeper is one durable keeper row: a (scope target, account) whose session is kept warm.
type SessionKeeper struct {
	ID                  string     `json:"id"`
	ScopeTargetID       string     `json:"scope_target_id"`
	Name                string     `json:"name"`
	TargetURL           string     `json:"target_url"`
	Enabled             bool       `json:"enabled"`
	Status              string     `json:"status"`
	CadenceSeconds      int        `json:"cadence_seconds"`
	LastReloadAt        *time.Time `json:"last_reload_at,omitempty"`
	LastHarvestAt       *time.Time `json:"last_harvest_at,omitempty"`
	ConsecutiveFailures int        `json:"consecutive_failures"`
	LastError           string     `json:"last_error"`
	CreatedAt           time.Time  `json:"created_at"`
	UpdatedAt           time.Time  `json:"updated_at"`

	// Auto-login (operator-configured headless re-login when the refresh token itself expires). The
	// PASSWORD is deliberately NOT a field here: it is read only internally (keeperLoginSecrets) to
	// shape the keeper's desired file, never serialised to a list/read response. HasPassword (exposed as
	// has_credentials) is the only password signal that ever leaves the DB. FillSequence + SuccessProbe
	// are unpacked from the login_config JSONB column for the UI, which reads them at the top level.
	AutoLoginEnabled         bool               `json:"auto_login_enabled"`
	LoginURL                 string             `json:"login_url"`
	FillSequence             []KeeperLoginStep  `json:"fill_sequence"`
	SuccessProbe             KeeperSuccessProbe `json:"success_probe"`
	LoginUsername            string             `json:"username"`
	HasPassword              bool               `json:"has_credentials"`
	ConsecutiveLoginFailures int                `json:"consecutive_login_failures"`
	LastLoginAttemptAt       *time.Time         `json:"last_login_attempt_at,omitempty"`
}

// keeperCookie is one seeded cookie, shaped for Puppeteer/CDP setCookie on the keeper side.
type keeperCookie struct {
	Name     string `json:"name"`
	Value    string `json:"value"`
	Domain   string `json:"domain"`
	Path     string `json:"path"`
	Secure   bool   `json:"secure"`
	HttpOnly bool   `json:"httpOnly"`
	SameSite string `json:"sameSite"`
	// Harvested marks a cookie that came out of this keeper's own browser. The keeper throws its profile
	// away for a session it has not seen yet, never for its own.
	Harvested bool `json:"harvested,omitempty"`
}

// keeperDesired is the desired-state file the Go side writes and the keeper container reconciles.
type keeperDesired struct {
	KeeperID       string            `json:"keeper_id"`
	Name           string            `json:"name"`
	TargetURL      string            `json:"target_url"`
	Allowlist      []string          `json:"allowlist"`       // egress: everything KeeperHosts names
	InScopeHosts   []string          `json:"in_scope_hosts"`  // may carry the attribution header
	AuthHosts      []string          `json:"auth_hosts"`      // auth-only side; the header is NEVER attached here
	PageHosts      []string          `json:"page_hosts"`      // the target's own domain: loads and sends its bearer, no header
	DenyPattern    string            `json:"deny_pattern"`    // addresses the scope rules shut out, also on allowed hosts
	Cookies        []keeperCookie    `json:"cookies"`         // seed for first fill / re-seed
	CadenceSeconds int               `json:"cadence_seconds"` // reload interval
	ProgramHeaders map[string]string `json:"program_headers"` // attribution, in-scope requests only
	MaxRPS         float64           `json:"max_rps"`
	// ExpectsBearer says this keeper has harvested a bearer token before, so a reload without one is a
	// sign that the session has ended. An app that works with cookies never sends one.
	ExpectsBearer bool `json:"expects_bearer,omitempty"`
	// Present ONLY when auto-login is armed for this keeper; nil (omitempty) otherwise, so a keeper with
	// auto-login off produces a desired file byte-identical to the pre-feature file (backward-safe).
	AutoLogin *keeperAutoLogin `json:"auto_login,omitempty"`
	// Why auto-login is not armed although it is on, when that is because of the login page.
	AutoLoginBlocked string `json:"auto_login_blocked,omitempty"`
}

// keeperAutoLogin is the auto-login block in the desired file, present ONLY when auto-login is armed.
// It carries the credentials to the keeper container over the same temp_data volume contract the
// cookie seed already uses; the password is used solely in page.type on the keeper side and is NEVER
// logged, echoed, or written to a status/harvest file. max_attempts tells the keeper the per-episode
// cap; the durable cap is additionally enforced Go-side (see buildKeeperAutoLogin). The field names
// (login_url, steps, success) are exactly what keeper.mjs reads from desired.auto_login.
type keeperAutoLogin struct {
	LoginURL    string             `json:"login_url"`
	Steps       []KeeperLoginStep  `json:"steps"`
	Success     KeeperSuccessProbe `json:"success"`
	Username    string             `json:"username"`
	Password    string             `json:"password"`
	MaxAttempts int                `json:"max_attempts"`
}

// keeperHarvest is what the keeper writes when it captures a fresh credential from its own network.
type keeperHarvest struct {
	KeeperID   string `json:"keeper_id"`
	Name       string `json:"name"`
	Host       string `json:"host"`
	ObservedAt string `json:"observed_at"` // RFC3339
	Kind       string `json:"kind"`        // oauth_token_response | bearer_header | cookie
	Body       string `json:"body"`        // raw token-endpoint JSON (oauth_token_response)
	Value      string `json:"value"`       // "Bearer x" / cookie string (bearer_header | cookie)
}

// keeperStatusFile is the health the keeper reports each tick.
type keeperStatusFile struct {
	KeeperID            string   `json:"keeper_id"`
	Status              string   `json:"status"` // seeding | live | needs_recapture | error
	Detail              string   `json:"detail"`
	LastReloadAt        string   `json:"last_reload_at"`
	LastHarvestAt       string   `json:"last_harvest_at"`
	ConsecutiveFailures int      `json:"consecutive_failures"`
	AbortedSample       []string `json:"aborted_sample"`
	// BlockedNote names the pages scope kept the keeper from opening, "" when there were none. A login that
	// failed over one of them is not a wrong password.
	BlockedNote string `json:"blocked_note"`
	// Auto-login reporting. login_phase: "" | logging_in | login_ok | login_failed. last_login_attempt_at
	// (RFC3339) is the timestamp of the most recent login ATTEMPT and is what makes the Go-side failure
	// count edge-triggered (one increment per NEW attempt, never once per tick). The keeper MUST NOT put
	// credentials in Detail or anywhere else in this file.
	LoginPhase         string `json:"login_phase"`
	LastLoginAttemptAt string `json:"last_login_attempt_at"`
}

func keeperSubdir(sub string) string {
	root := strings.TrimSpace(os.Getenv("ARS0N_KEEPER_IPC_ROOT"))
	if root == "" {
		root = keeperIPCRoot
	}
	return filepath.Join(root, sub)
}

// ensureKeeperDirs makes the IPC tree. Best-effort: a keeper with no container yet still has its row.
func ensureKeeperDirs() error {
	for _, sub := range []string{"desired", "harvest", "status"} {
		if err := os.MkdirAll(keeperSubdir(sub), 0o755); err != nil {
			return err
		}
	}
	return nil
}

/* ------------------------------------------------------------------ CRUD */

func scanSessionKeeper(row interface{ Scan(...interface{}) error }) (SessionKeeper, error) {
	var k SessionKeeper
	var loginConfigJSON []byte
	err := row.Scan(&k.ID, &k.ScopeTargetID, &k.Name, &k.TargetURL, &k.Enabled, &k.Status,
		&k.CadenceSeconds, &k.LastReloadAt, &k.LastHarvestAt, &k.ConsecutiveFailures, &k.LastError,
		&k.CreatedAt, &k.UpdatedAt,
		&k.AutoLoginEnabled, &k.LoginURL, &loginConfigJSON, &k.LoginUsername, &k.HasPassword,
		&k.ConsecutiveLoginFailures, &k.LastLoginAttemptAt)
	if err != nil {
		return k, err
	}
	// login_config holds {steps, success_probe}; unpack to the flat fields the UI reads.
	if len(loginConfigJSON) > 0 {
		var cfg KeeperLoginConfig
		if json.Unmarshal(loginConfigJSON, &cfg) == nil {
			k.FillSequence = cfg.Steps
			k.SuccessProbe = cfg.SuccessProbe
		}
	}
	if k.FillSequence == nil {
		k.FillSequence = []KeeperLoginStep{}
	}
	return k, nil
}

// sessionKeeperCols selects a BOOLEAN (login_password_enc is present) in place of the ciphertext, so
// every list/read path (GetSessionKeepers, GetSessionKeeper, reconcileKeepers) is structurally
// incapable of returning the password while still telling the UI a credential is stored.
const sessionKeeperCols = `SELECT id::text, scope_target_id::text, name, target_url, enabled, status,
	cadence_seconds, last_reload_at, last_harvest_at, consecutive_failures, last_error,
	created_at, updated_at,
	auto_login_enabled, COALESCE(login_url,''), COALESCE(login_config,'{}'::jsonb),
	COALESCE(login_username,''), (COALESCE(octet_length(login_password_enc),0) > 0),
	consecutive_login_failures, last_login_attempt_at
	FROM session_keepers `

// GetSessionKeepers lists the keepers for a scope target, newest first.
func GetSessionKeepers(ctx context.Context, scopeTargetID string) ([]SessionKeeper, error) {
	if dbPool == nil {
		return nil, fmt.Errorf("no database connection")
	}
	rows, err := dbPool.Query(ctx, sessionKeeperCols+`WHERE scope_target_id = $1 ORDER BY created_at DESC`, scopeTargetID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []SessionKeeper{}
	for rows.Next() {
		k, err := scanSessionKeeper(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	return out, rows.Err()
}

// GetSessionKeeper reads one keeper by id.
func GetSessionKeeper(ctx context.Context, id string) (SessionKeeper, error) {
	var zero SessionKeeper
	if dbPool == nil {
		return zero, fmt.Errorf("no database connection")
	}
	return scanSessionKeeper(dbPool.QueryRow(ctx, sessionKeeperCols+`WHERE id = $1`, id))
}

// CreateSessionKeeper inserts a keeper. name defaults to "default" so a single-account target needs no
// label; target_url defaults to the scope target's own scheme, host and port when the caller does not supply one.
func CreateSessionKeeper(ctx context.Context, scopeTargetID, name, targetURL string, cadenceSeconds int) (SessionKeeper, error) {
	var zero SessionKeeper
	if dbPool == nil {
		return zero, fmt.Errorf("no database connection")
	}
	name = strings.TrimSpace(name)
	if name == "" {
		name = "default"
	}
	targetURL = strings.TrimSpace(targetURL)
	if targetURL == "" {
		_, targetURL = targetBaseURL(ctx, scopeTargetID)
	}
	if cadenceSeconds < keeperMinCadence {
		cadenceSeconds = keeperDefaultCad
	}
	var id string
	err := dbPool.QueryRow(ctx, `
		INSERT INTO session_keepers (scope_target_id, name, target_url, cadence_seconds, status, enabled)
		VALUES ($1, $2, $3, $4, 'pending', TRUE)
		ON CONFLICT (scope_target_id, name) DO UPDATE SET
		  target_url = EXCLUDED.target_url, cadence_seconds = EXCLUDED.cadence_seconds,
		  enabled = TRUE, updated_at = NOW()
		RETURNING id::text`,
		scopeTargetID, name, targetURL, cadenceSeconds).Scan(&id)
	if err != nil {
		return zero, err
	}
	return GetSessionKeeper(ctx, id)
}

// UpdateSessionKeeper applies the partial fields the operator can change (enabled / target_url /
// cadence), leaving the keeper-reported lifecycle columns alone. Pointers so an omitted field is kept.
func UpdateSessionKeeper(ctx context.Context, id string, enabled *bool, targetURL *string, cadenceSeconds *int) (SessionKeeper, error) {
	var zero SessionKeeper
	if dbPool == nil {
		return zero, fmt.Errorf("no database connection")
	}
	var cad *int
	if cadenceSeconds != nil {
		c := *cadenceSeconds
		if c < keeperMinCadence {
			c = keeperMinCadence
		}
		cad = &c
	}
	// Re-enabling clears a parked error so the next reconcile starts it fresh.
	_, err := dbPool.Exec(ctx, `
		UPDATE session_keepers SET
		  enabled = COALESCE($2, enabled),
		  target_url = COALESCE($3, target_url),
		  cadence_seconds = COALESCE($4, cadence_seconds),
		  status = CASE WHEN COALESCE($2, enabled) = FALSE THEN 'stopped'
		                WHEN $2 IS TRUE THEN 'pending' ELSE status END,
		  consecutive_failures = CASE WHEN $2 IS TRUE THEN 0 ELSE consecutive_failures END,
		  consecutive_login_failures = CASE WHEN $2 IS TRUE THEN 0 ELSE consecutive_login_failures END,
		  last_login_attempt_at = CASE WHEN $2 IS TRUE THEN NULL ELSE last_login_attempt_at END,
		  last_error = CASE WHEN $2 IS TRUE THEN '' ELSE last_error END,
		  updated_at = NOW()
		WHERE id = $1`, id, enabled, targetURL, cad)
	if err != nil {
		return zero, err
	}
	return GetSessionKeeper(ctx, id)
}

// SetKeeperLoginConfig stores/updates the NON-secret auto-login configuration (login_url, the fill
// sequence + success probe as login_config JSONB, and the auto_login_enabled toggle). Pointer args
// give partial-update safety (the partial-update-wipes rule): a nil pointer leaves that column
// unchanged. Any change resets the login-failure latch so a corrected form gets a fresh set of
// attempts and lifts a parked auto-login error. It never touches the credentials.
func SetKeeperLoginConfig(ctx context.Context, id string, autoLogin *bool, loginURL *string, config *KeeperLoginConfig) (SessionKeeper, error) {
	var zero SessionKeeper
	if dbPool == nil {
		return zero, fmt.Errorf("no database connection")
	}
	var cfgJSON []byte
	if config != nil {
		b, err := json.Marshal(config)
		if err != nil {
			return zero, err
		}
		cfgJSON = b
	}
	_, err := dbPool.Exec(ctx, `
		UPDATE session_keepers SET
		  auto_login_enabled = COALESCE($2, auto_login_enabled),
		  login_url = COALESCE($3, login_url),
		  login_config = COALESCE($4::jsonb, login_config),
		  consecutive_login_failures = 0,
		  last_login_attempt_at = NULL,
		  status = CASE WHEN status = 'error' THEN 'pending' ELSE status END,
		  last_error = CASE WHEN status = 'error' THEN '' ELSE last_error END,
		  updated_at = NOW()
		WHERE id = $1`, id, autoLogin, loginURL, cfgJSON)
	if err != nil {
		return zero, err
	}
	return GetSessionKeeper(ctx, id)
}

var errKeeperPasswordRequired = errors.New("Enter the password. None is stored for this keeper yet.")

// SetKeeperCredentials stores/updates the keeper's login credentials. The password is encrypted at rest
// with the install-local key; its plaintext is used only here and in keeperLoginSecrets, never logged,
// never returned by a read. An empty password keeps the stored one and changes only the username; it is
// refused when none is stored. A nil username keeps the stored one too. Any change resets the failure latch and lifts a parked auto-login error.
func SetKeeperCredentials(ctx context.Context, id string, username *string, password string) error {
	if dbPool == nil {
		return fmt.Errorf("no database connection")
	}
	if username != nil {
		trimmed := strings.TrimSpace(*username)
		username = &trimmed
	}
	var enc []byte
	if strings.TrimSpace(password) == "" {
		k, err := GetSessionKeeper(ctx, id)
		if err != nil {
			return err
		}
		if !k.HasPassword {
			return errKeeperPasswordRequired
		}
	} else {
		var err error
		if enc, err = encryptCredential(ctx, password); err != nil {
			return err
		}
	}
	_, err := dbPool.Exec(ctx, `
		UPDATE session_keepers SET
		  login_username = COALESCE($2, login_username),
		  login_password_enc = COALESCE($3, login_password_enc),
		  consecutive_login_failures = 0,
		  last_login_attempt_at = NULL,
		  status = CASE WHEN status = 'error' THEN 'pending' ELSE status END,
		  last_error = CASE WHEN status = 'error' THEN '' ELSE last_error END,
		  updated_at = NOW()
		WHERE id = $1`, id, username, enc)
	return err
}

// DeleteSessionKeeper removes the row and its desired file, so the keeper container tears the browser
// context down on its next reconcile.
func DeleteSessionKeeper(ctx context.Context, id string) error {
	if dbPool == nil {
		return fmt.Errorf("no database connection")
	}
	tag, err := dbPool.Exec(ctx, `DELETE FROM session_keepers WHERE id = $1`, id)
	if err == nil && tag.RowsAffected() == 0 {
		err = pgx.ErrNoRows
	}
	// Removing the desired file makes the keeper container close the browser and reap its own profile
	// dir on its next reconcile (the owner-cleans-up path, no cross-container race). We also best-effort
	// remove the persistent profile here so a container that is DOWN at delete time does not leave the
	// IdP refresh cookie sitting on the volume; if Chromium still holds it, this partially fails and the
	// container finishes the job. Keyed on true deletion, never on a mere disable.
	_ = os.Remove(filepath.Join(keeperSubdir("desired"), id+".json"))
	_ = os.Remove(filepath.Join(keeperSubdir("status"), id+".json"))
	_ = os.RemoveAll(filepath.Join(keeperSubdir("profiles"), id))
	return err
}

/* ------------------------------------------------------------------ desired-state derivation */

// keeperCookieSeed reads the cookie-type session tokens the operator has already captured for the
// target and shapes them for the keeper's cookie jar. This reuses the existing capture->parse
// pipeline (the Session Manager's recapture populates these rows); the keeper needs no new corpus
// parsing, and a fresh recapture is picked up automatically because this reads the live rows.
// keeperCookieSeed returns the cookies ONE keeper seeds into its headless profile. It is scoped to the
// keeper's own account (session_tokens.keeper_name = keeperName) so that two keepers for one target (A
// and B for a cross-account IDOR) never seed each other's Cognito/session cookies into the same profile,
// which would collide on LastAuthUser and mint the wrong identity. A keeper with NO cookies of its own
// falls back to the target's UNTAGGED cookies (keeper_name = ”), which keeps the single-account case
// working without any tagging ceremony; once an account's cookies are tagged (via "adopt" or a tagged
// capture) that keeper stops touching the untagged pool. The one ambiguous case the operator must avoid
// is leaving TWO accounts' cookies untagged at once; the adopt flow is the one-click fix.
//
// A tagged cookie is seeded even when it is switched off for scans, because scans can use only one
// account at a time and the other keeper has to go on.
func keeperCookieSeed(ctx context.Context, scopeTargetID, keeperName string) ([]keeperCookie, error) {
	fallback := scopeTargetHost(scopeTargetID)
	rows, err := dbPool.Query(ctx, `
		SELECT cookie_name, token_value, COALESCE(cookie_domain,''), COALESCE(NULLIF(cookie_path,''),'/'),
		       COALESCE(cookie_secure,false), COALESCE(cookie_httponly,false), COALESCE(cookie_samesite,''),
		       keeper_harvested, COALESCE(scope_domains, '{}'), keeper_name
		FROM session_tokens
		WHERE scope_target_id = $1 AND token_type = 'cookie'
		  AND COALESCE(cookie_name,'') <> '' AND COALESCE(token_value,'') <> ''
		  AND (
		    keeper_name = $2
		    OR (keeper_name = '' AND is_active = TRUE AND NOT EXISTS (
		      SELECT 1 FROM session_tokens st2
		      WHERE st2.scope_target_id = $1 AND st2.token_type = 'cookie'
		        AND COALESCE(st2.cookie_name,'') <> '' AND COALESCE(st2.token_value,'') <> ''
		        AND st2.keeper_name = $2
		    ))
		  )
		ORDER BY updated_at ASC, id ASC`, scopeTargetID, keeperName)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []keeperCookie
	for rows.Next() {
		var c keeperCookie
		var scopes []string
		var tag string
		if err := rows.Scan(&c.Name, &c.Value, &c.Domain, &c.Path, &c.Secure, &c.HttpOnly, &c.SameSite,
			&c.Harvested, &scopes, &tag); err != nil {
			return nil, err
		}
		c.Domain = keeperSeedDomain(c.Domain, scopes, tag, fallback)
		out = append(out, c)
	}
	return out, rows.Err()
}

// keeperSeedDomain says where the browser may send a seeded cookie. A Set-Cookie Domain covers the
// subdomains, written with a leading dot however the server spelled it. Any other cookie belongs to one
// host: the one it was captured on, or the target's own when that is not known.
func keeperSeedDomain(cookieDomain string, scopes []string, keeperName, targetHost string) string {
	if domain := strings.Trim(strings.TrimSpace(cookieDomain), "."); domain != "" {
		return "." + strings.ToLower(domain)
	}
	if hosts := normaliseTokenScopes(scopes, "", ""); len(hosts) == 1 && !tokenScopeIsDomain(hosts[0], "", keeperName) {
		return hosts[0]
	}
	return targetHost
}

// AdoptKeeperCookies claims the target's currently-UNTAGGED active-or-not cookie tokens for this keeper's
// account (sets keeper_name = the keeper's name). It is the one-click way to say "the session I just
// captured belongs to this account", and it is multi-account-safe because it only ever moves keeper_name=”
// rows: it can never steal cookies already tagged for another account. The recommended multi-account flow
// is: capture account A's session, create keeper A, adopt; then capture B, create keeper B, adopt. Returns
// how many rows it just claimed and how many cookies the account owns in total.
func AdoptKeeperCookies(ctx context.Context, keeperID string) (claimed int, owned int, account string, err error) {
	if dbPool == nil {
		return 0, 0, "", fmt.Errorf("no database connection")
	}
	k, err := GetSessionKeeper(ctx, keeperID)
	if err != nil {
		return 0, 0, "", err
	}
	tag, err := dbPool.Exec(ctx, `
		UPDATE session_tokens SET keeper_name = $1, updated_at = NOW()
		WHERE scope_target_id = $2 AND token_type = 'cookie' AND keeper_name = ''`,
		k.Name, k.ScopeTargetID)
	if err != nil {
		return 0, 0, k.Name, err
	}
	claimed = int(tag.RowsAffected())
	_ = dbPool.QueryRow(ctx,
		`SELECT count(*) FROM session_tokens WHERE scope_target_id = $1 AND token_type = 'cookie' AND keeper_name = $2`,
		k.ScopeTargetID, k.Name).Scan(&owned)
	return claimed, owned, k.Name, nil
}

// markedForSigningIn leaves out the hosts that are only known from a saved login. They are part of the
// application like the rest of their domain: the header goes there when the target covers them, and a page
// that ends there is not a lost session.
func markedForSigningIn(scope *ScanScope, scopeTargetID string, hosts []string) ([]string, error) {
	_, decisions, err := hostDecisions(scopeTargetID)
	if err != nil {
		return nil, err
	}
	return slices.DeleteFunc(hosts, func(entry string) bool {
		host := strings.TrimPrefix(entry, "*.")
		_, listed := scope.authHosts[host]
		return listed && !onlyForSigningIn(scope.rules, host) &&
			!slices.ContainsFunc(decisions, func(d hostDecision) bool { return d.authHost && d.host == host })
	}), nil
}

// keeperLoginRefusal says why a keeper may not open this login page and what to do, or "" when it may.
func keeperLoginRefusal(scope *ScanScope, loginURL string) string {
	host := hostOfURL(loginURL)
	switch {
	case host == "":
		return "The login page needs a full address, such as https://login.example.com/."
	case scope.signsInOnceSaved(loginURL):
		return ""
	case !scope.AllowsForAuth(loginURL):
		return fmt.Sprintf("The keeper may not open %s, because %s. %s",
			host, strings.TrimSuffix(scope.WhyNot(loginURL), "."), scope.howToSignIn(loginURL))
	case !hostAllowed(host, scope.KeeperHosts().all()):
		return fmt.Sprintf("Only a rule about a part of the name covers %s, and the keeper needs the host itself. "+
			"Add a scope rule for it.", host)
	}
	return ""
}

// keeperDesiredFor builds the desired-state file for one keeper from the live scope + token store.
func keeperDesiredFor(ctx context.Context, k SessionKeeper) (keeperDesired, error) {
	scope := LoadScanScope(k.ScopeTargetID)
	hosts := scope.KeeperHosts()
	allow := hosts.all()
	auth, err := markedForSigningIn(scope, k.ScopeTargetID, hosts.auth)
	if err != nil {
		return keeperDesired{}, err
	}

	cookies, err := keeperCookieSeed(ctx, k.ScopeTargetID, k.Name)
	if err != nil {
		return keeperDesired{}, err
	}

	headers := map[string]string{}
	maxRPS := float64(engagementMaxRPSCeiling)
	target, err := LoadTargetHTTP(k.ScopeTargetID)
	if err != nil {
		return keeperDesired{}, err
	}
	if target.HeaderName != "" {
		headers[target.HeaderName] = target.HeaderValue
	}
	if target.UserAgent != "" {
		// In lower case, as the browser names its own, so that this one replaces it.
		headers["user-agent"] = target.UserAgent
	}
	cfg, err := ResolveEngagementConfig(k.ScopeTargetID)
	if err != nil {
		return keeperDesired{}, targetHTTPError(err)
	}
	if cfg.MaxRPS > 0 && cfg.MaxRPS <= engagementMaxRPSCeiling {
		maxRPS = cfg.MaxRPS
	}

	cad := k.CadenceSeconds
	if cad < keeperMinCadence {
		cad = keeperDefaultCad
	}

	d := keeperDesired{
		KeeperID:       k.ID,
		Name:           k.Name,
		TargetURL:      k.TargetURL,
		Allowlist:      allow,
		InScopeHosts:   hosts.inScope,
		AuthHosts:      auth,
		PageHosts:      append([]string{}, hosts.page...), // the keeper waits for a file that has this list
		DenyPattern:    scope.denyPatternWithSignIn(),
		Cookies:        cookies,
		CadenceSeconds: cad,
		ProgramHeaders: headers,
		MaxRPS:         maxRPS,
	}
	// Arm auto-login only when it is enabled, fully configured, in scope, and under the failure cap. The
	// password is read ONLY here (keeperLoginSecrets) and placed straight into the desired struct; it is
	// never held on SessionKeeper and never logged. When not armable, d.AutoLogin stays nil and the
	// desired file is byte-identical to the pre-feature file (backward-safe).
	if k.AutoLoginEnabled {
		if why := keeperLoginRefusal(scope, k.LoginURL); why != "" {
			d.AutoLoginBlocked = "Automatic login does not run. " + why
		} else if username, password, ok, serr := keeperLoginSecrets(ctx, k.ID); serr == nil && ok {
			d.AutoLogin = buildKeeperAutoLogin(k, allow, username, password)
		}
	}
	_ = dbPool.QueryRow(ctx, `
		SELECT EXISTS (SELECT 1 FROM session_tokens
		  WHERE scope_target_id = $1 AND name = $2 AND token_type = 'bearer')`,
		k.ScopeTargetID, keeperTokenName(k)).Scan(&d.ExpectsBearer)
	return d, nil
}

// buildKeeperAutoLogin returns the auto-login block for the desired file, or nil when auto-login is not
// armable. It is PURE (no DB), so the arm/disarm state machine is unit-testable: it arms only when
// enabled, the fill sequence and BOTH credentials are present, the login host is on the egress
// allowlist (fail-closed - the keeper would abort an off-allowlist navigation anyway), and the
// consecutive-failure count is below the cap. Returning nil at the cap is the durable lockout guard:
// once the cap is hit the desired file stops carrying auto_login, so the keeper cannot attempt again
// even across a container restart, until the operator re-enables or reconfigures (which resets the
// count). nil => the desired file has no auto_login key at all, unchanged from before this feature.
func buildKeeperAutoLogin(k SessionKeeper, allow []string, username, password string) *keeperAutoLogin {
	if !k.AutoLoginEnabled {
		return nil
	}
	if len(k.FillSequence) == 0 {
		return nil
	}
	if strings.TrimSpace(username) == "" || password == "" {
		return nil
	}
	if k.ConsecutiveLoginFailures >= keeperMaxLoginAttempts {
		return nil
	}
	lh := hostOfURL(k.LoginURL)
	if lh == "" || !hostAllowed(lh, allow) {
		return nil
	}
	return &keeperAutoLogin{
		LoginURL:    strings.TrimSpace(k.LoginURL),
		Steps:       k.FillSequence,
		Success:     k.SuccessProbe,
		Username:    username,
		Password:    password,
		MaxAttempts: keeperMaxLoginAttempts,
	}
}

// keeperLoginSecrets reads and DECRYPTS the credentials for ONE keeper. It is the ONLY query in the
// codebase that returns the plaintext login password, called solely from keeperDesiredFor to shape the
// desired file. ok is false when no password is stored OR when the stored ciphertext cannot be
// decrypted on this install (a bundle restored elsewhere), so the reconcile path treats that exactly
// like no credential and parks rather than looping, lockout-safe. The password is never carried on
// SessionKeeper and never serialised to a list/read response, log, status file, or error.
func keeperLoginSecrets(ctx context.Context, id string) (username, password string, ok bool, err error) {
	var enc []byte
	err = dbPool.QueryRow(ctx,
		`SELECT COALESCE(login_username,''), login_password_enc FROM session_keepers WHERE id = $1`,
		id).Scan(&username, &enc)
	if err != nil {
		return "", "", false, err
	}
	if len(enc) == 0 {
		return username, "", false, nil
	}
	password, derr := decryptCredential(ctx, enc)
	if derr != nil {
		return username, "", false, nil // undecryptable => treat as no credential (park), never a hard error
	}
	return username, password, password != "", nil
}

// hostAllowed is the fail-closed egress predicate on the Go side, mirroring keeperLib.hostMatches: a
// host is allowed only if it is on the list, or below the name of a "*." entry (label boundary, never a
// bare suffix, so "notexample.com" is not inside "*.example.com"). Used to refuse arming auto-login for a
// login URL the keeper could not navigate to anyway.
func hostAllowed(host string, entries []string) bool {
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" {
		return false
	}
	return slices.ContainsFunc(entries, func(entry string) bool {
		entry = strings.ToLower(strings.TrimSpace(entry))
		if below, ok := strings.CutPrefix(entry, "*"); ok {
			return len(below) > 1 && strings.HasSuffix(host, below)
		}
		return host == entry
	})
}

/* ------------------------------------------------------------------ the loop */

// StartSessionKeeperLoop runs the reconcile + harvest + status sweep on a ticker, mirroring
// StartSessionAutoRefreshLoop. It is a convenience loop: every error is logged, never fatal.
func StartSessionKeeperLoop(interval time.Duration) {
	StartSessionKeeperLoopWithContext(context.Background(), interval)
}

// StartSessionKeeperLoopWithContext runs the keeper sweep until ctx is cancelled.
func StartSessionKeeperLoopWithContext(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = 15 * time.Second
	}
	if err := ensureKeeperDirs(); err != nil {
		log.Printf("[SESSION-KEEPER] could not create IPC dirs: %v", err)
	}
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			// The first time at once: the desired files an older server left behind mean something else.
			sweepSessionKeepers()
			select {
			case <-ctx.Done():
				log.Println("[SESSION-KEEPER] Shutdown signal received; stopping keeper loop")
				return
			case <-ticker.C:
			}
		}
	}()
}

func sweepSessionKeepers() {
	if dbPool == nil {
		return
	}
	// Harvests first, so a token just dropped is stored before a status sweep might flip the row.
	pollKeeperHarvests()
	pollKeeperStatus()
	reconcileKeepers()
}

// reconcileKeepers makes the desired/ directory reflect exactly the enabled keeper rows: write a
// current desired file for each, and remove any file whose keeper is gone or disabled (which the
// container reads as "stop this session").
func reconcileKeepers() {
	ctx := context.Background()
	rows, err := dbPool.Query(ctx, sessionKeeperCols+`WHERE enabled = TRUE`)
	if err != nil {
		log.Printf("[SESSION-KEEPER] list enabled keepers: %v", err)
		return
	}
	var enabled []SessionKeeper
	for rows.Next() {
		if k, err := scanSessionKeeper(rows); err == nil {
			enabled = append(enabled, k)
		}
	}
	rows.Close()

	want := map[string]bool{}
	for _, k := range enabled {
		want[k.ID] = true
		d, err := keeperDesiredFor(ctx, k)
		if err != nil {
			log.Printf("[SESSION-KEEPER] desired for %s: %v", k.ID, err)
			continue
		}
		if err := writeJSONFileAtomic(filepath.Join(keeperSubdir("desired"), k.ID+".json"), d); err != nil {
			log.Printf("[SESSION-KEEPER] write desired %s: %v", k.ID, err)
		}
	}

	// Remove desired files for keepers that are no longer enabled/present.
	entries, _ := os.ReadDir(keeperSubdir("desired"))
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		id := strings.TrimSuffix(e.Name(), ".json")
		if !want[id] {
			_ = os.Remove(filepath.Join(keeperSubdir("desired"), e.Name()))
		}
	}
}

// pollKeeperHarvests reads every harvested-credential file, stores it, and deletes the file. A file
// that cannot be parsed or stored is moved aside rather than left to be retried forever.
func pollKeeperHarvests() {
	ctx := context.Background()
	dir := keeperSubdir("harvest")
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		path := filepath.Join(dir, e.Name())
		raw, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		var h keeperHarvest
		if err := json.Unmarshal(raw, &h); err != nil {
			log.Printf("[SESSION-KEEPER] bad harvest file %s: %v", e.Name(), err)
			_ = os.Remove(path)
			continue
		}
		k, err := GetSessionKeeper(ctx, h.KeeperID)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				_ = os.Remove(path) // the keeper row is genuinely gone; drop the orphan
			} else {
				// A transient DB error is not a gone row: keep the harvest and retry next tick rather
				// than losing a freshly minted bearer.
				log.Printf("[SESSION-KEEPER] transient error loading keeper %s, keeping harvest: %v", h.KeeperID, err)
			}
			continue
		}
		if permanent, serr := storeKeeperHarvest(ctx, k, h); serr != nil {
			if permanent {
				log.Printf("[SESSION-KEEPER] dropping unstorable harvest for %s: %v", k.ID, serr)
				_ = os.Remove(path)
			} else {
				log.Printf("[SESSION-KEEPER] transient store error for %s, keeping harvest: %v", k.ID, serr)
			}
			continue
		}
		// A genuine harvest means the session is live (whether from a successful auto-login or a
		// self-recovered IdP session), so clear the auto-login failure latch too, or the next expiry
		// would start already part-way to the cap. The status itself comes from the keeper's own report,
		// which has looked at the page.
		_, _ = dbPool.Exec(ctx, `
			UPDATE session_keepers SET last_harvest_at = NOW(),
			  consecutive_failures = 0, consecutive_login_failures = 0, last_login_attempt_at = NULL,
			  last_error = '', updated_at = NOW() WHERE id = $1`, k.ID)
		_ = os.Remove(path)
		log.Printf("[SESSION-KEEPER] keeper %s (%s) harvested a fresh %s and stored it", k.ID, k.Name, h.Kind)
	}
}

// pollKeeperStatus folds the keeper container's self-reported health into the row.
func pollKeeperStatus() {
	ctx := context.Background()
	dir := keeperSubdir("status")
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			continue
		}
		var st keeperStatusFile
		if err := json.Unmarshal(raw, &st); err != nil {
			continue
		}
		status := st.Status
		if status == "" {
			status = "seeding" // a report without a status has not confirmed anything
		}
		// The keeper reports it is mid-login; surface the phase so the UI shows "logging in" instead of a
		// bare seeding/needs_recapture.
		if st.LoginPhase == "logging_in" {
			status = "logging_in"
		}
		// A run of keeper-reported failures parks the row as error so the UI stops claiming it is live.
		if st.ConsecutiveFailures >= keeperDeadFailures && status != "needs_recapture" {
			status = "error"
		}
		if !keeperStatusValid(status) {
			status = "error"
		}
		// last_reload_at is reported every tick; persist it (COALESCE so an empty report before the
		// first reload never clobbers a prior value). last_harvest_at is written by pollKeeperHarvests
		// on an actual store, so it is not overwritten here.
		var lastReload *time.Time
		if t, perr := time.Parse(time.RFC3339, st.LastReloadAt); perr == nil {
			tu := t.UTC()
			lastReload = &tu
		}
		// Base health write. The guard keeps a LATCHED auto-login failure (status=error at the cap) from
		// being flipped back to the keeper's fallback needs_recapture once auto-login has been disarmed,
		// so the "auto-login failed" message survives until the operator re-enables/reconfigures. It does
		// not touch consecutive_login_failures / last_login_attempt_at (owned by the branches below).
		_, _ = dbPool.Exec(ctx, `
			UPDATE session_keepers SET status = $2, consecutive_failures = $3,
			  last_error = $4, last_reload_at = COALESCE($5, last_reload_at), updated_at = NOW()
			WHERE id = $1 AND enabled = TRUE
			  AND NOT (status = 'error' AND consecutive_login_failures >= $6)`,
			st.KeeperID, status, st.ConsecutiveFailures, truncateKeeperErr(st.Detail), lastReload,
			keeperMaxLoginAttempts)

		// Auto-login outcome, edge-triggered on the attempt timestamp so a status file that keeps
		// reporting the same failure every tick increments exactly once per NEW attempt.
		switch st.LoginPhase {
		case "login_failed":
			if at, perr := time.Parse(time.RFC3339, st.LastLoginAttemptAt); perr == nil {
				atu := at.UTC()
				// +1 only when this attempt is newer than the one we already counted. At the cap the row
				// latches to error with a clear message; keeperDesiredFor then stops arming auto-login, so
				// the keeper cannot attempt again - no hammering the real account.
				_, _ = dbPool.Exec(ctx, `
					UPDATE session_keepers SET
					  consecutive_login_failures = consecutive_login_failures + 1,
					  last_login_attempt_at = $2,
					  status = CASE WHEN consecutive_login_failures + 1 >= $3 THEN 'error' ELSE status END,
					  last_error = CASE WHEN consecutive_login_failures + 1 >= $3 THEN $4 ELSE last_error END,
					  updated_at = NOW()
					WHERE id = $1 AND enabled = TRUE
					  AND (last_login_attempt_at IS NULL OR last_login_attempt_at < $2)`,
					st.KeeperID, atu, keeperMaxLoginAttempts,
					joinSentences("Auto-login failed (bad credentials or a changed login form) and is now stopped. "+
						"Re-check the credentials and the login steps, then re-enable the keeper.", st.BlockedNote))
			}
		case "login_ok":
			// The login episode resolved; clear the failure latch. A harvest write will set live.
			_, _ = dbPool.Exec(ctx, `
				UPDATE session_keepers SET consecutive_login_failures = 0, last_login_attempt_at = NULL,
				  updated_at = NOW() WHERE id = $1 AND enabled = TRUE`, st.KeeperID)
		}
	}
}

func keeperStatusValid(s string) bool {
	switch s {
	case "pending", "seeding", "live", "logging_in", "needs_recapture", "stopped", "error":
		return true
	}
	return false
}

func truncateKeeperErr(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > 1000 {
		return s[:1000]
	}
	return s
}

/* ------------------------------------------------------------------ store writeback */

// keeperTokenName is the per-keeper session_tokens identity, so two accounts for one target keep
// distinct live tokens instead of upserting over each other.
func keeperTokenName(k SessionKeeper) string {
	return "Session keeper: " + k.Name
}

// storeKeeperHarvest upserts the freshly harvested credential into session_tokens under the keeper's
// own name, derives a real expiry, marks it active, records an event, and re-profiles it. validate,
// scans and triage re-read session_tokens on their own clocks, so there is nothing else to wire: the
// keeper's one job is to keep this row fresh with a correct expires_at.
// storeKeeperHarvest returns permanent=true when the failure is in the harvest itself (a body that is
// not a token response, an empty bearer, an unknown kind) so the poller drops the file; a DB-write
// failure returns permanent=false so the poller keeps the file and retries rather than losing a fresh
// bearer to a momentary pool hiccup.
func storeKeeperHarvest(ctx context.Context, k SessionKeeper, h keeperHarvest) (permanent bool, err error) {
	// The host the credential is USED against is the app host (the scope target's own host / the SPA
	// origin), NOT the issuer/token-endpoint host the oauth response was observed on. An IdP-direct SPA
	// mints its bearer at an AUTH host, but the bearer is a credential for the app API, so scoping it to
	// the issuer would attach it to nothing the scanners run against.
	appHost := scopeTargetHost(k.ScopeTargetID)
	if appHost == "" {
		appHost = hostOfURL(k.TargetURL)
	}

	observed := time.Now().UTC()
	if t, perr := time.Parse(time.RFC3339, h.ObservedAt); perr == nil {
		observed = t.UTC()
	}

	switch h.Kind {
	case "oauth_token_response":
		parsed, ok := ParseOAuthTokenResponse(h.Body)
		if !ok || !parsed.HasAccessToken || strings.TrimSpace(parsed.AccessToken) == "" {
			return true, fmt.Errorf("harvest body is not a token response with an access_token")
		}
		exp := ttlToExpiry(observed, parsed.ExpiresIn, parsed.ExpiresInKnown)
		exp = DeriveSessionTokenExpiry(parsed.AccessToken, exp)
		if werr := upsertKeeperBearer(ctx, k, appHost, parsed.AccessToken, exp); werr != nil {
			return false, werr
		}
		return false, nil

	case "bearer_header":
		val := strings.TrimSpace(h.Value)
		val = strings.TrimPrefix(val, "Bearer ")
		val = strings.TrimPrefix(val, "bearer ")
		if val == "" {
			return true, fmt.Errorf("empty bearer header harvested")
		}
		// A bearer_header is observed on an in-scope app request, so its host is already the app host;
		// fall back to appHost when the harvest did not carry one.
		useHost := strings.TrimSpace(h.Host)
		if useHost == "" {
			useHost = appHost
		}
		exp := DeriveSessionTokenExpiry(val, nil) // a JWT carries its own exp; opaque stays nil
		if werr := upsertKeeperBearer(ctx, k, useHost, val, exp); werr != nil {
			return false, werr
		}
		return false, nil

	case "cookie":
		host := strings.TrimSpace(h.Host)
		if host == "" {
			host = appHost
		}
		tokens := ParseRawSessionTokens(h.Value, host)
		if len(tokens) == 0 {
			return true, fmt.Errorf("no cookies parsed from harvest")
		}
		for i := range tokens {
			if werr := upsertKeeperCookie(ctx, k, tokens[i]); werr != nil {
				return false, werr
			}
		}
		return false, nil

	default:
		return true, fmt.Errorf("unknown harvest kind %q", h.Kind)
	}
}

// hostOfURL returns the lowercase hostname of a URL, or "" if it does not parse.
func hostOfURL(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Hostname() == "" {
		return ""
	}
	return strings.ToLower(u.Hostname())
}

// upsertKeeperCookie stores one cookie the keeper's browser holds after a login. It goes onto the
// keeper's own cookie of that name and place, or onto the one adopted for this account, so two accounts
// never overwrite each other and one account keeps one row per cookie.
func upsertKeeperCookie(ctx context.Context, k SessionKeeper, t SessionToken) error {
	cookieName := strings.TrimSpace(t.CookieName)
	if cookieName == "" || strings.TrimSpace(t.TokenValue) == "" {
		return nil // nothing to store for this parsed row
	}
	path := t.CookiePath
	if path == "" {
		path = "/"
	}
	role := t.TokenRole
	if role == "" {
		role = tokenRoleCredential
	}
	name := keeperTokenName(k) + " / " + cookieName

	stored, err := loadSessionTokensForTarget(ctx, k.ScopeTargetID)
	if err != nil {
		return err
	}
	defaultDomain := RegistrableDomain(scopeTargetHost(k.ScopeTargetID))
	place := normaliseTokenScopes(t.ScopeDomains, t.CookieDomain, defaultDomain)
	scopes := append([]string{}, t.ScopeDomains...)
	existingID, nameTaken := "", false
	for _, other := range stored {
		if other.TokenType != tokenTypeCookie || other.CookieName != cookieName {
			continue
		}
		nameTaken = nameTaken || other.Name == name
		if other.KeeperName != k.Name && other.Name != name {
			continue
		}
		// The same cookie name on another host of the login is another cookie. A row that does not say
		// where it belongs is taken over.
		if other.saysNothingAboutScope() || slices.Equal(place, normaliseTokenScopes(other.ScopeDomains, other.CookieDomain, defaultDomain)) {
			existingID = other.ID
			break
		}
	}

	if existingID == "" {
		if nameTaken {
			name += " (" + strings.Join(place, ", ") + ")"
		}
		var id string
		err := dbPool.QueryRow(ctx, `
			INSERT INTO session_tokens
			  (scope_target_id, name, keeper_name, token_type, token_role, cookie_name, token_value,
			   cookie_path, cookie_domain, cookie_secure, cookie_httponly, cookie_samesite, is_active,
			   last_refreshed_at, notes, scope_domains, expires_at, keeper_harvested)
			VALUES ($1,$2,$3,'cookie',$4,$5,$6,$7,$8,$9,$10,$11,TRUE,NOW(),$12,$13,$14,TRUE)
			RETURNING id::text`,
			k.ScopeTargetID, name, k.Name, role, cookieName, t.TokenValue, path, t.CookieDomain, t.CookieSecure,
			t.CookieHTTPOnly, t.CookieSameSite, "Kept fresh by the headless session keeper.",
			scopes, t.ExpiresAt).Scan(&id)
		if err != nil {
			return err
		}
		recordSessionTokenEvent(id, "capture", "created", "Harvested (cookie) by the headless session keeper.", nil)
		ReprofileSessionToken(ctx, id)
		return settleNewKeeperToken(ctx, k, id)
	}
	_, err = dbPool.Exec(ctx, `
		UPDATE session_tokens SET token_value = $1, cookie_path = $2, cookie_domain = $3,
		  cookie_secure = $4, cookie_httponly = $5, cookie_samesite = $6, scope_domains = $7, expires_at = $8,
		  keeper_harvested = TRUE, last_validation_status = '', last_validation_detail = '',
		  last_refreshed_at = NOW(), updated_at = NOW()
		WHERE id = $9`,
		t.TokenValue, path, t.CookieDomain, t.CookieSecure, t.CookieHTTPOnly, t.CookieSameSite,
		scopes, t.ExpiresAt, existingID)
	if err != nil {
		return err
	}
	recordSessionTokenEvent(existingID, "refresh", "success", "Refreshed (cookie) by the headless session keeper.", nil)
	ReprofileSessionToken(ctx, existingID)
	return nil
}

// settleNewKeeperToken decides which account scans use when a keeper stores a token for the first time.
// Another keeper's account stays in use, because switching accounts is the operator's choice. A pasted
// token for the same place gives way to the one the keeper keeps fresh. Later harvests never change it.
func settleNewKeeperToken(ctx context.Context, k SessionKeeper, tokenID string) error {
	token, err := loadSessionToken(tokenID)
	if err != nil {
		return err
	}
	stored, err := loadSessionTokensForTarget(ctx, k.ScopeTargetID)
	if err != nil {
		return err
	}
	defaultDomain := RegistrableDomain(scopeTargetHost(k.ScopeTargetID))
	place := normaliseTokenScopes(token.ScopeDomains, token.CookieDomain, defaultDomain)
	for _, other := range stored {
		if !other.IsActive || other.KeeperName == "" || other.KeeperName == k.Name || other.slot() != token.slot() {
			continue
		}
		if slices.ContainsFunc(normaliseTokenScopes(other.ScopeDomains, other.CookieDomain, defaultDomain),
			func(scope string) bool { return slices.Contains(place, scope) }) {
			_, err := dbPool.Exec(ctx, `UPDATE session_tokens SET is_active = FALSE WHERE id = $1`, tokenID)
			recordSessionTokenEvent(tokenID, "activate", "deactivated", fmt.Sprintf(
				"Stored but not used for scans, because %q is on and sets %s on the same host.", other.Name, token.slotLabel()), nil)
			return err
		}
	}
	_, err = switchOffRivals(ctx, tokenID)
	return err
}

// upsertKeeperBearer writes/refreshes the keeper's bearer credential row, keyed by (scope_target, name).
func upsertKeeperBearer(ctx context.Context, k SessionKeeper, host, value string, expiresAt *time.Time) error {
	if strings.TrimSpace(value) == "" {
		return fmt.Errorf("no bearer value to store")
	}
	name := keeperTokenName(k)
	scope := []string{}
	if host != "" {
		scope = []string{host}
	}

	var existingID string
	_ = dbPool.QueryRow(ctx,
		`SELECT id::text FROM session_tokens WHERE scope_target_id = $1 AND name = $2
		 ORDER BY created_at ASC LIMIT 1`, k.ScopeTargetID, name).Scan(&existingID)

	if existingID == "" {
		var id string
		err := dbPool.QueryRow(ctx, `
			INSERT INTO session_tokens
			  (scope_target_id, name, keeper_name, token_type, token_role, header_name, value_prefix,
			   token_value, scope_domains, expires_at, is_active, credential_kind, last_refreshed_at, notes)
			VALUES ($1,$2,$3,'bearer','credential','Authorization','Bearer ',$4,$5,$6,TRUE,$7,NOW(),$8)
			RETURNING id::text`,
			k.ScopeTargetID, name, k.Name, value, scope, expiresAt, string(CredentialKindOAuthAccess),
			"Kept fresh by the headless session keeper.").Scan(&id)
		if err != nil {
			return err
		}
		recordSessionTokenEvent(id, "capture", "created", "Harvested by the headless session keeper.", nil)
		ReprofileSessionToken(ctx, id)
		return settleNewKeeperToken(ctx, k, id)
	}

	_, err := dbPool.Exec(ctx, `
		UPDATE session_tokens SET
		  token_value = $1, expires_at = $2, scope_domains = $3,
		  token_type = 'bearer', token_role = 'credential', header_name = 'Authorization',
		  value_prefix = 'Bearer ', last_validation_status = '', last_validation_detail = '',
		  last_refreshed_at = NOW(), updated_at = NOW()
		WHERE id = $4`, value, expiresAt, scope, existingID)
	if err != nil {
		return err
	}
	recordSessionTokenEvent(existingID, "refresh", "success", "Refreshed by the headless session keeper.", nil)
	ReprofileSessionToken(ctx, existingID)
	return nil
}

/* ------------------------------------------------------------------ helpers */

// writeJSONFileAtomic writes via a temp file + rename so the keeper never reads a half-written file.
func writeJSONFileAtomic(path string, v interface{}) error {
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
