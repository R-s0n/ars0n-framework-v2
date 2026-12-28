package utils

// Storage and HTTP surface for scope rules.
//
// The evaluator lives in scopeRules.go and knows nothing about the database. This file is the only
// thing that reads or writes scope_rules, so there is exactly one place where a stored rule becomes
// an evaluated one.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"maps"
	"net/http"
	"slices"
	"strings"

	"github.com/gorilla/mux"
	"github.com/jackc/pgx/v5"
)

// loadScopeRuleTree returns the type of a target and every rule that holds for it: its own and those of
// the targets above it, because a rule on a Company holds for its Wildcards and URLs, and a rule on a
// Wildcard for its URLs. The rules are compiled and ready to evaluate.
//
// A rule that will not compile fails the WHOLE target closed rather than being skipped, because
// dropping a broken rule is harmless for an allow and catastrophic for a deny, and nothing here can
// safely tell which one the operator meant.
func loadScopeRuleTree(scopeTargetID string) (targetType string, rules []ScopeRule, err error) {
	rows, err := dbPool.Query(context.Background(), `
		WITH RECURSIVE tree AS (
			SELECT id, parent_id, type, scope_target, 0 AS level FROM scope_targets WHERE id = $1
			UNION ALL
			SELECT p.id, p.parent_id, p.type, p.scope_target, tree.level + 1
			  FROM scope_targets p JOIN tree ON p.id = tree.parent_id
			 WHERE tree.level < 5
		)
		SELECT tree.level, tree.type, tree.scope_target, COALESCE(r.id::text,''), COALESCE(r.effect,''),
		       COALESCE(r.kind,''), COALESCE(r.value,''), COALESCE(r.port,0), COALESCE(r.within,''),
		       COALESCE(r.path,''), COALESCE(r.is_ip,FALSE), COALESCE(r.blast,''), COALESCE(r.enabled,FALSE)
		  FROM tree LEFT JOIN scope_rules r ON r.scope_target_id = tree.id
		 ORDER BY tree.level, r.created_at`, scopeTargetID)
	if err != nil {
		return "", nil, fmt.Errorf("could not read scope rules: %w", err)
	}
	defer rows.Close()

	for rows.Next() {
		var r ScopeRule
		var kindOfTarget, target, effect, kind, blast string
		if err := rows.Scan(&r.Level, &kindOfTarget, &target, &r.ID, &effect, &kind, &r.Value, &r.Port,
			&r.Within, &r.Path, &r.IsIP, &blast, &r.Enabled); err != nil {
			return "", nil, fmt.Errorf("could not read a scope rule: %w", err)
		}
		if r.Level == 0 {
			targetType = kindOfTarget
		} else {
			r.From = "the " + kindOfTarget + " target " + target
		}
		if r.ID == "" {
			continue
		}
		r.Effect = ScopeEffect(effect)
		r.Kind = ScopeKind(kind)
		r.Blast = ScopeBlast(blast)
		rules = append(rules, r)
	}
	if err := rows.Err(); err != nil {
		return "", nil, fmt.Errorf("could not read scope rules: %w", err)
	}
	rules, err = CompileScopeRules(rules)
	return targetType, rules, err
}

/* ------------------------------------------------------------------ HTTP */

type scopeRuleDTO struct {
	ID        string `json:"id,omitempty"`
	Typed     string `json:"typed,omitempty"`
	Canonical string `json:"canonical"`
	Sentence  string `json:"sentence"`
	Effect    string `json:"effect"`
	Kind      string `json:"kind"`
	Value     string `json:"value"`
	Port      int    `json:"port,omitempty"`
	Within    string `json:"within,omitempty"`
	Path      string `json:"path,omitempty"`
	Blast     string `json:"blast"`
	Enabled   bool   `json:"enabled"`
	Note      string `json:"note,omitempty"`
	Level     int    `json:"level,omitempty"`
	From      string `json:"from,omitempty"`
}

func dtoFor(r ScopeRule, note string) scopeRuleDTO {
	return scopeRuleDTO{
		ID: r.ID, Canonical: CanonicalScopeText(r), Sentence: RenderScopeRule(r),
		Effect: string(r.Effect), Kind: string(r.Kind), Value: r.Value,
		Port: r.Port, Within: r.Within, Path: r.Path, Blast: string(r.Blast), Enabled: r.Enabled, Note: note,
		Level: r.Level, From: r.From,
	}
}

// GetScopeRules handles GET /scope-rules/{scope_target_id}.
func GetScopeRules(w http.ResponseWriter, r *http.Request) {
	id := mux.Vars(r)["scope_target_id"]
	_, rules, err := loadScopeRuleTree(id)
	if err != nil {
		log.Printf("[SCOPE] target %s: %v", id, err)
		http.Error(w, "Failed to read scope rules", http.StatusInternalServerError)
		return
	}
	notes := map[string]string{}
	rows, err := dbPool.Query(context.Background(),
		`SELECT id::text, note FROM scope_rules WHERE scope_target_id = $1 AND note IS NOT NULL`, id)
	if err == nil {
		for rows.Next() {
			var ruleID, note string
			if rows.Scan(&ruleID, &note) == nil {
				notes[ruleID] = note
			}
		}
		rows.Close()
	}

	own, inherited := make([]scopeRuleDTO, 0), make([]scopeRuleDTO, 0)
	active := false
	for _, rule := range rules {
		if rule.Level > 0 {
			inherited = append(inherited, dtoFor(rule, ""))
			continue
		}
		active = active || rule.Enabled
		own = append(own, dtoFor(rule, notes[rule.ID]))
	}

	scope := LoadScanScope(id)
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"rules": own,
		// Rules of the targets above this one. They hold here too and are changed there.
		"inherited_rules": inherited,
		// The hosts that were opened or allowed. They are the boundary until the target has an allow rule.
		"legacy_hosts":        slices.Sorted(maps.Keys(scope.extra)),
		"target_boundary":     scope.boundary(),
		"rules_active":        active,
		"allow_rules_present": scope.hasOwnAllowRules(),
		"boundary":            scope.Describe(),
	})
}

// PreviewScopeRule handles POST /scope-rules/preview. It parses without storing, so the popup and
// the React editor can render the sentence and the blast radius as the operator types.
//
// It also answers the only question that matters before saving a wide rule: of the hosts this crawl
// has already seen, which ones would this rule newly admit?
func PreviewScopeRule(w http.ResponseWriter, r *http.Request) {
	var payload struct {
		ScopeTargetID string `json:"scope_target_id"`
		Typed         string `json:"typed"`
	}
	if json.NewDecoder(r.Body).Decode(&payload) != nil {
		http.Error(w, "Invalid request body", http.StatusBadRequest)
		return
	}

	w.Header().Set("Content-Type", "application/json")

	rule, err := ParseScopeRule(payload.Typed)
	if err != nil {
		json.NewEncoder(w).Encode(map[string]interface{}{"ok": false, "error": err.Error()})
		return
	}

	resp := map[string]interface{}{
		"ok":   true,
		"rule": dtoFor(rule, ""),
	}

	// What this rule would do to hosts already recorded. This is honest about its own blind spot:
	// a wide rule exists precisely to admit hosts nobody has seen, and those cannot be previewed.
	if payload.ScopeTargetID != "" {
		before, after := LoadScanScope(payload.ScopeTargetID), loadScanScopeWith(payload.ScopeTargetID, rule)
		var newlyMatched, newlyDenied []string
		for _, host := range crawlHostsForTarget(payload.ScopeTargetID) {
			was, is := before.AllowsURL("https://"+host+"/"), after.AllowsURL("https://"+host+"/")
			if !was && is {
				newlyMatched = append(newlyMatched, host)
			}
			if was && !is {
				newlyDenied = append(newlyDenied, host)
			}
		}
		resp["newly_allowed"] = newlyMatched
		resp["newly_denied"] = newlyDenied

		var warnings []string
		if out, err := targetsPutOutOfScope(r.Context(), payload.ScopeTargetID, rule); err != nil {
			log.Printf("[SCOPE] target %s: could not check what a rule shuts out: %v", payload.ScopeTargetID, err)
		} else if len(out) > 0 {
			resp["targets_out_of_scope"] = out
			warnings = append(warnings, outOfScopeWarning(out))
		}
		if rule.Blast == BlastWide {
			warnings = append(warnings, "This rule can admit hosts nobody has seen yet, so the preview above "+
				"cannot show everything it would match. Add \"within <domain>\" to bound it.")
		}
		if len(warnings) > 0 {
			resp["warning"] = strings.Join(warnings, " ")
		}
	}
	json.NewEncoder(w).Encode(resp)
}

func outOfScopeWarning(targets []string) string {
	return fmt.Sprintf("This rule puts %s out of scope, so no tool would send anything there any more.",
		strings.Join(targets, ", "))
}

// targetsPutOutOfScope lists the target and the targets below it that this rule would shut out as a whole.
// Only the first few, which is enough to stop and look.
func targetsPutOutOfScope(ctx context.Context, scopeTargetID string, rule ScopeRule) ([]string, error) {
	if rule.Effect == EffectAuth {
		return nil, nil
	}
	rows, err := dbPool.Query(ctx, `
		WITH RECURSIVE below AS (
			SELECT id, type, scope_target, 0 AS level FROM scope_targets WHERE id = $1
			UNION ALL
			SELECT c.id, c.type, c.scope_target, below.level + 1
			  FROM scope_targets c JOIN below ON c.parent_id = below.id
			 WHERE below.level < 5
		)
		SELECT id::text, type, scope_target, level FROM below WHERE type <> 'Company' ORDER BY level, scope_target`,
		scopeTargetID)
	if err != nil {
		return nil, err
	}
	type target struct {
		id, name  string
		level     int
		addresses []string
	}
	var targets []target
	for rows.Next() {
		var t target
		var kind string
		if err := rows.Scan(&t.id, &kind, &t.name, &t.level); err != nil {
			rows.Close()
			return nil, err
		}
		t.addresses = ownAddresses(kind, t.name)
		targets = append(targets, t)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}

	var out []string
	for _, t := range targets {
		// A deny can only shut out what it matches, an allow only what it does not.
		touched := slices.ContainsFunc(t.addresses, func(address string) bool {
			subject, ok := NormalizeAuthority(address, "")
			return ok && rule.Matches(subject) == (rule.Effect == EffectDeny)
		})
		if !touched {
			continue
		}
		rule.Level = t.level
		if slices.ContainsFunc(t.addresses, LoadScanScope(t.id).AllowsURL) &&
			!slices.ContainsFunc(t.addresses, loadScanScopeWith(t.id, rule).AllowsURL) {
			out = append(out, t.name)
		}
		if len(out) == 5 {
			break
		}
	}
	return out, nil
}

// ownAddresses is where a target itself is: the address of a URL target, and for a Wildcard its domain and
// any name below it.
func ownAddresses(targetType, scopeTarget string) []string {
	if targetType == "Wildcard" {
		domain := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(scopeTarget)), "*.")
		return []string{"https://" + domain + "/", "https://any-name." + domain + "/"}
	}
	if !strings.Contains(scopeTarget, "://") {
		scopeTarget = "https://" + scopeTarget
	}
	return []string{scopeTarget}
}

// confirmationNeeded says why a rule is only stored after a second look, or "" when it is stored at once.
// The confirmation is the rule's canonical text, not a boolean, so nobody can confirm a rule other than the
// one they are looking at.
func confirmationNeeded(ctx context.Context, scopeTargetID string, rule ScopeRule, confirmed string) (string, error) {
	canonical := CanonicalScopeText(rule)
	if strings.TrimSpace(confirmed) == canonical {
		return "", nil
	}
	out, err := targetsPutOutOfScope(ctx, scopeTargetID, rule)
	if err != nil {
		return "", err
	}
	why, orElse := "", ""
	if len(out) > 0 {
		why = outOfScopeWarning(out)
	}
	if fromAssistant(ctx) && rule.Effect != EffectDeny {
		why = strings.TrimSpace(why + fmt.Sprintf(" %q opens addresses for tools. Ask the user and wait for a yes.", canonical))
	}
	if rule.Blast == BlastWide {
		why = strings.TrimSpace(why + fmt.Sprintf(" %q can admit hosts nobody has seen yet.", canonical))
		orElse = ", or bound it with \"within <domain>\""
	}
	if why == "" {
		return "", nil
	}
	return fmt.Sprintf("%s It has not been saved. To save it anyway, confirm by sending confirm_wide exactly as %q%s.",
		why, canonical, orElse), nil
}

func crawlHostsForTarget(scopeTargetID string) []string {
	rows, err := dbPool.Query(context.Background(),
		`SELECT DISTINCT capture_host(url) FROM manual_crawl_captures
		 WHERE scope_target_id = $1 AND capture_host(url) <> ''`, scopeTargetID)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var h string
		if rows.Scan(&h) == nil && h != "" {
			out = append(out, h)
		}
	}
	return out
}

// CreateScopeRule handles POST /scope-rules. A wide rule, and a rule that shuts out the target itself, is
// refused unless the caller confirms it by echoing back its exact canonical text.
func CreateScopeRule(w http.ResponseWriter, r *http.Request) {
	var payload struct {
		ScopeTargetID string `json:"scope_target_id"`
		Typed         string `json:"typed"`
		Note          string `json:"note"`
		ConfirmWide   string `json:"confirm_wide"`
	}
	if json.NewDecoder(r.Body).Decode(&payload) != nil || payload.ScopeTargetID == "" {
		http.Error(w, "Invalid request body. scope_target_id and typed are required.", http.StatusBadRequest)
		return
	}

	rule, err := ParseScopeRule(payload.Typed)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	canonical := CanonicalScopeText(rule)
	why, err := confirmationNeeded(r.Context(), payload.ScopeTargetID, rule, payload.ConfirmWide)
	if err != nil {
		log.Printf("[SCOPE] Failed to check rule %q: %v", canonical, err)
		http.Error(w, "Failed to check the rule", http.StatusInternalServerError)
		return
	}
	if why != "" {
		http.Error(w, why, http.StatusPreconditionRequired)
		return
	}

	var id string
	err = dbPool.QueryRow(context.Background(), `
		INSERT INTO scope_rules
		  (scope_target_id, effect, kind, value, port, within, path, is_ip, blast, enabled, canonical, note)
		VALUES ($1,$2,$3,$4,NULLIF($5,0),NULLIF($6,''),$7,$8,$9,TRUE,$10,NULLIF($11,''))
		ON CONFLICT (scope_target_id, canonical) DO UPDATE
		  SET enabled = EXCLUDED.enabled, note = EXCLUDED.note
		RETURNING id::text`,
		payload.ScopeTargetID, string(rule.Effect), string(rule.Kind), rule.Value,
		rule.Port, rule.Within, rule.Path, rule.IsIP, string(rule.Blast), canonical, payload.Note,
	).Scan(&id)
	if err != nil {
		log.Printf("[SCOPE] Failed to store rule %q: %v", canonical, err)
		http.Error(w, "Failed to store the rule", http.StatusInternalServerError)
		return
	}

	rule.ID = id
	log.Printf("[SCOPE] target %s: stored %s (%s)", payload.ScopeTargetID, canonical, rule.Blast)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	json.NewEncoder(w).Encode(dtoFor(rule, payload.Note))
}

// assistantMayTakeAway answers the request and returns false when an assistant would open addresses by
// removing a rule: one that denies, or the last one that allows, because the target's own boundary counts
// again after it.
func assistantMayTakeAway(w http.ResponseWriter, r *http.Request, ruleID, confirmed string) bool {
	if !fromAssistant(r.Context()) {
		return true
	}
	var canonical string
	var opens bool
	err := dbPool.QueryRow(r.Context(), `
		SELECT canonical, enabled AND (effect = 'deny' OR effect = 'allow' AND NOT EXISTS (
		         SELECT 1 FROM scope_rules o WHERE o.scope_target_id = r.scope_target_id AND o.id <> r.id
		            AND o.enabled AND o.effect = 'allow'))
		  FROM scope_rules r WHERE id = $1`, ruleID).Scan(&canonical, &opens)
	if errors.Is(err, pgx.ErrNoRows) {
		http.Error(w, "No such rule", http.StatusNotFound)
		return false
	}
	if err != nil {
		log.Printf("[SCOPE] Failed to read rule %s: %v", ruleID, err)
		http.Error(w, "Failed to check the rule", http.StatusInternalServerError)
		return false
	}
	if opens && strings.TrimSpace(confirmed) != canonical {
		http.Error(w, fmt.Sprintf("Without %q, tools can reach addresses that it keeps them away from. Nothing has been "+
			"changed. Ask the user and wait for a yes, then confirm by sending confirm_wide exactly as %q.",
			canonical, canonical), http.StatusPreconditionRequired)
		return false
	}
	return true
}

// SetWholeDomain handles PUT /scope-rules/{scope_target_id}/whole-domain: whether a URL target covers every
// host of its domain, or only its own host and the ones that were opened or allowed.
func SetWholeDomain(w http.ResponseWriter, r *http.Request) {
	id := mux.Vars(r)["scope_target_id"]
	var payload struct {
		WholeDomain        *bool  `json:"whole_domain"`
		ConfirmWholeDomain string `json:"confirm_whole_domain"`
	}
	if json.NewDecoder(r.Body).Decode(&payload) != nil || payload.WholeDomain == nil {
		http.Error(w, "whole_domain is required.", http.StatusBadRequest)
		return
	}
	var targetType, target string
	err := dbPool.QueryRow(r.Context(), `SELECT type, scope_target FROM scope_targets WHERE id = $1`, id).Scan(&targetType, &target)
	if err == nil && targetType != "URL" {
		http.Error(w, "Only a URL target can include its whole domain.", http.StatusBadRequest)
		return
	}
	if err == nil && *payload.WholeDomain && !mayIncludeWholeDomain(w, r, target, payload.ConfirmWholeDomain) {
		return
	}
	if err == nil {
		_, err = dbPool.Exec(r.Context(), `UPDATE scope_targets SET whole_domain = $2 WHERE id = $1`, id, *payload.WholeDomain)
	}
	if errors.Is(err, pgx.ErrNoRows) {
		http.Error(w, "No such target", http.StatusNotFound)
		return
	}
	if err != nil {
		log.Printf("[SCOPE] target %s: could not change the whole domain: %v", id, err)
		http.Error(w, "Failed to save the change", http.StatusInternalServerError)
		return
	}
	scope := LoadScanScope(id)
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"target_boundary": scope.boundary(), "boundary": scope.Describe(), "scope_version": scope.version(),
	})
}

// DeleteScopeRule handles DELETE /scope-rules/{rule_id}.
func DeleteScopeRule(w http.ResponseWriter, r *http.Request) {
	id := mux.Vars(r)["rule_id"]
	if !assistantMayTakeAway(w, r, id, r.URL.Query().Get("confirm_wide")) {
		return
	}
	tag, err := dbPool.Exec(context.Background(), `DELETE FROM scope_rules WHERE id = $1`, id)
	if err != nil {
		http.Error(w, "Failed to delete the rule", http.StatusInternalServerError)
		return
	}
	if tag.RowsAffected() == 0 {
		http.Error(w, "No such rule", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{"status": "deleted"})
}

// SetScopeRuleEnabled handles PATCH /scope-rules/{rule_id}. This is how a wide rule stored inert
// gets switched on, and how one gets switched off without losing the text.
func SetScopeRuleEnabled(w http.ResponseWriter, r *http.Request) {
	id := mux.Vars(r)["rule_id"]
	var payload struct {
		Enabled     *bool  `json:"enabled"`
		ConfirmWide string `json:"confirm_wide"`
	}
	if json.NewDecoder(r.Body).Decode(&payload) != nil || payload.Enabled == nil {
		http.Error(w, "Invalid request body. `enabled` is required.", http.StatusBadRequest)
		return
	}

	var canonical, scopeTargetID string
	if err := dbPool.QueryRow(context.Background(),
		`SELECT canonical, scope_target_id::text FROM scope_rules WHERE id = $1`, id).
		Scan(&canonical, &scopeTargetID); err != nil {
		http.Error(w, "No such rule", http.StatusNotFound)
		return
	}

	// Switching a rule on needs the same confirmation creating one does, or the confirmation is
	// just a speed bump you get past by saving first and toggling second.
	if *payload.Enabled {
		rule, err := ParseScopeRule(canonical)
		why := ""
		if err == nil {
			why, err = confirmationNeeded(r.Context(), scopeTargetID, rule, payload.ConfirmWide)
		}
		if err != nil {
			log.Printf("[SCOPE] Failed to check rule %q: %v", canonical, err)
			http.Error(w, "Failed to check the rule", http.StatusInternalServerError)
			return
		}
		if why != "" {
			http.Error(w, why, http.StatusPreconditionRequired)
			return
		}
	} else if !assistantMayTakeAway(w, r, id, payload.ConfirmWide) {
		return
	}

	if _, err := dbPool.Exec(context.Background(),
		`UPDATE scope_rules SET enabled = $2 WHERE id = $1`, id, *payload.Enabled); err != nil {
		http.Error(w, "Failed to update the rule", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{"status": "updated", "enabled": *payload.Enabled})
}
