package main

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/google/uuid"
)

func TestOneKeyOfAToolIsSelected(t *testing.T) {
	w := newWildcardWorkflowTest(t)
	member := *w.user
	w.user.Role = "admin"
	tool := "Test " + uuid.New().String()
	t.Cleanup(func() { _, _ = dbPool.Exec(context.Background(), `DELETE FROM api_keys WHERE tool_name = $1`, tool) })

	type key struct {
		ID       string `json:"id"`
		Tool     string `json:"tool_name"`
		Name     string `json:"api_key_name"`
		Selected bool   `json:"is_selected"`
	}
	list := func() (ids map[string]string, selected []string) {
		t.Helper()
		var keys []key
		if code, text := w.call(http.MethodGet, "/api/api-keys", "", &keys); code != http.StatusOK {
			t.Fatalf("list answered %d %s", code, text)
		}
		ids = map[string]string{}
		for _, k := range keys {
			if k.Tool != tool {
				continue
			}
			ids[k.Name] = k.ID
			if k.Selected {
				selected = append(selected, k.Name)
			}
		}
		return ids, selected
	}
	for _, name := range []string{"one", "two"} {
		body := `{"tool_name":"` + tool + `","api_key_name":"` + name + `","key_values":{"api_key":"value"}}`
		if code, text := w.call(http.MethodPost, "/api/api-keys", body, nil); code != http.StatusCreated {
			t.Fatalf("add %s answered %d %s", name, code, text)
		}
	}
	ids, selected := list()
	if len(ids) != 2 || len(selected) != 1 || selected[0] != "one" {
		t.Fatalf("after adding two keys: %v, selected %v; want the first one selected", ids, selected)
	}

	admin := w.user
	w.user = &member
	if code, _ := w.call(http.MethodPut, "/api/api-keys/"+ids["two"]+"/select", "", nil); code != http.StatusForbidden {
		t.Errorf("a member who is no admin got %d, want 403", code)
	}
	w.user = admin
	if code, text := w.call(http.MethodPut, "/api/api-keys/"+ids["two"]+"/select", "", nil); code != http.StatusOK {
		t.Fatalf("select answered %d %s", code, text)
	}
	if _, selected := list(); len(selected) != 1 || selected[0] != "two" {
		t.Errorf("selected %v, want only the second key", selected)
	}
}

// Censys retired the App ID and secret in 2026. Somebody who still has such a key adds a token, and the scans
// have to use it although the old key was the selected one.
func TestACensysTokenReplacesTheOldKind(t *testing.T) {
	w := newWildcardWorkflowTest(t)
	w.user.Role = "admin"
	old, added := "Test "+uuid.New().String(), "Test "+uuid.New().String()
	t.Cleanup(func() {
		_, _ = dbPool.Exec(context.Background(), `DELETE FROM api_keys WHERE api_key_name IN ($1, $2)`, old, added)
	})
	if _, err := dbPool.Exec(w.ctx, `INSERT INTO api_keys (tool_name, api_key_name, api_key_value, is_selected)
		VALUES ('Censys', $1, '{"app_id":"id","app_secret":"secret"}', TRUE)`, old); err != nil {
		t.Fatal(err)
	}
	add := func(values string) (int, string) {
		return w.call(http.MethodPost, "/api/api-keys", `{"tool_name":"Censys","api_key_name":"`+added+`","key_values":`+values+`}`, nil)
	}
	for _, values := range []string{`{"app_id":"id","app_secret":"secret"}`, `{"api_key":"censys_token"}`} {
		if code, text := add(values); code != http.StatusBadRequest {
			t.Errorf("%s was saved: %d %s", values, code, text)
		}
	}
	if code, text := add(`{"api_key":"censys_token","organization_id":"11111111-2222"}`); code != http.StatusCreated {
		t.Fatalf("add answered %d %s", code, text)
	}

	var keys []struct {
		Name     string            `json:"api_key_name"`
		Selected bool              `json:"is_selected"`
		Values   map[string]string `json:"key_values"`
	}
	if code, text := w.call(http.MethodGet, "/api/api-keys", "", &keys); code != http.StatusOK {
		t.Fatalf("list answered %d %s", code, text)
	}
	for _, k := range keys {
		if k.Name == old && k.Selected {
			t.Error("the scans still use the App ID and secret")
		}
		if k.Name == added && (!k.Selected || k.Values["api_key"] != "********oken" || k.Values["organization_id"] != "*********2222") {
			t.Errorf("the new key is listed as %+v", k)
		}
	}
}

// The tool cards of a member who is no admin depend on this answer. It must not say more than they need.
func TestMembersSeeWhichToolsHaveAKeyAndNothingElse(t *testing.T) {
	w := newWildcardWorkflowTest(t)
	member := *w.user
	w.user.Role = "admin"
	name, value := "Test "+uuid.New().String(), uuid.New().String()
	t.Cleanup(func() { _, _ = dbPool.Exec(context.Background(), `DELETE FROM api_keys WHERE api_key_name = $1`, name) })
	body := `{"tool_name":"Shodan","api_key_name":"` + name + `","key_values":{"api_key":"` + value + `"}}`
	if code, text := w.call(http.MethodPost, "/api/api-keys", body, nil); code != http.StatusCreated {
		t.Fatalf("add answered %d %s", code, text)
	}
	if _, err := dbPool.Exec(w.ctx, `INSERT INTO api_keys (tool_name, api_key_name, api_key_value) VALUES ('SecurityTrails', $1, '{}')`, name); err != nil {
		t.Fatal(err)
	}

	w.user = &member
	if code, _ := w.call(http.MethodGet, "/api/api-keys", "", nil); code != http.StatusForbidden {
		t.Errorf("the key list answered a member with %d, want 403", code)
	}
	var status []map[string]interface{}
	code, text := w.call(http.MethodGet, "/api/api-keys/status", "", &status)
	if code != http.StatusOK || strings.Contains(text, name) || strings.Contains(text, value) {
		t.Fatalf("status answered %d %s", code, text)
	}
	hasKey := map[string]interface{}{}
	for _, s := range status {
		if len(s) != 2 {
			t.Errorf("%v holds more than the tool name and has_key", s)
		}
		hasKey[s["tool_name"].(string)] = s["has_key"]
	}
	if len(hasKey) != 4 || hasKey["Shodan"] != true || hasKey["SecurityTrails"] != false {
		t.Errorf("status %v, want Shodan with a key and SecurityTrails, whose key is empty, without", hasKey)
	}
}
