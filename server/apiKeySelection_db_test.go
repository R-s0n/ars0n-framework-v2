package main

import (
	"context"
	"net/http"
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
