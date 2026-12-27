package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"ars0n-framework-v2-server/utils"

	"github.com/google/uuid"
)

// asAdmin calls a route the way a signed-in admin does and returns the status and the answer.
func asAdmin(t *testing.T, r http.Handler, admin *utils.AuthUser, method, path, body string) (int, []byte) {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req = req.WithContext(utils.WithAuthUser(req.Context(), admin))
	req.Header.Set("X-CSRF-Token", admin.CSRFToken)
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	return rec.Code, rec.Body.Bytes()
}

type listedKey struct {
	ID         string            `json:"id"`
	Name       string            `json:"api_key_name"`
	KeyValues  map[string]string `json:"key_values"`
	Unreadable bool              `json:"unreadable"`
}

func findKey(t *testing.T, r http.Handler, admin *utils.AuthUser, list, name string) *listedKey {
	t.Helper()
	var keys []listedKey
	_, raw := asAdmin(t, r, admin, http.MethodGet, list, "")
	if err := json.Unmarshal(raw, &keys); err != nil {
		t.Fatalf("%s: %v in %s", list, err, raw)
	}
	for i := range keys {
		if keys[i].Name == name {
			return &keys[i]
		}
	}
	return nil
}

func TestUnreadableKeysStayListedAndCanBeReplaced(t *testing.T) {
	openToolScanTestDB(t)
	r := buildRouter()
	admin := &utils.AuthUser{ID: uuid.New().String(), Role: "admin", AuthMethod: "session", CSRFToken: "csrf"}
	name := "key-" + admin.ID
	t.Cleanup(func() {
		_, _ = dbPool.Exec(context.Background(), `DELETE FROM api_keys WHERE api_key_name = $1`, name)
		_, _ = dbPool.Exec(context.Background(), `DELETE FROM ai_api_keys WHERE api_key_name = $1`, name)
	})
	for _, c := range []struct{ what, list, create, replace string }{
		{"recon key", "/api/api-keys",
			`{"tool_name":"Shodan","api_key_name":"` + name + `","key_values":{"api_key":"first-1111"}}`,
			`{"api_key_name":"` + name + `","api_key_value":"{\"api_key\":\"second-2222\"}"}`},
		{"AI key", "/api/ai-api-keys",
			`{"provider":"OpenAI","api_key_name":"` + name + `","key_values":{"api_key":"first-1111"}}`,
			`{"api_key_name":"` + name + `","key_values":{"api_key":"second-2222"}}`},
	} {
		oldKey := utils.SetTestMasterKEK(bytes.Repeat([]byte{7}, 32), true)
		if code, raw := asAdmin(t, r, admin, http.MethodPost, c.list, c.create); code != http.StatusCreated {
			t.Fatalf("%s: save: HTTP %d %s", c.what, code, raw)
		}
		if k := findKey(t, r, admin, c.list, name); k == nil || k.Unreadable || !strings.HasSuffix(k.KeyValues["api_key"], "1111") {
			t.Fatalf("%s: right key: %+v", c.what, k)
		}

		wrongKey := utils.SetTestMasterKEK(bytes.Repeat([]byte{8}, 32), true)
		k := findKey(t, r, admin, c.list, name)
		if k == nil || !k.Unreadable || k.KeyValues["api_key"] != "" {
			t.Fatalf("%s: wrong key: %+v", c.what, k)
		}
		code, raw := asAdmin(t, r, admin, http.MethodPost, c.list, c.create)
		var refusal struct{ Message string }
		_ = json.Unmarshal(raw, &refusal)
		if code != http.StatusConflict || !strings.Contains(refusal.Message, "replace that key") {
			t.Errorf("%s: same name again: HTTP %d %s", c.what, code, raw)
		}
		_, raw = asAdmin(t, r, admin, http.MethodGet, "/encryption-status", "")
		if !strings.Contains(string(raw), name) {
			t.Errorf("%s: not in the status for admins: %s", c.what, raw)
		}

		wrongKey()
		if k := findKey(t, r, admin, c.list, name); k == nil || k.Unreadable {
			t.Errorf("%s: the right key is back, but it is still unreadable: %+v", c.what, k)
		}
		utils.SetTestMasterKEK(bytes.Repeat([]byte{8}, 32), true)
		if code, raw := asAdmin(t, r, admin, http.MethodPut, c.list+"/"+k.ID, `{"api_key_name":"`+name+`"}`); code != http.StatusBadRequest {
			t.Errorf("%s: a replacement without a value: HTTP %d %s", c.what, code, raw)
		}
		if code, raw := asAdmin(t, r, admin, http.MethodPut, c.list+"/"+k.ID, c.replace); code != http.StatusOK {
			t.Errorf("%s: replace: HTTP %d %s", c.what, code, raw)
		}
		if k := findKey(t, r, admin, c.list, name); k == nil || k.Unreadable || !strings.HasSuffix(k.KeyValues["api_key"], "2222") {
			t.Errorf("%s: after the replacement: %+v", c.what, k)
		}
		oldKey()
	}
}

func TestAMissingKeyFileIsNotReplacedWhileSecretsNeedIt(t *testing.T) {
	ctx := openToolScanTestDB(t)
	r := buildRouter()
	admin, _, _ := addAccount(t, ctx, "admin")
	name := "key-" + admin.ID
	t.Cleanup(func() {
		_, _ = dbPool.Exec(context.Background(), `DELETE FROM api_keys WHERE api_key_name LIKE $1`, name+"%")
	})
	create := func(name string) (int, []byte) {
		return asAdmin(t, r, admin, http.MethodPost, "/api/api-keys", `{"tool_name":"Shodan","api_key_name":"`+name+`","key_values":{"api_key":"first-1111"}}`)
	}

	file := filepath.Join(t.TempDir(), "master_key")
	t.Setenv("ARS0N_LOCAL_KEY_FILE", file)
	t.Setenv("ARS0N_MASTER_KEY", "")
	good := bytes.Repeat([]byte{7}, 32)
	restore := utils.SetTestMasterKEK(good, false)
	defer restore()
	if code, raw := create(name); code != http.StatusCreated {
		t.Fatalf("save: HTTP %d %s", code, raw)
	}

	utils.SetTestMasterKEK(nil, false)
	if err := utils.InitMasterKEK(); err == nil || !strings.Contains(err.Error(), "ARS0N_MASTER_KEY=") {
		t.Errorf("started with a new key: %v", err)
	}
	if _, err := os.Stat(file); !os.IsNotExist(err) {
		t.Errorf("a new key file was written: %v", err)
	}
	code, raw := create(name + "-lost")
	if code != http.StatusServiceUnavailable || !strings.Contains(string(raw), "encryption_key_unavailable") {
		t.Errorf("a secret was accepted without a key: HTTP %d %s", code, raw)
	}
	if n := countRows(t, ctx, `SELECT COUNT(*) FROM api_keys WHERE api_key_name = $1`, name+"-lost"); n != 0 {
		t.Error("it was stored too")
	}
	var status struct {
		KeyLoaded  bool `json:"key_loaded"`
		Problem    string
		Unreadable []utils.UnreadableSecret
	}
	_, raw = asAdmin(t, r, admin, http.MethodGet, "/encryption-status", "")
	_ = json.Unmarshal(raw, &status)
	if status.KeyLoaded || !strings.Contains(status.Problem, file) || !strings.Contains(string(raw), name) {
		t.Errorf("status without a key: %s", raw)
	}

	// Once the key is there, everything works again without a restart.
	t.Setenv("ARS0N_MASTER_KEY", strings.Repeat("07", 32))
	if k := findKey(t, r, admin, "/api/api-keys", name); k == nil || k.Unreadable {
		t.Errorf("the key is back, but the secret is not: %+v", k)
	}
}

func TestAnUnreadableAuthenticatorIsNotAWrongCode(t *testing.T) {
	ctx := openToolScanTestDB(t)
	defer utils.SetTestMasterKEK(bytes.Repeat([]byte{7}, 32), true)()
	r := buildRouter()
	user, secret, recovery := addAccount(t, ctx, "member")
	utils.SetTestMasterKEK(bytes.Repeat([]byte{8}, 32), true)
	ip := "192.0.2.93"
	for i := 0; i < 11; i++ {
		rec := signIn(r, ip, user.Email, oldTestPassword, codeNow(t, secret))
		if rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), "recovery code") {
			t.Fatalf("try %d: HTTP %d %s", i, rec.Code, rec.Body.String())
		}
	}
	body, _ := json.Marshal(map[string]string{"email": user.Email, "password": oldTestPassword, "recovery_code": recovery})
	req := httptest.NewRequest(http.MethodPost, "/auth/login", bytes.NewReader(body))
	req.RemoteAddr = ip + ":4000"
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Errorf("a recovery code: HTTP %d %s", rec.Code, rec.Body.String())
	}
}
