package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
)

// TestOwnedModeHTTP exercises the one-click endpoint end to end: enable writes the
// four settings + the target list, disable restores the exact previous values.
// The dev database is shared with the running app, so this test snapshots every
// key it could touch and restores it verbatim, independent of the owned-mode
// snapshot path.
func TestOwnedModeHTTP(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skip("no test database configured")
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })

	keys := []string{
		"scope_policy", "scope_allow_writes", "scope_ask_timeout_action",
		"asset_gate_allow_overrides_block",
		"owned_mode_enabled", "owned_mode_targets", "owned_mode_since", "owned_mode_restore",
	}
	type saved struct {
		val string
		ok  bool
	}
	before := map[string]saved{}
	for _, k := range keys {
		v, ok, err := d.GetSetting(k)
		if err != nil {
			t.Fatal(err)
		}
		before[k] = saved{val: v, ok: ok}
	}
	t.Cleanup(func() {
		for _, k := range keys {
			s := before[k]
			var err error
			if s.ok {
				err = d.SetSetting(k, s.val)
			} else {
				err = d.DeleteSetting(k)
			}
			if err != nil {
				t.Errorf("restore %s: %v", k, err)
			}
		}
	})

	i := intercept.New(d)
	s := &Server{m: &Manager{pg: d, interceptor: i}, jwtKey: []byte("owned-mode-test-key")}
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	h := s.Handler()

	do := func(method, path string, body any) *httptest.ResponseRecorder {
		t.Helper()
		var rdr *bytes.Reader
		if body == nil {
			rdr = bytes.NewReader(nil)
		} else {
			raw, err := json.Marshal(body)
			if err != nil {
				t.Fatal(err)
			}
			rdr = bytes.NewReader(raw)
		}
		req := httptest.NewRequest(method, path, rdr)
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// 初始回读
	rec := do(http.MethodGet, "/api/intercept/scope", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("get scope: %d %s", rec.Code, rec.Body.String())
	}
	var st struct {
		Owned struct {
			Enabled bool     `json:"enabled"`
			Targets []string `json:"targets"`
		} `json:"owned_mode"`
		Policy      string `json:"policy"`
		AllowWrites bool   `json:"allow_writes"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &st); err != nil {
		t.Fatal(err)
	}

	// 没有目标不能开启
	if rec := do(http.MethodPut, "/api/intercept/scope/owned", map[string]any{"enabled": true}); rec.Code != http.StatusBadRequest {
		t.Fatalf("empty targets should be rejected: %d %s", rec.Code, rec.Body.String())
	}

	// 一键开启
	target := "owned-mode-test.example.com"
	if rec := do(http.MethodPut, "/api/intercept/scope/owned", map[string]any{
		"enabled": true, "targets": []string{target, target},
	}); rec.Code != http.StatusOK {
		t.Fatalf("enable: %d %s", rec.Code, rec.Body.String())
	}
	rec = do(http.MethodGet, "/api/intercept/scope", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("get after enable: %d", rec.Code)
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &st); err != nil {
		t.Fatal(err)
	}
	if !st.Owned.Enabled || len(st.Owned.Targets) != 1 || st.Owned.Targets[0] != target {
		t.Fatalf("owned state = %+v", st.Owned)
	}
	if st.Policy != "allow" || !st.AllowWrites {
		t.Fatalf("settings not relaxed: %+v", st)
	}
	if !i.OwnedMode().Enabled {
		t.Fatal("interceptor should report owned mode on")
	}

	// 关闭并还原
	if rec := do(http.MethodPut, "/api/intercept/scope/owned", map[string]any{"enabled": false}); rec.Code != http.StatusOK {
		t.Fatalf("disable: %d %s", rec.Code, rec.Body.String())
	}
	for _, k := range keys {
		v, ok, err := d.GetSetting(k)
		if err != nil {
			t.Fatal(err)
		}
		s := before[k]
		if s.ok != ok || (s.ok && s.val != v) {
			t.Fatalf("key %s not restored: got (%q,%v) want (%q,%v)", k, v, ok, s.val, s.ok)
		}
	}
}
