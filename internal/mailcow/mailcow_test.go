package mailcow

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
)

// fakeMailcow answers mailcow's API the way mailcow does, quirks included.
func fakeMailcow(t *testing.T, routes map[string]string) *Client {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-API-Key") != "k" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		body, ok := routes[r.URL.Path]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return &Client{base: srv.URL, key: "k", http: srv.Client()}
}

func TestListNormalises(t *testing.T) {
	c := fakeMailcow(t, map[string]string{
		"/api/v1/get/empty":  "{}",
		"/api/v1/get/one":    `{"domain_name":"example.org"}`,
		"/api/v1/get/many":   `[{"a":1},{"a":2}]`,
		"/api/v1/get/nulled": "null",
	})
	for path, want := range map[string]string{"get/empty": "[]", "get/one": `[{"domain_name":"example.org"}]`, "get/many": `[{"a":1},{"a":2}]`, "get/nulled": "[]"} {
		got, err := c.List(path)
		if err != nil || strings.TrimSpace(string(got)) != want {
			t.Errorf("List(%s) = %s (%v), want %s", path, got, err, want)
		}
	}
}

func TestChangeResults(t *testing.T) {
	c := fakeMailcow(t, map[string]string{
		"/api/v1/ok":      `[{"type":"success","msg":["mailbox_added","alice@example.org"]}]`,
		"/api/v1/mixed":   `[{"type":"success","msg":"domain_modified"},{"type":"danger","msg":["sender_acl_invalid","x"]}]`,
		"/api/v1/single":  `{"type":"success","msg":"dkim_added"}`,
		"/api/v1/garbage": `<html>oops</html>`,
	})
	msgs, err := c.Change("ok", nil)
	if err != nil || len(msgs) != 1 || msgs[0] != "mailbox added: alice@example.org" {
		t.Errorf("success: %v %v", msgs, err)
	}
	if _, err := c.Change("mixed", nil); err == nil || !strings.Contains(err.Error(), "sender acl invalid: x") {
		t.Errorf("a failed entry must surface as an error: %v", err)
	}
	if msgs, err := c.Change("single", nil); err != nil || msgs[0] != "dkim added" {
		t.Errorf("single-object answer: %v %v", msgs, err)
	}
	if _, err := c.Change("garbage", nil); err == nil {
		t.Error("an unreadable answer must be an error")
	}
}

func TestBadKey(t *testing.T) {
	c := fakeMailcow(t, nil)
	c.key = "wrong"
	if _, err := c.Get("get/status/version"); err == nil || !strings.Contains(err.Error(), "refused the API key") {
		t.Errorf("a rejected key should explain itself: %v", err)
	}
}

func TestAppPassword(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 200; i++ {
		pw, err := appPassword()
		if err != nil {
			t.Fatal(err)
		}
		if len(pw) != 27 || strings.Count(pw, "-") != 3 || !strings.ContainsAny(pw, "ABCDEFGHJKLMNPQRSTUVWXYZ") ||
			!strings.ContainsAny(pw, "abcdefghjkmnpqrstuvwxyz") || !strings.ContainsAny(pw, "23456789") || strings.ContainsAny(pw, "0O1lI") {
			t.Fatalf("bad app password %q", pw)
		}
		if seen[pw] {
			t.Fatalf("repeated app password %q", pw)
		}
		seen[pw] = true
	}
}

func TestPolicyTarget(t *testing.T) {
	if s, tg, ok := policyTarget("mailbox", " Alice@Example.org "); !ok || s != "mailbox" || tg != "alice@example.org" {
		t.Errorf("mailbox target: %v %v %v", s, tg, ok)
	}
	if _, _, ok := policyTarget("domain", "not a domain"); ok {
		t.Error("an invalid domain should be refused")
	}
	if _, _, ok := policyTarget("everyone", "example.org"); ok {
		t.Error("an unknown scope should be refused")
	}
}

func TestQueueAndPasswordPolicyPayloads(t *testing.T) {
	var gotPath, gotBody string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.Write([]byte(`[]`))
			return
		}
		b, _ := io.ReadAll(r.Body)
		gotPath, gotBody = r.URL.Path, strings.TrimSpace(string(b))
		w.Write([]byte(`[{"type":"success","msg":"queue_command_success"}]`))
	}))
	t.Cleanup(srv.Close)

	r := chi.NewRouter()
	Routes(r, &Client{base: srv.URL, key: "k", http: srv.Client()}, Options{})

	cases := []struct {
		name     string
		method   string
		target   string
		body     string
		wantPath string
		wantJSON string
	}{
		{"delete single", http.MethodDelete, "/queue/65745F81816", "", "/api/v1/delete/mailq", `["65745F81816"]`},
		{"flush queue", http.MethodPost, "/queue/flush", "", "/api/v1/edit/mailq", `{"attr":{"action":"flush"},"items":[]}`},
		{"purge queue", http.MethodPost, "/queue/purge", "", "/api/v1/edit/mailq", `{"attr":{"action":"super_delete"},"items":[]}`},
		{"hold item", http.MethodPost, "/queue/65745F81816/hold", "", "/api/v1/edit/mailq", `{"attr":{"action":"hold"},"items":["65745F81816"]}`},
		{"unhold item", http.MethodPost, "/queue/65745F81816/unhold", "", "/api/v1/edit/mailq", `{"attr":{"action":"unhold"},"items":["65745F81816"]}`},
		{"deliver item", http.MethodPost, "/queue/65745F81816/deliver", "", "/api/v1/edit/mailq", `{"attr":{"action":"deliver"},"items":["65745F81816"]}`},
		{"password policy", http.MethodPut, "/password-policy", `{"length":12,"chars":true,"special_chars":false,"lowerupper":true,"numbers":true}`, "/api/v1/edit/passwordpolicy", `{"attr":{"chars":"1","length":"12","lowerupper":"1","numbers":"1","special_chars":"0"}}`},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gotPath, gotBody = "", ""
			req := httptest.NewRequest(tc.method, tc.target, strings.NewReader(tc.body))
			rec := httptest.NewRecorder()
			r.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
			}
			if gotPath != tc.wantPath {
				t.Fatalf("mailcow path = %q, want %q", gotPath, tc.wantPath)
			}
			// Re-marshal through generic interface so key ordering is canonical.
			var gotVal, wantVal interface{}
			if err := json.Unmarshal([]byte(gotBody), &gotVal); err != nil {
				t.Fatalf("invalid JSON sent: %s (%v)", gotBody, err)
			}
			_ = json.Unmarshal([]byte(tc.wantJSON), &wantVal)
			gb, _ := json.Marshal(gotVal)
			wb, _ := json.Marshal(wantVal)
			if string(gb) != string(wb) {
				t.Fatalf("mailcow body = %s, want %s", gb, wb)
			}
		})
	}
}
