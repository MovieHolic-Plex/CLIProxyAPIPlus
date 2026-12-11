package workbuddy

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestFetchAuthStateUsesGlobalWorkBuddyHeaders(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != statePath || r.URL.Query().Get("platform") != "CLI" {
			t.Fatalf("request = %s %s, want POST %s?platform=CLI", r.Method, r.URL.String(), statePath)
		}
		for header, want := range map[string]string{
			"X-Domain":            DefaultDomain,
			"X-Product":           "SaaS",
			"X-IDE-Name":          "CLI",
			"X-IDE-Type":          "CLI",
			"X-IDE-Version":       CLIVersion,
			"X-No-Authorization":  "true",
			"X-No-Enterprise-Id":  "true",
			"X-CodeBuddy-Request": "1",
			"User-Agent":          AuthUserAgent,
		} {
			if got := r.Header.Get(header); got != want {
				t.Errorf("%s = %q, want %q", header, got, want)
			}
		}
		if got := r.Header.Get("Origin"); got != "" {
			t.Errorf("Origin = %q, want empty (CLI flow must not impersonate desktop Origin)", got)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"code": 0,
			"data": map[string]any{"state": "state-1", "authUrl": "https://www.codebuddy.ai/login?platform=CLI&state=state-1"},
		})
	}))
	t.Cleanup(server.Close)

	auth := &WorkBuddyAuth{httpClient: server.Client(), baseURL: server.URL}
	state, err := auth.FetchAuthState(context.Background())
	if err != nil {
		t.Fatalf("FetchAuthState() error = %v", err)
	}
	if state.State != "state-1" {
		t.Fatalf("state = %q, want state-1", state.State)
	}
}

func TestTokenStoragePersistsIndependentWorkBuddyType(t *testing.T) {
	path := filepath.Join(t.TempDir(), "workbuddy-user.json")
	storage := &TokenStorage{AccessToken: "at", RefreshToken: "rt", UserID: "uid"}
	storage.SetMetadata(map[string]any{"disabled": false, "note": "keep"})
	if err := storage.SaveTokenToFile(path); err != nil {
		t.Fatalf("SaveTokenToFile() error = %v", err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var saved map[string]any
	if err = json.Unmarshal(raw, &saved); err != nil {
		t.Fatal(err)
	}
	if saved["type"] != "workbuddy" || saved["realm"] != "global" || saved["domain"] != DefaultDomain {
		t.Fatalf("saved identity = %#v", saved)
	}
	if saved["note"] != "keep" {
		t.Fatalf("metadata note = %#v, want keep", saved["note"])
	}
}

func TestFetchAuthStateUsesCNRegionHeadersAndPersistsCNTokenStorage(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != statePath || r.URL.Query().Get("platform") != "CLI" {
			t.Fatalf("request = %s %s, want POST %s?platform=CLI", r.Method, r.URL.String(), statePath)
		}
		for header, want := range map[string]string{
			"X-Domain":            CNRegion.DefaultDomain,
			"X-Product":           "SaaS",
			"X-IDE-Name":          "CLI",
			"X-IDE-Type":          "CLI",
			"X-IDE-Version":       CNRegion.CLIVersion,
			"X-No-Authorization":  "true",
			"X-No-Enterprise-Id":  "true",
			"X-CodeBuddy-Request": "1",
			"User-Agent":          CNRegion.AuthUserAgent,
		} {
			if got := r.Header.Get(header); got != want {
				t.Errorf("%s = %q, want %q", header, got, want)
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"code": 0,
			"data": map[string]any{"state": "cn-state-1", "authUrl": "https://copilot.tencent.com/login?platform=CLI&state=cn-state-1"},
		})
	}))
	t.Cleanup(server.Close)

	auth := NewWorkBuddyAuthWithClient(nil, server.Client(), server.URL, CNRegion)
	state, err := auth.FetchAuthState(context.Background())
	if err != nil {
		t.Fatalf("FetchAuthState() error = %v", err)
	}
	if state.State != "cn-state-1" || state.AuthURL != "https://copilot.tencent.com/login?platform=CLI&state=cn-state-1" {
		t.Fatalf("state = %#v", state)
	}

	path := filepath.Join(t.TempDir(), "codebuddy-cn-user.json")
	storage := &TokenStorage{Type: CNRegion.Provider, AccessToken: "at", RefreshToken: "rt", UserID: "cn-uid"}
	if err := storage.SaveTokenToFile(path); err != nil {
		t.Fatalf("SaveTokenToFile() error = %v", err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var saved map[string]any
	if err = json.Unmarshal(raw, &saved); err != nil {
		t.Fatal(err)
	}
	if saved["type"] != "codebuddy" || saved["realm"] != "cn" || saved["domain"] != CNRegion.DefaultDomain {
		t.Fatalf("saved CN identity = %#v", saved)
	}
}

func TestWorkBuddyRefreshTokenClassifies11140AsAccountRestricted(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
		body   string
	}{
		{name: "http_403_11140", status: http.StatusForbidden, body: `{"code":11140,"msg":"account restricted"}`},
		{name: "http_200_11140", status: http.StatusOK, body: `{"code":11140,"msg":"account restricted"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer server.Close()
			authSvc := NewWorkBuddyAuthWithClient(nil, server.Client(), server.URL, CNRegion)
			_, err := authSvc.RefreshToken(context.Background(), "at", "rt", "uid", CNRegion.DefaultDomain)
			if err == nil {
				t.Fatal("RefreshToken() = nil, want restricted error")
			}
			type restrictedErr interface{ IsAccountRestricted() bool }
			re, ok := err.(restrictedErr)
			if !ok || !re.IsAccountRestricted() {
				t.Fatalf("err = %T (%v), want IsAccountRestricted()==true", err, err)
			}
		})
	}
}
