package management

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	workbuddyauth "github.com/router-for-me/CLIProxyAPI/v8/internal/auth/workbuddy"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
)

func TestRequestCodeBuddyTokenCompletesCNOAuthSession(t *testing.T) {
	gin.SetMode(gin.TestMode)
	replaceOAuthSessionStoreForTest(t, newOAuthSessionStore(time.Minute))

	var (
		mu          sync.Mutex
		statePath   string
		tokenPath   string
		accountPath string
	)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v2/plugin/auth/state":
			mu.Lock()
			statePath = r.URL.RequestURI()
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{
				"code": 0,
				"data": map[string]any{
					"state":   "cbcn-state-123",
					"authUrl": "https://copilot.tencent.com/login?platform=CLI&state=cbcn-state-123",
				},
			})
		case "/v2/plugin/auth/token":
			mu.Lock()
			tokenPath = r.URL.RequestURI()
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{
				"code": 0,
				"data": map[string]any{
					"accessToken":  "cn-access-token",
					"refreshToken": "cn-refresh-token",
					"expiresIn":    3600,
					"domain":       "www.codebuddy.cn",
				},
			})
		case "/v2/plugin/login/account":
			mu.Lock()
			accountPath = r.URL.RequestURI()
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{
				"code": 0,
				"data": map[string]any{
					"uid":          "cn-uid-42",
					"nickname":     "CN Seller",
					"enterpriseId": "ent-cn",
				},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(server.Close)

	prevRegion := workbuddyauth.CNRegion
	workbuddyauth.CNRegion.BaseURL = server.URL
	t.Cleanup(func() { workbuddyauth.CNRegion = prevRegion })

	authDir := t.TempDir()
	h := NewHandler(&config.Config{AuthDir: authDir}, "", nil)

	rec := httptest.NewRecorder()
	ctx, _ := gin.CreateTestContext(rec)
	ctx.Request = httptest.NewRequest(http.MethodGet, "/v0/management/codebuddy-auth-url", nil)
	h.RequestCodeBuddyToken(ctx)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body=%s)", rec.Code, rec.Body.String())
	}
	var resp map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	state, _ := resp["state"].(string)
	if !strings.HasPrefix(state, "codebuddy-") {
		t.Fatalf("state = %q, want codebuddy-* prefix", state)
	}
	if gotURL, _ := resp["url"].(string); !strings.HasPrefix(gotURL, "https://copilot.tencent.com/login?") {
		t.Fatalf("url = %q, want copilot.tencent.com login URL", gotURL)
	}

	deadline := time.Now().Add(10 * time.Second)
	var (
		status    string
		metadata  map[string]any
		completed bool
		ok        bool
	)
	for time.Now().Before(deadline) {
		_, status, _, metadata, completed, ok = GetOAuthSessionDetails(state)
		if ok && (completed || status != "") {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !ok || !completed || status != "" {
		t.Fatalf("session did not complete cleanly: ok=%t completed=%t status=%q", ok, completed, status)
	}
	if gotFile, _ := metadata["file_name"].(string); gotFile != "codebuddy-cn-uid-42.json" {
		t.Fatalf("session file_name = %q, want codebuddy-cn-uid-42.json", gotFile)
	}
	mu.Lock()
	gotStatePath, gotTokenPath, gotAccountPath := statePath, tokenPath, accountPath
	mu.Unlock()
	if gotStatePath != "/v2/plugin/auth/state?platform=CLI" || gotTokenPath != "/v2/plugin/auth/token?state=cbcn-state-123" || gotAccountPath != "/v2/plugin/login/account?state=cbcn-state-123" {
		t.Fatalf("unexpected paths: state=%q token=%q account=%q", gotStatePath, gotTokenPath, gotAccountPath)
	}

	savedBytes, err := os.ReadFile(filepath.Join(authDir, "codebuddy-cn-uid-42.json"))
	if err != nil {
		t.Fatalf("read saved auth file: %v", err)
	}
	var saved map[string]any
	if err := json.Unmarshal(savedBytes, &saved); err != nil {
		t.Fatalf("decode saved auth file: %v", err)
	}
	if saved["type"] != "codebuddy" || saved["realm"] != "cn" || saved["domain"] != "www.codebuddy.cn" || saved["uid"] != "cn-uid-42" {
		t.Fatalf("saved auth file = %#v, want codebuddy/cn/www.codebuddy.cn/cn-uid-42", saved)
	}
}

func TestStartOAuthV8DispatchesCodeBuddyCN(t *testing.T) {
	gin.SetMode(gin.TestMode)
	replaceOAuthSessionStoreForTest(t, newOAuthSessionStore(time.Minute))

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/v2/plugin/auth/state" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"code": 0,
				"data": map[string]any{
					"state":   "v8-cbcn-state",
					"authUrl": "https://copilot.tencent.com/login?platform=CLI&state=v8-cbcn-state",
				},
			})
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
	}))
	t.Cleanup(server.Close)

	prevRegion := workbuddyauth.CNRegion
	workbuddyauth.CNRegion.BaseURL = server.URL
	t.Cleanup(func() { workbuddyauth.CNRegion = prevRegion })

	h := NewHandler(&config.Config{AuthDir: t.TempDir()}, "", nil)
	rec := httptest.NewRecorder()
	ctx, _ := gin.CreateTestContext(rec)
	ctx.Request = httptest.NewRequest(http.MethodGet, "/v8/management/oauth/auth-url?provider=codebuddy", nil)
	h.StartOAuthV8(ctx)

	if rec.Code != http.StatusOK {
		t.Fatalf("StartOAuthV8(codebuddy) status = %d, want 200 (body=%s)", rec.Code, rec.Body.String())
	}
	var resp map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if state, _ := resp["state"].(string); !strings.HasPrefix(state, "codebuddy-") {
		t.Fatalf("state = %q, want codebuddy-* prefix", state)
	}
	if state, _ := resp["state"].(string); state != "" {
		_ = CancelOAuthSession(state)
	}
}

func TestCodeBuddyOAuthSaveAndCancelShareCommitBoundary(t *testing.T) {
	replaceOAuthSessionStoreForTest(t, newOAuthSessionStore(time.Minute))

	RegisterOAuthSession("codebuddy-commit-1", "codebuddy")
	if err := claimOAuthSessionForSave("codebuddy-commit-1", "codebuddy"); err != nil {
		t.Fatalf("claimOAuthSessionForSave() = %v, want nil", err)
	}
	if CancelOAuthSession("codebuddy-commit-1") {
		t.Fatal("CancelOAuthSession() = true after claimOAuthSessionForSave, want false")
	}
	CompleteOAuthSessionWithMetadata("codebuddy-commit-1", map[string]any{"file_name": "codebuddy-u1.json"})
	_, _, _, metadata, completed, ok := GetOAuthSessionDetails("codebuddy-commit-1")
	if !ok || !completed || metadata["file_name"] != "codebuddy-u1.json" {
		t.Fatalf("completed session details = (ok=%t completed=%t metadata=%v), want completed with file_name", ok, completed, metadata)
	}

	RegisterOAuthSession("codebuddy-cancel-1", "codebuddy")
	if !CancelOAuthSession("codebuddy-cancel-1") {
		t.Fatal("CancelOAuthSession() = false for pending session, want true")
	}
	if err := claimOAuthSessionForSave("codebuddy-cancel-1", "codebuddy"); err == nil {
		t.Fatal("claimOAuthSessionForSave() = nil after cancel, want error")
	}
}
