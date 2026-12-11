package executor

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/workbuddy"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	cliproxyauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
	sdktranslator "github.com/router-for-me/CLIProxyAPI/v8/sdk/translator"
)

func workBuddyTestAuth() *cliproxyauth.Auth {
	return &cliproxyauth.Auth{ID: "workbuddy-test", Provider: "workbuddy", Metadata: map[string]any{
		"access_token": "token", "user_id": "uid", "domain": workbuddy.DefaultDomain,
	}}
}

func TestWorkBuddyExecutorUsesOfficialCLIWireHeadersAndV2Path(t *testing.T) {
	var paths []string
	var gotHeaders http.Header
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.Path)
		gotHeaders = r.Header.Clone()
		body, _ := io.ReadAll(r.Body)
		var payload struct {
			Messages []struct {
				Role string `json:"role"`
			} `json:"messages"`
		}
		if err := json.Unmarshal(body, &payload); err != nil {
			t.Fatal(err)
		}
		if len(payload.Messages) < 2 || payload.Messages[0].Role != "system" {
			t.Errorf("messages = %#v, want prepended system message", payload.Messages)
		}
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, strings.Join([]string{
			`data: {"id":"chatcmpl-workbuddy","object":"chat.completion.chunk","model":"deepseek-v4.1-flash","choices":[{"index":0,"delta":{"role":"assistant","content":"ok"},"finish_reason":"stop"}]}`,
			`data: [DONE]`, "",
		}, "\n"))
	}))
	t.Cleanup(server.Close)
	previousBase := workBuddyBaseURL
	workBuddyBaseURL = server.URL
	t.Cleanup(func() { workBuddyBaseURL = previousBase })

	exec := NewWorkBuddyExecutor(&config.Config{})
	resp, err := exec.Execute(context.Background(), workBuddyTestAuth(), cliproxyexecutor.Request{
		Model: "deepseek-v4.1-flash", Payload: []byte(`{"model":"deepseek-v4.1-flash","messages":[{"role":"user","content":"hi"}]}`),
	}, cliproxyexecutor.Options{SourceFormat: sdktranslator.FromString("openai")})
	if err != nil {
		t.Fatalf("Execute() error = %v", err)
	}
	if len(paths) != 1 || paths[0] != workBuddyChatPath {
		t.Fatalf("paths = %v, want [%s]", paths, workBuddyChatPath)
	}
	if got := gotHeaders.Get("Authorization"); got != "Bearer token" {
		t.Errorf("Authorization = %q, want Bearer token", got)
	}
	if got := gotHeaders.Get("X-Api-Key"); got != "" {
		t.Errorf("X-Api-Key = %q, want empty (OAuth Bearer only)", got)
	}
	if got := gotHeaders.Get("Accept-Encoding"); got != "" {
		t.Errorf("Accept-Encoding = %q, want empty", got)
	}
	if got := gotHeaders.Get("User-Agent"); got != workbuddy.UserAgent {
		t.Errorf("User-Agent = %q, want %q", got, workbuddy.UserAgent)
	}
	if got := gotHeaders.Get("X-User-Id"); got != "uid" {
		t.Errorf("X-User-Id = %q, want uid", got)
	}
	if got := gotHeaders.Get("X-Domain"); got != workbuddy.DefaultDomain {
		t.Errorf("X-Domain = %q, want %q", got, workbuddy.DefaultDomain)
	}
	for k, want := range workBuddyCapturedCLIHeaders {
		if got := gotHeaders.Get(k); got != want {
			t.Errorf("header %s = %q, want %q", k, got, want)
		}
	}
	if gotHeaders.Get("X-Request-Id") == "" || gotHeaders.Get("X-Request-Id") != gotHeaders.Get("X-Conversation-Message-Id") {
		t.Errorf("X-Request-Id (%q) must equal X-Conversation-Message-Id (%q)", gotHeaders.Get("X-Request-Id"), gotHeaders.Get("X-Conversation-Message-Id"))
	}
	if gotHeaders.Get("X-Root-Request-Id") == "" || gotHeaders.Get("X-Root-Request-Id") != gotHeaders.Get("X-Conversation-Request-Id") {
		t.Errorf("X-Root-Request-Id (%q) must equal X-Conversation-Request-Id (%q)", gotHeaders.Get("X-Root-Request-Id"), gotHeaders.Get("X-Conversation-Request-Id"))
	}
	if gotHeaders.Get("X-Trace-Id") == "" || gotHeaders.Get("X-Trace-Id") != gotHeaders.Get("X-B3-Traceid") {
		t.Errorf("X-Trace-Id (%q) must equal X-B3-Traceid (%q)", gotHeaders.Get("X-Trace-Id"), gotHeaders.Get("X-B3-Traceid"))
	}
	wantExactKeys := map[string]bool{
		"Accept": true, "Authorization": true, "B3": true, "Baggage": true,
		"Content-Type": true, "Traceparent": true, "User-Agent": true,
		"X-Agent-Core": true, "X-Agent-Intent": true, "X-Agent-Purpose": true,
		"X-Agent-Runtime": true, "X-Agent-Type": true, "X-B3-Parentspanid": true,
		"X-B3-Sampled": true, "X-B3-Spanid": true, "X-B3-Traceid": true,
		"X-Codebuddy-Request": true, "X-Conversation-Id": true,
		"X-Conversation-Message-Id": true, "X-Conversation-Request-Id": true,
		"X-Domain": true, "X-Feature-Module": true, "X-Ide-Name": true, "X-Ide-Type": true,
		"X-Ide-Version": true, "X-Private-Data": true, "X-Product": true,
		"X-Request-Id": true, "X-Requested-With": true, "X-Root-Request-Id": true,
		"X-Stainless-Arch": true, "X-Stainless-Lang": true, "X-Stainless-Os": true,
		"X-Stainless-Package-Version": true, "X-Stainless-Retry-Count": true,
		"X-Stainless-Runtime": true, "X-Stainless-Runtime-Version": true,
		"X-Trace-Id": true, "X-User-Id": true,
	}
	transportKeys := map[string]bool{"Content-Length": true, "Connection": true, "Host": true}
	for k := range gotHeaders {
		if transportKeys[k] {
			continue
		}
		if !wantExactKeys[k] {
			t.Errorf("unexpected extra header sent by WorkBuddyExecutor: %s = %q", k, gotHeaders.Get(k))
		}
	}
	for k := range wantExactKeys {
		if gotHeaders.Get(k) == "" {
			t.Errorf("missing expected CLI 2.191.0 header: %s", k)
		}
	}
	if !strings.Contains(string(resp.Payload), "ok") {
		t.Fatalf("response = %s, want content", resp.Payload)
	}
}

func TestWorkBuddyExecutorClassifies11140And11128StrictlyByCode(t *testing.T) {
	tests := []struct {
		name           string
		status         int
		body           string
		wantRestricted bool
		wantReqScoped  bool
		wantStatus     int
	}{
		{
			name:           "11140 account restricted",
			status:         http.StatusForbidden,
			body:           `{"code":11140,"msg":"request illegal","displayMsg":"Your account has been restricted due to unusual activity","actions":["SUBMIT_FEEDBACK"]}`,
			wantRestricted: true,
			wantReqScoped:  false,
			wantStatus:     http.StatusForbidden,
		},
		{
			name:           "11128 request shape blocked",
			status:         http.StatusBadRequest,
			body:           `{"code":11128,"msg":"Request blocked. Please send it again"}`,
			wantRestricted: false,
			wantReqScoped:  true,
			wantStatus:     http.StatusBadRequest,
		},
		{
			name:           "message text mentioning 11140 with different numeric code is not restricted",
			status:         http.StatusForbidden,
			body:           `{"code":11199,"msg":"error 11140 restricted"}`,
			wantRestricted: false,
			wantReqScoped:  false,
			wantStatus:     http.StatusForbidden,
		},
		{
			name:           "message text mentioning 11128 with different numeric code is not request scoped",
			status:         http.StatusForbidden,
			body:           `{"code":11199,"msg":"error 11128 blocked"}`,
			wantRestricted: false,
			wantReqScoped:  false,
			wantStatus:     http.StatusForbidden,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(tc.status)
				_, _ = io.WriteString(w, tc.body)
			}))
			t.Cleanup(server.Close)
			prev := workBuddyBaseURL
			workBuddyBaseURL = server.URL
			t.Cleanup(func() { workBuddyBaseURL = prev })

			exec := NewWorkBuddyExecutor(&config.Config{})
			req := cliproxyexecutor.Request{Model: "deepseek-v4.1-flash", Payload: []byte(`{"model":"deepseek-v4.1-flash","messages":[{"role":"user","content":"hi"}]}`)}
			opts := cliproxyexecutor.Options{SourceFormat: sdktranslator.FromString("openai")}

			for _, mode := range []string{"Execute", "ExecuteStream"} {
				var err error
				if mode == "Execute" {
					_, err = exec.Execute(context.Background(), workBuddyTestAuth(), req, opts)
				} else {
					_, err = exec.ExecuteStream(context.Background(), workBuddyTestAuth(), req, opts)
				}
				if err == nil {
					t.Fatalf("%s() error = nil, want non-nil", mode)
				}
				if got := cliproxyauth.IsAccountRestrictedError(err); got != tc.wantRestricted {
					t.Errorf("%s IsAccountRestrictedError = %v, want %v (err=%v)", mode, got, tc.wantRestricted, err)
				}
				type reqScoped interface{ IsRequestScoped() bool }
				gotScoped := false
				if rs, ok := err.(reqScoped); ok {
					gotScoped = rs.IsRequestScoped()
				}
				if gotScoped != tc.wantReqScoped {
					t.Errorf("%s IsRequestScoped = %v, want %v (err=%v)", mode, gotScoped, tc.wantReqScoped, err)
				}
				type statusCoder interface{ StatusCode() int }
				if sc, ok := err.(statusCoder); !ok || sc.StatusCode() != tc.wantStatus {
					t.Errorf("%s StatusCode = %v, want %d", mode, sc, tc.wantStatus)
				}
			}
		})
	}
}

func TestWorkBuddyTranslatePayloadComposesNormalization(t *testing.T) {
	payload := []byte(`{"model":"gpt-5.4","max_completion_tokens":256,"messages":[
		{"role":"developer","content":"rules"},
		{"role":"assistant","tool_calls":[{"id":"c1"},{"id":"c2"}]},
		{"role":"tool","tool_call_id":"c1","content":"one"},
		{"role":"system","content":"interleaved"},
		{"role":"tool","tool_call_id":"c2","content":"two"},
		{"role":"user","content":"next"}]}`)
	exec := NewWorkBuddyExecutor(&config.Config{})
	out, err := exec.translatePayload(context.Background(), cliproxyexecutor.Request{Model: "gpt-5.4", Payload: payload}, cliproxyexecutor.Options{
		SourceFormat:    sdktranslator.FromString("openai"),
		OriginalRequest: payload,
	}, "gpt-5.4")
	if err != nil {
		t.Fatalf("translatePayload() error = %v", err)
	}
	var obj map[string]any
	if err := json.Unmarshal(out, &obj); err != nil {
		t.Fatalf("unmarshal translated payload: %v (payload=%s)", err, out)
	}
	if obj["stream"] != true {
		t.Fatalf("stream = %#v, want true", obj["stream"])
	}
	streamOptions, _ := obj["stream_options"].(map[string]any)
	if streamOptions["include_usage"] != true {
		t.Fatalf("stream_options = %#v, want include_usage=true", obj["stream_options"])
	}
	if obj["max_tokens"] != float64(256) {
		t.Fatalf("max_tokens = %#v, want 256", obj["max_tokens"])
	}
	if _, exists := obj["max_completion_tokens"]; exists {
		t.Fatal("max_completion_tokens was not removed")
	}
	rawMessages, _ := obj["messages"].([]any)
	roles := make([]string, 0, len(rawMessages))
	toolIDs := make([]string, 0, 2)
	for _, raw := range rawMessages {
		message, _ := raw.(map[string]any)
		role, _ := message["role"].(string)
		roles = append(roles, role)
		if role == "tool" {
			toolIDs = append(toolIDs, message["tool_call_id"].(string))
		}
	}
	wantRoles := []string{"system", "assistant", "tool", "tool", "system", "user"}
	if strings.Join(roles, ",") != strings.Join(wantRoles, ",") {
		t.Fatalf("message roles = %v, want %v", roles, wantRoles)
	}
	if strings.Join(toolIDs, ",") != "c1,c2" {
		t.Fatalf("tool result IDs = %v, want [c1 c2]", toolIDs)
	}
}

func TestWorkBuddyTranslatePayloadUsesCatalogEfforts(t *testing.T) {
	const modelID = "workbuddy-effort-test-model"
	const clientID = "workbuddy-effort-test-client"
	modelRegistry := registry.GetGlobalRegistry()
	modelRegistry.RegisterClient(clientID, workBuddyAuthType, []*registry.ModelInfo{{
		ID: modelID, Type: workBuddyAuthType, Thinking: &registry.ThinkingSupport{Levels: []string{"low", "high"}},
	}})
	t.Cleanup(func() { modelRegistry.UnregisterClient(clientID) })

	payload := []byte(`{"model":"` + modelID + `","reasoning_effort":"max","messages":[{"role":"system","content":"rules"}]}`)
	out, err := NewWorkBuddyExecutor(&config.Config{}).translatePayload(context.Background(), cliproxyexecutor.Request{
		Model: modelID, Payload: payload,
	}, cliproxyexecutor.Options{SourceFormat: sdktranslator.FromString("openai"), OriginalRequest: payload}, modelID)
	if err != nil {
		t.Fatalf("translatePayload() error = %v", err)
	}
	var obj map[string]any
	if err := json.Unmarshal(out, &obj); err != nil {
		t.Fatalf("unmarshal translated payload: %v", err)
	}
	if obj["reasoning_effort"] != "high" {
		t.Fatalf("reasoning_effort = %#v, want catalog downgrade to high", obj["reasoning_effort"])
	}
}

func TestParseWorkBuddyModelsCarriesReasoningDefaultEffort(t *testing.T) {
	models := parseWorkBuddyModels([]byte(`{"code":0,"data":{"models":[
		{"id":"deepseek-v4.1-flash","reasoning":{"supportedEfforts":["low","medium","high"],"defaultEffort":"medium"}},
		{"id":"default-only","reasoning":{"defaultEffort":"low"}},
		{"id":"no-reasoning"}
	]}}`))
	if len(models) != 3 {
		t.Fatalf("models = %d entries, want 3", len(models))
	}
	byID := make(map[string]*registry.ModelInfo, len(models))
	for _, model := range models {
		byID[model.ID] = model
	}
	withBoth := byID["deepseek-v4.1-flash"]
	if withBoth == nil || withBoth.Thinking == nil {
		t.Fatalf("deepseek-v4.1-flash thinking = %#v, want catalog entry", withBoth)
	}
	if withBoth.Thinking.DefaultEffort != "medium" {
		t.Fatalf("default effort = %q, want medium", withBoth.Thinking.DefaultEffort)
	}
	if len(withBoth.Thinking.Levels) != 3 {
		t.Fatalf("levels = %#v, want 3 supported levels", withBoth.Thinking.Levels)
	}
	defaultOnly := byID["default-only"]
	if defaultOnly == nil || defaultOnly.Thinking == nil || defaultOnly.Thinking.DefaultEffort != "low" {
		t.Fatalf("default-only thinking = %#v, want default effort low", defaultOnly)
	}
	if noReasoning := byID["no-reasoning"]; noReasoning == nil || noReasoning.Thinking != nil {
		t.Fatalf("no-reasoning thinking = %#v, want nil", byID["no-reasoning"])
	}
}

func TestWorkBuddyTranslatePayloadUsesCatalogDefaultEffort(t *testing.T) {
	const modelID = "deepseek-workbuddy-default-effort-test"
	const clientID = "workbuddy-default-effort-test-client"
	modelRegistry := registry.GetGlobalRegistry()
	modelRegistry.RegisterClient(clientID, workBuddyAuthType, []*registry.ModelInfo{{
		ID: modelID, Type: workBuddyAuthType,
		Thinking: &registry.ThinkingSupport{Levels: []string{"low", "medium", "high"}, DefaultEffort: "medium"},
	}})
	t.Cleanup(func() { modelRegistry.UnregisterClient(clientID) })

	payload := []byte(`{"model":"` + modelID + `","messages":[{"role":"system","content":"rules"}]}`)
	out, err := NewWorkBuddyExecutor(&config.Config{}).translatePayload(context.Background(), cliproxyexecutor.Request{
		Model: modelID, Payload: payload,
	}, cliproxyexecutor.Options{SourceFormat: sdktranslator.FromString("openai"), OriginalRequest: payload}, modelID)
	if err != nil {
		t.Fatalf("translatePayload() error = %v", err)
	}
	var obj map[string]any
	if err := json.Unmarshal(out, &obj); err != nil {
		t.Fatalf("unmarshal translated payload: %v", err)
	}
	if obj["reasoning_effort"] != "medium" {
		t.Fatalf("reasoning_effort = %#v, want catalog default medium", obj["reasoning_effort"])
	}
}

func TestParseWorkBuddyModelsNormalizesOwnedBy(t *testing.T) {
	models := parseWorkBuddyModels([]byte(`{"code":0,"data":{"models":[{"id":"model-a","vendor":"f"},{"id":"model-b","vendor":"workbuddy"}]}}`))
	if len(models) != 2 {
		t.Fatalf("models = %#v, want 2 entries", models)
	}
	for _, model := range models {
		if model.OwnedBy != "workbuddy" {
			t.Errorf("model %q owned_by = %q, want workbuddy", model.ID, model.OwnedBy)
		}
	}
}

func TestWorkBuddyAliasBaseModelIDs(t *testing.T) {
	cfg := &config.Config{OAuthModelAlias: map[string][]config.OAuthModelAlias{
		"workbuddy": {
			{Name: "deepseek-v4.1-flash", Alias: "wb1", Fork: true},
			{Name: "ignored", Alias: "no-fork"},
			{Name: "deepseek-v4.1-flash", Alias: "wb1-copy", Fork: true},
		},
	}}
	got := workBuddyAliasBaseModelIDs(cfg)
	if len(got) != 1 || got[0] != "deepseek-v4.1-flash" {
		t.Fatalf("required alias base IDs = %#v, want [deepseek-v4.1-flash]", got)
	}
}

func TestFetchWorkBuddyModelsUsesLiveCatalogAndFallsBack(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != workBuddyModelPaths[0] {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_, _ = io.WriteString(w, `{"code":0,"data":{"models":[{"id":"live-workbuddy","name":"Live WorkBuddy","maxInputTokens":131072,"maxOutputTokens":8192,"reasoning":{"supportedEfforts":["low","high"]}}]}}`)
	}))
	previousBase := workBuddyBaseURL
	workBuddyBaseURL = server.URL
	t.Cleanup(func() {
		workBuddyBaseURL = previousBase
		server.Close()
	})

	cfg := &config.Config{OAuthModelAlias: map[string][]config.OAuthModelAlias{
		"workbuddy": {{Name: "deepseek-v4.1-flash", Alias: "wb1", Fork: true}},
	}}
	models := FetchWorkBuddyModels(context.Background(), workBuddyTestAuth(), cfg)
	if len(models) != 2 || models[0].ID != "live-workbuddy" || models[1].ID != "deepseek-v4.1-flash" {
		t.Fatalf("live models = %#v", models)
	}
	if models[0].Type != "workbuddy" || models[1].Type != "workbuddy" {
		t.Fatalf("live model types = %#v", models)
	}
	if models[0].Thinking == nil || len(models[0].Thinking.Levels) != 2 {
		t.Fatalf("live thinking metadata = %#v", models[0].Thinking)
	}

	server.Close()
	fallback := FetchWorkBuddyModels(context.Background(), workBuddyTestAuth(), &config.Config{})
	if len(fallback) == 0 || fallback[0].Type != "workbuddy" {
		t.Fatalf("fallback models = %#v", fallback)
	}
}
