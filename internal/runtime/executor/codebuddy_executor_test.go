package executor

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/workbuddy"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	_ "github.com/router-for-me/CLIProxyAPI/v8/internal/translator"
	cliproxyauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
	sdktranslator "github.com/router-for-me/CLIProxyAPI/v8/sdk/translator"
)

type streamCancelRoundTripper func(*http.Request) (*http.Response, error)

func (f streamCancelRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

type codeBuddyCloseSignalReadCloser struct {
	reader io.Reader
	closed chan struct{}
}

func newCodeBuddyCloseSignalReadCloser(body string) *codeBuddyCloseSignalReadCloser {
	return &codeBuddyCloseSignalReadCloser{
		reader: strings.NewReader(body),
		closed: make(chan struct{}),
	}
}

func (b *codeBuddyCloseSignalReadCloser) Read(p []byte) (int, error) {
	return b.reader.Read(p)
}

func (b *codeBuddyCloseSignalReadCloser) Close() error {
	select {
	case <-b.closed:
	default:
		close(b.closed)
	}
	return nil
}

func TestCodeBuddyExecutorExecuteStream_closesBody_whenDownstreamCancelsAfterFirstChunk(t *testing.T) {
	// Given
	body := newCodeBuddyCloseSignalReadCloser(strings.Join([]string{
		`data: {"id":"chatcmpl-test","object":"chat.completion.chunk","choices":[{"index":0,"delta":{"content":"first"}}]}`,
		`data: {"id":"chatcmpl-test","object":"chat.completion.chunk","choices":[{"index":0,"delta":{"content":"second"}}]}`,
		"",
	}, "\n"))
	ctx, cancel := context.WithCancel(context.Background())
	ctx = context.WithValue(ctx, "cliproxy.roundtripper", streamCancelRoundTripper(func(req *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": []string{"text/event-stream"}},
			Body:       body,
			Request:    req,
		}, nil
	}))

	exec := NewCodeBuddyExecutor(&config.Config{})
	auth := &cliproxyauth.Auth{
		Metadata: map[string]any{
			"access_token": "access-token",
			"user_id":      "user-id",
		},
	}
	req := cliproxyexecutor.Request{
		Model:   "gpt-4o",
		Payload: []byte(`{"model":"gpt-4o","stream":true,"messages":[{"role":"user","content":"hello"}]}`),
	}

	// When
	result, err := exec.ExecuteStream(ctx, auth, req, cliproxyexecutor.Options{
		SourceFormat: sdktranslator.FromString("openai"),
		Stream:       true,
	})
	if err != nil {
		t.Fatalf("ExecuteStream() error = %v", err)
	}
	select {
	case chunk, ok := <-result.Chunks:
		if !ok {
			t.Fatal("stream closed before first chunk")
		}
		if len(chunk.Payload) == 0 {
			t.Fatal("first chunk payload is empty")
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for first chunk")
	}
	cancel()

	// Then
	select {
	case <-body.closed:
	case <-time.After(time.Second):
		t.Fatal("stream body was not closed after downstream cancellation")
	}
	select {
	case _, ok := <-result.Chunks:
		if ok {
			t.Fatal("stream channel remained open after cancellation")
		}
	case <-time.After(time.Second):
		t.Fatal("stream producer did not exit after downstream cancellation")
	}
}

func codeBuddyCNTestAuth() *cliproxyauth.Auth {
	return &cliproxyauth.Auth{ID: "codebuddy-cn-test", Provider: "codebuddy", Metadata: map[string]any{
		"access_token": "cn-token", "uid": "cn-uid", "domain": workbuddy.CNRegion.DefaultDomain, "realm": "cn",
	}}
}

func TestCodeBuddyCNExecutorUsesOfficialCLIWireHeadersAndV2Path(t *testing.T) {
	var paths []string
	var gotHeaders http.Header
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.Path)
		gotHeaders = r.Header.Clone()
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, strings.Join([]string{
			`data: {"id":"chatcmpl-cbcn","object":"chat.completion.chunk","model":"deepseek-v4.1-flash","choices":[{"index":0,"delta":{"role":"assistant","content":"ok"},"finish_reason":"stop"}]}`,
			`data: [DONE]`, "",
		}, "\n"))
	}))
	t.Cleanup(server.Close)
	prevBase := codeBuddyBaseURL
	codeBuddyBaseURL = server.URL
	t.Cleanup(func() { codeBuddyBaseURL = prevBase })

	exec := NewCodeBuddyExecutor(&config.Config{})
	if exec.Identifier() != "codebuddy" {
		t.Fatalf("Identifier() = %q, want codebuddy", exec.Identifier())
	}
	resp, err := exec.Execute(context.Background(), codeBuddyCNTestAuth(), cliproxyexecutor.Request{
		Model: "deepseek-v4.1-flash", Payload: []byte(`{"model":"deepseek-v4.1-flash","messages":[{"role":"user","content":"hi"}]}`),
	}, cliproxyexecutor.Options{SourceFormat: sdktranslator.FromString("openai")})
	if err != nil {
		t.Fatalf("Execute() error = %v", err)
	}
	if len(paths) != 1 || paths[0] != workBuddyChatPath {
		t.Fatalf("paths = %v, want [%s]", paths, workBuddyChatPath)
	}
	if got := gotHeaders.Get("Authorization"); got != "Bearer cn-token" {
		t.Errorf("Authorization = %q, want Bearer cn-token", got)
	}
	if got := gotHeaders.Get("X-Api-Key"); got != "" {
		t.Errorf("X-Api-Key = %q, want empty", got)
	}
	if got := gotHeaders.Get("Accept-Encoding"); got != "" {
		t.Errorf("Accept-Encoding = %q, want empty", got)
	}
	if got := gotHeaders.Get("X-Domain"); got != workbuddy.CNRegion.DefaultDomain {
		t.Errorf("X-Domain = %q, want %q", got, workbuddy.CNRegion.DefaultDomain)
	}
	if got := gotHeaders.Get("X-User-Id"); got != "cn-uid" {
		t.Errorf("X-User-Id = %q, want cn-uid", got)
	}
	if got := gotHeaders.Get("Baggage"); !strings.Contains(got, "workbuddy.client_platform=pc") {
		t.Errorf("Baggage = %q, want workbuddy.client_platform=pc", got)
	}
	for k, want := range workBuddyCapturedCLIHeaders {
		if got := gotHeaders.Get(k); got != want {
			t.Errorf("header %s = %q, want %q", k, got, want)
		}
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
			t.Errorf("unexpected extra header sent by CodeBuddyExecutor: %s = %q", k, gotHeaders.Get(k))
		}
	}
	for k := range wantExactKeys {
		if gotHeaders.Get(k) == "" {
			t.Errorf("missing expected CLI 2.191.0 CN header: %s", k)
		}
	}
	if !strings.Contains(string(resp.Payload), "ok") {
		t.Fatalf("response = %s, want content", resp.Payload)
	}
}

func TestCodeBuddyCNExecutorClassifies11140And11128AndRefusesRestrictedRefresh(t *testing.T) {
	for _, tc := range []struct {
		name           string
		status         int
		body           string
		wantRestricted bool
		wantReqScoped  bool
	}{
		{
			name:           "11140 restricted",
			status:         http.StatusForbidden,
			body:           `{"code":11140,"msg":"account restricted","actions":["SUBMIT_FEEDBACK"]}`,
			wantRestricted: true,
		},
		{
			name:          "11128 shape blocked",
			status:        http.StatusBadRequest,
			body:          `{"code":11128,"msg":"request blocked"}`,
			wantReqScoped: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(tc.status)
				_, _ = io.WriteString(w, tc.body)
			}))
			t.Cleanup(server.Close)
			prev := codeBuddyBaseURL
			codeBuddyBaseURL = server.URL
			t.Cleanup(func() { codeBuddyBaseURL = prev })

			exec := NewCodeBuddyExecutor(&config.Config{})
			req := cliproxyexecutor.Request{Model: "deepseek-v4.1-flash", Payload: []byte(`{"model":"deepseek-v4.1-flash","messages":[{"role":"user","content":"hi"}]}`)}
			opts := cliproxyexecutor.Options{SourceFormat: sdktranslator.FromString("openai")}
			_, err := exec.Execute(context.Background(), codeBuddyCNTestAuth(), req, opts)
			if err == nil {
				t.Fatal("Execute() = nil, want error")
			}
			if got := cliproxyauth.IsAccountRestrictedError(err); got != tc.wantRestricted {
				t.Errorf("IsAccountRestrictedError = %v, want %v", got, tc.wantRestricted)
			}
			type reqScoped interface{ IsRequestScoped() bool }
			gotScoped := false
			if rs, ok := err.(reqScoped); ok {
				gotScoped = rs.IsRequestScoped()
			}
			if gotScoped != tc.wantReqScoped {
				t.Errorf("IsRequestScoped = %v, want %v", gotScoped, tc.wantReqScoped)
			}
		})
	}

	restrictedAuth := codeBuddyCNTestAuth()
	restrictedAuth.Disabled = true
	restrictedAuth.Status = cliproxyauth.StatusDisabled
	restrictedAuth.StatusMessage = cliproxyauth.AccountRestrictedMessage
	restrictedAuth.Metadata["refresh_token"] = "rt"
	_, err := NewCodeBuddyExecutor(&config.Config{}).Refresh(context.Background(), restrictedAuth)
	if !cliproxyauth.IsAccountRestrictedError(err) {
		t.Fatalf("Refresh(restricted CN auth) err = %v, want workbuddy_account_restricted", err)
	}
}

func TestFetchCodeBuddyModelsUsesCNEndpointAndFiltersImageModels(t *testing.T) {
	var gotDomain string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != workBuddyModelPaths[0] {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		gotDomain = r.Header.Get("X-Domain")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"code": 0,
			"data": map[string]any{
				"models": []map[string]any{
					{"id": "hy3", "name": "Hy3", "maxInputTokens": 192000, "maxOutputTokens": 64000},
					{"id": "hunyuan-image-alpha", "name": "Image", "tags": []string{"text-to-image"}},
					{"id": "hunyuan-image-alpha-edit", "name": "Image Edit", "tags": []string{"image-to-image"}},
				},
			},
		})
	}))
	prev := codeBuddyBaseURL
	codeBuddyBaseURL = server.URL
	t.Cleanup(func() {
		codeBuddyBaseURL = prev
		server.Close()
	})

	models := FetchCodeBuddyModels(context.Background(), codeBuddyCNTestAuth(), &config.Config{})
	if gotDomain != workbuddy.CNRegion.DefaultDomain {
		t.Fatalf("X-Domain = %q, want %q", gotDomain, workbuddy.CNRegion.DefaultDomain)
	}
	if len(models) != 1 || models[0].ID != "hy3" || models[0].Type != "codebuddy" || models[0].OwnedBy != "codebuddy" {
		t.Fatalf("models = %#v, want [hy3] with type/owned_by=codebuddy", models)
	}

	server.Close()
	fallback := FetchCodeBuddyModels(context.Background(), codeBuddyCNTestAuth(), &config.Config{})
	if len(fallback) == 0 || fallback[0].Type != "codebuddy" {
		t.Fatalf("fallback models = %#v, want non-empty codebuddy models", fallback)
	}
}

func TestFetchCodeBuddyModelsAbortsBeforeSecondPathWhenRestricted(t *testing.T) {
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.WriteHeader(http.StatusInternalServerError)
	}))
	prev := codeBuddyBaseURL
	codeBuddyBaseURL = server.URL
	t.Cleanup(func() {
		codeBuddyBaseURL = prev
		server.Close()
	})

	restricted := false
	models := FetchCodeBuddyModelsWithAbort(context.Background(), codeBuddyCNTestAuth(), &config.Config{}, func() bool {
		if calls >= 1 {
			restricted = true
		}
		return restricted
	}, nil)
	if calls != 1 {
		t.Fatalf("catalog calls = %d, want 1 (must abort before 2nd path once restricted)", calls)
	}
	if len(models) == 0 || models[0].Type != "codebuddy" {
		t.Fatalf("fallback models = %#v, want static codebuddy catalog", models)
	}
}

func TestFetchCodeBuddyModels11140StopsAndNotifies(t *testing.T) {
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"code":11140,"message":"restricted"}`))
	}))
	prev := codeBuddyBaseURL
	codeBuddyBaseURL = server.URL
	t.Cleanup(func() {
		codeBuddyBaseURL = prev
		server.Close()
	})

	var restrictedErr error
	models := FetchCodeBuddyModelsWithAbort(context.Background(), codeBuddyCNTestAuth(), &config.Config{}, nil, func(err error) {
		restrictedErr = err
	})
	if calls != 1 {
		t.Fatalf("catalog calls = %d, want 1 (11140 must stop before 2nd path)", calls)
	}
	if !cliproxyauth.IsAccountRestrictedError(restrictedErr) {
		t.Fatalf("restrictedErr = %v, want IsAccountRestrictedError=true", restrictedErr)
	}
	if len(models) == 0 || models[0].Type != "codebuddy" {
		t.Fatalf("fallback models = %#v, want static codebuddy catalog", models)
	}
}

func TestWorkBuddyStatusErrorExposesResponseBodyAndStatus(t *testing.T) {
	err := workBuddyJSONCodeError([]byte(`{"code":11140,"message":"restricted"}`))
	if !cliproxyauth.IsAccountRestrictedError(err) {
		t.Fatalf("workBuddyJSONCodeError(11140) = %v, want restricted error", err)
	}
	type failDetail interface {
		StatusCode() int
		ResponseBody() []byte
	}
	fd, ok := err.(failDetail)
	if !ok {
		t.Fatalf("error %T does not implement StatusCode()/ResponseBody() for usage failure reporting", err)
	}
	if fd.StatusCode() != http.StatusForbidden || !strings.Contains(string(fd.ResponseBody()), `"code":11140`) {
		t.Fatalf("fail detail = (%d, %q), want (403, contains code:11140)", fd.StatusCode(), string(fd.ResponseBody()))
	}
}

func TestWorkBuddyGlobalRefreshOmitsExpiresInWhileCNKeepsIt(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"code":0,"data":{"accessToken":"new-at","refreshToken":"new-rt","expiresIn":3600,"domain":"www.codebuddy.cn"}}`))
	}))
	t.Cleanup(server.Close)

	prevGlobal := workbuddy.GlobalRegion
	prevCN := workbuddy.CNRegion
	workbuddy.GlobalRegion.BaseURL = server.URL
	workbuddy.CNRegion.BaseURL = server.URL
	t.Cleanup(func() {
		workbuddy.GlobalRegion = prevGlobal
		workbuddy.CNRegion = prevCN
	})

	globalAuth := &cliproxyauth.Auth{
		ID:       "wb-global-1",
		Provider: "workbuddy",
		Metadata: map[string]any{"access_token": "old-at", "refresh_token": "old-rt", "uid": "u-g"},
	}
	updatedGlobal, err := NewWorkBuddyExecutor(&config.Config{}).Refresh(context.Background(), globalAuth)
	if err != nil {
		t.Fatalf("global Refresh() error = %v", err)
	}
	if _, exists := updatedGlobal.Metadata["expires_in"]; exists {
		t.Fatalf("global Refresh() wrote expires_in=%v, want omitted", updatedGlobal.Metadata["expires_in"])
	}

	cnAuth := &cliproxyauth.Auth{
		ID:       "cb-cn-1",
		Provider: "codebuddy",
		Metadata: map[string]any{"access_token": "old-at", "refresh_token": "old-rt", "uid": "u-cn"},
	}
	updatedCN, err := NewCodeBuddyExecutor(&config.Config{}).Refresh(context.Background(), cnAuth)
	if err != nil {
		t.Fatalf("CN Refresh() error = %v", err)
	}
	if updatedCN.Metadata["expires_in"] != int64(3600) {
		t.Fatalf("CN Refresh() expires_in = %T(%v), want int64(3600)", updatedCN.Metadata["expires_in"], updatedCN.Metadata["expires_in"])
	}
}

func TestCodeBuddyTranslatePayloadFillsStreamOptionsUsageAndRespectsFilter(t *testing.T) {
	payload := []byte(`{"model":"hy3","stream_options":{},"messages":[{"role":"user","content":"hi"}]}`)
	out, err := NewCodeBuddyExecutor(&config.Config{}).translatePayload(context.Background(), cliproxyexecutor.Request{
		Model: "hy3", Payload: payload,
	}, cliproxyexecutor.Options{SourceFormat: sdktranslator.FromString("openai"), OriginalRequest: payload}, "hy3")
	if err != nil {
		t.Fatalf("translatePayload() error = %v", err)
	}
	var obj map[string]any
	if err := json.Unmarshal(out, &obj); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	so, _ := obj["stream_options"].(map[string]any)
	if so["include_usage"] != true {
		t.Fatalf("stream_options = %#v, want include_usage=true when empty object passed", obj["stream_options"])
	}

	cfgWithFilter := &config.Config{
		Payload: config.PayloadConfig{
			Filter: []config.PayloadFilterRule{{
				Models: []config.PayloadModelRule{{Name: "hy3", Protocol: "openai"}},
				Params: []string{"stream_options"},
			}},
		},
	}
	filteredOut, err := NewCodeBuddyExecutor(cfgWithFilter).translatePayload(context.Background(), cliproxyexecutor.Request{
		Model: "hy3", Payload: payload,
	}, cliproxyexecutor.Options{SourceFormat: sdktranslator.FromString("openai"), OriginalRequest: payload}, "hy3")
	if err != nil {
		t.Fatalf("translatePayload(filter) error = %v", err)
	}
	var filteredObj map[string]any
	if err := json.Unmarshal(filteredOut, &filteredObj); err != nil {
		t.Fatalf("unmarshal filtered: %v", err)
	}
	if _, exists := filteredObj["stream_options"]; exists {
		t.Fatalf("stream_options was restored after payload.filter removal: %s", filteredOut)
	}

	// Verify reasoning_effort filter stays removed even when a thinking suffix is requested.
	registry.GetGlobalRegistry().RegisterClient("cbcn-filter-test", "codebuddy", registry.GetCodeBuddyModels())
	t.Cleanup(func() { registry.GetGlobalRegistry().UnregisterClient("cbcn-filter-test") })
	cfgReasoningFilter := &config.Config{
		Payload: config.PayloadConfig{
			Filter: []config.PayloadFilterRule{{
				Models: []config.PayloadModelRule{{Name: "hy4-preview", Protocol: "openai"}},
				Params: []string{"reasoning_effort"},
			}},
		},
	}
	reasoningPayload := []byte(`{"model":"hy4-preview(high)","messages":[{"role":"user","content":"hi"}]}`)
	filteredReasoningOut, err := NewCodeBuddyExecutor(cfgReasoningFilter).translatePayload(context.Background(), cliproxyexecutor.Request{
		Model: "hy4-preview(high)", Payload: reasoningPayload,
	}, cliproxyexecutor.Options{SourceFormat: sdktranslator.FromString("openai"), OriginalRequest: reasoningPayload}, "hy4-preview")
	if err != nil {
		t.Fatalf("translatePayload(reasoning filter) error = %v", err)
	}
	var reasoningObj map[string]any
	if err := json.Unmarshal(filteredReasoningOut, &reasoningObj); err != nil {
		t.Fatalf("unmarshal reasoning filtered: %v", err)
	}
	if _, exists := reasoningObj["reasoning_effort"]; exists {
		t.Fatalf("reasoning_effort was restored after payload.filter removal: %s", filteredReasoningOut)
	}
}
