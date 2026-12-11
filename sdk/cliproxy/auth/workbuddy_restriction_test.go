package auth

import (
	"context"
	"errors"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
)

type fakeWorkBuddyRestrictedErr struct {
	code              int
	msg               string
	accountRestricted bool
	requestScoped     bool
}

func (e fakeWorkBuddyRestrictedErr) Error() string             { return e.msg }
func (e fakeWorkBuddyRestrictedErr) StatusCode() int           { return e.code }
func (e fakeWorkBuddyRestrictedErr) IsAccountRestricted() bool { return e.accountRestricted }
func (e fakeWorkBuddyRestrictedErr) IsRequestScoped() bool     { return e.requestScoped }

type fakeWorkBuddyExecutor struct {
	provider string
	calls    atomic.Int32
	err      error
}

func (e *fakeWorkBuddyExecutor) Identifier() string {
	if e.provider != "" {
		return e.provider
	}
	return "workbuddy"
}
func (e *fakeWorkBuddyExecutor) Execute(_ context.Context, _ *Auth, _ cliproxyexecutor.Request, _ cliproxyexecutor.Options) (cliproxyexecutor.Response, error) {
	e.calls.Add(1)
	return cliproxyexecutor.Response{}, e.err
}
func (e *fakeWorkBuddyExecutor) ExecuteStream(_ context.Context, _ *Auth, _ cliproxyexecutor.Request, _ cliproxyexecutor.Options) (*cliproxyexecutor.StreamResult, error) {
	e.calls.Add(1)
	return nil, e.err
}
func (e *fakeWorkBuddyExecutor) Refresh(_ context.Context, a *Auth) (*Auth, error) { return a, nil }
func (e *fakeWorkBuddyExecutor) CountTokens(_ context.Context, _ *Auth, _ cliproxyexecutor.Request, _ cliproxyexecutor.Options) (cliproxyexecutor.Response, error) {
	return cliproxyexecutor.Response{}, nil
}
func (e *fakeWorkBuddyExecutor) HttpRequest(_ context.Context, _ *Auth, _ *http.Request) (*http.Response, error) {
	return nil, nil
}

func TestWorkBuddy11140DisablesAuthAndNeverRetries(t *testing.T) {
	for _, stream := range []bool{false, true} {
		name := "nonstream"
		if stream {
			name = "stream"
		}
		t.Run(name, func(t *testing.T) {
			exec := &fakeWorkBuddyExecutor{
				err: fakeWorkBuddyRestrictedErr{
					code:              http.StatusForbidden,
					msg:               `{"code":11140,"error_code":"workbuddy_account_restricted","message":"restricted, appeal via SUBMIT_FEEDBACK","actions":["SUBMIT_FEEDBACK"]}`,
					accountRestricted: true,
				},
			}
			mgr := NewManager(nil, nil, nil)
			mgr.RegisterExecutor(exec)
			authRec := &Auth{ID: "wb-11140-" + name, Provider: "workbuddy", Status: StatusActive}
			if _, err := mgr.Register(context.Background(), authRec); err != nil {
				t.Fatalf("Register: %v", err)
			}
			registry.GetGlobalRegistry().RegisterClient(authRec.ID, "workbuddy", []*registry.ModelInfo{{
				ID: "deepseek-v4.1-flash", Type: "workbuddy", OwnedBy: "workbuddy",
			}})
			t.Cleanup(func() { registry.GetGlobalRegistry().UnregisterClient(authRec.ID) })

			req := cliproxyexecutor.Request{Model: "deepseek-v4.1-flash"}
			opts := cliproxyexecutor.Options{}
			if stream {
				_, err := mgr.ExecuteStream(context.Background(), []string{"workbuddy"}, req, opts)
				if err == nil {
					t.Fatal("ExecuteStream() = nil, want 11140 error")
				}
			} else {
				_, err := mgr.Execute(context.Background(), []string{"workbuddy"}, req, opts)
				if err == nil {
					t.Fatal("Execute() = nil, want 11140 error")
				}
			}
			if got := exec.calls.Load(); got != 1 {
				t.Fatalf("executor calls = %d, want exactly 1 (never retry 11140)", got)
			}

			stored, ok := mgr.GetByID(authRec.ID)
			if !ok || stored == nil {
				t.Fatal("auth missing after 11140")
			}
			if !stored.Disabled || stored.Status != StatusDisabled {
				t.Fatalf("auth disabled=%v status=%s, want disabled=true status=disabled", stored.Disabled, stored.Status)
			}
			if stored.StatusMessage != AccountRestrictedMessage {
				t.Fatalf("StatusMessage = %q, want %q", stored.StatusMessage, AccountRestrictedMessage)
			}

			// A second request must NEVER call the restricted auth again.
			if stream {
				_, _ = mgr.ExecuteStream(context.Background(), []string{"workbuddy"}, req, opts)
			} else {
				_, _ = mgr.Execute(context.Background(), []string{"workbuddy"}, req, opts)
			}
			if got := exec.calls.Load(); got != 1 {
				t.Fatalf("executor calls after second request = %d, want 1 (disabled auth must not be called)", got)
			}
		})
	}
}

func TestWorkBuddy11128AppliesZeroAccountPenalty(t *testing.T) {
	exec := &fakeWorkBuddyExecutor{
		err: fakeWorkBuddyRestrictedErr{
			code:          http.StatusBadRequest,
			msg:           `{"code":11128,"error_code":"request_scoped","message":"request blocked by upstream channel check"}`,
			requestScoped: true,
		},
	}
	mgr := NewManager(nil, nil, nil)
	mgr.RegisterExecutor(exec)
	authRec := &Auth{ID: "wb-11128", Provider: "workbuddy", Status: StatusActive}
	if _, err := mgr.Register(context.Background(), authRec); err != nil {
		t.Fatalf("Register: %v", err)
	}
	registry.GetGlobalRegistry().RegisterClient(authRec.ID, "workbuddy", []*registry.ModelInfo{{
		ID: "deepseek-v4.1-flash", Type: "workbuddy", OwnedBy: "workbuddy",
	}})
	t.Cleanup(func() { registry.GetGlobalRegistry().UnregisterClient(authRec.ID) })

	_, err := mgr.Execute(context.Background(), []string{"workbuddy"}, cliproxyexecutor.Request{Model: "deepseek-v4.1-flash"}, cliproxyexecutor.Options{})
	if err == nil {
		t.Fatal("Execute() = nil, want 11128 error")
	}
	if got := exec.calls.Load(); got != 1 {
		t.Fatalf("executor calls = %d, want 1", got)
	}
	stored, ok := mgr.GetByID(authRec.ID)
	if !ok || stored == nil {
		t.Fatal("auth missing after 11128")
	}
	if stored.Disabled || stored.Unavailable || stored.Status == StatusDisabled || !stored.NextRetryAfter.IsZero() {
		t.Fatalf("11128 must not penalize auth: disabled=%v unavailable=%v status=%s nextRetry=%v",
			stored.Disabled, stored.Unavailable, stored.Status, stored.NextRetryAfter)
	}
	if ms := stored.ModelStates["deepseek-v4.1-flash"]; ms != nil && (ms.Unavailable || !ms.NextRetryAfter.IsZero()) {
		t.Fatalf("11128 must not penalize model state: %+v", ms)
	}
}

type failoverWorkBuddyExecutor struct {
	restrictedID    string
	restrictedCalls atomic.Int32
	healthyCalls    atomic.Int32
}

func (e *failoverWorkBuddyExecutor) Identifier() string { return "workbuddy" }
func (e *failoverWorkBuddyExecutor) Execute(_ context.Context, a *Auth, _ cliproxyexecutor.Request, _ cliproxyexecutor.Options) (cliproxyexecutor.Response, error) {
	if a != nil && a.ID == e.restrictedID {
		e.restrictedCalls.Add(1)
		return cliproxyexecutor.Response{}, fakeWorkBuddyRestrictedErr{
			code:              http.StatusForbidden,
			msg:               `{"code":11140,"error_code":"workbuddy_account_restricted","message":"restricted, appeal via SUBMIT_FEEDBACK","actions":["SUBMIT_FEEDBACK"]}`,
			accountRestricted: true,
		}
	}
	e.healthyCalls.Add(1)
	return cliproxyexecutor.Response{Payload: []byte(`{"id":"ok-healthy"}`)}, nil
}
func (e *failoverWorkBuddyExecutor) ExecuteStream(_ context.Context, a *Auth, _ cliproxyexecutor.Request, _ cliproxyexecutor.Options) (*cliproxyexecutor.StreamResult, error) {
	if a != nil && a.ID == e.restrictedID {
		e.restrictedCalls.Add(1)
		return nil, fakeWorkBuddyRestrictedErr{
			code:              http.StatusForbidden,
			msg:               `{"code":11140,"error_code":"workbuddy_account_restricted","message":"restricted, appeal via SUBMIT_FEEDBACK","actions":["SUBMIT_FEEDBACK"]}`,
			accountRestricted: true,
		}
	}
	e.healthyCalls.Add(1)
	ch := make(chan cliproxyexecutor.StreamChunk, 1)
	ch <- cliproxyexecutor.StreamChunk{Payload: []byte(`data: {"id":"ok-healthy"}`)}
	close(ch)
	return &cliproxyexecutor.StreamResult{Chunks: ch}, nil
}
func (e *failoverWorkBuddyExecutor) Refresh(_ context.Context, a *Auth) (*Auth, error) { return a, nil }
func (e *failoverWorkBuddyExecutor) CountTokens(_ context.Context, _ *Auth, _ cliproxyexecutor.Request, _ cliproxyexecutor.Options) (cliproxyexecutor.Response, error) {
	return cliproxyexecutor.Response{}, nil
}
func (e *failoverWorkBuddyExecutor) HttpRequest(_ context.Context, _ *Auth, _ *http.Request) (*http.Response, error) {
	return nil, nil
}

type fixedOrderSelector struct {
	order []string
}

func (s *fixedOrderSelector) Pick(_ context.Context, _ string, _ string, _ cliproxyexecutor.Options, auths []*Auth) (*Auth, error) {
	for _, id := range s.order {
		for _, a := range auths {
			if a != nil && a.ID == id && !a.Disabled && !a.Unavailable {
				return a, nil
			}
		}
	}
	return nil, &Error{Code: "auth_not_found", Message: "no available auth"}
}

func TestWorkBuddy11140DisablesRestrictedAuthAndContinuesToNextHealthyAuth(t *testing.T) {
	for _, stream := range []bool{false, true} {
		name := "nonstream"
		if stream {
			name = "stream"
		}
		t.Run(name, func(t *testing.T) {
			badID := "wb-failover-bad-" + name
			goodID := "wb-failover-good-" + name
			exec := &failoverWorkBuddyExecutor{restrictedID: badID}
			mgr := NewManager(nil, &fixedOrderSelector{order: []string{badID, goodID}}, nil)
			mgr.RegisterExecutor(exec)

			for _, id := range []string{badID, goodID} {
				if _, err := mgr.Register(context.Background(), &Auth{ID: id, Provider: "workbuddy", Status: StatusActive}); err != nil {
					t.Fatalf("Register(%s): %v", id, err)
				}
				registry.GetGlobalRegistry().RegisterClient(id, "workbuddy", []*registry.ModelInfo{{
					ID: "deepseek-v4.1-flash", Type: "workbuddy", OwnedBy: "workbuddy",
				}})
				idCopy := id
				t.Cleanup(func() { registry.GetGlobalRegistry().UnregisterClient(idCopy) })
			}

			req := cliproxyexecutor.Request{Model: "deepseek-v4.1-flash"}
			opts := cliproxyexecutor.Options{}
			if stream {
				res, err := mgr.ExecuteStream(context.Background(), []string{"workbuddy"}, req, opts)
				if err != nil {
					t.Fatalf("ExecuteStream() error = %v, want failover success via healthy auth", err)
				}
				gotChunk := false
				for chunk := range res.Chunks {
					if chunk.Err != nil {
						t.Fatalf("stream chunk err = %v", chunk.Err)
					}
					if len(chunk.Payload) > 0 {
						gotChunk = true
					}
				}
				if !gotChunk {
					t.Fatal("expected stream payload chunk from healthy auth")
				}
			} else {
				resp, err := mgr.Execute(context.Background(), []string{"workbuddy"}, req, opts)
				if err != nil {
					t.Fatalf("Execute() error = %v, want failover success via healthy auth", err)
				}
				if string(resp.Payload) != `{"id":"ok-healthy"}` {
					t.Fatalf("Payload = %q, want ok-healthy", string(resp.Payload))
				}
			}

			if got := exec.restrictedCalls.Load(); got != 1 {
				t.Fatalf("restricted auth calls = %d, want 1", got)
			}
			if got := exec.healthyCalls.Load(); got != 1 {
				t.Fatalf("healthy auth calls = %d, want 1", got)
			}

			badStored, ok := mgr.GetByID(badID)
			if !ok || !badStored.Disabled || badStored.Status != StatusDisabled || badStored.StatusMessage != AccountRestrictedMessage {
				t.Fatalf("restricted auth = %+v, want disabled with %q", badStored, AccountRestrictedMessage)
			}
			goodStored, ok := mgr.GetByID(goodID)
			if !ok || goodStored.Disabled || goodStored.Status != StatusActive {
				t.Fatalf("healthy auth = %+v, want active", goodStored)
			}

			// Second request goes straight to healthy auth with 0 additional calls to restricted auth.
			if stream {
				res, err := mgr.ExecuteStream(context.Background(), []string{"workbuddy"}, req, opts)
				if err != nil {
					t.Fatalf("second ExecuteStream() error = %v", err)
				}
				for range res.Chunks {
				}
			} else {
				if _, err := mgr.Execute(context.Background(), []string{"workbuddy"}, req, opts); err != nil {
					t.Fatalf("second Execute() error = %v", err)
				}
			}
			if got := exec.restrictedCalls.Load(); got != 1 {
				t.Fatalf("restricted auth calls after 2nd request = %d, want 1", got)
			}
			if got := exec.healthyCalls.Load(); got != 2 {
				t.Fatalf("healthy auth calls after 2nd request = %d, want 2", got)
			}
		})
	}
}

func TestWorkBuddy11140AllowsRetryRoundAndRouteFallbackToHealthyAuth(t *testing.T) {
	t.Run("retry_round_when_healthy_auth_cools_down", func(t *testing.T) {
		badID := "wb-round-bad"
		goodID := "wb-round-good"
		exec := &failoverWorkBuddyExecutor{restrictedID: badID}
		mgr := NewManager(nil, &fixedOrderSelector{order: []string{badID, goodID}}, nil)
		mgr.SetRetryConfig(2, 5*time.Second, 1)
		mgr.RegisterExecutor(exec)

		for _, id := range []string{badID, goodID} {
			if _, err := mgr.Register(context.Background(), &Auth{ID: id, Provider: "workbuddy", Status: StatusActive}); err != nil {
				t.Fatalf("Register(%s): %v", id, err)
			}
			registry.GetGlobalRegistry().RegisterClient(id, "workbuddy", []*registry.ModelInfo{{
				ID: "deepseek-v4.1-flash", Type: "workbuddy", OwnedBy: "workbuddy",
			}})
			idCopy := id
			t.Cleanup(func() { registry.GetGlobalRegistry().UnregisterClient(idCopy) })
		}

		resp, err := mgr.Execute(context.Background(), []string{"workbuddy"}, cliproxyexecutor.Request{Model: "deepseek-v4.1-flash"}, cliproxyexecutor.Options{})
		if err != nil {
			t.Fatalf("Execute() error = %v, want success via healthy auth in next retry round", err)
		}
		if string(resp.Payload) != `{"id":"ok-healthy"}` {
			t.Fatalf("Payload = %q, want ok-healthy", string(resp.Payload))
		}
		if got := exec.restrictedCalls.Load(); got != 1 {
			t.Fatalf("restricted calls = %d, want 1", got)
		}
		if got := exec.healthyCalls.Load(); got != 1 {
			t.Fatalf("healthy calls = %d, want 1", got)
		}
	})

	t.Run("route_model_fallback_to_healthy_auth", func(t *testing.T) {
		badID := "wb-fb-bad"
		goodID := "wb-fb-good"
		exec := &failoverWorkBuddyExecutor{restrictedID: badID}
		mgr := NewManager(nil, &fixedOrderSelector{order: []string{badID, goodID}}, nil)
		mgr.SetFallbackModels(map[string]string{"deepseek-v4.1-flash": "glm-5.4"})
		mgr.RegisterExecutor(exec)

		if _, err := mgr.Register(context.Background(), &Auth{ID: badID, Provider: "workbuddy", Status: StatusActive}); err != nil {
			t.Fatalf("Register(%s): %v", badID, err)
		}
		if _, err := mgr.Register(context.Background(), &Auth{ID: goodID, Provider: "workbuddy", Status: StatusActive}); err != nil {
			t.Fatalf("Register(%s): %v", goodID, err)
		}
		registry.GetGlobalRegistry().RegisterClient(badID, "workbuddy", []*registry.ModelInfo{{
			ID: "deepseek-v4.1-flash", Type: "workbuddy", OwnedBy: "workbuddy",
		}})
		registry.GetGlobalRegistry().RegisterClient(goodID, "workbuddy", []*registry.ModelInfo{{
			ID: "glm-5.4", Type: "workbuddy", OwnedBy: "workbuddy",
		}})
		t.Cleanup(func() {
			registry.GetGlobalRegistry().UnregisterClient(badID)
			registry.GetGlobalRegistry().UnregisterClient(goodID)
		})

		resp, err := mgr.Execute(context.Background(), []string{"workbuddy"}, cliproxyexecutor.Request{Model: "deepseek-v4.1-flash"}, cliproxyexecutor.Options{})
		if err != nil {
			t.Fatalf("Execute() error = %v, want fallback success via glm-5.4 healthy auth", err)
		}
		if string(resp.Payload) != `{"id":"ok-healthy"}` {
			t.Fatalf("Payload = %q, want ok-healthy", string(resp.Payload))
		}
		if got := exec.restrictedCalls.Load(); got != 1 {
			t.Fatalf("restricted calls = %d, want 1", got)
		}
		if got := exec.healthyCalls.Load(); got != 1 {
			t.Fatalf("healthy calls = %d, want 1", got)
		}
	})
}

func TestCodeBuddyCN11140And11128Handling(t *testing.T) {
	t.Run("11140 disables only restricted CN auth and never retries", func(t *testing.T) {
		exec := &fakeWorkBuddyExecutor{
			provider: "codebuddy",
			err: fakeWorkBuddyRestrictedErr{
				code:              http.StatusForbidden,
				msg:               `{"code":11140,"error_code":"workbuddy_account_restricted","message":"restricted, appeal via SUBMIT_FEEDBACK","actions":["SUBMIT_FEEDBACK"]}`,
				accountRestricted: true,
			},
		}
		mgr := NewManager(nil, nil, nil)
		mgr.RegisterExecutor(exec)
		authRec := &Auth{ID: "cbcn-11140", Provider: "codebuddy", Status: StatusActive}
		if _, err := mgr.Register(context.Background(), authRec); err != nil {
			t.Fatalf("Register: %v", err)
		}
		registry.GetGlobalRegistry().RegisterClient(authRec.ID, "codebuddy", []*registry.ModelInfo{{
			ID: "deepseek-v4.1-flash", Type: "codebuddy", OwnedBy: "codebuddy",
		}})
		t.Cleanup(func() { registry.GetGlobalRegistry().UnregisterClient(authRec.ID) })

		_, err := mgr.Execute(context.Background(), []string{"codebuddy"}, cliproxyexecutor.Request{Model: "deepseek-v4.1-flash"}, cliproxyexecutor.Options{})
		if err == nil {
			t.Fatal("Execute() = nil, want 11140 error")
		}
		if got := exec.calls.Load(); got != 1 {
			t.Fatalf("calls = %d, want 1", got)
		}
		stored, ok := mgr.GetByID(authRec.ID)
		if !ok || !stored.Disabled || stored.Status != StatusDisabled || stored.StatusMessage != AccountRestrictedMessage {
			t.Fatalf("stored = %+v, want disabled with restricted message", stored)
		}
		_, _ = mgr.Execute(context.Background(), []string{"codebuddy"}, cliproxyexecutor.Request{Model: "deepseek-v4.1-flash"}, cliproxyexecutor.Options{})
		if got := exec.calls.Load(); got != 1 {
			t.Fatalf("calls after second request = %d, want 1 (never call restricted CN account)", got)
		}
	})

	t.Run("11128 applies zero penalty on CN auth", func(t *testing.T) {
		exec := &fakeWorkBuddyExecutor{
			provider: "codebuddy",
			err: fakeWorkBuddyRestrictedErr{
				code:          http.StatusBadRequest,
				msg:           `{"code":11128,"error_code":"request_scoped","message":"request blocked by upstream channel check"}`,
				requestScoped: true,
			},
		}
		mgr := NewManager(nil, nil, nil)
		mgr.RegisterExecutor(exec)
		authRec := &Auth{ID: "cbcn-11128", Provider: "codebuddy", Status: StatusActive}
		if _, err := mgr.Register(context.Background(), authRec); err != nil {
			t.Fatalf("Register: %v", err)
		}
		registry.GetGlobalRegistry().RegisterClient(authRec.ID, "codebuddy", []*registry.ModelInfo{{
			ID: "deepseek-v4.1-flash", Type: "codebuddy", OwnedBy: "codebuddy",
		}})
		t.Cleanup(func() { registry.GetGlobalRegistry().UnregisterClient(authRec.ID) })

		_, err := mgr.Execute(context.Background(), []string{"codebuddy"}, cliproxyexecutor.Request{Model: "deepseek-v4.1-flash"}, cliproxyexecutor.Options{})
		if err == nil {
			t.Fatal("Execute() = nil, want 11128 error")
		}
		stored, ok := mgr.GetByID(authRec.ID)
		if !ok || stored.Disabled || stored.Unavailable || stored.Status == StatusDisabled || !stored.NextRetryAfter.IsZero() {
			t.Fatalf("CN 11128 must not penalize auth: %+v", stored)
		}
	})
}

type blockingRefreshWorkBuddyExecutor struct {
	provider   string
	calls      atomic.Int32
	started    chan struct{}
	release    chan struct{}
	refreshErr error
}

func (e *blockingRefreshWorkBuddyExecutor) Identifier() string { return e.provider }
func (e *blockingRefreshWorkBuddyExecutor) Execute(context.Context, *Auth, cliproxyexecutor.Request, cliproxyexecutor.Options) (cliproxyexecutor.Response, error) {
	return cliproxyexecutor.Response{}, nil
}
func (e *blockingRefreshWorkBuddyExecutor) ExecuteStream(context.Context, *Auth, cliproxyexecutor.Request, cliproxyexecutor.Options) (*cliproxyexecutor.StreamResult, error) {
	return nil, nil
}
func (e *blockingRefreshWorkBuddyExecutor) Refresh(context.Context, *Auth) (*Auth, error) {
	e.calls.Add(1)
	if e.started != nil {
		select {
		case e.started <- struct{}{}:
		default:
		}
	}
	if e.release != nil {
		<-e.release
	}
	return nil, e.refreshErr
}
func (e *blockingRefreshWorkBuddyExecutor) CountTokens(context.Context, *Auth, cliproxyexecutor.Request, cliproxyexecutor.Options) (cliproxyexecutor.Response, error) {
	return cliproxyexecutor.Response{}, nil
}
func (e *blockingRefreshWorkBuddyExecutor) HttpRequest(context.Context, *Auth, *http.Request) (*http.Response, error) {
	return nil, nil
}

type failingOnceAuthStore struct {
	failNext atomic.Bool
	saves    atomic.Int32
	last     atomic.Pointer[Auth]
	saveErr  error
}

func (s *failingOnceAuthStore) List(context.Context) ([]*Auth, error) { return nil, nil }
func (s *failingOnceAuthStore) Save(_ context.Context, auth *Auth) (string, error) {
	s.saves.Add(1)
	if s.failNext.Swap(false) {
		return "", s.saveErr
	}
	s.last.Store(auth.Clone())
	return auth.ID, nil
}
func (s *failingOnceAuthStore) Delete(context.Context, string) error { return nil }

func TestCodeBuddyRefresh11140GuardedVersionAndPersistHeal(t *testing.T) {
	err11140 := fakeWorkBuddyRestrictedErr{
		code:              http.StatusForbidden,
		msg:               `{"code":11140,"error_code":"workbuddy_account_restricted","message":"restricted, appeal via SUBMIT_FEEDBACK","actions":["SUBMIT_FEEDBACK"]}`,
		accountRestricted: true,
	}

	t.Run("stale 11140 refresh does not disable same-ID replacement", func(t *testing.T) {
		exec := &blockingRefreshWorkBuddyExecutor{
			provider:   "codebuddy",
			started:    make(chan struct{}, 1),
			release:    make(chan struct{}),
			refreshErr: err11140,
		}
		mgr := NewManager(nil, nil, nil)
		mgr.RegisterExecutor(exec)
		orig := &Auth{
			ID:       "cbcn-replace-1",
			Provider: "codebuddy",
			Status:   StatusActive,
			Metadata: map[string]any{"access_token": "old-tok", "refresh_token": "old-rt"},
		}
		if _, err := mgr.Register(context.Background(), orig); err != nil {
			t.Fatalf("Register: %v", err)
		}

		done := make(chan error, 1)
		go func() {
			_, err := mgr.refreshAuthForRequest(context.Background(), orig.ID, "")
			done <- err
		}()
		<-exec.started

		replacement := &Auth{
			ID:       orig.ID,
			Provider: "codebuddy",
			Status:   StatusActive,
			Metadata: map[string]any{"access_token": "new-tok", "refresh_token": "new-rt"},
		}
		if _, err := mgr.Update(context.Background(), replacement); err != nil {
			t.Fatalf("Update replacement: %v", err)
		}
		close(exec.release)
		<-done

		cur, ok := mgr.GetByID(orig.ID)
		if !ok || cur.Disabled || cur.Status != StatusActive || IsAuthAccountRestricted(cur) {
			t.Fatalf("replacement credential was wrongly disabled by stale 11140 refresh: %+v", cur)
		}
	})

	t.Run("persist failure propagates error and heals locally with zero upstream calls", func(t *testing.T) {
		errEIO := errors.New("transient disk EIO")
		store := &failingOnceAuthStore{saveErr: errEIO}
		exec := &blockingRefreshWorkBuddyExecutor{
			provider:   "codebuddy",
			refreshErr: err11140,
		}
		mgr := NewManager(store, nil, nil)
		mgr.RegisterExecutor(exec)
		authRec := &Auth{
			ID:       "cbcn-persist-heal-1",
			Provider: "codebuddy",
			Status:   StatusActive,
			Metadata: map[string]any{"access_token": "tok", "refresh_token": "rt"},
		}
		if _, err := mgr.Register(context.Background(), authRec); err != nil {
			t.Fatalf("Register: %v", err)
		}
		store.failNext.Store(true)

		_, err := mgr.refreshAuthForRequest(context.Background(), authRec.ID, "")
		if !errors.Is(err, errEIO) || !IsAccountRestrictedError(err) {
			t.Fatalf("refresh error = %v, want wrapped errEIO + IsAccountRestrictedError", err)
		}
		cur, ok := mgr.GetByID(authRec.ID)
		if !ok || !cur.Disabled || !IsAuthAccountRestricted(cur) || cur.NextRefreshAfter.IsZero() {
			t.Fatalf("after persist failure auth = %+v, want disabled + restricted + scheduled persist heal", cur)
		}

		// Retry heals disk persistence without calling upstream Refresh again.
		_, err2 := mgr.refreshAuthForRequest(context.Background(), authRec.ID, "")
		if !IsAccountRestrictedError(err2) {
			t.Fatalf("heal retry error = %v, want IsAccountRestrictedError", err2)
		}
		if got := exec.calls.Load(); got != 1 {
			t.Fatalf("upstream Refresh calls = %d, want 1 (zero upstream calls on heal retry)", got)
		}
		healed, _ := mgr.GetByID(authRec.ID)
		if !healed.NextRefreshAfter.IsZero() {
			t.Fatalf("NextRefreshAfter = %v after successful heal, want zero", healed.NextRefreshAfter)
		}
		persisted := store.last.Load()
		if persisted == nil || !persisted.Disabled || !IsAuthAccountRestricted(persisted) {
			t.Fatalf("persisted auth after heal = %+v, want disabled & restricted", persisted)
		}
	})
}
