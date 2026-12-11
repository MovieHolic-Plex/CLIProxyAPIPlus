package auth

import (
	"context"
	"errors"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/registry"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
)

func TestWorkBuddyAuthenticatorIdentityAndRefreshLead(t *testing.T) {
	authenticator := NewWorkBuddyAuthenticator()
	if got := authenticator.Provider(); got != "workbuddy" {
		t.Fatalf("Provider() = %q, want workbuddy", got)
	}
	lead := authenticator.RefreshLead()
	if lead == nil || *lead != 24*time.Hour {
		t.Fatalf("RefreshLead() = %v, want 24h", lead)
	}
}

type workBuddyRestartRestrictedErr struct{}

func (workBuddyRestartRestrictedErr) Error() string {
	return `{"code":11140,"error_code":"workbuddy_account_restricted","message":"restricted, appeal via SUBMIT_FEEDBACK","actions":["SUBMIT_FEEDBACK"]}`
}
func (workBuddyRestartRestrictedErr) StatusCode() int           { return http.StatusForbidden }
func (workBuddyRestartRestrictedErr) IsAccountRestricted() bool { return true }

type workBuddyRestartExecutor struct {
	calls atomic.Int32
}

func (e *workBuddyRestartExecutor) Identifier() string { return "workbuddy" }
func (e *workBuddyRestartExecutor) Execute(_ context.Context, _ *coreauth.Auth, _ cliproxyexecutor.Request, _ cliproxyexecutor.Options) (cliproxyexecutor.Response, error) {
	e.calls.Add(1)
	return cliproxyexecutor.Response{}, workBuddyRestartRestrictedErr{}
}
func (e *workBuddyRestartExecutor) ExecuteStream(_ context.Context, _ *coreauth.Auth, _ cliproxyexecutor.Request, _ cliproxyexecutor.Options) (*cliproxyexecutor.StreamResult, error) {
	e.calls.Add(1)
	return nil, workBuddyRestartRestrictedErr{}
}
func (e *workBuddyRestartExecutor) Refresh(_ context.Context, a *coreauth.Auth) (*coreauth.Auth, error) {
	return a, nil
}
func (e *workBuddyRestartExecutor) CountTokens(_ context.Context, _ *coreauth.Auth, _ cliproxyexecutor.Request, _ cliproxyexecutor.Options) (cliproxyexecutor.Response, error) {
	return cliproxyexecutor.Response{}, nil
}
func (e *workBuddyRestartExecutor) HttpRequest(_ context.Context, _ *coreauth.Auth, _ *http.Request) (*http.Response, error) {
	return nil, nil
}

func TestWorkBuddy11140PersistsDisabledAcrossFileStoreRestart(t *testing.T) {
	dir := t.TempDir()
	store1 := NewFileTokenStore()
	store1.SetBaseDir(dir)

	exec1 := &workBuddyRestartExecutor{}
	mgr1 := coreauth.NewManager(store1, nil, nil)
	mgr1.RegisterExecutor(exec1)

	initial := &coreauth.Auth{
		ID:       "workbuddy-restart-001.json",
		FileName: "workbuddy-restart-001.json",
		Provider: "workbuddy",
		Status:   coreauth.StatusActive,
		Metadata: map[string]any{
			"type":         "workbuddy",
			"access_token": "tok-restart-test",
			"uid":          "restart-001",
		},
	}
	if _, err := mgr1.Register(context.Background(), initial); err != nil {
		t.Fatalf("Register: %v", err)
	}
	registry.GetGlobalRegistry().RegisterClient(initial.ID, "workbuddy", []*registry.ModelInfo{{
		ID: "deepseek-v4.1-flash", Type: "workbuddy", OwnedBy: "workbuddy",
	}})
	t.Cleanup(func() { registry.GetGlobalRegistry().UnregisterClient(initial.ID) })

	if _, err := mgr1.Execute(context.Background(), []string{"workbuddy"}, cliproxyexecutor.Request{Model: "deepseek-v4.1-flash"}, cliproxyexecutor.Options{}); err == nil {
		t.Fatal("Execute() = nil, want 11140 error")
	}
	if got := exec1.calls.Load(); got != 1 {
		t.Fatalf("exec1 calls = %d, want 1", got)
	}

	// Late concurrent transient 503 and late 200 success on the same AccountEpoch must never overwrite
	// Disabled, Status, or StatusMessage in memory or on disk.
	mgr1.MarkResult(context.Background(), coreauth.Result{
		AuthID:            initial.ID,
		Provider:          "workbuddy",
		Model:             "deepseek-v4.1-flash",
		Success:           false,
		Error:             &coreauth.Error{Code: "upstream_error", Message: "503 temporary overload", HTTPStatus: http.StatusServiceUnavailable},
		CredentialVersion: 1,
		RegistrationEpoch: 1,
	})
	mgr1.MarkResult(context.Background(), coreauth.Result{
		AuthID:            initial.ID,
		Provider:          "workbuddy",
		Model:             "deepseek-v4.1-flash",
		Success:           true,
		CredentialVersion: 1,
		RegistrationEpoch: 1,
	})
	inMem, ok := mgr1.GetByID(initial.ID)
	if !ok || !inMem.Disabled || inMem.Status != coreauth.StatusDisabled || inMem.StatusMessage != coreauth.AccountRestrictedMessage || !coreauth.IsAuthAccountRestricted(inMem) {
		t.Fatalf("in-memory auth mutated by late concurrent results: %+v", inMem)
	}

	// Simulate vault process restart: brand-new FileTokenStore and brand-new Manager reading from the same dir.
	store2 := NewFileTokenStore()
	store2.SetBaseDir(dir)
	exec2 := &workBuddyRestartExecutor{}
	mgr2 := coreauth.NewManager(store2, nil, nil)
	mgr2.RegisterExecutor(exec2)
	if err := mgr2.Load(context.Background()); err != nil {
		t.Fatalf("mgr2.Load(): %v", err)
	}

	loaded, ok := mgr2.GetByID(initial.ID)
	if !ok || loaded == nil {
		t.Fatalf("auth %q missing after restart Load()", initial.ID)
	}
	if !loaded.Disabled || loaded.Status != coreauth.StatusDisabled {
		t.Fatalf("after restart disabled=%v status=%s, want disabled=true status=disabled", loaded.Disabled, loaded.Status)
	}
	if loaded.StatusMessage != coreauth.AccountRestrictedMessage {
		t.Fatalf("after restart StatusMessage = %q, want %q", loaded.StatusMessage, coreauth.AccountRestrictedMessage)
	}
	if !coreauth.IsAuthAccountRestricted(loaded) {
		t.Fatal("after restart IsAuthAccountRestricted(loaded) = false, want true")
	}

	// Subsequent execution after restart must NEVER call the restricted auth.
	_, _ = mgr2.Execute(context.Background(), []string{"workbuddy"}, cliproxyexecutor.Request{Model: "deepseek-v4.1-flash"}, cliproxyexecutor.Options{})
	if got := exec2.calls.Load(); got != 0 {
		t.Fatalf("exec2 calls after restart = %d, want 0", got)
	}
}

type blockingRefreshWorkBuddyExecutor struct {
	workBuddyRestartExecutor
	refreshStarted chan struct{}
	refreshRelease chan struct{}
	refreshErr     error
	refreshCalls   atomic.Int32
}

func (e *blockingRefreshWorkBuddyExecutor) Refresh(_ context.Context, a *coreauth.Auth) (*coreauth.Auth, error) {
	e.refreshCalls.Add(1)
	if e.refreshStarted != nil {
		select {
		case <-e.refreshStarted:
		default:
			close(e.refreshStarted)
		}
	}
	if e.refreshRelease != nil {
		<-e.refreshRelease
	}
	if e.refreshErr != nil {
		return nil, e.refreshErr
	}
	out := a.Clone()
	if out.Metadata == nil {
		out.Metadata = map[string]any{}
	}
	out.Metadata["access_token"] = "tok-rotated-during-race"
	return out, nil
}

type invalidGrantRefreshErr struct{}

func (invalidGrantRefreshErr) Error() string   { return "invalid_grant: token revoked" }
func (invalidGrantRefreshErr) StatusCode() int { return http.StatusBadRequest }

func TestWorkBuddy11140PreservedAcrossInFlightRefreshAndOperatorReenable(t *testing.T) {
	for _, refreshErr := range []error{invalidGrantRefreshErr{}, nil} {
		name := "refresh_success"
		if refreshErr != nil {
			name = "refresh_invalid_grant"
		}
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			store1 := NewFileTokenStore()
			store1.SetBaseDir(dir)

			exec := &blockingRefreshWorkBuddyExecutor{
				refreshStarted: make(chan struct{}),
				refreshRelease: make(chan struct{}),
				refreshErr:     refreshErr,
			}
			mgr := coreauth.NewManager(store1, nil, nil)
			mgr.RegisterExecutor(exec)

			authID := "workbuddy-race-" + name + ".json"
			initial := &coreauth.Auth{
				ID:       authID,
				FileName: authID,
				Provider: "workbuddy",
				Status:   coreauth.StatusActive,
				Metadata: map[string]any{
					"type":         "workbuddy",
					"access_token": "tok-initial",
					"uid":          "race-" + name,
				},
			}
			if _, err := mgr.Register(context.Background(), initial); err != nil {
				t.Fatalf("Register: %v", err)
			}
			registry.GetGlobalRegistry().RegisterClient(authID, "workbuddy", []*registry.ModelInfo{{
				ID: "deepseek-v4.1-flash", Type: "workbuddy", OwnedBy: "workbuddy",
			}})
			t.Cleanup(func() { registry.GetGlobalRegistry().UnregisterClient(authID) })

			// 1. Start ForceRefreshAuth in flight, then hit 11140 concurrently before refresh finishes.
			refreshDone := make(chan struct{})
			go func() {
				defer close(refreshDone)
				_, _ = mgr.ForceRefreshAuth(context.Background(), authID)
			}()
			<-exec.refreshStarted

			if _, err := mgr.Execute(context.Background(), []string{"workbuddy"}, cliproxyexecutor.Request{Model: "deepseek-v4.1-flash"}, cliproxyexecutor.Options{}); err == nil {
				t.Fatal("Execute() = nil, want 11140")
			}
			close(exec.refreshRelease)
			<-refreshDone

			// Simulate a late concurrent request completion after refresh finished.
			mgr.MarkResult(context.Background(), coreauth.Result{
				AuthID:            authID,
				Provider:          "workbuddy",
				Model:             "deepseek-v4.1-flash",
				Success:           false,
				Error:             &coreauth.Error{Code: "upstream_error", Message: "503 late", HTTPStatus: http.StatusServiceUnavailable},
				CredentialVersion: 1,
				RegistrationEpoch: 1,
			})

			// Restart from disk and verify restriction reason + zero calls to refresh/execute.
			store2 := NewFileTokenStore()
			store2.SetBaseDir(dir)
			exec2 := &blockingRefreshWorkBuddyExecutor{}
			mgr2 := coreauth.NewManager(store2, nil, nil)
			mgr2.RegisterExecutor(exec2)
			if err := mgr2.Load(context.Background()); err != nil {
				t.Fatalf("mgr2.Load(): %v", err)
			}
			loaded, ok := mgr2.GetByID(authID)
			if !ok || !loaded.Disabled || loaded.Status != coreauth.StatusDisabled || loaded.StatusMessage != coreauth.AccountRestrictedMessage || !coreauth.IsAuthAccountRestricted(loaded) {
				t.Fatalf("after refresh race + restart = %+v, want disabled restricted", loaded)
			}
			if _, err := mgr2.ForceRefreshAuth(context.Background(), authID); !coreauth.IsAccountRestrictedError(err) {
				t.Fatalf("ForceRefreshAuth after restart err = %v, want account restricted", err)
			}
			if got := exec2.refreshCalls.Load(); got != 0 {
				t.Fatalf("refreshCalls after restart = %d, want 0", got)
			}

			// 2. Simulate operator re-enabling via PATCH status (clears Disabled/Status/StatusMessage while leaving stale LastError/Quota.Reason).
			reenabled := loaded.Clone()
			reenabled.Disabled = false
			reenabled.Unavailable = false
			reenabled.Status = coreauth.StatusActive
			reenabled.StatusMessage = ""
			reenabled.LastError = &coreauth.Error{Code: coreauth.ErrorCodeAccountRestricted, Message: coreauth.AccountRestrictedMessage}
			reenabled.Quota.Reason = coreauth.ErrorCodeAccountRestricted
			if _, err := mgr2.Update(context.Background(), reenabled); err != nil {
				t.Fatalf("Update re-enabled auth: %v", err)
			}
			if coreauth.IsAuthAccountRestricted(reenabled) {
				t.Fatal("re-enabled auth with Disabled=false must not be classified as currently restricted")
			}

			// A fresh 11140 on the re-enabled auth must disable it again and block subsequent calls.
			if _, err := mgr2.Execute(context.Background(), []string{"workbuddy"}, cliproxyexecutor.Request{Model: "deepseek-v4.1-flash"}, cliproxyexecutor.Options{}); err == nil {
				t.Fatal("Execute() on re-enabled auth = nil, want 11140")
			}
			afterNew11140, _ := mgr2.GetByID(authID)
			if !afterNew11140.Disabled || afterNew11140.Status != coreauth.StatusDisabled || afterNew11140.StatusMessage != coreauth.AccountRestrictedMessage {
				t.Fatalf("after new 11140 on re-enabled auth = %+v, want disabled restricted", afterNew11140)
			}
			callsBefore := exec2.calls.Load()
			_, _ = mgr2.Execute(context.Background(), []string{"workbuddy"}, cliproxyexecutor.Request{Model: "deepseek-v4.1-flash"}, cliproxyexecutor.Options{})
			if got := exec2.calls.Load(); got != callsBefore {
				t.Fatalf("subsequent Execute() after re-restriction called executor (%d -> %d)", callsBefore, got)
			}
		})
	}
}

type failOnceSaveStore struct {
	coreauth.Store
	failNext atomic.Bool
}

func (s *failOnceSaveStore) Save(ctx context.Context, auth *coreauth.Auth) (string, error) {
	if s.failNext.CompareAndSwap(true, false) {
		return "", errors.New("transient EIO")
	}
	return s.Store.Save(ctx, auth)
}

type unauthorizedThenRestrictedExecutor struct {
	badID          string
	badCalls       atomic.Int32
	goodCalls      atomic.Int32
	refreshStarted chan struct{}
	refreshRelease chan struct{}
}

func (e *unauthorizedThenRestrictedExecutor) Identifier() string { return "workbuddy" }
func (e *unauthorizedThenRestrictedExecutor) Execute(_ context.Context, a *coreauth.Auth, _ cliproxyexecutor.Request, _ cliproxyexecutor.Options) (cliproxyexecutor.Response, error) {
	if a != nil && a.ID == e.badID {
		n := e.badCalls.Add(1)
		if n == 1 {
			return cliproxyexecutor.Response{}, &coreauth.Error{Code: "unauthorized", Message: "expired token", HTTPStatus: http.StatusUnauthorized}
		}
		return cliproxyexecutor.Response{}, workBuddyRestartRestrictedErr{}
	}
	e.goodCalls.Add(1)
	return cliproxyexecutor.Response{Payload: []byte(`{"id":"ok-good"}`)}, nil
}
func (e *unauthorizedThenRestrictedExecutor) ExecuteStream(_ context.Context, _ *coreauth.Auth, _ cliproxyexecutor.Request, _ cliproxyexecutor.Options) (*cliproxyexecutor.StreamResult, error) {
	return nil, workBuddyRestartRestrictedErr{}
}
func (e *unauthorizedThenRestrictedExecutor) Refresh(_ context.Context, a *coreauth.Auth) (*coreauth.Auth, error) {
	select {
	case <-e.refreshStarted:
	default:
		close(e.refreshStarted)
	}
	<-e.refreshRelease
	out := a.Clone()
	if out.Metadata == nil {
		out.Metadata = map[string]any{}
	}
	out.Metadata["access_token"] = "tok-refreshed-after-401"
	return out, nil
}
func (e *unauthorizedThenRestrictedExecutor) CountTokens(_ context.Context, _ *coreauth.Auth, _ cliproxyexecutor.Request, _ cliproxyexecutor.Options) (cliproxyexecutor.Response, error) {
	return cliproxyexecutor.Response{}, nil
}
func (e *unauthorizedThenRestrictedExecutor) HttpRequest(_ context.Context, _ *coreauth.Auth, _ *http.Request) (*http.Response, error) {
	return nil, nil
}

type orderedTestSelector struct{ order []string }

func (s *orderedTestSelector) Pick(_ context.Context, _ string, _ string, _ cliproxyexecutor.Options, auths []*coreauth.Auth) (*coreauth.Auth, error) {
	for _, id := range s.order {
		for _, a := range auths {
			if a != nil && a.ID == id && !a.Disabled && !a.Unavailable {
				return a, nil
			}
		}
	}
	return nil, &coreauth.Error{Code: "auth_not_found", Message: "no available auth"}
}

func TestWorkBuddy11140During401RefreshSkipsRetryAndTransientSaveFailureHeals(t *testing.T) {
	// B5: Request A gets 401 and starts refresh; concurrent Request B hits 11140 while refresh is in flight;
	// Request A must NOT retry the restricted auth after refresh completes, and must fail over directly to healthy auth.
	t.Run("no_retry_after_11140_during_401_refresh", func(t *testing.T) {
		badID := "workbuddy-b5-bad.json"
		goodID := "workbuddy-b5-good.json"
		exec := &unauthorizedThenRestrictedExecutor{
			badID:          badID,
			refreshStarted: make(chan struct{}),
			refreshRelease: make(chan struct{}),
		}
		mgr := coreauth.NewManager(nil, &orderedTestSelector{order: []string{badID, goodID}}, nil)
		mgr.RegisterExecutor(exec)
		for _, id := range []string{badID, goodID} {
			if _, err := mgr.Register(context.Background(), &coreauth.Auth{
				ID:       id,
				FileName: id,
				Provider: "workbuddy",
				Status:   coreauth.StatusActive,
				Metadata: map[string]any{"type": "workbuddy", "access_token": "tok-1", "refresh_token": "rt-1", "uid": id},
			}); err != nil {
				t.Fatalf("Register(%s): %v", id, err)
			}
			registry.GetGlobalRegistry().RegisterClient(id, "workbuddy", []*registry.ModelInfo{{
				ID: "deepseek-v4.1-flash", Type: "workbuddy", OwnedBy: "workbuddy",
			}})
			idCopy := id
			t.Cleanup(func() { registry.GetGlobalRegistry().UnregisterClient(idCopy) })
		}

		reqADone := make(chan error, 1)
		go func() {
			_, err := mgr.Execute(context.Background(), []string{"workbuddy"}, cliproxyexecutor.Request{Model: "deepseek-v4.1-flash"}, cliproxyexecutor.Options{})
			reqADone <- err
		}()
		<-exec.refreshStarted

		// Concurrent Request B hits 11140 on badID and restricts it before Request A's refresh completes.
		if _, err := mgr.Execute(context.Background(), []string{"workbuddy"}, cliproxyexecutor.Request{Model: "deepseek-v4.1-flash"}, cliproxyexecutor.Options{}); err != nil {
			t.Fatalf("Request B should fail over to healthy auth, got err = %v", err)
		}
		close(exec.refreshRelease)
		if err := <-reqADone; err != nil {
			t.Fatalf("Request A should fail over to healthy auth without retrying restricted badID, got err = %v", err)
		}
		// badID should have been called exactly twice total: once for Request A's initial 401, once for Request B's 11140 — ZERO retries after restriction!
		if got := exec.badCalls.Load(); got != 2 {
			t.Fatalf("badID calls = %d, want 2 (1 initial 401 + 1 concurrent 11140, 0 post-restriction retries)", got)
		}
		if got := exec.goodCalls.Load(); got != 2 {
			t.Fatalf("goodID calls = %d, want 2", got)
		}
	})

	// B6: First 11140 save hits transient EIO; store recovers; subsequent late result persists restricted state so restart loads Disabled=true.
	t.Run("transient_save_error_heals_on_next_result", func(t *testing.T) {
		dir := t.TempDir()
		baseStore := NewFileTokenStore()
		baseStore.SetBaseDir(dir)
		flakyStore := &failOnceSaveStore{Store: baseStore}

		exec1 := &workBuddyRestartExecutor{}
		mgr1 := coreauth.NewManager(flakyStore, nil, nil)
		mgr1.RegisterExecutor(exec1)
		authID := "workbuddy-b6-heal.json"
		if _, err := mgr1.Register(context.Background(), &coreauth.Auth{
			ID:       authID,
			FileName: authID,
			Provider: "workbuddy",
			Status:   coreauth.StatusActive,
			Metadata: map[string]any{"type": "workbuddy", "access_token": "tok-b6", "uid": "b6"},
		}); err != nil {
			t.Fatalf("Register: %v", err)
		}
		registry.GetGlobalRegistry().RegisterClient(authID, "workbuddy", []*registry.ModelInfo{{
			ID: "deepseek-v4.1-flash", Type: "workbuddy", OwnedBy: "workbuddy",
		}})
		t.Cleanup(func() { registry.GetGlobalRegistry().UnregisterClient(authID) })

		flakyStore.failNext.Store(true)
		if _, err := mgr1.Execute(context.Background(), []string{"workbuddy"}, cliproxyexecutor.Request{Model: "deepseek-v4.1-flash"}, cliproxyexecutor.Options{}); err == nil {
			t.Fatal("Execute() = nil, want 11140")
		}
		// Store has now recovered; a late concurrent request finishes and triggers persistLocked with preserved restricted state.
		mgr1.MarkResult(context.Background(), coreauth.Result{
			AuthID:            authID,
			Provider:          "workbuddy",
			Model:             "deepseek-v4.1-flash",
			Success:           false,
			Error:             &coreauth.Error{Code: "upstream_error", Message: "503 late", HTTPStatus: http.StatusServiceUnavailable},
			CredentialVersion: 1,
			RegistrationEpoch: 1,
		})

		store2 := NewFileTokenStore()
		store2.SetBaseDir(dir)
		exec2 := &workBuddyRestartExecutor{}
		mgr2 := coreauth.NewManager(store2, nil, nil)
		mgr2.RegisterExecutor(exec2)
		if err := mgr2.Load(context.Background()); err != nil {
			t.Fatalf("mgr2.Load(): %v", err)
		}
		loaded, ok := mgr2.GetByID(authID)
		if !ok || !loaded.Disabled || loaded.Status != coreauth.StatusDisabled || loaded.StatusMessage != coreauth.AccountRestrictedMessage || !coreauth.IsAuthAccountRestricted(loaded) {
			t.Fatalf("after healed restart = %+v, want disabled restricted", loaded)
		}
		_, _ = mgr2.Execute(context.Background(), []string{"workbuddy"}, cliproxyexecutor.Request{Model: "deepseek-v4.1-flash"}, cliproxyexecutor.Options{})
		if got := exec2.calls.Load(); got != 0 {
			t.Fatalf("exec2 calls after healed restart = %d, want 0", got)
		}
	})
}

func TestCodeBuddyAuthenticatorIdentityAndRefreshLead(t *testing.T) {
	authenticator := NewCodeBuddyAuthenticator()
	if got := authenticator.Provider(); got != "codebuddy" {
		t.Fatalf("Provider() = %q, want codebuddy", got)
	}
	lead := authenticator.RefreshLead()
	if lead == nil || *lead != 24*time.Hour {
		t.Fatalf("RefreshLead() = %v, want 24h", lead)
	}
}
