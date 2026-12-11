// Package workbuddy implements authentication and token management for WorkBuddy,
// the global realm of the CodeBuddy/WorkBuddy family served from www.workbuddy.ai.
package workbuddy

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"
	log "github.com/sirupsen/logrus"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/util"
)

const (
	// BaseURL is the official CodeBuddy/WorkBuddy global service boundary (CLI 2.191.0).
	BaseURL = "https://www.codebuddy.ai"
	// DefaultDomain is the global account domain sent in X-Domain.
	DefaultDomain = "www.codebuddy.ai"
	// CLIVersion matches the captured official @tencent-ai/codebuddy-code release.
	CLIVersion = "2.191.0"
	// UserAgent identifies official CLI chat/model/auth requests.
	UserAgent = "CLI/" + CLIVersion + " CodeBuddy/" + CLIVersion
	// AuthUserAgent identifies the OAuth device-authorization requests.
	AuthUserAgent = UserAgent

	statePath   = "/v2/plugin/auth/state"
	tokenPath   = "/v2/plugin/auth/token"
	accountPath = "/v2/plugin/login/account"
	refreshPath = "/v2/plugin/auth/token/refresh"

	pollInterval     = 5 * time.Second
	maxPollDuration  = 5 * time.Minute
	codeLoginPending = 11217
	codeSuccess      = 0
)

// WorkBuddyAuth drives the WorkBuddy/CodeBuddy OAuth device authorization flow and token refresh.
type WorkBuddyAuth struct {
	httpClient *http.Client
	cfg        *config.Config
	baseURL    string
	region     RegionConfig
}

// NewWorkBuddyAuth constructs a global WorkBuddy auth client.
func NewWorkBuddyAuth(cfg *config.Config) *WorkBuddyAuth {
	return NewWorkBuddyAuthWithRegion(cfg, GlobalRegion)
}

// NewWorkBuddyAuthWithRegion constructs an auth client configured for a specific region (Global or CN).
func NewWorkBuddyAuthWithRegion(cfg *config.Config, region RegionConfig) *WorkBuddyAuth {
	resolved := normalizeRegion(region)
	httpClient := &http.Client{Timeout: 30 * time.Second}
	if cfg != nil {
		httpClient = util.SetProxy(&cfg.SDKConfig, httpClient)
	}
	return &WorkBuddyAuth{
		httpClient: httpClient,
		cfg:        cfg,
		baseURL:    resolved.BaseURL,
		region:     resolved,
	}
}

// NewWorkBuddyAuthWithClient constructs a region auth client with custom HTTP client and base URL (used by adapters/tests).
func NewWorkBuddyAuthWithClient(cfg *config.Config, httpClient *http.Client, baseURL string, region RegionConfig) *WorkBuddyAuth {
	resolved := normalizeRegion(region)
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 30 * time.Second}
		if cfg != nil {
			httpClient = util.SetProxy(&cfg.SDKConfig, httpClient)
		}
	}
	if strings.TrimSpace(baseURL) == "" {
		baseURL = resolved.BaseURL
	}
	return &WorkBuddyAuth{
		httpClient: httpClient,
		cfg:        cfg,
		baseURL:    strings.TrimRight(baseURL, "/"),
		region:     resolved,
	}
}

func (a *WorkBuddyAuth) effectiveRegion() RegionConfig {
	if a == nil {
		return GlobalRegion
	}
	if a.region.Provider != "" && a.region.Realm != "" && a.region.BaseURL != "" && a.region.DefaultDomain != "" && a.region.CLIVersion != "" && a.region.UserAgent != "" && a.region.AuthUserAgent != "" {
		return a.region
	}
	return normalizeRegion(a.region)
}

func (a *WorkBuddyAuth) effectiveBaseURL() string {
	if strings.TrimSpace(a.baseURL) != "" {
		return strings.TrimRight(a.baseURL, "/")
	}
	return a.effectiveRegion().BaseURL
}

// AuthState holds the state and auth URL returned by the auth state API.
type AuthState struct {
	State   string
	AuthURL string
}

// AccountIdentity is the account lookup response used for request headers.
type AccountIdentity struct {
	UserID       string `json:"uid"`
	EnterpriseID string `json:"enterpriseId"`
	Nickname     string `json:"nickname"`
}

// FetchAuthState calls POST /v2/plugin/auth/state?platform=CLI to get the state and login URL.
func (a *WorkBuddyAuth) FetchAuthState(ctx context.Context) (*AuthState, error) {
	region := a.effectiveRegion()
	stateURL := fmt.Sprintf("%s%s?platform=CLI", a.effectiveBaseURL(), statePath)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, stateURL, bytes.NewReader([]byte("{}")))
	if err != nil {
		return nil, fmt.Errorf("%s: failed to create auth state request: %w", region.Provider, err)
	}
	a.applyClientHeaders(req)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-No-Authorization", "true")
	req.Header.Set("X-No-User-Id", "true")
	req.Header.Set("X-Request-ID", uuid.NewString())

	resp, err := a.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%s: auth state request failed: %w", region.Provider, err)
	}
	defer func() {
		if errClose := resp.Body.Close(); errClose != nil {
			log.Errorf("%s auth state: close body error: %v", region.Provider, errClose)
		}
	}()

	bodyBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("%s: failed to read auth state response: %w", region.Provider, err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: auth state request returned status %d: %s", region.Provider, resp.StatusCode, string(bodyBytes))
	}

	var result struct {
		Code int    `json:"code"`
		Msg  string `json:"msg"`
		Data *struct {
			State   string `json:"state"`
			AuthURL string `json:"authUrl"`
		} `json:"data"`
	}
	if err = json.Unmarshal(bodyBytes, &result); err != nil {
		return nil, fmt.Errorf("%s: failed to parse auth state response: %w", region.Provider, err)
	}
	if result.Code != codeSuccess {
		return nil, fmt.Errorf("%s: auth state request failed with code %d: %s", region.Provider, result.Code, result.Msg)
	}
	if result.Data == nil || result.Data.State == "" || result.Data.AuthURL == "" {
		return nil, fmt.Errorf("%s: auth state response missing state or authUrl", region.Provider)
	}
	return &AuthState{State: result.Data.State, AuthURL: result.Data.AuthURL}, nil
}

type pollResponse struct {
	Code      int    `json:"code"`
	Msg       string `json:"msg"`
	RequestID string `json:"requestId"`
	Data      *struct {
		AccessToken  string `json:"accessToken"`
		RefreshToken string `json:"refreshToken"`
		ExpiresIn    int64  `json:"expiresIn"`
		TokenType    string `json:"tokenType"`
		Domain       string `json:"domain"`
	} `json:"data"`
}

// PollForToken polls until the user completes browser authorization.
func (a *WorkBuddyAuth) PollForToken(ctx context.Context, state string) (*TokenStorage, error) {
	region := a.effectiveRegion()
	deadline := time.Now().Add(maxPollDuration)
	pollURL := fmt.Sprintf("%s%s?state=%s", a.effectiveBaseURL(), tokenPath, url.QueryEscape(state))

	for time.Now().Before(deadline) {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(pollInterval):
		}

		req, err := http.NewRequestWithContext(ctx, http.MethodGet, pollURL, nil)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrTokenFetchFailed, err)
		}
		a.applyClientHeaders(req)
		req.Header.Set("X-No-Authorization", "true")
		req.Header.Set("X-No-User-Id", "true")

		resp, err := a.httpClient.Do(req)
		if err != nil {
			log.Debugf("%s poll: request error: %v", region.Provider, err)
			continue
		}
		body, errRead := io.ReadAll(resp.Body)
		statusCode := resp.StatusCode
		_ = resp.Body.Close()
		if errRead != nil {
			log.Debugf("%s poll: read error: %v", region.Provider, errRead)
			continue
		}
		if statusCode != http.StatusOK {
			log.Debugf("%s poll: unexpected status %d", region.Provider, statusCode)
			continue
		}

		var result pollResponse
		if err = json.Unmarshal(body, &result); err != nil {
			continue
		}

		switch result.Code {
		case codeSuccess:
			if result.Data == nil {
				return nil, fmt.Errorf("%w: empty data in response", ErrTokenFetchFailed)
			}
			return &TokenStorage{
				AccessToken:  result.Data.AccessToken,
				RefreshToken: result.Data.RefreshToken,
				ExpiresIn:    result.Data.ExpiresIn,
				ExpiresAt:    time.Now().Add(time.Duration(result.Data.ExpiresIn) * time.Second).Unix(),
				TokenType:    result.Data.TokenType,
				Domain:       valueOrDefault(result.Data.Domain, region.DefaultDomain),
				Realm:        region.Realm,
				Type:         region.Provider,
			}, nil
		case codeLoginPending:
			// Continue polling until authorization completes or the deadline is reached.
		default:
			return nil, fmt.Errorf("%w: server returned code %d: %s", ErrTokenFetchFailed, result.Code, result.Msg)
		}
	}
	return nil, ErrPollingTimeout
}

// FetchAccountIdentity resolves the account identity after token acquisition.
func (a *WorkBuddyAuth) FetchAccountIdentity(ctx context.Context, state, accessToken string) (*AccountIdentity, error) {
	region := a.effectiveRegion()
	accountURL := fmt.Sprintf("%s%s?state=%s", a.effectiveBaseURL(), accountPath, url.QueryEscape(state))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, accountURL, nil)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrAccountLookup, err)
	}
	a.applyClientHeaders(req)
	req.Header.Set("Authorization", "Bearer "+accessToken)

	resp, err := a.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%w: account request failed: %v", ErrAccountLookup, err)
	}
	defer func() {
		if errClose := resp.Body.Close(); errClose != nil {
			log.Errorf("%s account: close body error: %v", region.Provider, errClose)
		}
	}()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("%w: failed to read account response: %v", ErrAccountLookup, err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%w: account request returned status %d: %s", ErrAccountLookup, resp.StatusCode, string(body))
	}

	var result struct {
		Code int              `json:"code"`
		Msg  string           `json:"msg"`
		Data *AccountIdentity `json:"data"`
	}
	if err = json.Unmarshal(body, &result); err != nil {
		return nil, fmt.Errorf("%w: failed to parse account response: %v", ErrAccountLookup, err)
	}
	if result.Code != codeSuccess {
		return nil, fmt.Errorf("%w: account request failed with code %d: %s", ErrAccountLookup, result.Code, result.Msg)
	}
	if result.Data == nil || result.Data.UserID == "" {
		return nil, fmt.Errorf("%w: account response missing uid", ErrAccountLookup)
	}
	return result.Data, nil
}

// RefreshToken exchanges a refresh token for a new access token.
func (a *WorkBuddyAuth) RefreshToken(ctx context.Context, accessToken, refreshToken, userID, domain string) (*TokenStorage, error) {
	region := a.effectiveRegion()
	if domain == "" {
		domain = region.DefaultDomain
	}
	refreshURL := fmt.Sprintf("%s%s", a.effectiveBaseURL(), refreshPath)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, refreshURL, bytes.NewReader([]byte("{}")))
	if err != nil {
		return nil, fmt.Errorf("%s: failed to create refresh request: %w", region.Provider, err)
	}
	a.applyClientHeaders(req)
	req.Header.Del("X-No-Authorization")
	req.Header.Del("X-No-User-Id")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Domain", domain)
	req.Header.Set("X-Refresh-Token", refreshToken)
	req.Header.Set("X-Auth-Refresh-Source", "plugin")
	req.Header.Set("Authorization", "Bearer "+accessToken)
	if userID != "" {
		req.Header.Set("X-User-Id", userID)
	}
	req.Header.Set("X-Request-ID", strings.ReplaceAll(uuid.NewString(), "-", ""))

	resp, err := a.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%s: refresh request failed: %w", region.Provider, err)
	}
	defer func() {
		if errClose := resp.Body.Close(); errClose != nil {
			log.Errorf("%s refresh: close body error: %v", region.Provider, errClose)
		}
	}()

	bodyBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("%s: failed to read refresh response: %w", region.Provider, err)
	}
	if isWorkBuddyRefreshRestrictedCode(bodyBytes) {
		return nil, accountRestrictedRefreshError{provider: region.Provider}
	}
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return nil, fmt.Errorf("%s: refresh token rejected (status %d)", region.Provider, resp.StatusCode)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: refresh failed with status %d: %s", region.Provider, resp.StatusCode, string(bodyBytes))
	}

	var result struct {
		Code int    `json:"code"`
		Msg  string `json:"msg"`
		Data *struct {
			AccessToken      string `json:"accessToken"`
			RefreshToken     string `json:"refreshToken"`
			ExpiresIn        int64  `json:"expiresIn"`
			RefreshExpiresIn int64  `json:"refreshExpiresIn"`
			TokenType        string `json:"tokenType"`
			Domain           string `json:"domain"`
		} `json:"data"`
	}
	if err = json.Unmarshal(bodyBytes, &result); err != nil {
		return nil, fmt.Errorf("%s: failed to parse refresh response: %w", region.Provider, err)
	}
	if result.Code != codeSuccess {
		return nil, fmt.Errorf("%s: refresh failed with code %d: %s", region.Provider, result.Code, result.Msg)
	}
	if result.Data == nil {
		return nil, fmt.Errorf("%s: empty data in refresh response", region.Provider)
	}

	newUserID := userID
	if newUserID == "" {
		newUserID, _ = a.DecodeUserID(result.Data.AccessToken)
	}
	return &TokenStorage{
		AccessToken:      result.Data.AccessToken,
		RefreshToken:     result.Data.RefreshToken,
		ExpiresIn:        result.Data.ExpiresIn,
		ExpiresAt:        time.Now().Add(time.Duration(result.Data.ExpiresIn) * time.Second).Unix(),
		RefreshExpiresIn: result.Data.RefreshExpiresIn,
		TokenType:        result.Data.TokenType,
		Domain:           valueOrDefault(result.Data.Domain, domain),
		Realm:            region.Realm,
		UserID:           newUserID,
		Type:             region.Provider,
	}, nil
}

// DecodeUserID decodes the sub claim from a JWT access token as a fallback identity.
func (a *WorkBuddyAuth) DecodeUserID(accessToken string) (string, error) {
	parts := strings.Split(accessToken, ".")
	if len(parts) < 2 {
		return "", ErrJWTDecodeFailed
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrJWTDecodeFailed, err)
	}
	var claims struct {
		Sub string `json:"sub"`
	}
	if err = json.Unmarshal(payload, &claims); err != nil {
		return "", fmt.Errorf("%w: %v", ErrJWTDecodeFailed, err)
	}
	if claims.Sub == "" {
		return "", fmt.Errorf("%w: sub claim is empty", ErrJWTDecodeFailed)
	}
	return claims.Sub, nil
}

// applyClientHeaders sets the official CLI header family shared by regional auth requests.
func (a *WorkBuddyAuth) applyClientHeaders(req *http.Request) {
	if req == nil {
		return
	}
	region := a.effectiveRegion()
	req.Header.Set("Accept", "application/json, text/plain, */*")
	req.Header.Set("X-Requested-With", "XMLHttpRequest")
	req.Header.Set("X-CodeBuddy-Request", "1")
	req.Header.Set("X-Product", "SaaS")
	req.Header.Set("X-IDE-Name", "CLI")
	req.Header.Set("X-IDE-Type", "CLI")
	req.Header.Set("X-IDE-Version", region.CLIVersion)
	req.Header.Set("X-No-Enterprise-Id", "true")
	req.Header.Set("X-No-Department-Info", "true")
	req.Header.Set("X-No-Tenant-Id", "true")
	req.Header.Set("X-Domain", region.DefaultDomain)
	req.Header.Set("User-Agent", region.AuthUserAgent)
}

func valueOrDefault(value, fallback string) string {
	if strings.TrimSpace(value) == "" {
		return fallback
	}
	return value
}

const codeAccountRestricted = 11140

type accountRestrictedRefreshError struct {
	provider string
}

func (e accountRestrictedRefreshError) Error() string {
	return fmt.Sprintf(`{"code":%d,"error_code":"workbuddy_account_restricted","message":"restricted, appeal via SUBMIT_FEEDBACK","actions":["SUBMIT_FEEDBACK"]}`, codeAccountRestricted)
}
func (accountRestrictedRefreshError) StatusCode() int           { return http.StatusForbidden }
func (accountRestrictedRefreshError) IsAccountRestricted() bool { return true }

func isWorkBuddyRefreshRestrictedCode(body []byte) bool {
	if len(body) == 0 {
		return false
	}
	var envelope struct {
		Code  json.RawMessage `json:"code"`
		Error *struct {
			Code json.RawMessage `json:"code"`
		} `json:"error"`
	}
	if err := json.Unmarshal(body, &envelope); err != nil {
		return false
	}
	check := func(raw json.RawMessage) bool {
		if len(raw) == 0 {
			return false
		}
		var n int
		if err := json.Unmarshal(raw, &n); err == nil {
			return n == codeAccountRestricted
		}
		var s string
		if err := json.Unmarshal(raw, &s); err == nil {
			return strings.TrimSpace(s) == "11140"
		}
		return false
	}
	if check(envelope.Code) {
		return true
	}
	return envelope.Error != nil && check(envelope.Error.Code)
}
