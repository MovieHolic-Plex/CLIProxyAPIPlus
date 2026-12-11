package codebuddy

import (
	"context"
	"errors"
	"net/http"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/workbuddy"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
)

const (
	BaseURL       = workbuddy.CNBaseURL
	DefaultDomain = workbuddy.CNDefaultDomain
	UserAgent     = workbuddy.UserAgent

	codeBuddyStatePath   = "/v2/plugin/auth/state"
	codeBuddyTokenPath   = "/v2/plugin/auth/token"
	codeBuddyRefreshPath = "/v2/plugin/auth/token/refresh"
)

// CodeBuddyAuth adapts the shared regional WorkBuddy OAuth implementation to the CN region.
type CodeBuddyAuth struct {
	httpClient *http.Client
	cfg        *config.Config
	baseURL    string
}

func NewCodeBuddyAuth(cfg *config.Config) *CodeBuddyAuth {
	return &CodeBuddyAuth{cfg: cfg, baseURL: BaseURL}
}

func (a *CodeBuddyAuth) delegate() *workbuddy.WorkBuddyAuth {
	return workbuddy.NewWorkBuddyAuthWithClient(a.cfg, a.httpClient, a.baseURL, workbuddy.CNRegion)
}

// AuthState holds the state and auth URL returned by the auth state API.
type AuthState struct {
	State   string
	AuthURL string
}

// FetchAuthState calls POST /v2/plugin/auth/state?platform=CLI against the CN endpoint.
func (a *CodeBuddyAuth) FetchAuthState(ctx context.Context) (*AuthState, error) {
	st, err := a.delegate().FetchAuthState(ctx)
	if err != nil {
		return nil, err
	}
	return &AuthState{State: st.State, AuthURL: st.AuthURL}, nil
}

// PollForToken polls until the user completes CN browser authorization and returns auth data.
func (a *CodeBuddyAuth) PollForToken(ctx context.Context, state string) (*CodeBuddyTokenStorage, error) {
	st, err := a.delegate().PollForToken(ctx, state)
	if err != nil {
		return nil, mapAuthError(err)
	}
	userID, _ := a.DecodeUserID(st.AccessToken)
	return &CodeBuddyTokenStorage{
		AccessToken:  st.AccessToken,
		RefreshToken: st.RefreshToken,
		ExpiresIn:    st.ExpiresIn,
		TokenType:    st.TokenType,
		Domain:       st.Domain,
		UserID:       userID,
		Type:         workbuddy.CNRegion.Provider,
	}, nil
}

// DecodeUserID decodes the sub field from a JWT access token as the user ID.
func (a *CodeBuddyAuth) DecodeUserID(accessToken string) (string, error) {
	uid, err := a.delegate().DecodeUserID(accessToken)
	if err != nil {
		return "", mapAuthError(err)
	}
	return uid, nil
}

// RefreshToken exchanges a CN refresh token for a new access token.
func (a *CodeBuddyAuth) RefreshToken(ctx context.Context, accessToken, refreshToken, userID, domain string) (*CodeBuddyTokenStorage, error) {
	st, err := a.delegate().RefreshToken(ctx, accessToken, refreshToken, userID, domain)
	if err != nil {
		return nil, err
	}
	newUserID, _ := a.DecodeUserID(st.AccessToken)
	if newUserID == "" {
		newUserID = st.UserID
	}
	return &CodeBuddyTokenStorage{
		AccessToken:      st.AccessToken,
		RefreshToken:     st.RefreshToken,
		ExpiresIn:        st.ExpiresIn,
		RefreshExpiresIn: st.RefreshExpiresIn,
		TokenType:        st.TokenType,
		Domain:           st.Domain,
		UserID:           newUserID,
		Type:             workbuddy.CNRegion.Provider,
	}, nil
}

func mapAuthError(err error) error {
	switch {
	case errors.Is(err, workbuddy.ErrPollingTimeout):
		return ErrPollingTimeout
	case errors.Is(err, workbuddy.ErrAccessDenied):
		return ErrAccessDenied
	case errors.Is(err, workbuddy.ErrJWTDecodeFailed):
		return ErrJWTDecodeFailed
	case errors.Is(err, workbuddy.ErrTokenFetchFailed):
		return ErrTokenFetchFailed
	default:
		return err
	}
}
