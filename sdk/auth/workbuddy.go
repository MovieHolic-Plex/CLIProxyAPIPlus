package auth

import (
	"context"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/workbuddy"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/browser"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	log "github.com/sirupsen/logrus"
)

// WorkBuddyAuthenticator implements the browser OAuth polling flow for WorkBuddy.
type WorkBuddyAuthenticator struct{}

// NewWorkBuddyAuthenticator constructs a new WorkBuddy authenticator.
func NewWorkBuddyAuthenticator() Authenticator {
	return &WorkBuddyAuthenticator{}
}

// Provider returns the provider key for workbuddy.
func (WorkBuddyAuthenticator) Provider() string {
	return "workbuddy"
}

// workBuddyRefreshLead is the duration before token expiry when a refresh should be attempted.
var workBuddyRefreshLead = 24 * time.Hour

// RefreshLead returns how soon before expiry a refresh should be attempted.
func (WorkBuddyAuthenticator) RefreshLead() *time.Duration {
	return &workBuddyRefreshLead
}

// Login initiates the browser OAuth flow for WorkBuddy and returns the persisted auth record.
func (a WorkBuddyAuthenticator) Login(ctx context.Context, cfg *config.Config, opts *LoginOptions) (*coreauth.Auth, error) {
	return loginWorkBuddyRegion(ctx, cfg, opts, workbuddy.GlobalRegion)
}

func loginWorkBuddyRegion(ctx context.Context, cfg *config.Config, opts *LoginOptions, region workbuddy.RegionConfig) (*coreauth.Auth, error) {
	provider := region.Provider
	if cfg == nil {
		return nil, fmt.Errorf("%s: configuration is required", provider)
	}
	if opts == nil {
		opts = &LoginOptions{}
	}
	if ctx == nil {
		ctx = context.Background()
	}

	authSvc := workbuddy.NewWorkBuddyAuthWithRegion(cfg, region)

	authState, err := authSvc.FetchAuthState(ctx)
	if err != nil {
		return nil, fmt.Errorf("%s: failed to fetch auth state: %w", provider, err)
	}

	fmt.Printf("\nPlease open the following URL in your browser to login:\n\n  %s\n\n", authState.AuthURL)
	fmt.Println("Waiting for authorization...")

	if !opts.NoBrowser {
		if browser.IsAvailable() {
			if errOpen := browser.OpenURL(authState.AuthURL); errOpen != nil {
				log.Debugf("%s: failed to open browser: %v", provider, errOpen)
			}
		}
	}

	storage, err := authSvc.PollForToken(ctx, authState.State)
	if err != nil {
		return nil, fmt.Errorf("%s: %s: %w", provider, workbuddy.GetUserFriendlyMessage(err), err)
	}

	// Resolve the account identity used by WorkBuddy/CodeBuddy request headers.
	// Identity lookup failure is non-fatal: the JWT sub claim is a valid fallback.
	if account, errAccount := authSvc.FetchAccountIdentity(ctx, authState.State, storage.AccessToken); errAccount != nil {
		log.Warnf("%s: failed to fetch account identity: %v", provider, errAccount)
	} else {
		storage.UserID = account.UserID
		storage.EnterpriseID = account.EnterpriseID
		storage.Nickname = account.Nickname
	}
	if storage.UserID == "" {
		storage.UserID, _ = authSvc.DecodeUserID(storage.AccessToken)
	}

	authID := fmt.Sprintf("%s-%s.json", provider, storage.UserID)
	if storage.UserID == "" {
		authID = fmt.Sprintf("%s-%s.json", provider, uuid.NewString()[:8])
	}

	label := storage.Nickname
	if label == "" {
		label = storage.UserID
	}
	if label == "" {
		label = provider + "-user"
	}

	fmt.Printf("\nSuccessfully logged in! (User ID: %s)\n", storage.UserID)

	metadata := map[string]any{
		"type":          provider,
		"access_token":  storage.AccessToken,
		"refresh_token": storage.RefreshToken,
		"uid":           storage.UserID,
		"domain":        storage.Domain,
		"realm":         storage.Realm,
		"expires_at":    storage.ExpiresAt,
		"enterprise_id": storage.EnterpriseID,
		"nickname":      storage.Nickname,
		"device_token":  storage.DeviceToken,
		"auth_kind":     "oauth",
	}
	if region.Realm == "cn" && storage.ExpiresIn > 0 {
		metadata["expires_in"] = storage.ExpiresIn
	}
	if provider == workbuddy.CNRegion.Provider && storage.UserID != "" {
		metadata["user_id"] = storage.UserID
	}

	return &coreauth.Auth{
		ID:         authID,
		Provider:   provider,
		FileName:   authID,
		Label:      label,
		Storage:    storage,
		Metadata:   metadata,
		Attributes: map[string]string{"auth_kind": "oauth"},
	}, nil
}
