package auth

import (
	"context"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/workbuddy"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

// CodeBuddyAuthenticator implements the browser OAuth polling flow for CodeBuddy CN,
// reusing the shared regional login implementation with workbuddy.CNRegion.
type CodeBuddyAuthenticator struct{}

// NewCodeBuddyAuthenticator constructs a new CodeBuddy authenticator.
func NewCodeBuddyAuthenticator() Authenticator {
	return &CodeBuddyAuthenticator{}
}

// Provider returns the provider key for codebuddy.
func (CodeBuddyAuthenticator) Provider() string {
	return workbuddy.CNRegion.Provider
}

// codeBuddyRefreshLead is the duration before token expiry when a refresh should be attempted.
var codeBuddyRefreshLead = 24 * time.Hour

// RefreshLead returns how soon before expiry a refresh should be attempted.
// CodeBuddy tokens have a long validity period, so we refresh 24 hours before expiry.
func (CodeBuddyAuthenticator) RefreshLead() *time.Duration {
	return &codeBuddyRefreshLead
}

// Login initiates the browser OAuth flow for CodeBuddy CN.
func (a CodeBuddyAuthenticator) Login(ctx context.Context, cfg *config.Config, opts *LoginOptions) (*coreauth.Auth, error) {
	return loginWorkBuddyRegion(ctx, cfg, opts, workbuddy.CNRegion)
}
