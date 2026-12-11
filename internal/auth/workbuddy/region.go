package workbuddy

import "strings"

const (
	// CNBaseURL is the official CodeBuddy CN service boundary (CLI 2.191.0, CODEBUDDY_INTERNET_ENVIRONMENT=internal).
	CNBaseURL = "https://copilot.tencent.com"
	// CNDefaultDomain is the CN account domain sent in X-Domain when token metadata omits domain.
	CNDefaultDomain = "www.codebuddy.cn"
)

// RegionConfig holds all regional data separating Global (workbuddy) and China (codebuddy)
// while sharing a single OAuth, model discovery, and chat execution implementation.
type RegionConfig struct {
	Provider      string
	Realm         string
	BaseURL       string
	DefaultDomain string
	CLIVersion    string
	UserAgent     string
	AuthUserAgent string
	InternetEnv   string
}

// GlobalRegion configures the international WorkBuddy / CodeBuddy global realm.
var GlobalRegion = RegionConfig{
	Provider:      "workbuddy",
	Realm:         "global",
	BaseURL:       BaseURL,
	DefaultDomain: DefaultDomain,
	CLIVersion:    CLIVersion,
	UserAgent:     UserAgent,
	AuthUserAgent: AuthUserAgent,
	InternetEnv:   "public",
}

// CNRegion configures the China CodeBuddy CN realm (CODEBUDDY_INTERNET_ENVIRONMENT=internal).
var CNRegion = RegionConfig{
	Provider:      "codebuddy",
	Realm:         "cn",
	BaseURL:       CNBaseURL,
	DefaultDomain: CNDefaultDomain,
	CLIVersion:    CLIVersion,
	UserAgent:     UserAgent,
	AuthUserAgent: AuthUserAgent,
	InternetEnv:   "internal",
}

// RegionByProvider returns the regional configuration for a provider key ("workbuddy" or "codebuddy").
func RegionByProvider(provider string) RegionConfig {
	if strings.EqualFold(strings.TrimSpace(provider), CNRegion.Provider) {
		return CNRegion
	}
	return GlobalRegion
}

// IsWorkBuddyFamily reports whether provider belongs to the WorkBuddy/CodeBuddy family.
func IsWorkBuddyFamily(provider string) bool {
	p := strings.ToLower(strings.TrimSpace(provider))
	return p == GlobalRegion.Provider || p == CNRegion.Provider
}

func normalizeRegion(region RegionConfig) RegionConfig {
	base := RegionByProvider(region.Provider)
	if strings.TrimSpace(region.Provider) == "" {
		region.Provider = base.Provider
	}
	if strings.TrimSpace(region.Realm) == "" {
		region.Realm = base.Realm
	}
	if strings.TrimSpace(region.BaseURL) == "" {
		region.BaseURL = base.BaseURL
	}
	if strings.TrimSpace(region.DefaultDomain) == "" {
		region.DefaultDomain = base.DefaultDomain
	}
	if strings.TrimSpace(region.CLIVersion) == "" {
		region.CLIVersion = base.CLIVersion
	}
	if strings.TrimSpace(region.UserAgent) == "" {
		region.UserAgent = base.UserAgent
	}
	if strings.TrimSpace(region.AuthUserAgent) == "" {
		region.AuthUserAgent = base.AuthUserAgent
	}
	if strings.TrimSpace(region.InternetEnv) == "" {
		region.InternetEnv = base.InternetEnv
	}
	return region
}
