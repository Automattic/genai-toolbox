// Copyright 2025 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//	http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
package looker

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	geminidataanalytics "cloud.google.com/go/geminidataanalytics/apiv1"
	"github.com/goccy/go-yaml"
	"github.com/googleapis/mcp-toolbox/internal/sources"
	"github.com/googleapis/mcp-toolbox/internal/util"
	"go.opentelemetry.io/otel/trace"
	"golang.org/x/oauth2"
	"golang.org/x/oauth2/google"
	"golang.org/x/sync/singleflight"

	"github.com/looker-open-source/sdk-codegen/go/rtl"
	v4 "github.com/looker-open-source/sdk-codegen/go/sdk/v4"
)

const SourceType string = "looker"

// validate interface
var _ sources.SourceConfig = Config{}

func init() {
	if !sources.Register(SourceType, newConfig) {
		panic(fmt.Sprintf("source type %q already registered", SourceType))
	}
}

func newConfig(ctx context.Context, name string, decoder *yaml.Decoder) (sources.SourceConfig, error) {
	actual := Config{
		Name:               name,
		SslVerification:    true,
		Timeout:            "600s",
		UseClientOAuth:     "false",
		ShowHiddenModels:   true,
		ShowHiddenExplores: true,
		ShowHiddenFields:   true,
		Location:           "us",
		SessionLength:      1200,
	} // Default Ssl,timeout, ShowHidden
	if err := decoder.DecodeContext(ctx, &actual); err != nil {
		return nil, err
	}
	return actual, nil
}

type Config struct {
	Name               string `yaml:"name" validate:"required"`
	Type               string `yaml:"type" validate:"required"`
	BaseURL            string `yaml:"base_url" validate:"required"`
	ClientId           string `yaml:"client_id"`
	ClientSecret       string `yaml:"client_secret"`
	SslVerification    bool   `yaml:"verify_ssl"`
	UseClientOAuth     string `yaml:"use_client_oauth"`
	Timeout            string `yaml:"timeout"`
	ShowHiddenModels   bool   `yaml:"show_hidden_models"`
	ShowHiddenExplores bool   `yaml:"show_hidden_explores"`
	ShowHiddenFields   bool   `yaml:"show_hidden_fields"`
	Project            string `yaml:"project"`
	Location           string `yaml:"location"`
	QuotaProject       string `yaml:"quotaProject"`
	SessionLength      int64  `yaml:"sessionLength"`
	OAuthBaseURL       string `yaml:"oauth_base_url"`
	OAuthClientID      string `yaml:"oauth_client_id"`
	OAuthClientSecret  string `yaml:"oauth_client_secret"`
	OAuthTokenEndpoint string `yaml:"oauth_token_endpoint"`
	OAuthScopes        string `yaml:"oauth_scopes"` // comma-separated; defaults to "cors_api"
}

func (r Config) SourceConfigType() string {
	return SourceType
}

// Initialize initializes a Looker Source instance.
func (r Config) Initialize(ctx context.Context, tracer trace.Tracer) (sources.Source, error) {
	logger, err := util.LoggerFromContext(ctx)
	if err != nil {
		return nil, fmt.Errorf("unable to get logger from ctx: %s", err)
	}

	userAgent, err := util.UserAgentFromContext(ctx)
	if err != nil {
		return nil, err
	}

	duration, err := time.ParseDuration(r.Timeout)
	if err != nil {
		return nil, fmt.Errorf("unable to parse Timeout string as time.Duration: %s", err)
	}

	if !r.SslVerification {
		logger.WarnContext(ctx, "Insecure HTTP is enabled for Looker source %s. TLS certificate verification is skipped.\n", r.Name)
	}
	cfg := rtl.ApiSettings{
		AgentTag:     userAgent,
		BaseUrl:      r.BaseURL,
		ApiVersion:   "4.0",
		VerifySsl:    r.SslVerification,
		Timeout:      int32(duration.Seconds()),
		ClientId:     r.ClientId,
		ClientSecret: r.ClientSecret,
	}

	var tokenSource oauth2.TokenSource
	tokenSource, _ = initGoogleCloudConnection(ctx)

	s := &Source{
		Config:              r,
		ApiSettings:         &cfg,
		TokenSource:         tokenSource,
		AuthTokenHeaderName: "Authorization",
	}

	// Validate OAuth proxy config. When oauth_base_url is set the proxy advertises
	// the standard Authorization header, so oauth_client_id is required and
	// use_client_oauth must be "true" (a custom auth header or disabled client
	// OAuth would make the advertised flow fail at tool invocation).
	if r.OAuthBaseURL != "" {
		if r.OAuthClientID == "" {
			return nil, fmt.Errorf("oauth_client_id is required when oauth_base_url is set")
		}
		if strings.ToLower(strings.TrimSpace(r.UseClientOAuth)) != "true" {
			return nil, fmt.Errorf("oauth_base_url requires use_client_oauth: 'true' (the OAuth proxy uses the Authorization header); a custom header or disabled value is not supported")
		}
	}

	if !clientOAuthEnabled(r.UseClientOAuth) {
		if r.ClientId == "" || r.ClientSecret == "" {
			return nil, fmt.Errorf("client_id and client_secret need to be specified")
		}
		s.Client = v4.NewLookerSDK(rtl.NewAuthSession(cfg))
		resp, err := s.Client.Me("", s.ApiSettings)
		if err != nil {
			return nil, fmt.Errorf("incorrect settings: %w", err)
		}
		logger.DebugContext(ctx, fmt.Sprintf("logged in as %s %s", *resp.FirstName, *resp.LastName))
	} else {
		if v := strings.TrimSpace(r.UseClientOAuth); strings.ToLower(v) != "true" {
			s.AuthTokenHeaderName = v
		}
		logger.DebugContext(ctx, fmt.Sprintf("Using AuthTokenHeaderName: %s", s.AuthTokenHeaderName))
	}

	return s, nil

}

var _ sources.Source = &Source{}
var _ sources.OAuthProvider = &Source{}
var _ sources.OAuthProxySource = &Source{}

type Source struct {
	Config
	Client              *v4.LookerSDK
	ApiSettings         *rtl.ApiSettings
	TokenSource         oauth2.TokenSource
	AuthTokenHeaderName string

	tokenCacheMu sync.Mutex
	tokenCache   map[string]time.Time // sha256(auth header) -> validation expiry

	hostURLMu       sync.RWMutex
	cachedHostURL   string
	lastFetchTime   time.Time
	lastFetchFailed bool
	lastFetchErr    error
	hostURLGroup    singleflight.Group
}

func (s *Source) IsReadOnly() bool {
	return false
}

// oauthTokenCacheTTL bounds how long a validated OAuth token is trusted before
// it is re-checked against Looker. oauthTokenCacheMax caps the cache size.
const (
	oauthTokenCacheTTL = 5 * time.Minute
	oauthTokenCacheMax = 1024
)

func (s *Source) SourceType() string {
	return SourceType
}

func (s *Source) ToConfig() sources.SourceConfig {
	return s.Config
}

// OAuthProviderConfig returns the OAuth proxy configuration if the source is configured
// for client OAuth with an OAuth base URL. Returns nil if not applicable.
func (s *Source) OAuthProviderConfig() *sources.OAuthConfig {
	if !s.UseClientAuthorization() || s.OAuthBaseURL == "" {
		return nil
	}
	var scopes []string
	for _, sc := range strings.Split(s.OAuthScopes, ",") {
		if t := strings.TrimSpace(sc); t != "" {
			scopes = append(scopes, t)
		}
	}
	if len(scopes) == 0 {
		// "cors_api" is the default Looker scope for CORS-enabled API access,
		// required by browser-based OAuth flows against Looker instances.
		scopes = []string{"cors_api"}
	}
	oauthBase := strings.TrimRight(s.OAuthBaseURL, "/")
	// Read the config field explicitly: the OAuthTokenEndpoint method (upstream's
	// sources.OAuthProxySource) shadows the promoted Config field of the same name.
	tokenEndpoint := s.Config.OAuthTokenEndpoint
	if tokenEndpoint == "" {
		tokenEndpoint = strings.TrimRight(s.BaseURL, "/") + "/api/token"
	}
	return &sources.OAuthConfig{
		AuthorizeEndpoint: oauthBase + "/auth",
		TokenEndpoint:     tokenEndpoint,
		ClientID:          s.OAuthClientID,
		ClientSecret:      s.OAuthClientSecret,
		Scopes:            scopes,
		VerifySSL:         s.SslVerification,
	}
}

// ValidateOAuthToken verifies the access token by calling the Looker API as the
// token's user. authHeader is the full "Bearer <token>" Authorization header
// value, matching what GetLookerSDK forwards upstream. Results are cached for a
// short TTL to bound upstream calls. Implements sources.OAuthTokenValidator.
func (s *Source) ValidateOAuthToken(ctx context.Context, authHeader string) error {
	if authHeader == "" {
		return fmt.Errorf("empty access token")
	}
	now := time.Now()
	// Key the cache by a hash so raw bearer tokens aren't held in memory.
	key := hashToken(authHeader)

	s.tokenCacheMu.Lock()
	if exp, ok := s.tokenCache[key]; ok && now.Before(exp) {
		s.tokenCacheMu.Unlock()
		return nil
	}
	s.tokenCacheMu.Unlock()

	sdk, err := s.GetLookerSDK(ctx, authHeader)
	if err != nil {
		return fmt.Errorf("unable to build Looker session for token validation: %w", err)
	}
	if _, err := sdk.Me("", s.LookerApiSettings()); err != nil {
		return fmt.Errorf("token rejected by Looker: %w", err)
	}

	s.tokenCacheMu.Lock()
	defer s.tokenCacheMu.Unlock()
	if s.tokenCache == nil {
		s.tokenCache = make(map[string]time.Time)
	}
	for t, e := range s.tokenCache {
		if !now.Before(e) {
			delete(s.tokenCache, t)
		}
	}
	if len(s.tokenCache) >= oauthTokenCacheMax {
		// Still at capacity after evicting expired entries: reset rather than
		// track LRU. Cheap and rare.
		s.tokenCache = make(map[string]time.Time)
	}
	s.tokenCache[key] = now.Add(oauthTokenCacheTTL)
	return nil
}

func hashToken(authHeader string) string {
	sum := sha256.Sum256([]byte(authHeader))
	return hex.EncodeToString(sum[:])
}

func (s *Source) UseClientAuthorization() bool {
	return clientOAuthEnabled(s.UseClientOAuth)
}

// clientOAuthEnabled reports whether use_client_oauth enables client OAuth.
// An empty/whitespace value or "false" disables it (uses the configured
// service-account credentials); any other value enables it.
func clientOAuthEnabled(useClientOAuth string) bool {
	v := strings.ToLower(strings.TrimSpace(useClientOAuth))
	return v != "" && v != "false"
}

// ClientOAuthEnabled implements sources.OAuthProxySource. It reports whether
// this Looker source is configured for per-request, browser-supplied OAuth
// access tokens (use_client_oauth), as opposed to a single client_id/secret
// credential shared by the whole toolbox process.
func (s *Source) ClientOAuthEnabled() bool {
	return s.UseClientAuthorization()
}

// OAuthAuthorizationEndpoint implements sources.OAuthProxySource. Looker's
// authorization endpoint lives at /auth under the instance's base URL.
func (s *Source) OAuthAuthorizationEndpoint() string {
	return strings.TrimSuffix(s.BaseURL, "/") + "/auth"
}

// OAuthTokenEndpoint implements sources.OAuthProxySource. Looker's token
// endpoint lives at /api/token under the instance's base URL.
func (s *Source) OAuthTokenEndpoint() string {
	return strings.TrimSuffix(s.BaseURL, "/") + "/api/token"
}

func (s *Source) GetAuthTokenHeaderName() string {
	return s.AuthTokenHeaderName
}

func (s *Source) GoogleCloudProject() string {
	return s.Project
}

func (s *Source) GoogleCloudLocation() string {
	return s.Location
}

func (s *Source) GoogleCloudQuotaProject() string {
	return s.QuotaProject
}

func (s *Source) GoogleCloudTokenSource() oauth2.TokenSource {
	return s.TokenSource
}

func (s *Source) GoogleCloudTokenSourceWithScope(ctx context.Context, scope string) (oauth2.TokenSource, error) {
	return google.DefaultTokenSource(ctx, scope)
}

func (s *Source) LookerClient() *v4.LookerSDK {
	return s.Client
}

func (s *Source) LookerApiSettings() *rtl.ApiSettings {
	return s.ApiSettings
}

func (s *Source) LookerShowHiddenFields() bool {
	return s.ShowHiddenFields
}

func (s *Source) LookerShowHiddenModels() bool {
	return s.ShowHiddenModels
}

func (s *Source) LookerShowHiddenExplores() bool {
	return s.ShowHiddenExplores
}

func (s *Source) LookerSessionLength() int64 {
	return s.SessionLength
}

// Make types for RoundTripper
type transportWithAuthHeader struct {
	Base      http.RoundTripper
	AuthToken string
	clientIP  string
}

func (t *transportWithAuthHeader) RoundTrip(req *http.Request) (*http.Response, error) {
	req.Header.Set("x-looker-appid", "go-sdk")
	req.Header.Set("Authorization", t.AuthToken)
	if t.clientIP != "" {
		req.Header.Set("X-Forwarded-For", t.clientIP)
		req.Header.Set("X-Real-IP", t.clientIP)
	}
	return t.Base.RoundTrip(req)
}

func (s *Source) GetLookerSDK(ctx context.Context, accessToken string) (*v4.LookerSDK, error) {
	if s.UseClientAuthorization() {
		if accessToken == "" {
			return nil, fmt.Errorf("no access token supplied with request")
		}

		clientIP, _ := util.ClientIPFromContext(ctx)

		session := rtl.NewAuthSession(*s.LookerApiSettings())
		// Configure base transport with TLS
		transport := &http.Transport{
			TLSClientConfig: &tls.Config{
				InsecureSkipVerify: !s.LookerApiSettings().VerifySsl,
			},
		}

		// Build transport for end user token
		session.Client = http.Client{
			Transport: &transportWithAuthHeader{
				Base:      transport,
				AuthToken: accessToken,
				clientIP:  clientIP,
			},
		}
		// return SDK with new Transport
		return v4.NewLookerSDK(session), nil
	}

	if s.LookerClient() == nil {
		return nil, fmt.Errorf("client id or client secret not valid")
	}
	return s.LookerClient(), nil
}

func initGoogleCloudConnection(ctx context.Context) (oauth2.TokenSource, error) {
	cred, err := google.FindDefaultCredentials(ctx, geminidataanalytics.DefaultAuthScopes()...)
	if err != nil {
		return nil, fmt.Errorf("failed to find default Google Cloud credentials with scope %q: %w", geminidataanalytics.DefaultAuthScopes(), err)
	}

	return cred.TokenSource, nil
}

func (s *Source) GetHostURL(ctx context.Context, sdk *v4.LookerSDK) (string, error) {
	defaultURL := strings.TrimSuffix(s.ApiSettings.BaseUrl, "/")

	if sdk == nil {
		return defaultURL, nil
	}

	// 1. Fast path: Read lock to check cache TTL
	s.hostURLMu.RLock()
	if !s.lastFetchFailed && !s.lastFetchTime.IsZero() && time.Since(s.lastFetchTime) < 10*time.Minute {
		urlStr := s.cachedHostURL
		s.hostURLMu.RUnlock()
		return urlStr, nil
	}
	if s.lastFetchFailed && time.Since(s.lastFetchTime) < time.Minute {
		urlStr := s.cachedHostURL
		if urlStr == "" {
			urlStr = defaultURL
		}
		err := s.lastFetchErr
		s.hostURLMu.RUnlock()
		return urlStr, err
	}
	s.hostURLMu.RUnlock()

	// 2. Slow path: Use singleflight to deduplicate concurrent network calls
	res, err, _ := s.hostURLGroup.Do("get_host_url", func() (any, error) {
		// Double check within singleflight callback if another thread updated cache just before us
		s.hostURLMu.RLock()
		if !s.lastFetchFailed && !s.lastFetchTime.IsZero() && time.Since(s.lastFetchTime) < 10*time.Minute {
			urlStr := s.cachedHostURL
			s.hostURLMu.RUnlock()
			return urlStr, nil
		}
		if s.lastFetchFailed && time.Since(s.lastFetchTime) < time.Minute {
			urlStr := s.cachedHostURL
			if urlStr == "" {
				urlStr = defaultURL
			}
			err := s.lastFetchErr
			s.hostURLMu.RUnlock()
			return urlStr, err
		}
		s.hostURLMu.RUnlock()

		logger, err := util.LoggerFromContext(ctx)
		if err != nil {
			return defaultURL, err
		}

		// Perform network call outside of locks to prevent blocking concurrent readers
		versionInfo, err := sdk.Versions("", s.ApiSettings)
		if err != nil || versionInfo.WebServerUrl == nil || *versionInfo.WebServerUrl == "" {
			fetchErr := err
			if fetchErr == nil {
				fetchErr = fmt.Errorf("empty web_server_url in versions payload")
			}
			s.hostURLMu.Lock()
			s.lastFetchFailed = true
			s.lastFetchTime = time.Now()
			s.lastFetchErr = fetchErr
			// DO NOT overwrite s.cachedHostURL on transient errors; keep the stale valid URL for stale fallbacks
			s.hostURLMu.Unlock()

			if err != nil {
				logger.WarnContext(ctx, fmt.Sprintf("unable to retrieve host_url via versions, using stale/default fallback: %v", err))
			} else {
				logger.DebugContext(ctx, "versions web_server_url is empty, using stale/default fallback")
			}
			return "", fetchErr
		}

		// Validate the retrieved host_url is a valid absolute HTTP/HTTPS URL
		valURL := *versionInfo.WebServerUrl
		u, err := url.Parse(valURL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			parseErr := fmt.Errorf("invalid web_server_url format: %q", valURL)
			s.hostURLMu.Lock()
			s.lastFetchFailed = true
			s.lastFetchTime = time.Now()
			s.lastFetchErr = parseErr
			s.hostURLMu.Unlock()
			logger.WarnContext(ctx, fmt.Sprintf("invalid host_url setting retrieved %q, using stale/default fallback: %v", valURL, err))
			return "", parseErr
		}

		resolvedURL := strings.TrimSuffix(valURL, "/")

		s.hostURLMu.Lock()
		s.cachedHostURL = resolvedURL
		s.lastFetchTime = time.Now()
		s.lastFetchFailed = false
		s.lastFetchErr = nil
		s.hostURLMu.Unlock()

		logger.DebugContext(ctx, "successfully fetched and cached host_url: "+resolvedURL)
		return resolvedURL, nil
	})

	if err != nil {
		// If singleflight failed, return last known good cache, else defaultURL
		s.hostURLMu.RLock()
		defer s.hostURLMu.RUnlock()
		if s.cachedHostURL != "" {
			return s.cachedHostURL, err
		}
		return defaultURL, err
	}

	return res.(string), nil
}
