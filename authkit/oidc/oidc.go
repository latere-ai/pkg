// SPDX-FileCopyrightText: 2026 Latere AI
// SPDX-License-Identifier: Apache-2.0

// Package oidc is the OAuth 2.0 / OIDC relying party for Latere services.
//
// [Provider] is one issuer: endpoints, keys, and a [ClaimsMapper] that turns
// verified claims into a [User]. [NewProvider] discovers a standard
// issuer (Latere auth, Keycloak, Google, Cognito) and drives the
// Authorization Code + PKCE flow against it with ID-token verification.
// Authentication is portable; authorization is not, so role mapping is the
// mapper's job and an application decides access from the result.
//
// [Client] is the Latere auth service surface built on a Provider:
// encrypted cookie sessions, token refresh, the shared /me assembly, org
// switching, the device-code flow, and the login, callback, and logout
// handlers.
//
// Usage:
//
//	cfg := oidc.LoadConfig()
//	client := oidc.New(cfg)
//	if client == nil {
//	    // auth not configured, run without login
//	}
//
// Token verification pins RS256 through authkit/jwt. An issuer configured for
// ES256 or PS256 is not supported here.
package oidc

import (
	"cmp"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"latere.ai/x/pkg/otel"

	"golang.org/x/oauth2"

	"latere.ai/x/pkg/authkit"
	"latere.ai/x/pkg/envutil"
)

const (
	SessionCookieName = "__Host-latere-session-v2"
	FlowCookieName    = "__Host-latere-flow"
	SessionMaxAge     = 86400 // 24 hours
	FlowMaxAge        = 600   // 10 minutes
)

// User is a signed-in principal plus the profile a page renders: the
// authkit.Identity (Sub, Email, OrgID, Roles, ClientID) with the OIDC "name"
// and "picture" claims. It is
// what /userinfo decodes into, what the session cookie stores, and what a
// ClaimsMapper returns for a non-Latere issuer.
//
// Raw carries the verified ID-token claims for a provider that needs a claim
// this struct does not name. It is never stored in the cookie.
type User struct {
	authkit.Identity
	Name        string         `json:"name"`
	Picture     string         `json:"picture"`
	DisplayName string         `json:"display_name,omitempty"` // preferred render name, falls back to Name
	Raw         map[string]any `json:"-"`
}

// Session holds tokens and user info stored in the encrypted session cookie.
//
// Expiry is the access-token expiry. SessionExpiry is the (longer) dashboard
// session lifetime — distinct from the access token, so the server can keep
// reading the refresh token to renew access tokens until the session itself
// lapses. SessionExpiry is only populated when the client sets Config.SessionTTL;
// otherwise the cookie's MaxAge tracks SessionMaxAge as before.
type Session struct {
	AccessToken   string    `json:"at"`
	RefreshToken  string    `json:"rt"`
	Expiry        time.Time `json:"exp"`
	User          User      `json:"u"`
	IssuedAt      time.Time `json:"iat,omitzero"`  // access-token issued-at (only when SessionTTL is set)
	SessionExpiry time.Time `json:"sexp,omitzero"` // dashboard session expiry, distinct from Expiry
}

// FlowState holds PKCE and state params during the OAuth authorization flow.
type FlowState struct {
	CodeVerifier string `json:"cv"`
	State        string `json:"st"`
	ReturnTo     string `json:"rt"`
	// Nonce binds the ID token returned by the exchange to this login;
	// HandleCallback rejects an ID token that carries any other value.
	Nonce string `json:"nc,omitempty"`
	// Silent marks a login that asked the issuer for prompt=none: one the
	// person did not start, which signs them in only when they are already
	// signed in at the issuer. HandleCallback answers its refusal by going
	// back to ReturnTo as if nothing was tried.
	Silent bool `json:"sl,omitzero"`
}

// Config holds auth integration configuration.
type Config struct {
	AuthURL      string // base URL of the auth service, e.g. https://auth.latere.ai
	ClientID     string
	ClientSecret string
	RedirectURL  string // callback URL, e.g. https://app.latere.ai/callback
	CookieKey    string // encryption key for cookies (hex or raw string)

	// Audience requested on /authorize. Empty for a client that acts for
	// a person: the issuer addresses the login token to itself, and the
	// client reaches every product with an actor token ([Client.ActorToken]).
	// Set only when this client is a service whose own token is meant for
	// one other service and the issuer registered it to receive that.
	Audience string

	// Scopes requested on /authorize. When empty, defaults to
	// ["openid", "email", "profile"] — the minimum needed for the
	// /userinfo claims this package surfaces. Set explicitly to
	// request additional scopes (offline_access for refresh tokens,
	// or product-specific scopes the relying party gates on).
	Scopes []string

	// CookieName overrides the session cookie name. Defaults to
	// [SessionCookieName]. Set this only when a relying party needs a
	// non-default name; note the "__Host-" prefix requires Secure cookies.
	CookieName string

	// SessionTTL sets the dashboard session lifetime. When zero (the
	// default), the session cookie's MaxAge tracks SessionMaxAge and no
	// SessionExpiry is stamped — byte-for-byte the legacy behavior. When
	// positive, the cookie MaxAge derives from a SessionExpiry stamped at
	// now+SessionTTL, so access tokens can be refreshed server-side until
	// the longer session expires.
	SessionTTL time.Duration

	// InsecureCookies drops the Secure flag from cookies, for local/dev
	// over plain HTTP. Defaults false (Secure stays set). Incompatible with
	// a "__Host-" cookie name, which browsers reject without Secure.
	InsecureCookies bool
}

// Client is the OIDC Relying Party for a latere-ai service.
type Client struct {
	cfg       Config
	provider  *Provider
	cookieKey [32]byte
	actors    actorCache
	refreshes refreshGroup
}

// LoadConfig reads auth configuration from environment variables.
//
// AUTH_INSECURE_COOKIES drops the Secure flag (and lets a non-"__Host-" cookie
// name work) for local development of a service pointed at a remote IDP over
// plain HTTP. It must never be set in production.
func LoadConfig() Config {
	return LoadConfigWithPrefix("")
}

// LoadConfigWithPrefix reads the same variables as [LoadConfig], consulting
// "<PREFIX>_AUTH_*" before the plain "AUTH_*" name, one variable at a time:
// a prefixed URL beside an unprefixed client id yields the prefixed URL and
// the plain client id. An empty prefix is [LoadConfig].
//
// It exists for a cutover: a relying party whose deploy still carries a
// legacy per-product prefix migrates to the unified names one variable at a
// time, then drops the prefix.
func LoadConfigWithPrefix(prefix string) Config {
	env := func(name string) string {
		if prefix != "" {
			if v := os.Getenv(prefix + "_" + name); v != "" {
				return v
			}
		}
		return os.Getenv(name)
	}
	return Config{
		AuthURL:         cmp.Or(env("AUTH_URL"), "https://auth.latere.ai"),
		ClientID:        env("AUTH_CLIENT_ID"),
		ClientSecret:    env("AUTH_CLIENT_SECRET"),
		RedirectURL:     env("AUTH_REDIRECT_URL"),
		CookieKey:       env("AUTH_COOKIE_KEY"),
		Audience:        env("AUTH_AUDIENCE"),
		Scopes:          authkit.SplitScopes(env("AUTH_SCOPES")),
		InsecureCookies: envutil.IsTruthy(env("AUTH_INSECURE_COOKIES")),
	}
}

// Enabled returns true if the required configuration is present.
//
// ClientID is always required. The browser-based authorization-code + PKCE
// flow needs a RedirectURL; the client secret is OPTIONAL because PKCE (S256)
// secures the code exchange — a public client sends no secret, a confidential
// client sends one when present. A client with neither RedirectURL nor secret
// is device-code-only (RFC 8628): DeviceAuth and DeviceAccessToken work without
// either; the cookie helpers and HandleLogin fail loudly at use time if called
// against such a client.
func (c Config) Enabled() bool {
	return c.ClientID != ""
}

// New creates a new OIDC Client. Returns nil if the config is not enabled, or
// if a browser-mode public client (no client secret) is configured without an
// AUTH_COOKIE_KEY — see the cookie-key handling below.
func New(cfg Config) *Client {
	if !cfg.Enabled() {
		slog.Info("oidc: disabled (AUTH_CLIENT_ID not set)")
		return nil
	}

	if cfg.CookieName == "" {
		cfg.CookieName = SessionCookieName
	}
	scopes := cfg.Scopes
	if len(scopes) == 0 {
		scopes = []string{"openid", "email", "profile"}
	}

	// Public clients (no secret) authenticate to the token endpoint by sending
	// client_id in the request body and no Authorization header. AuthStyleInHeader
	// would emit "Basic base64(client_id:)" — an empty-secret client_secret_basic
	// attempt the auth server treats as a (failed) confidential auth. Confidential
	// clients keep client_secret_basic (set auth style explicitly, never
	// AuthStyleAutoDetect — see INTEGRATION.md).
	authStyle := oauth2.AuthStyleInHeader
	if cfg.ClientSecret == "" {
		authStyle = oauth2.AuthStyleInParams
	}

	// The auth service's layout is fixed, so the provider is built from it
	// directly rather than discovered: New stays synchronous and needs no
	// network to construct a client.
	c := &Client{
		cfg:    cfg,
		actors: actorCache{now: time.Now},
		provider: newProvider(&oauth2.Config{
			ClientID:     cfg.ClientID,
			ClientSecret: cfg.ClientSecret,
			RedirectURL:  cfg.RedirectURL,
			Endpoint: oauth2.Endpoint{
				AuthURL:       cfg.AuthURL + "/authorize",
				TokenURL:      cfg.AuthURL + "/token",
				DeviceAuthURL: cfg.AuthURL + "/device/code",
				AuthStyle:     authStyle,
			},
			Scopes: scopes,
		}, cfg.AuthURL, cfg.AuthURL+"/.well-known/jwks.json", issuerClient(), LatereMapper{}),
	}

	// Cookie key + startup log only matter for relying parties using
	// the browser-based session helpers; a device-only client (no
	// RedirectURL) skips both so a CLI invocation doesn't dump a
	// warning + info line on every run.
	browserMode := cfg.RedirectURL != ""
	if browserMode {
		switch {
		case cfg.CookieKey != "":
			if key, err := hex.DecodeString(cfg.CookieKey); err == nil && len(key) >= 16 {
				c.cookieKey = sha256.Sum256(key)
			} else {
				c.cookieKey = sha256.Sum256([]byte(cfg.CookieKey))
			}
		case cfg.ClientSecret != "":
			// Confidential client without an explicit cookie key: derive from the
			// secret for backward compatibility, but warn — AUTH_COOKIE_KEY should
			// be set explicitly.
			slog.Warn("oidc: AUTH_COOKIE_KEY not set, deriving cookie key from client secret — set AUTH_COOKIE_KEY explicitly")
			c.cookieKey = sha256.Sum256([]byte(cfg.ClientSecret))
		default:
			// Public client with no cookie key: refuse. There is no secret to
			// derive from, and proceeding would encrypt every session cookie
			// under sha256("") — a fixed, publicly-known key. Fail closed.
			slog.Error("oidc: browser mode requires AUTH_COOKIE_KEY for a public client (no client secret to derive a key from)")
			return nil
		}
		slog.Info("oidc: enabled", "auth_url", cfg.AuthURL, "client_id", cfg.ClientID, "public", cfg.ClientSecret == "")
	}
	return c
}

// AuthURL returns the auth service base URL.
func (c *Client) AuthURL() string {
	return c.cfg.AuthURL
}

// --- PKCE and state ---

// GenerateVerifier creates a PKCE code verifier for [Client.AuthCodeURL] and
// [Provider.AuthCodeURL] alike.
func GenerateVerifier() string {
	return oauth2.GenerateVerifier()
}

// GenerateState creates a random state parameter for CSRF protection.
func GenerateState() string {
	return rand.Text()
}

// --- OAuth2 operations ---

// AuthCodeURL returns the URL to redirect the user to for authorization.
// The verifier is used to derive the S256 challenge automatically.
func (c *Client) AuthCodeURL(state, verifier string) string {
	return c.AuthCodeURLWithOpts(state, verifier, nil)
}

// AuthCodeURLWithOpts returns the authorize URL with additional
// extension parameters appended as-is. Use for non-standard hints the
// auth service understands — e.g. org_id to scope the resulting token
// to a specific organization, or login_hint to preselect an identity
// provider. Standard OAuth parameters (response_type, scope, state,
// code_challenge, redirect_uri) are already handled; do not pass them
// here.
//
// Each value becomes a single oauth2.SetAuthURLParam so unknown keys
// round-trip through to the auth server unchanged.
func (c *Client) AuthCodeURLWithOpts(state, verifier string, extra url.Values) string {
	return c.authCodeURL(state, "", verifier, extra)
}

// authCodeURL is AuthCodeURLWithOpts with the ID-token nonce HandleLogin
// binds into the flow cookie.
func (c *Client) authCodeURL(state, nonce, verifier string, extra url.Values) string {
	var opts []oauth2.AuthCodeOption
	// A login that names no audience gets a token addressed to the issuer,
	// which is what a client acting for a person holds; the audience is
	// sent only when the configuration asks for another.
	if c.cfg.Audience != "" {
		opts = append(opts, oauth2.SetAuthURLParam("audience", c.cfg.Audience))
	}
	opts = append(opts, authURLParams(extra)...)
	return c.provider.AuthCodeURL(state, nonce, verifier, opts...)
}

// authURLParams converts extra query values into oauth2 auth-URL options. It
// forwards every present key, including empty-string values: callers rely on
// passing signals like org_id="" which the auth service interprets as "clear
// the active org" — silently dropping it would turn the switch-to-personal UX
// into a no-op. Shared by AuthCodeURLWithOpts and DeviceAuth so the two flows
// cannot drift on this presence-sensitive handling.
func authURLParams(extra url.Values) []oauth2.AuthCodeOption {
	var opts []oauth2.AuthCodeOption
	for k, vs := range extra {
		if len(vs) == 0 {
			opts = append(opts, oauth2.SetAuthURLParam(k, ""))
			continue
		}
		for _, v := range vs {
			opts = append(opts, oauth2.SetAuthURLParam(k, v))
		}
	}
	return opts
}

// Exchange trades an authorization code for tokens using the PKCE verifier.
func (c *Client) Exchange(r *http.Request, code, verifier string) (*oauth2.Token, error) {
	return c.ExchangeContext(r.Context(), code, verifier)
}

// ExchangeContext is the context-only form of Exchange. Prefer this in
// non-HTTP-handler contexts (background workers, internal auth bridges)
// where threading a *http.Request just to pass its Context is awkward.
func (c *Client) ExchangeContext(ctx context.Context, code, verifier string) (*oauth2.Token, error) {
	return c.provider.Exchange(ctx, code, verifier)
}

// FetchUserInfo calls the auth service /userinfo endpoint.
func (c *Client) FetchUserInfo(r *http.Request, accessToken string) (*User, error) {
	return c.FetchUserInfoContext(r.Context(), accessToken)
}

// FetchUserInfoContext is the context-only form of FetchUserInfo.
// Same response handling; pick this when threading r is awkward.
func (c *Client) FetchUserInfoContext(ctx context.Context, accessToken string) (*User, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", c.cfg.AuthURL+"/userinfo", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)

	resp, err := httpDo(req)
	if err != nil {
		return nil, fmt.Errorf("userinfo request: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("userinfo returned %d", resp.StatusCode)
	}

	var u User
	if err := json.UnmarshalRead(resp.Body, &u, foreignJSON); err != nil {
		return nil, fmt.Errorf("decode userinfo: %w", err)
	}
	u.PrincipalType = authkit.PrincipalUser
	return &u, nil
}

// DeviceAuth initiates an RFC 8628 device authorization flow against
// the configured AuthURL. The caller renders the returned UserCode +
// VerificationURI to the user, then calls DeviceAccessToken to poll
// for approval. extra carries auth-server extension parameters
// (auth.latere.ai honors `org_id` to scope the resulting token).
//
// Use this for headless / CLI flows. Browser-based clients should
// use HandleLogin instead.
func (c *Client) DeviceAuth(ctx context.Context, extra url.Values) (*oauth2.DeviceAuthResponse, error) {
	return c.provider.DeviceAuth(ctx, authURLParams(extra)...)
}

// DeviceAccessToken polls the token endpoint with the device-code
// grant until the user approves, denies, or the code expires. RFC
// 8628 slow_down / authorization_pending semantics are honored by
// the underlying oauth2 client.
func (c *Client) DeviceAccessToken(ctx context.Context, da *oauth2.DeviceAuthResponse) (*oauth2.Token, error) {
	return c.provider.DeviceAccessToken(ctx, da)
}

// RefreshToken uses a refresh token to obtain a new access token. Each call
// is one grant at the issuer; the session reads ([Client.SessionFromRequest],
// [Client.BuildMe], [Client.UserFromRequest]) refresh through a path that
// spends a given refresh token at most once per process instead.
func (c *Client) RefreshToken(r *http.Request, refreshToken string) (*oauth2.Token, error) {
	return c.RefreshTokenContext(r.Context(), refreshToken)
}

// RefreshTokenContext is the context-only form of RefreshToken.
// Same flow; pick this when threading r is awkward.
func (c *Client) RefreshTokenContext(ctx context.Context, refreshToken string) (*oauth2.Token, error) {
	return c.provider.Refresh(ctx, refreshToken)
}

// issuerTimeout bounds one request to the issuer, for a caller whose context
// has no deadline. It is a variable for the tests.
var issuerTimeout = 10 * time.Second

// issuerClient is the client this package reaches an issuer with when it was
// not given one.
func issuerClient() *http.Client {
	hc := otel.HTTPClient()
	hc.Timeout = issuerTimeout
	return hc
}

// httpDo is a package-level variable for testability.
var httpDo = func(req *http.Request) (*http.Response, error) {
	return issuerClient().Do(req)
}

// --- Cookie helpers ---

// SetFlowState encrypts and writes the flow cookie.
func (c *Client) SetFlowState(w http.ResponseWriter, state *FlowState) error {
	return c.setCookie(w, FlowCookieName, state, FlowMaxAge)
}

// GetFlowState reads and decrypts the flow cookie.
func (c *Client) GetFlowState(r *http.Request) (*FlowState, error) {
	var state FlowState
	if err := c.getCookie(r, FlowCookieName, &state); err != nil {
		return nil, err
	}
	return &state, nil
}

// ClearFlowState expires the flow cookie.
func ClearFlowState(w http.ResponseWriter) {
	clearCookie(w, FlowCookieName, true)
}

// SetSession encrypts and writes the session cookie.
//
// With the default config (SessionTTL == 0) the cookie name is
// SessionCookieName and MaxAge is SessionMaxAge — unchanged from before. When
// SessionTTL is set, the cookie name is c.cfg.CookieName and MaxAge derives
// from the session's SessionExpiry (stamped here if absent, preserved if
// already set so a refresh never extends the window).
func (c *Client) SetSession(w http.ResponseWriter, sess *Session) error {
	maxAge := SessionMaxAge
	if c.cfg.SessionTTL > 0 {
		now := time.Now().UTC()
		exp := c.sessionExpiry(sess, now)
		sess.SessionExpiry = exp
		maxAge = max(int(exp.Sub(now).Seconds()), 1)
	}
	return c.setCookie(w, c.cfg.CookieName, sess, maxAge)
}

// sessionExpiry returns the dashboard session expiry for sess, preserving an
// already-stamped value so refreshes don't extend the window. Legacy sessions
// without one are bounded by their IssuedAt (or now) plus SessionTTL.
func (c *Client) sessionExpiry(sess *Session, now time.Time) time.Time {
	if !sess.SessionExpiry.IsZero() {
		return sess.SessionExpiry
	}
	base := sess.IssuedAt
	if base.IsZero() {
		base = now
	}
	return base.Add(c.cfg.SessionTTL)
}

// GetSession reads and decrypts the session cookie at the client's
// configured cookie name.
func (c *Client) GetSession(r *http.Request) (*Session, error) {
	return c.GetSessionByName(r, c.cfg.CookieName)
}

// GetSessionByName reads and decrypts the session cookie at the given name,
// ignoring the client's configured CookieName. Intended for cookie-name
// migrations: a relying party can try GetSession first and fall back to
// GetSessionByName for one or more legacy names during the cutover window,
// without constructing a second *Client.
func (c *Client) GetSessionByName(r *http.Request, name string) (*Session, error) {
	var sess Session
	if err := c.getCookie(r, name, &sess); err != nil {
		return nil, err
	}
	return &sess, nil
}

// ClearSession expires the default session cookie (__Host-latere-session, with
// Secure set). This package-level form is the public API for relying parties
// that clear a session without holding a *Client, such as an org-switch
// handler or a re-exported logout route. Clients configured with a custom
// cookie name must use the method below.
func ClearSession(w http.ResponseWriter) {
	clearCookie(w, SessionCookieName, true)
}

// ClearSession expires the session cookie using the client's configured cookie
// name and Secure setting, the form a relying party with a custom CookieName
// (e.g. "__myapp_session") must use.
func (c *Client) ClearSession(w http.ResponseWriter) {
	clearCookie(w, c.effectiveCookieName(c.cfg.CookieName), !c.cfg.InsecureCookies)
}

// clearFlowState expires the flow cookie honoring the client's InsecureCookies
// setting, the method-based companion to the package-level ClearFlowState. The
// browser flow over plain HTTP renames the cookie (see effectiveCookieName), so
// the callback must clear the same name it set.
func (c *Client) clearFlowState(w http.ResponseWriter) {
	clearCookie(w, c.effectiveCookieName(FlowCookieName), !c.cfg.InsecureCookies)
}

// effectiveCookieName drops the "__Host-"/"__Secure-" prefix when cookies are
// served insecurely (plain HTTP, local development). Browsers reject a cookie
// carrying those prefixes unless the Secure attribute is set, so a prefixed
// name under InsecureCookies would be silently discarded and break the flow.
func (c *Client) effectiveCookieName(name string) string {
	if !c.cfg.InsecureCookies {
		return name
	}
	name = strings.TrimPrefix(name, "__Host-")
	name = strings.TrimPrefix(name, "__Secure-")
	return name
}

// errNoCookieKey is returned by the cookie helpers when the client's cookie key
// was never derived (a device-only client built without a RedirectURL leaves it
// the all-zero array). Sealing a session under a fixed, publicly-known key must
// fail closed rather than mint a forgeable cookie.
var errNoCookieKey = errors.New("oidc: cookie helpers require a configured cookie key (client built without a RedirectURL)")

// maxCookieBytes is the most a browser stores for one cookie's name and
// value together. RFC 6265 asks for at least 4096, and Chrome and Firefox
// both stop there: a longer Set-Cookie is dropped without an error, so a
// session over it would leave the person signed out with nothing logged.
const maxCookieBytes = 4096

// errCookieTooLarge is setCookie's refusal of a cookie a browser would drop.
var errCookieTooLarge = errors.New("oidc: cookie exceeds the browser limit")

// cookieKeyConfigured reports whether a real cookie key was derived. A
// sha256-derived key is never all-zero, so the zero array unambiguously means
// "never configured".
func (c *Client) cookieKeyConfigured() bool {
	return c.cookieKey != [32]byte{}
}

func (c *Client) setCookie(w http.ResponseWriter, name string, v any, maxAge int) error {
	if !c.cookieKeyConfigured() {
		return errNoCookieKey
	}
	name = c.effectiveCookieName(name)
	data, err := json.Marshal(v, jsontext.AllowInvalidUTF8(true))
	if err != nil {
		return fmt.Errorf("marshal cookie %s: %w", name, err)
	}

	ciphertext, err := aesGCMEncrypt(c.cookieKey[:], data)
	if err != nil {
		return fmt.Errorf("encrypt cookie %s: %w", name, err)
	}

	value := base64.RawURLEncoding.EncodeToString(ciphertext)
	if size := len(name) + len(value); size > maxCookieBytes {
		return fmt.Errorf("%w: %s is %d bytes, the limit is %d", errCookieTooLarge, name, size, maxCookieBytes)
	}

	http.SetCookie(w, &http.Cookie{
		Name:     name,
		Value:    value,
		Path:     "/",
		MaxAge:   maxAge,
		HttpOnly: true,
		Secure:   !c.cfg.InsecureCookies,
		SameSite: http.SameSiteLaxMode,
	})
	return nil
}

func (c *Client) getCookie(r *http.Request, name string, v any) error {
	if !c.cookieKeyConfigured() {
		return errNoCookieKey
	}
	name = c.effectiveCookieName(name)
	cookie, err := r.Cookie(name)
	if err != nil {
		if errors.Is(err, http.ErrNoCookie) {
			return fmt.Errorf("cookie %s not found", name)
		}
		return fmt.Errorf("read cookie %s: %w", name, err)
	}

	ciphertext, err := base64.RawURLEncoding.DecodeString(cookie.Value)
	if err != nil {
		return fmt.Errorf("decode cookie %s: %w", name, err)
	}

	plaintext, err := aesGCMDecrypt(c.cookieKey[:], ciphertext)
	if err != nil {
		return fmt.Errorf("decrypt cookie %s: %w", name, err)
	}

	if err := json.Unmarshal(plaintext, v); err != nil {
		return fmt.Errorf("unmarshal cookie %s: %w", name, err)
	}
	return nil
}

func clearCookie(w http.ResponseWriter, name string, secure bool) {
	http.SetCookie(w, &http.Cookie{
		Name:     name,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		Expires:  time.Unix(0, 0),
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteLaxMode,
	})
}

// --- AES-GCM (same pattern as auth service) ---

// Package-level function variables for testability (see otel package).
var aesGCMEncrypt = defaultAESGCMEncrypt

func defaultAESGCMEncrypt(key, plaintext []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	nonce := make([]byte, gcm.NonceSize())
	rand.Read(nonce)

	return gcm.Seal(nonce, nonce, plaintext, nil), nil
}

func aesGCMDecrypt(key, ciphertext []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	nonceSize := gcm.NonceSize()
	if len(ciphertext) < nonceSize {
		return nil, fmt.Errorf("ciphertext too short")
	}

	nonce, ct := ciphertext[:nonceSize], ciphertext[nonceSize:]
	return gcm.Open(nil, nonce, ct, nil)
}

// foreignJSON reads documents served by identity providers we do not run
// (userinfo, discovery): duplicate names, invalid UTF-8 and any letter case
// are accepted.
var foreignJSON = json.JoinOptions(
	jsontext.AllowDuplicateNames(true),
	jsontext.AllowInvalidUTF8(true),
	json.MatchCaseInsensitiveNames(true),
)
