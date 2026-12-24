package model

import "time"

// TokenType defines a spec-compliant string token indicator profile (RFC 8693) [3.1].
type TokenType string

const (
	// Upstream/External Assertions
	TokenTypeIDToken     TokenType = "urn:ietf:params:oauth:token-type:id_token"
	TokenTypeAccessToken TokenType = "urn:ietf:params:oauth:token-type:access_token"

	// Legacy/Specialized Hint Profile Assertions
	TokenTypeRefreshToken TokenType = "urn:ietf:params:oauth:token-type:refresh_token"
	TokenTypeJWT          TokenType = "urn:ietf:params:oauth:token-type:jwt"
	TokenTypeSaml2        TokenType = "urn:ietf:params:oauth:token-type:saml2"
)

// JWKSCacheMaxAge is how long clients may keep a copy of the published key set without asking again (the max-age of the
// JWKS response). A new signing key is published at least this long before it signs.
const JWKSCacheMaxAge = 10 * time.Minute

// MaxSignedTokenLifetime is the longest an access or ID token may live. Profiles are validated against it, and a
// retired signing key has to keep verifying for at least this long, so it is defined once.
const MaxSignedTokenLifetime = 24 * time.Hour

const (
	AdminUIProfileName    = "sprezz_admin_ui_profile"
	AdminUIGroupName      = "sprezz_admin_ui_group"
	LocalAdminUIGroupName = "sprezz_local_admin_group"
	// ConsoleGroupPrefix starts the name of the application group, in the administrative tenant, that holds the console
	// client of one tenant (see ConsoleGroupName).
	ConsoleGroupPrefix      = "sprezz_admin_console_"
	AdminPartitionAliasName = "sprezz_admin"
	// AdminSSOAliasName is the alias of the system provider that points every tenant's console at the admin tenant.
	// Provider aliases are unique per tenant (idp_hint resolves by alias alone), so no other provider can take it.
	AdminSSOAliasName         = "admin-sso"
	ContentTypeFormUrlEncoded = "application/x-www-form-urlencoded"
	ContentTypeJSON           = "application/json; charset=utf-8"
	ContentTypeHTML           = "text/html; charset=utf-8"
	ContentTypePlainText      = "text/plain; charset=utf-8"
	CookieSessionNameProd     = "__Host-spz_session"
	CookieSessionNameDev      = "spz_session"
	HeaderContentType         = "Content-Type"
	HeaderHxPushUrl           = "HX-Push-Url"
	HeaderHxRedirect          = "HX-Redirect"
	HeaderHxRequest           = "HX-Request"
	HeaderHxTrigger           = "HX-Trigger"
	HeaderXForwardedProto     = "X-Forwarded-Proto"
	SchemeHttp                = "http"
	SchemeHttps               = "https"
	URIPrefixPAR              = "urn:ietf:params:oauth:request_uri:"
)
