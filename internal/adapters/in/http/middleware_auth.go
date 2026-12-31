package http

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"strings"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"

	"github.com/google/uuid"
)

type ContextKey string

const (
	TenantContextKey   ContextKey = "spz_tenant_context"
	TenantIDContextKey ContextKey = "spz_tenant_id_context"
	AppContextKey      ContextKey = "spz_app_context"
	ProfileContextKey  ContextKey = "spz_profile_context"
	GroupContextKey    ContextKey = "spz_group_context"
	ClientAuthFlagKey  ContextKey = "spz_client_authenticated"
	ClientIDContextKey ContextKey = "spz_client_id"
)

type MiddlewareProvider struct {
	storage port.Storage
	crypto  port.Crypto
	rates   *rateGate
}

func NewMiddlewareProvider(s port.Storage, c port.Crypto) *MiddlewareProvider {
	return &MiddlewareProvider{storage: s, crypto: c}
}

// WithRateGate gives the middleware the limiter that bounds failed client authentication.
func (m *MiddlewareProvider) WithRateGate(g *rateGate) *MiddlewareProvider {
	m.rates = g
	return m
}

func (m *MiddlewareProvider) ClientAuthMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// 1. Resolve Multi-Tenant Perimeter via pre-assigned context
		tenantIDVal := r.Context().Value(TenantIDContextKey) // Uses your existing tenant key anchor
		tenantUUID, ok := tenantIDVal.(uuid.UUID)
		if !ok || tenantUUID == uuid.Nil {
			m.writeJSONError(w, http.StatusBadRequest, "invalid_request", port.ErrTenantNotFound.Error())
			return
		}

		// Parse form parameters up front to safely support Form POST evaluation checks. A body that the gate cut off while
		// it was read (a chunked one, with no declared length) is refused as too large and not read on: treating it as a
		// form with no client_id would answer 400 for the wrong reason. Any other parse error is left to the handler, which
		// parses the same form again and reports it.
		if err := r.ParseForm(); err != nil && isBodyTooLarge(err) {
			m.writeJSONError(w, http.StatusRequestEntityTooLarge, "invalid_request", messageBodyTooLarge)
			return
		}

		var clientID, clientSecret string
		detectedMethod := model.AuthMethodNone

		// Track A: Evaluate standard HTTP Basic Authentication Headers
		authHeader := r.Header.Get("Authorization")
		if strings.HasPrefix(authHeader, "Basic ") {
			payload, err := base64.StdEncoding.DecodeString(authHeader[6:])
			if err == nil {
				pair := strings.SplitN(string(payload), ":", 2)
				if len(pair) == 2 {
					clientID = pair[0]
					clientSecret = pair[1]
					detectedMethod = model.AuthMethodClientSecretBasic
				}
			}
		}

		// Track B: Fall back to checking inline Form POST parameters if basic auth header is absent
		if detectedMethod == model.AuthMethodNone {
			clientID = r.Form.Get("client_id")
			clientSecret = r.Form.Get("client_secret")
			if clientSecret != "" {
				detectedMethod = model.AuthMethodClientSecretPost
			}
		}

		if clientID == "" {
			clientID = r.Form.Get("client_id")
		}

		if clientID == "" {
			m.writeJSONError(w, http.StatusBadRequest, "invalid_request", "missing client identifier")
			return
		}

		// Failed authentication is limited per address and client; a success is never counted, so a busy client is not
		// slowed by its own traffic. The check is made before the secret is compared, so a refused attacker costs us no
		// hashing either.
		failureKey := keyOf("client_auth_failure", tenantUUID.String(), m.rates.address(r), clientID)
		if ok, wait := m.rates.within(r.Context(), "client_auth_failure", failureKey, m.rates.rules().ClientAuthFailure); !ok {
			refuseJSON(w, wait)
			return
		}

		// 2. Fetch target application metrics from relational storage CTE cache rows
		app, profile, group, err := m.storage.GetApplicationByClientID(r.Context(), tenantUUID, clientID)
		if err != nil || app == nil || profile == nil {
			// An unknown client costs the time of a known one, and is answered as a wrong secret is.
			m.refuseClient(w, r, failureKey, clientID, clientSecret, "unknown_client")
			return
		}

		// 3. Watertight Spec Enforcement: Reject protocol method downgrades instantly. The answer is the same as for an
		// unknown client or a wrong secret, so the response does not tell which client IDs exist or how they sign in.
		if profile.TokenEndpointAuthMethod != detectedMethod {
			m.refuseClient(w, r, failureKey, clientID, clientSecret, "method_mismatch")
			return
		}

		isClientAuthenticated := true
		// Public client apps bypass credentials comparison tracks; confidential clients require secure verification.
		if profile.TokenEndpointAuthMethod != model.AuthMethodNone {
			if app.ClientSecretHash == nil || clientSecret == "" {
				m.refuseClient(w, r, failureKey, clientID, clientSecret, "missing_secret")
				return
			}
			authenticated, err := m.crypto.CompareCredential(*app.ClientSecretHash, clientSecret)
			if errors.Is(err, port.ErrBusy) {
				refuseBusyJSON(w)
				return
			}
			if err != nil || !authenticated {
				m.answerRefused(w, r, failureKey, clientID, "bad_secret")
				return
			}
		}

		// 4. Ingest compiled contexts into the active thread pool context
		ctx := r.Context()
		ctx = context.WithValue(ctx, AppContextKey, app)
		ctx = context.WithValue(ctx, ProfileContextKey, profile)
		ctx = context.WithValue(ctx, GroupContextKey, group)
		ctx = context.WithValue(ctx, ClientAuthFlagKey, isClientAuthenticated)
		ctx = context.WithValue(ctx, ClientIDContextKey, clientID)

		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// clientAuthFailed is the one answer to every refused client: unknown, wrong method, missing or wrong secret.
const clientAuthFailed = "client authentication failed"

// clientAuthChallenge is the challenge sent with it (RFC 6749 section 5.2).
const clientAuthChallenge = `Basic realm="oauth"`

// refuseClient answers a client that was refused before a stored secret was compared. When a secret was presented it
// spends the time of the comparison first, so that the response time does not tell whether the client exists. A request
// without a secret never reaches a comparison, known client or not, so it stays as fast for both.
func (m *MiddlewareProvider) refuseClient(w http.ResponseWriter, r *http.Request, failureKey, clientID, presentedSecret, reason string) {
	if presentedSecret != "" {
		m.crypto.CompareAgainstDummy(presentedSecret)
	}
	m.answerRefused(w, r, failureKey, clientID, reason)
}

// answerRefused counts the failure, publishes it and sends the one answer every refused client gets. The reason is for
// the event only: the client is never told which of them it was.
func (m *MiddlewareProvider) answerRefused(w http.ResponseWriter, r *http.Request, failureKey, clientID, reason string) {
	m.rates.count(r.Context(), "client_auth_failure", failureKey, m.rates.rules().ClientAuthFailure)
	m.rates.publish(r.Context(), port.AuditEvent{
		Type:     model.ClientAuthenticationFailedEvent,
		Outcome:  model.AuditOutcomeFailure,
		Severity: model.AuditSeverityWarning,
		Actor:    port.AuditActor{Kind: model.AuditActorClient, ID: clientID},
		ClientID: clientID,
		Reason:   reason,
		Details:  map[string]string{"endpoint": r.URL.Path},
	})
	w.Header().Set("WWW-Authenticate", clientAuthChallenge)
	m.writeJSONError(w, http.StatusUnauthorized, "invalid_client", clientAuthFailed)
}

func (m *MiddlewareProvider) writeJSONError(w http.ResponseWriter, statusCode int, errCode, description string) {
	w.Header().Set(model.HeaderContentType, model.ContentTypeJSON)
	w.WriteHeader(statusCode)
	_, _ = w.Write([]byte(`{"error":"` + errCode + `","error_description":"` + description + `"}`))
}

// Helper functions to pull compiled layers out of the request context down-funnel
// TenantIDFromContext extracts the pre-validated Tenant UUID from the request context thread.
// It panics if the boundary is missing, as the perimeter middleware guarantees its presence.
func TenantIDFromContext(ctx context.Context) uuid.UUID {
	if val, ok := ctx.Value(TenantIDContextKey).(uuid.UUID); ok {
		return val
	}
	return uuid.Nil
}

func TenantFromContext(ctx context.Context) (*model.Tenant, bool) {
	tenant, ok := ctx.Value(TenantContextKey).(*model.Tenant)
	return tenant, ok
}

// ClientIDFromContext recovers the authenticated Client ID string from the request context.
func ClientIDFromContext(ctx context.Context) (string, bool) {
	val, ok := ctx.Value(ClientIDContextKey).(string)
	return val, ok
}

// IsClientAuthenticatedFromContext extracts the boolean credential verification status.
func IsClientAuthenticatedFromContext(ctx context.Context) bool {
	if val, ok := ctx.Value(ClientAuthFlagKey).(bool); ok {
		return val
	}
	return false
}

func AppFromContext(ctx context.Context) (*model.Application, bool) {
	val, ok := ctx.Value(AppContextKey).(*model.Application)
	return val, ok
}

func ProfileFromContext(ctx context.Context) (*model.ApplicationProfile, bool) {
	val, ok := ctx.Value(ProfileContextKey).(*model.ApplicationProfile)
	return val, ok
}

func GroupFromContext(ctx context.Context) (*model.ApplicationGroup, bool) {
	val, ok := ctx.Value(GroupContextKey).(*model.ApplicationGroup)
	return val, ok
}
