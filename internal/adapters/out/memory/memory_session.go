package memory

import (
	"context"
	"fmt"
	"strings"
	"time"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"

	"github.com/google/uuid"
)

func (s *Storage) SaveAuthSession(ctx context.Context, session model.AuthorizationCodeSession) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	// Preserves complete tracking metrics including IdentityProvider validations
	s.sessions[session.Code] = session
	return nil
}

func (s *Storage) GetAndConsumeAuthSession(ctx context.Context, tenantID uuid.UUID, code string) (*model.AuthorizationCodeSession, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	session, ok := s.sessions[code]
	if !ok {
		return nil, fmt.Errorf("session %s: %w", code, port.ErrSessionNotFound)
	}
	if session.TenantID != tenantID {
		return nil, fmt.Errorf("session tenant mismatch: %w", port.ErrSessionNotFound)
	}
	delete(s.sessions, code)
	return &session, nil
}

func (s *Storage) SaveInteractionSession(ctx context.Context, session model.InteractionSession) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.interactionSessions[session.ID] = session
	return nil
}

func (s *Storage) GetAndConsumeInteractionSession(ctx context.Context, tenantID uuid.UUID, id uuid.UUID) (*model.InteractionSession, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	session, ok := s.interactionSessions[id]
	if !ok {
		return nil, port.ErrInteractionSessionNotFound
	}
	if session.TenantID != tenantID {
		return nil, port.ErrInteractionSessionNotFound
	}
	delete(s.interactionSessions, id)
	return &session, nil
}

func (s *Storage) GetInteractionSession(ctx context.Context, tenantID uuid.UUID, id uuid.UUID) (*model.InteractionSession, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	session, ok := s.interactionSessions[id]
	if !ok {
		return nil, port.ErrInteractionSessionNotFound
	}
	if session.TenantID != tenantID {
		return nil, port.ErrInteractionSessionNotFound
	}
	return &session, nil
}

func (s *Storage) RevokeToken(ctx context.Context, tokenID string, expiresAt time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	// A second revocation keeps the later of the two expiries, as the database does: it never frees a token early.
	if existing, ok := s.revokedTokens[tokenID]; !ok || expiresAt.After(existing) {
		s.revokedTokens[tokenID] = expiresAt
	}
	return nil
}

func (s *Storage) IsTokenRevoked(ctx context.Context, tokenID string) (bool, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	exp, ok := s.revokedTokens[tokenID]
	if !ok {
		return false, nil
	}
	if time.Now().After(exp) {
		return false, nil
	}
	return true, nil
}

func (s *Storage) GetApplicationsLogoutContextByTenant(ctx context.Context, tenantUUID uuid.UUID) ([]model.Application, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	var result []model.Application
	for _, app := range s.applications {
		if app.TenantID == tenantUUID && app.IsEnabled {
			group, ok := s.groups[app.GroupID]
			if !ok || !group.IsEnabled {
				continue // Skip if group whitelist layout is deactivated
			}
			profile, ok := s.profiles[app.ProfileID]
			if !ok || !profile.IsEnabled {
				continue // Skip if master profile blueprint is deactivated
			}

			result = append(result, model.Application{
				ID:                    app.ID,
				TenantID:              app.TenantID,
				ClientID:              app.ClientID,
				FrontChannelLogoutURI: group.FrontChannelLogoutURI,
				BackChannelLogoutURI:  group.BackChannelLogoutURI,
				SigningAlgorithm:      profile.SigningAlgorithm,
			})
		}
	}
	return result, nil
}

func (s *Storage) SavePAR(ctx context.Context, req model.PushedAuthorizationRequest) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.parSessions[req.RequestURI] = req
	return nil
}

func (s *Storage) GetAndConsumePAR(ctx context.Context, tenantID uuid.UUID, requestURI string) (*model.PushedAuthorizationRequest, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	req, ok := s.parSessions[requestURI]
	if !ok || req.TenantID != tenantID {
		// another tenant's request is as good as none, and tells the caller nothing more than none does
		return nil, fmt.Errorf("pushed authorization request %s not found: %w", requestURI, port.ErrSessionNotFound)
	}
	delete(s.parSessions, requestURI)
	return &req, nil
}

// ConsumeDPoPProof records the jti of a DPoP proof and reports whether this call did it. The lock makes the check and
// the record one step.
func (s *Storage) ConsumeDPoPProof(ctx context.Context, jti string, expiresAt time.Time) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if exp, ok := s.dpopProofs[jti]; ok && time.Now().Before(exp) {
		return false, nil
	}
	s.dpopProofs[jti] = expiresAt
	return true, nil
}

func (s *Storage) PruneExpiredTokens(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	for k, exp := range s.revokedTokens {
		if now.After(exp) {
			delete(s.revokedTokens, k)
		}
	}
	for k, p := range s.parSessions {
		if now.After(p.ExpiresAt) {
			delete(s.parSessions, k)
		}
	}
	// The browser sessions past their deadline are swept by SweepExpiredSSOSessions, which counts them.
	for k, exp := range s.dpopProofs {
		if now.After(exp) {
			delete(s.dpopProofs, k)
		}
	}
	s.pruneClientSessionsLocked()
	return nil
}

// SweepExpiredSSOSessions removes the browser sessions past their deadline, as the database does, and counts the signed-in ones
// per tenant and reason. A pending session is removed and not counted. One that is past both deadlines is absolute.
func (s *Storage) SweepExpiredSSOSessions(ctx context.Context) ([]port.ExpiredSessions, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	type key struct {
		tenant uuid.UUID
		reason string
	}
	counts := map[key]int64{}
	for k, sess := range s.ssoSessions {
		absolute := !sess.ExpiresAt.After(now)
		if !absolute && sess.IdleExpiresAt.After(now) {
			continue
		}
		delete(s.ssoSessions, k)
		s.deleteFlowsOfSessionLocked(sess.ID)
		if sess.State != model.SSOSessionActive {
			continue
		}
		reason := model.SessionExpiredIdle
		if absolute {
			reason = model.SessionExpiredAbsolute
		}
		counts[key{sess.TenantID, reason}]++
	}
	out := make([]port.ExpiredSessions, 0, len(counts))
	for k, n := range counts {
		domain := ""
		for _, tenant := range s.tenants { // keyed by domain
			if tenant.ID == k.tenant {
				domain = tenant.Domain
				break
			}
		}
		out = append(out, port.ExpiredSessions{TenantID: k.tenant, TenantDomain: domain, Reason: k.reason, Count: n})
	}
	s.pruneClientSessionsLocked()
	return out, nil
}

// pruneClientSessionsLocked drops the links of browser sessions that no longer exist, as the pruning of the database does
// after it has pruned the sessions. A link has no foreign key to its session, so nothing else removes it.
func (s *Storage) pruneClientSessionsLocked() {
	live := make(map[string]struct{}, len(s.ssoSessions))
	for _, session := range s.ssoSessions {
		live[session.TenantID.String()+"|"+session.ID.String()] = struct{}{}
	}
	for key := range s.clientSessions {
		tenant, rest, _ := strings.Cut(key, "|")
		session, _, _ := strings.Cut(rest, "|")
		if _, ok := live[tenant+"|"+session]; !ok {
			delete(s.clientSessions, key)
		}
	}
}

func (s *Storage) PruneExpiredRevokedTokens(ctx context.Context, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for tokenID, exp := range s.revokedTokens {
		if now.After(exp) {
			delete(s.revokedTokens, tokenID)
		}
	}
	return nil
}

func (s *Storage) PruneExpiredAuthSessions(ctx context.Context, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for code, session := range s.sessions {
		if now.After(session.ExpiresAt) {
			delete(s.sessions, code)
		}
	}
	return nil
}

func (s *Storage) PruneExpiredInteractionSessions(ctx context.Context, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, session := range s.interactionSessions {
		if now.After(session.ExpiresAt) {
			delete(s.interactionSessions, id)
		}
	}
	return nil
}

// RevokeProviderGrants deletes the authorization codes and the refresh tokens a user got through one identity provider.
func (s *Storage) RevokeProviderGrants(ctx context.Context, tenantID uuid.UUID, subject string, providerID uuid.UUID) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for code, session := range s.sessions {
		if session.TenantID == tenantID && session.Subject == subject && session.IdentityProviderID == providerID {
			delete(s.sessions, code)
		}
	}
	for id, token := range s.refreshTokens {
		if token.TenantID == tenantID && token.Subject == subject && token.IdentityProviderID == providerID {
			delete(s.refreshTokens, id)
		}
	}
	return nil
}

// RevokeIdentityProviderGrants deletes the authorization codes and the refresh tokens of every user that came through one provider.
func (s *Storage) RevokeIdentityProviderGrants(ctx context.Context, tenantID uuid.UUID, providerID uuid.UUID) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for code, session := range s.sessions {
		if session.TenantID == tenantID && session.IdentityProviderID == providerID {
			delete(s.sessions, code)
		}
	}
	for id, token := range s.refreshTokens {
		if token.TenantID == tenantID && token.IdentityProviderID == providerID {
			delete(s.refreshTokens, id)
		}
	}
	return nil
}

// RevokeUserAccess ends the sessions, the refresh tokens and the unexchanged authorization codes of a user.
func (s *Storage) RevokeUserAccess(ctx context.Context, tenantID uuid.UUID, userProfileID uuid.UUID) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	subject := userProfileID.String()
	for key, session := range s.ssoSessions {
		if session.TenantID == tenantID && session.UserProfileID == userProfileID {
			delete(s.ssoSessions, key)
			s.deleteFlowsOfSessionLocked(session.ID)
		}
	}
	for id, token := range s.refreshTokens {
		if token.TenantID == tenantID && token.Subject == subject {
			delete(s.refreshTokens, id)
		}
	}
	for code, session := range s.sessions {
		if session.TenantID == tenantID && session.Subject == subject {
			delete(s.sessions, code)
		}
	}
	return nil
}

func (s *Storage) PurgeTenantSessionsAndTokens(ctx context.Context, tenantID uuid.UUID) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	for k, v := range s.sessions {
		if v.TenantID == tenantID {
			delete(s.sessions, k)
		}
	}

	for k, v := range s.refreshTokens {
		if v.TenantID == tenantID {
			delete(s.refreshTokens, k)
		}
	}

	for k, v := range s.ssoSessions {
		if v.TenantID == tenantID {
			delete(s.ssoSessions, k)
		}
	}

	return nil
}

// GetApplicationsLogoutContextBySession returns the enabled applications that joined the session, with the logout URIs of
// their group and the signing algorithm of their profile: whom a sign-out has to tell.
func (s *Storage) GetApplicationsLogoutContextBySession(ctx context.Context, tenantUUID uuid.UUID, sessionID string) ([]model.Application, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	var result []model.Application
	for _, app := range s.applications {
		if app.TenantID != tenantUUID || !app.IsEnabled {
			continue
		}
		if _, joined := s.clientSessions[clientSessionKey(tenantUUID, sessionID, app.ClientID)]; !joined {
			continue
		}
		group, hasGroup := s.groups[app.GroupID]
		profile, hasProfile := s.profiles[app.ProfileID]
		if !hasGroup || !hasProfile {
			continue
		}
		clone := *app
		clone.FrontChannelLogoutURI, clone.BackChannelLogoutURI = group.FrontChannelLogoutURI, group.BackChannelLogoutURI
		clone.SigningAlgorithm = profile.SigningAlgorithm
		result = append(result, clone)
	}
	return result, nil
}

// RecordClientSessionLink notes that a client joined a browser session; noting it again changes nothing.
func (s *Storage) RecordClientSessionLink(ctx context.Context, tenantID uuid.UUID, sessionID string, clientID string, associatedAt time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := clientSessionKey(tenantID, sessionID, clientID)
	if _, exists := s.clientSessions[key]; !exists {
		s.clientSessions[key] = associatedAt
	}
	return nil
}

func clientSessionKey(tenantID uuid.UUID, sessionID, clientID string) string {
	return tenantID.String() + "|" + sessionID + "|" + clientID
}
