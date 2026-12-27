package memory

import (
	"context"
	"encoding/hex"
	"time"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"

	"github.com/google/uuid"
)

// Browser SSO sessions, keyed by the hex of the SHA-256 of the cookie secret.
func (s *Storage) SaveSSOSession(_ context.Context, session model.SSOSession, tokenHash []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	session.AMR = append([]string{}, session.AMR...)
	s.ssoSessions[hex.EncodeToString(tokenHash)] = session
	return nil
}

func (s *Storage) GetLiveSSOSession(_ context.Context, tenantID uuid.UUID, tokenHash []byte, now time.Time) (*model.SSOSession, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	session, ok := s.ssoSessions[hex.EncodeToString(tokenHash)]
	if !ok || session.TenantID != tenantID || !session.ExpiresAt.After(now) || !session.IdleExpiresAt.After(now) {
		return nil, port.ErrSessionNotFound
	}

	session.AMR = append([]string{}, session.AMR...)
	return &session, nil
}

// PromoteSSOSession makes a pending session active under a new token hash, once.
func (s *Storage) PromoteSSOSession(_ context.Context, session model.SSOSession, newTokenHash []byte, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	for key, existing := range s.ssoSessions {
		if existing.ID != session.ID {
			continue
		}
		if existing.TenantID != session.TenantID || existing.PartitionID != session.PartitionID ||
			existing.State != model.SSOSessionPending || !existing.ExpiresAt.After(now) {
			return port.ErrSessionNotFound
		}
		delete(s.ssoSessions, key)
		session.AMR = append([]string{}, session.AMR...)
		s.ssoSessions[hex.EncodeToString(newTokenHash)] = session
		return nil
	}
	return port.ErrSessionNotFound
}

func (s *Storage) TouchSSOSession(_ context.Context, tenantID uuid.UUID, tokenHash []byte, lastSeenAt time.Time, idleExpiresAt time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	key := hex.EncodeToString(tokenHash)
	session, ok := s.ssoSessions[key]
	if !ok || session.TenantID != tenantID || session.State != model.SSOSessionActive {
		return nil
	}
	session.LastSeenAt = lastSeenAt
	session.IdleExpiresAt = idleExpiresAt
	s.ssoSessions[key] = session
	return nil
}

func (s *Storage) DeleteSSOSession(_ context.Context, tenantID uuid.UUID, sessionID uuid.UUID) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	for key, session := range s.ssoSessions {
		if session.TenantID == tenantID && session.ID == sessionID {
			delete(s.ssoSessions, key)
			s.deleteFlowsOfSessionLocked(sessionID)
		}
	}
	return nil
}

// deleteFlowsOfSessionLocked mirrors ON DELETE CASCADE: the flows of a removed session go with it.
func (s *Storage) deleteFlowsOfSessionLocked(sessionID uuid.UUID) {
	for id, flow := range s.interactionSessions {
		if flow.SessionID == sessionID {
			delete(s.interactionSessions, id)
		}
	}
	for state, handshake := range s.outboundHandshakes {
		if handshake.SessionID == sessionID {
			delete(s.outboundHandshakes, state)
		}
	}
}

func (s *Storage) DeleteSSOSessionsByUser(_ context.Context, tenantID uuid.UUID, userProfileID uuid.UUID) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	for key, session := range s.ssoSessions {
		if session.TenantID == tenantID && session.UserProfileID == userProfileID {
			delete(s.ssoSessions, key)
		}
	}
	return nil
}
