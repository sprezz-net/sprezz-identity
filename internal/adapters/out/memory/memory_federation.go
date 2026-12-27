package memory

import (
	"context"
	"fmt"
	"slices"
	"time"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"

	"github.com/google/uuid"
)

func (s *Storage) GetAndConsumeOutboundHandshake(ctx context.Context, tenantID uuid.UUID, incomingState string, sessionIDs []uuid.UUID) (*model.OutboundHandshakeSession, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	session, ok := s.outboundHandshakes[incomingState]
	if !ok || session.TenantID != tenantID || !slices.Contains(sessionIDs, session.SessionID) {
		return nil, fmt.Errorf("handshake state %s: %w", incomingState, port.ErrSessionNotFound)
	}

	// Destructive single-use protection: immediately erase tracking state to block replay exploits
	delete(s.outboundHandshakes, incomingState)

	clone := session
	return &clone, nil
}

func (s *Storage) SaveOutboundHandshake(ctx context.Context, session model.OutboundHandshakeSession) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.outboundHandshakes[session.ID] = session
	return nil
}

// Federated sessions hold the tokens of the upstream provider, keyed by the SSO session they belong to.
func federatedKey(tenantID uuid.UUID, partitionID int64, sessionID string) string {
	return fmt.Sprintf("%s|%d|%s", tenantID, partitionID, sessionID)
}

func (s *Storage) SaveFederatedSession(ctx context.Context, session model.FederatedSession) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.federatedSessions[federatedKey(session.TenantUUID, session.PartitionID, session.SessionID)] = session
	return nil
}

// GetFederatedSessionByLocalSessionID returns the upstream tokens of an SSO session, or ErrSessionNotFound.
func (s *Storage) GetFederatedSessionByLocalSessionID(ctx context.Context, tenantUUID uuid.UUID, partitionID int64, sessionID string) (*model.FederatedSession, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	session, ok := s.federatedSessions[federatedKey(tenantUUID, partitionID, sessionID)]
	if !ok {
		return nil, port.ErrSessionNotFound
	}
	return &session, nil
}

func (s *Storage) FindFederatedSessionByUpstreamSubject(ctx context.Context, tenantUUID uuid.UUID, idpID uuid.UUID, upstreamSub string) (*model.FederatedSession, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	for _, session := range s.federatedSessions {
		if session.TenantUUID == tenantUUID && session.IdentityProviderID == idpID && session.UpstreamSubject == upstreamSub {
			clone := session
			return &clone, nil
		}
	}
	return nil, port.ErrSessionNotFound
}

func (s *Storage) DeleteFederatedSession(ctx context.Context, tenantUUID uuid.UUID, partitionID int64, sessionID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.federatedSessions, federatedKey(tenantUUID, partitionID, sessionID))
	return nil
}

func (s *Storage) PruneExpiredFederatedSessions(ctx context.Context, now time.Time) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	var removed int64
	for key, session := range s.federatedSessions {
		if !session.ExpiresAt.After(now) {
			delete(s.federatedSessions, key)
			removed++
		}
	}
	return removed, nil
}
