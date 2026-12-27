package memory

import (
	"context"
	"fmt"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"
)

func (s *Storage) SaveRefreshToken(ctx context.Context, token model.RefreshToken) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refreshTokens[token.TokenID] = token
	return nil
}

func (s *Storage) GetRefreshToken(ctx context.Context, tokenID string) (*model.RefreshToken, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	token, ok := s.refreshTokens[tokenID]
	if !ok {
		return nil, fmt.Errorf("refresh token %s: %w", tokenID, port.ErrSessionNotFound)
	}
	return &token, nil
}

// MarkRefreshTokenUsed marks the token used and reports whether this call did it: a token that is used already is not
// changed again, as the conditional update of the database does it.
func (s *Storage) MarkRefreshTokenUsed(ctx context.Context, tokenID string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	token, ok := s.refreshTokens[tokenID]
	if !ok {
		return false, fmt.Errorf("refresh token %s: %w", tokenID, port.ErrSessionNotFound)
	}
	if token.IsUsed {
		return false, nil
	}
	token.IsUsed = true
	s.refreshTokens[tokenID] = token
	return true, nil
}

func (s *Storage) RevokeRefreshTokenFamily(ctx context.Context, tokenFamilyID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, v := range s.refreshTokens {
		if v.TokenFamilyID == tokenFamilyID {
			delete(s.refreshTokens, k)
		}
	}
	return nil
}
