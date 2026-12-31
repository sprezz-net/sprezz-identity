package service

import (
	"context"
	"fmt"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"
)

// confirmationFromProof turns the DPoP header of a token request into the binding of the tokens: the thumbprint of the
// key of the proof. A request without the header gets unbound (bearer) tokens.
func (s *OAuthService) confirmationFromProof(ctx context.Context, tenant *model.Tenant, header string) (*model.Confirmation, error) {
	if header == "" {
		return nil, nil
	}
	proof, err := s.verifyDPoPProof(ctx, header, dpopTokenMethod, tenant.GetBaseURI()+port.RouteToken, "")
	if err != nil {
		return nil, s.auditDPoPRefusal(ctx, tenant.ID, tenant.Domain, err)
	}
	return &model.Confirmation{JKT: proof.JKT}, nil
}

// refreshConfirmation is the binding of the tokens of a refresh. Tokens bound to a key stay bound to it: the refresh
// token alone is not enough, the request must carry a proof of that same key, so a stolen refresh token is of no use
// without the key. It is checked before the token is used, so a request with the wrong key spends nothing. A token that
// was not bound stays unbound: a proof is not allowed to bind it later.
func (s *OAuthService) refreshConfirmation(ctx context.Context, tenant *model.Tenant, header, boundJKT string) (*model.Confirmation, error) {
	if boundJKT == "" {
		return nil, nil
	}
	confirmation, err := s.confirmationFromProof(ctx, tenant, header)
	if err != nil {
		return nil, err
	}
	if confirmation == nil {
		return nil, s.auditDPoPRefusal(ctx, tenant.ID, tenant.Domain, invalidDPoPProof("the refresh token is bound to a key: the proof is missing"))
	}
	if confirmation.JKT != boundJKT {
		return nil, s.auditDPoPRefusal(ctx, tenant.ID, tenant.Domain, invalidDPoPProof("the refresh token is bound to another key"))
	}
	return confirmation, nil
}

// tokenSchemeOf is the token_type the client is told: DPoP for a token bound to a key, Bearer for the rest.
func tokenSchemeOf(c *model.Confirmation) string {
	if c != nil && c.JKT != "" {
		return model.TokenSchemeDPoP
	}
	return model.TokenSchemeBearer
}

// checkDPoPAtResource is what a protected resource does with an access token: a token bound to a key must be presented
// with the DPoP scheme, together with a proof of that key made for this request and this token, and a token that is
// not bound cannot be presented as one that is.
func (s *OAuthService) checkDPoPAtResource(ctx context.Context, cmd port.UserInfoRequestCommand, introspection *model.IntrospectionResponse, tokenStr string, viaDPoPScheme bool) error {
	bound := introspection.Confirmation != nil && introspection.Confirmation.JKT != ""
	switch {
	case !bound && viaDPoPScheme:
		return invalidDPoPProof("the access token is not bound to a key")
	case !bound:
		return nil
	case !viaDPoPScheme:
		return fmt.Errorf("%w: a dpop-bound token must be presented with the dpop scheme", port.ErrInvalidGrant)
	case cmd.DPoPProofHeader == "":
		return invalidDPoPProof("the proof is missing")
	}

	proof, err := s.verifyDPoPProof(ctx, cmd.DPoPProofHeader, cmd.HTTPMethod, introspection.Issuer+port.RouteUserInfo, tokenStr)
	if err != nil {
		return err
	}
	if proof.JKT != introspection.Confirmation.JKT {
		return invalidDPoPProof("the proof is made with another key than the one the token is bound to")
	}
	return nil
}
