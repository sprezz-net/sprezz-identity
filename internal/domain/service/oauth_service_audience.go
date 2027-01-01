package service

import (
	"slices"

	"sprezz-identity/internal/domain/model"
)

// tokenIsForClient says whether a client may be told about a token: the token is its own (the client it was issued to), or it names
// the client in its audience, which is how a resource server is given the tokens of the clients that call it (its client ID is added
// to the allowed audiences of their group). Anything else is a token that the client has no business asking about, and it is
// answered as an inactive one, so it does not even learn that the token exists. A caller that says nothing is nobody's.
//
// A resource server is named by its client ID for now. Naming it by a URL is in the backlog (docs/private/prio.md).
func tokenIsForClient(token *model.IntrospectionResponse, callerClientID string) bool {
	if callerClientID == "" {
		return false
	}
	return token.ClientID == callerClientID || slices.Contains(token.Audience, callerClientID)
}

// audienceOf reads the aud claim of a verified token, which is a string or a list of them (RFC 7519 section 4.1.3) and arrives
// here as whatever the JSON decoder made of it. Anything else is no audience, so it names nobody.
func audienceOf(claim any) []string {
	switch aud := claim.(type) {
	case string:
		if aud == "" {
			return nil
		}
		return []string{aud}
	case []string:
		return aud
	case []any:
		out := make([]string, 0, len(aud))
		for _, item := range aud {
			if name, ok := item.(string); ok && name != "" {
				out = append(out, name)
			}
		}
		return out
	}
	return nil
}
