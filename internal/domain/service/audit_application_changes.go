package service

import (
	"strconv"
	"strings"
	"time"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"

	"github.com/google/uuid"
)

// The attributes of a group that decide where a user is sent back to after signing in or out. Changing them is how a code or a token
// is steered to a place the attacker controls, so a change of one of them is written with its event.
var groupRoutingAttributes = []string{
	"redirect_uris", "default_redirect_uri", "post_logout_redirect_uris", "front_channel_logout_uri", "back_channel_logout_uri",
}

func joinText[T ~string](values []T) string {
	parts := make([]string, len(values))
	for i, v := range values {
		parts[i] = string(v)
	}
	return strings.Join(parts, " ")
}

func joinIDs(ids []uuid.UUID) string {
	parts := make([]string, len(ids))
	for i, id := range ids {
		parts[i] = id.String()
	}
	return strings.Join(parts, " ")
}

func idText(id *uuid.UUID) string {
	if id == nil {
		return ""
	}
	return id.String()
}

func flag(b bool) string { return strconv.FormatBool(b) }

func lifetime(d time.Duration) string { return d.String() }

// applicationChange is the common part of the events of an application: the trail, the actor, and the application by the name the
// administrator knows it by, which stays readable when the application is gone.
func applicationChange(kind model.AuditEventType, tenant *model.Tenant, actor port.AdminActor, app model.Application) adminChange {
	return adminChange{
		kind: kind, tenant: tenant, actor: actor,
		target:  port.AuditTarget{Kind: "application", ID: app.ClientID},
		details: map[string]string{"name": app.ApplicationName},
	}
}

func applicationChanges(before, after model.Application) []model.AttributeChange {
	return changedAttributes(
		[3]string{"name", before.ApplicationName, after.ApplicationName},
		[3]string{"enabled", flag(before.IsEnabled), flag(after.IsEnabled)},
		[3]string{"profile_id", before.ProfileID.String(), after.ProfileID.String()},
		[3]string{"group_id", before.GroupID.String(), after.GroupID.String()},
	)
}

func profileChange(kind model.AuditEventType, tenant *model.Tenant, actor port.AdminActor, p model.ApplicationProfile) adminChange {
	return adminChange{
		kind: kind, tenant: tenant, actor: actor,
		target:  port.AuditTarget{Kind: "application_profile", ID: p.ID.String()},
		details: map[string]string{"name": p.ProfileName},
	}
}

func profileChanges(before, after model.ApplicationProfile) []model.AttributeChange {
	return changedAttributes(
		[3]string{"name", before.ProfileName, after.ProfileName},
		[3]string{"enabled", flag(before.IsEnabled), flag(after.IsEnabled)},
		[3]string{"token_endpoint_auth_method", string(before.TokenEndpointAuthMethod), string(after.TokenEndpointAuthMethod)},
		[3]string{"signing_algorithm", string(before.SigningAlgorithm), string(after.SigningAlgorithm)},
		[3]string{"grant_types", joinText(before.GrantTypes), joinText(after.GrantTypes)},
		[3]string{"response_types", joinText(before.ResponseTypes), joinText(after.ResponseTypes)},
		[3]string{"enforce_rtr", flag(before.EnforceRTR), flag(after.EnforceRTR)},
		[3]string{"require_pkce", flag(before.RequirePKCE), flag(after.RequirePKCE)},
		[3]string{"access_token_lifetime", lifetime(before.AccessTokenLifetime), lifetime(after.AccessTokenLifetime)},
		[3]string{"refresh_token_lifetime", lifetime(before.RefreshTokenLifetime), lifetime(after.RefreshTokenLifetime)},
		[3]string{"id_token_lifetime", lifetime(before.IDTokenLifetime), lifetime(after.IDTokenLifetime)},
	)
}

func groupChange(kind model.AuditEventType, tenant *model.Tenant, actor port.AdminActor, g model.ApplicationGroup) adminChange {
	return adminChange{
		kind: kind, tenant: tenant, actor: actor,
		target:  port.AuditTarget{Kind: "application_group", ID: g.ID.String()},
		details: map[string]string{"name": g.GroupName, "system": flag(g.IsSystem)},
	}
}

func groupChanges(before, after model.ApplicationGroup) []model.AttributeChange {
	return changedAttributes(
		[3]string{"name", before.GroupName, after.GroupName},
		[3]string{"enabled", flag(before.IsEnabled), flag(after.IsEnabled)},
		[3]string{"default_redirect_uri", before.RedirectURI, after.RedirectURI},
		[3]string{"redirect_uris", joinText(before.RedirectURIs), joinText(after.RedirectURIs)},
		[3]string{"post_logout_redirect_uris", joinText(before.PostLogoutRedirectURIs), joinText(after.PostLogoutRedirectURIs)},
		[3]string{"front_channel_logout_uri", before.FrontChannelLogoutURI, after.FrontChannelLogoutURI},
		[3]string{"back_channel_logout_uri", before.BackChannelLogoutURI, after.BackChannelLogoutURI},
		[3]string{"allowed_scopes", joinText(before.AllowedScopes), joinText(after.AllowedScopes)},
		[3]string{"default_scopes", joinText(before.DefaultScopes), joinText(after.DefaultScopes)},
		[3]string{"allowed_audiences", joinText(before.AllowedAudiences), joinText(after.AllowedAudiences)},
		[3]string{"allowed_idps", joinIDs(before.AllowedIDPIDs), joinIDs(after.AllowedIDPIDs)},
		[3]string{"default_idp", idText(before.DefaultIDPID), idText(after.DefaultIDPID)},
	)
}
