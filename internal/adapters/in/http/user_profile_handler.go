package http

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"sprezz-identity/internal/domain/model"
	"sprezz-identity/internal/domain/port"
	"sprezz-identity/internal/views/public"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
)

type ProfileHandler struct {
	ssoUseCase         port.SSOSessionUseCase
	userProfileUseCase port.UserProfileUseCase
	rates              *rateGate
}

func NewProfileHandler(suc port.SSOSessionUseCase, upuc port.UserProfileUseCase) *ProfileHandler {
	return &ProfileHandler{
		ssoUseCase:         suc,
		userProfileUseCase: upuc,
	}
}

// WithRateGate gives the handler the limiter that bounds password changes.
func (h *ProfileHandler) WithRateGate(g *rateGate) *ProfileHandler {
	h.rates = g
	return h
}

func (h *ProfileHandler) Routes(r chi.Router) {
	r.Route(port.RouteWebProfile, func(r chi.Router) {
		// Every change of the profile is made from a page of this site.
		r.Use(rejectCrossSite)
		r.Get("/", h.HandleViewDashboard)
		r.Get(port.RouteWebProfilePassword, h.HandleChangePasswordForm)
		r.Post(port.RouteWebProfilePassword, h.HandleChangePasswordSubmit)
		r.Get(port.RouteWebProfileEmail, h.HandleChangeEmailForm)
		r.Post(port.RouteWebProfileEmail, h.HandleChangeEmailSubmit)
		r.Get(port.RouteWebProfileName, h.HandleChangeNameForm)
		r.Post(port.RouteWebProfileName, h.HandleChangeNameSubmit)
		r.Delete(port.RouteWebProfileIdentities+"/{idpID}", h.HandleDecoupleIdentitySubmit)
	})
}

func (h *ProfileHandler) HandleViewDashboard(w http.ResponseWriter, r *http.Request) {
	tenantUUID := TenantIDFromContext(r.Context())

	// The live session says who is signed in: the administrative partition first, then the default one.
	subjectID, partitionID, err := h.authenticateSessionUser(r, tenantUUID)
	if err != nil {
		http.Redirect(w, r, port.RouteRoot, http.StatusSeeOther)
		return
	}

	parsedUserUUID, err := uuid.Parse(subjectID)
	if err != nil {
		h.writeWebHTMLError(w, http.StatusBadRequest, "Invalid session security credentials format")
		return
	}

	// The flash messages come with the redirect that sent the browser here.
	h.renderDashboard(w, r, dashboardOf{tenantID: tenantUUID, partitionID: partitionID, userID: parsedUserUUID,
		errorMsg: r.URL.Query().Get("error"), successMsg: r.URL.Query().Get("success")})
}

// dashboardOf is what the profile dashboard is drawn for: whose it is, and the message to show above it.
type dashboardOf struct {
	tenantID    uuid.UUID
	partitionID int64
	userID      uuid.UUID
	errorMsg    string
	successMsg  string
	// pushURL puts the dashboard address in the history of the browser, for an answer to a form that was posted from
	// another page of the profile.
	pushURL bool
}

// renderDashboard draws the profile dashboard of a user, with a message above it. It is the answer to the pages that end
// on the dashboard: the plain visit, a change that went through, and a decoupling that did not.
func (h *ProfileHandler) renderDashboard(w http.ResponseWriter, r *http.Request, d dashboardOf) {
	resp, err := h.userProfileUseCase.GetUserProfileDashboard(r.Context(), port.GetUserProfileDashboardCommand{
		TenantID:      d.tenantID,
		PartitionID:   d.partitionID,
		UserProfileID: d.userID,
	})
	if err != nil {
		h.writeWebHTMLError(w, http.StatusInternalServerError, err.Error())
		return
	}

	w.Header().Set(model.HeaderContentType, model.ContentTypeHTML)
	if d.pushURL {
		w.Header().Set(model.HeaderHxPushUrl, port.RouteWebProfile)
	}
	w.WriteHeader(http.StatusOK)
	_ = public.ProfileDashboard(resp.UserProfile, resp.Identities, resp.Providers, resp.HasPasswordIDP, d.errorMsg, d.successMsg, profileLogoutURI(r)).Render(r.Context(), w)
}

// profileLogoutURI is where the sign-out link of the profile goes: the sign-out of the console when the browser holds a
// console session, which ends that session and the one at the identity provider (7.3), and the plain sign-out otherwise.
// The cookie is named after its partition, and outside the local profile it carries the __Host- prefix.
func profileLogoutURI(r *http.Request) string {
	for _, c := range r.Cookies() {
		if strings.TrimPrefix(c.Name, "__Host-") == sessionCookiePrefix+model.AdminPartitionAliasName {
			return port.RouteAdmin + port.RouteAdminLogout
		}
	}
	return port.RouteWebLogout
}

func (h *ProfileHandler) HandleChangePasswordForm(w http.ResponseWriter, r *http.Request) {
	tenantUUID := TenantIDFromContext(r.Context())
	_, _, err := h.resolveAuthenticatedUser(r, tenantUUID)
	if err != nil {
		http.Redirect(w, r, port.RouteRoot, http.StatusSeeOther)
		return
	}

	w.Header().Set(model.HeaderContentType, model.ContentTypeHTML)
	_ = public.ChangePasswordPage(make(map[string]string), "").Render(r.Context(), w)
}

func (h *ProfileHandler) HandleChangePasswordSubmit(w http.ResponseWriter, r *http.Request) {
	tenantUUID := TenantIDFromContext(r.Context())
	userProfile, partitionID, err := h.resolveAuthenticatedUser(r, tenantUUID)
	if err != nil {
		http.Redirect(w, r, port.RouteRoot, http.StatusSeeOther)
		return
	}

	// A password change asks for the current password, so it is a place to guess it: counted like a sign-in.
	if ok, _ := h.rates.count(r.Context(), "password", keyOf("password", tenantUUID.String(), userProfile.ID.String(), h.rates.address(r)), h.rates.rules().Password); !ok {
		h.renderPasswordPageStatus(w, map[string]string{"global": messageTooManyAttempts}, "")
		return
	}

	if err := r.ParseForm(); err != nil {
		h.renderPasswordPageStatus(w, map[string]string{"global": "Malformed payload parameters submitted"}, "")
		return
	}

	newPassword := r.FormValue("new_password")
	confirmPassword := r.FormValue("confirm_password")
	currentPassword := r.FormValue("current_password")

	if newPassword != confirmPassword {
		h.renderPasswordPageStatus(w, map[string]string{"confirm_password": "New password fields do not match"}, "")
		return
	}

	// Map elements straight into a type-safe Command struct
	cmd := port.ChangePasswordCommand{
		TenantID:        tenantUUID,
		PartitionID:     partitionID,
		UserProfileID:   userProfile.ID,
		CurrentPassword: currentPassword,
		NewPassword:     newPassword,
	}

	err = h.userProfileUseCase.ChangeUserPassword(r.Context(), cmd)
	if err != nil {
		var valErr *port.ValidationError
		if errors.As(err, &valErr) {
			h.renderPasswordPageStatus(w, valErr.Fields, "")
			return
		}
		if errors.Is(err, port.ErrBusy) {
			h.renderPasswordPageStatus(w, map[string]string{"global": messageBusy}, "")
			return
		}
		h.renderPasswordPageStatus(w, map[string]string{"global": err.Error()}, "")
		return
	}

	h.renderDashboard(w, r, dashboardOf{tenantID: tenantUUID, partitionID: partitionID, userID: userProfile.ID, successMsg: "Password credentials successfully updated.", pushURL: true})
}

func (h *ProfileHandler) HandleChangeEmailForm(w http.ResponseWriter, r *http.Request) {
	tenantUUID := TenantIDFromContext(r.Context())
	userProfile, _, err := h.resolveAuthenticatedUser(r, tenantUUID)
	if err != nil {
		http.Redirect(w, r, port.RouteRoot, http.StatusSeeOther)
		return
	}

	w.Header().Set(model.HeaderContentType, model.ContentTypeHTML)
	_ = public.ChangeEmailPage(userProfile.Email, make(map[string]string), "").Render(r.Context(), w)
}

func (h *ProfileHandler) HandleChangeEmailSubmit(w http.ResponseWriter, r *http.Request) {
	tenantUUID := TenantIDFromContext(r.Context())
	userProfile, partitionID, err := h.resolveAuthenticatedUser(r, tenantUUID)
	if err != nil {
		http.Redirect(w, r, port.RouteRoot, http.StatusSeeOther)
		return
	}

	if err := r.ParseForm(); err != nil {
		h.renderEmailPageStatus(w, userProfile.Email, r.FormValue("new_email"), r.FormValue("confirm_email"), map[string]string{"global": "Malformed payload parameters submitted"}, "")
		return
	}

	newEmail := r.FormValue("new_email")
	confirmEmail := r.FormValue("confirm_email")
	currentPassword := r.FormValue("current_password")

	if newEmail != confirmEmail {
		h.renderEmailPageStatus(w, userProfile.Email, newEmail, confirmEmail, map[string]string{"confirm_email": "New email addresses do not match"}, "")
		return
	}

	// Map elements straight into a type-safe Command struct
	cmd := port.ChangeEmailCommand{
		TenantID:        tenantUUID,
		PartitionID:     partitionID,
		UserProfileID:   userProfile.ID,
		CurrentPassword: currentPassword,
		NewEmail:        newEmail,
	}

	err = h.userProfileUseCase.ChangeUserEmail(r.Context(), cmd)
	if err != nil {
		var valErr *port.ValidationError
		if errors.As(err, &valErr) {
			h.renderEmailPageStatus(w, userProfile.Email, newEmail, confirmEmail, valErr.Fields, "")
			return
		}
		h.renderEmailPageStatus(w, userProfile.Email, newEmail, confirmEmail, map[string]string{"global": err.Error()}, "")
		return
	}

	h.renderDashboard(w, r, dashboardOf{tenantID: tenantUUID, partitionID: partitionID, userID: userProfile.ID, successMsg: "Email address successfully updated.", pushURL: true})
}

func (h *ProfileHandler) HandleChangeNameForm(w http.ResponseWriter, r *http.Request) {
	tenantUUID := TenantIDFromContext(r.Context())
	userProfile, _, err := h.resolveAuthenticatedUser(r, tenantUUID)
	if err != nil {
		http.Redirect(w, r, port.RouteRoot, http.StatusSeeOther)
		return
	}

	w.Header().Set(model.HeaderContentType, model.ContentTypeHTML)
	_ = public.ChangeNamePage(userProfile.Name, make(map[string]string), "").Render(r.Context(), w)
}

func (h *ProfileHandler) HandleChangeNameSubmit(w http.ResponseWriter, r *http.Request) {
	tenantUUID := TenantIDFromContext(r.Context())
	userProfile, partitionID, err := h.resolveAuthenticatedUser(r, tenantUUID)
	if err != nil {
		http.Redirect(w, r, port.RouteRoot, http.StatusSeeOther)
		return
	}

	if err := r.ParseForm(); err != nil {
		h.renderNamePageStatus(w, userProfile.Name, r.FormValue("new_name"), map[string]string{"global": "Malformed payload parameters submitted"}, "")
		return
	}

	newName := r.FormValue("new_name")

	cmd := port.ChangeNameCommand{
		TenantID:      tenantUUID,
		PartitionID:   partitionID,
		UserProfileID: userProfile.ID,
		NewName:       newName,
	}

	err = h.userProfileUseCase.ChangeUserName(r.Context(), cmd)
	if err != nil {
		var valErr *port.ValidationError
		if errors.As(err, &valErr) {
			h.renderNamePageStatus(w, userProfile.Name, newName, valErr.Fields, "")
			return
		}
		h.renderNamePageStatus(w, userProfile.Name, newName, map[string]string{"global": err.Error()}, "")
		return
	}

	h.renderDashboard(w, r, dashboardOf{tenantID: tenantUUID, partitionID: partitionID, userID: userProfile.ID, successMsg: "Display name successfully updated.", pushURL: true})
}

func (h *ProfileHandler) HandleDecoupleIdentitySubmit(w http.ResponseWriter, r *http.Request) {
	tenantUUID := TenantIDFromContext(r.Context())
	userProfile, partitionID, err := h.resolveAuthenticatedUser(r, tenantUUID)
	if err != nil {
		w.Header().Set(model.HeaderHxRedirect, port.RouteRoot)
		w.WriteHeader(http.StatusOK)
		return
	}

	// A refusal is shown on the dashboard, above the identities, as the other changes of the profile show theirs. An
	// inline script would not run: htmx is configured not to run scripts and the content security policy has none.
	failed := dashboardOf{tenantID: tenantUUID, partitionID: partitionID, userID: userProfile.ID}

	targetProviderUUID, err := uuid.Parse(chi.URLParam(r, "idpID"))
	if err != nil {
		failed.errorMsg = "Invalid identity provider identifier"
		h.renderDashboard(w, r, failed)
		return
	}

	err = h.userProfileUseCase.DecoupleUserIdentity(r.Context(), port.DecoupleIdentityCommand{
		TenantID:           tenantUUID,
		PartitionID:        partitionID,
		UserProfileID:      userProfile.ID,
		IdentityProviderID: targetProviderUUID,
	})
	if err != nil {
		failed.errorMsg = err.Error()
		h.renderDashboard(w, r, failed)
		return
	}

	w.Header().Set(model.HeaderHxRedirect, port.RouteWebProfile)
	w.WriteHeader(http.StatusOK)
}

// authenticateSessionUser resolves the signed-in user from the live server-side session. Non-default partitions
// (such as the administrative one) take priority over the default partition.
func (h *ProfileHandler) authenticateSessionUser(r *http.Request, tenantID uuid.UUID) (string, int64, error) {
	found := anyPartitionSession(r, h.ssoUseCase, tenantID)
	if found == nil {
		return "", 0, port.ErrInvalidGrant
	}
	return found.session.UserProfileID.String(), found.session.PartitionID, nil
}

func (h *ProfileHandler) resolveAuthenticatedUser(r *http.Request, tenantID uuid.UUID) (*model.UserProfile, int64, error) {
	subjectID, partitionID, err := h.authenticateSessionUser(r, tenantID)
	if err != nil {
		return nil, 0, err
	}

	parsedUserUUID, err := uuid.Parse(subjectID)
	if err != nil {
		return nil, 0, err
	}

	profile, err := h.userProfileUseCase.GetUserProfile(r.Context(), port.GetUserProfileCommand{
		TenantID:      tenantID,
		PartitionID:   partitionID,
		UserProfileID: parsedUserUUID,
	})
	if err != nil {
		return nil, 0, err
	}

	return profile, partitionID, nil
}

func (h *ProfileHandler) renderPasswordPageStatus(w http.ResponseWriter, fieldErrors map[string]string, success string) {
	w.Header().Set(model.HeaderContentType, model.ContentTypeHTML)
	w.WriteHeader(http.StatusOK)
	_ = public.ChangePasswordForm(fieldErrors, success).Render(context.Background(), w)
}

func (h *ProfileHandler) renderEmailPageStatus(w http.ResponseWriter, currentEmail, typedNewEmail, typedConfirmEmail string, fieldErrors map[string]string, success string) {
	w.Header().Set(model.HeaderContentType, model.ContentTypeHTML)
	w.WriteHeader(http.StatusOK)
	_ = public.ChangeEmailForm(currentEmail, typedNewEmail, typedConfirmEmail, fieldErrors, success).Render(context.Background(), w)
}

func (h *ProfileHandler) renderNamePageStatus(w http.ResponseWriter, currentName, typedNewName string, fieldErrors map[string]string, success string) {
	w.Header().Set(model.HeaderContentType, model.ContentTypeHTML)
	w.WriteHeader(http.StatusOK)
	_ = public.ChangeNameForm(currentName, typedNewName, fieldErrors, success).Render(context.Background(), w)
}

func (h *ProfileHandler) writeWebHTMLError(w http.ResponseWriter, status int, desc string) {
	w.Header().Set(model.HeaderContentType, model.ContentTypeHTML)
	w.WriteHeader(status)
	_ = public.Error(desc).Render(context.Background(), w)
}
