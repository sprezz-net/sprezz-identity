package http

import (
	"context"
	"errors"
	"fmt"
	"net/http"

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

	// 1. Leverage your prioritized scanner loop to resolve the true active identity context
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

	dashboardResp, err := h.userProfileUseCase.GetUserProfileDashboard(r.Context(), port.GetUserProfileDashboardCommand{
		TenantID:      tenantUUID,
		PartitionID:   partitionID,
		UserProfileID: parsedUserUUID,
	})
	if err != nil {
		h.writeWebHTMLError(w, http.StatusInternalServerError, err.Error())
		return
	}

	// 2. Contextual Sign Out URI Resolution
	// We check for the presence of the administrative cookie. If found, we change the
	// logout URI destination target explicitly to prevent multi-tab token persistence bugs.
	logoutURI := port.RouteWebLogout
	if _, adminErr := r.Cookie("spz_session_sprezz_admin"); adminErr == nil {
		logoutURI = port.RouteAdmin + port.RouteAdminLogout
	}

	// Capture flash notifications cleanly
	successMsg := r.URL.Query().Get("success")
	errorMsg := r.URL.Query().Get("error")

	w.Header().Set(model.HeaderContentType, model.ContentTypeHTML)
	w.WriteHeader(http.StatusOK)

	// 3. Pass the computed logoutURI argument into the template constructor execution
	component := public.ProfileDashboard(
		dashboardResp.UserProfile,
		dashboardResp.Identities,
		dashboardResp.Providers,
		dashboardResp.HasPasswordIDP,
		errorMsg,
		successMsg,
		logoutURI,
	)
	_ = component.Render(r.Context(), w)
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

	// 1. Fetch updated workspace state details to populate the fresh dashboard layout view safely
	dashboardResp, err := h.userProfileUseCase.GetUserProfileDashboard(r.Context(), port.GetUserProfileDashboardCommand{
		TenantID:      tenantUUID,
		PartitionID:   partitionID,
		UserProfileID: userProfile.ID,
	})
	if err != nil {
		h.writeWebHTMLError(w, http.StatusInternalServerError, err.Error())
		return
	}

	// 2. Contextual Sign Out URI Resolution
	// We check for the presence of the administrative cookie. If found, we change the
	// logout URI destination target explicitly to prevent multi-tab token persistence bugs.
	logoutURI := port.RouteWebLogout
	if _, adminErr := r.Cookie("spz_session_sprezz_admin"); adminErr == nil {
		logoutURI = port.RouteAdmin + port.RouteAdminLogout
	}

	w.Header().Set(model.HeaderContentType, model.ContentTypeHTML)

	// 2. Instruct HTMX to push the target dashboard URL straight into browser history
	w.Header().Set(model.HeaderHxPushUrl, port.RouteWebProfile)
	w.WriteHeader(http.StatusOK)

	// 3. Stream the full refreshed dashboard, explicitly passing the text string down down-funnel
	successConfirmation := "Password credentials successfully updated."
	component := public.ProfileDashboard(dashboardResp.UserProfile, dashboardResp.Identities, dashboardResp.Providers, dashboardResp.HasPasswordIDP, "", successConfirmation, logoutURI)
	_ = component.Render(r.Context(), w)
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

	// 1. Fetch updated workspace state details to populate the fresh dashboard layout view safely
	dashboardResp, err := h.userProfileUseCase.GetUserProfileDashboard(r.Context(), port.GetUserProfileDashboardCommand{
		TenantID:      tenantUUID,
		PartitionID:   partitionID,
		UserProfileID: userProfile.ID,
	})
	if err != nil {
		h.writeWebHTMLError(w, http.StatusInternalServerError, err.Error())
		return
	}

	// 2. Contextual Sign Out URI Resolution
	// We check for the presence of the administrative cookie. If found, we change the
	// logout URI destination target explicitly to prevent multi-tab token persistence bugs.
	logoutURI := port.RouteWebLogout
	if _, adminErr := r.Cookie("spz_session_sprezz_admin"); adminErr == nil {
		logoutURI = port.RouteAdmin + port.RouteAdminLogout
	}

	w.Header().Set(model.HeaderContentType, model.ContentTypeHTML)

	// 2. Instruct HTMX to push the target dashboard URL straight into browser history
	w.Header().Set(model.HeaderHxPushUrl, port.RouteWebProfile)
	w.WriteHeader(http.StatusOK)

	// 3. Stream the full refreshed dashboard, explicitly passing the text string down down-funnel
	successConfirmation := "Email address successfully updated."
	component := public.ProfileDashboard(
		dashboardResp.UserProfile,
		dashboardResp.Identities,
		dashboardResp.Providers,
		dashboardResp.HasPasswordIDP,
		"",
		successConfirmation,
		logoutURI)
	_ = component.Render(r.Context(), w)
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

	// 1. Fetch updated workspace state details to populate the fresh dashboard layout view safely
	dashboardResp, err := h.userProfileUseCase.GetUserProfileDashboard(r.Context(), port.GetUserProfileDashboardCommand{
		TenantID:      tenantUUID,
		PartitionID:   partitionID,
		UserProfileID: userProfile.ID,
	})
	if err != nil {
		h.writeWebHTMLError(w, http.StatusInternalServerError, err.Error())
		return
	}

	// 2. Contextual Sign Out URI Resolution
	// We check for the presence of the administrative cookie. If found, we change the
	// logout URI destination target explicitly to prevent multi-tab token persistence bugs.
	logoutURI := port.RouteWebLogout
	if _, adminErr := r.Cookie("spz_session_sprezz_admin"); adminErr == nil {
		logoutURI = port.RouteAdmin + port.RouteAdminLogout
	}

	w.Header().Set(model.HeaderContentType, model.ContentTypeHTML)

	// 3. Instruct HTMX to push the target dashboard URL straight into browser history
	w.Header().Set(model.HeaderHxPushUrl, port.RouteWebProfile)
	w.WriteHeader(http.StatusOK)

	// 4. Stream the full refreshed dashboard, explicitly passing the text string down down-funnel
	successConfirmation := "Display name successfully updated."
	component := public.ProfileDashboard(
		dashboardResp.UserProfile,
		dashboardResp.Identities,
		dashboardResp.Providers,
		dashboardResp.HasPasswordIDP,
		"",
		successConfirmation,
		logoutURI)
	_ = component.Render(r.Context(), w)
}

func (h *ProfileHandler) HandleDecoupleIdentitySubmit(w http.ResponseWriter, r *http.Request) {
	tenantUUID := TenantIDFromContext(r.Context())
	userProfile, partitionID, err := h.resolveAuthenticatedUser(r, tenantUUID)
	if err != nil {
		w.Header().Set(model.HeaderHxRedirect, port.RouteRoot)
		w.WriteHeader(http.StatusOK)
		return
	}

	idpIDStr := chi.URLParam(r, "idpID")
	targetProviderUUID, err := uuid.Parse(idpIDStr)
	if err != nil {
		w.Header().Set(model.HeaderContentType, model.ContentTypeHTML)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`<script>alert("Invalid identity provider identifier constraint");</script>`))
		return
	}

	cmd := port.DecoupleIdentityCommand{
		TenantID:           tenantUUID,
		PartitionID:        partitionID,
		UserProfileID:      userProfile.ID,
		IdentityProviderID: targetProviderUUID,
	}

	err = h.userProfileUseCase.DecoupleUserIdentity(r.Context(), cmd)
	if err != nil {
		w.Header().Set(model.HeaderContentType, model.ContentTypeHTML)
		w.WriteHeader(http.StatusOK)
		_, _ = fmt.Fprintf(w, `<script>alert("%s");</script>`, err.Error())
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
