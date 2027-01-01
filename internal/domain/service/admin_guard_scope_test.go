package service_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// notAdminPorts are the use case ports that are not the administration of a tenant, with the reason. A port that is in neither
// adminPorts nor this list fails the test that looks for it, so a new one is classified when it is made and not found later.
var notAdminPorts = map[string]string{
	"AdminLogonUseCase":        "signs an administrator in to the console: that is a sign-on, published as a SignOnEvent by the sign-in flow",
	"AuthUseCase":              "the OAuth protocol endpoints; their events are the OAuth events (tokens, codes, revocation), published after the action",
	"FederatedLoginUseCase":    "the sign-in of a user through a provider; published as FederatedSignOn and SignUp events by the flow",
	"LocalAuthUseCase":         "the sign-in of a user with a password; published as SignOn and AccountLocked events by the flow",
	"SSOSessionUseCase":        "the browser sessions of users; SignOff, SessionRevoked and SessionExpired events are published by the flow",
	"IdentityAssuranceUseCase": "the assurance levels of a sign-in; it changes nothing that is stored",
	"UserRegistrationUseCase":  "the sign-up of a user and the registration of clients; SignUp and DynamicClientRegistration events",
	"UserProfileUseCase":       "the user's own profile, and what AdminUserService builds on; its own-side events (ChangePasswordEvent, ChangeEmailEvent) are still to be published",
	"TenantUseCase": "the port under AdminTenantService and the bootstrap: it is reached through AdminTenantService, which checks the actor and " +
		"publishes, and no adapter calls its changes (TestAdminGuard_NoAdapterChangesATenantAroundTheAdminUseCase)",
}

// A port that is new must be classified: one of the administration, which the guard then holds to the rules, or one that is not, with
// the reason. The ports are read from the source of the port package.
func TestAdminGuard_EveryUseCasePortIsEitherGuardedOrOnTheListOfThoseThatAreNot(t *testing.T) {
	guarded := map[string]bool{}
	for _, p := range adminPorts() {
		guarded[p.iface.Name()] = true
	}
	names := useCasePortNames(t)
	var unclassified []string
	for _, name := range names {
		_, listed := notAdminPorts[name]
		if !guarded[name] && !listed {
			unclassified = append(unclassified, name)
		}
		assert.False(t, guarded[name] && listed, "%s is on both lists", name)
	}
	assert.Empty(t, unclassified, "add it to adminPorts (it changes something of a tenant) or to notAdminPorts, with the reason")
	for name := range notAdminPorts {
		assert.Contains(t, names, name, "notAdminPorts names a port that does not exist: remove %s", name)
	}
}

func TestAdminGuard_TheListsHoldNoStaleEntryAndNoEntryWithoutAReason(t *testing.T) {
	known := map[string]bool{}
	for _, p := range adminPorts() {
		for _, m := range mutators(p.iface) {
			known[p.iface.Name()+"."+m.Name] = true
		}
	}
	for key, reason := range adminAllowList {
		assert.True(t, known[key], "%s is on the allow-list but is not a mutating method of a port", key)
		assert.NotEmpty(t, reason, "%s is exempt without a reason", key)
	}
	for key, reason := range notAdminPorts {
		assert.NotEmpty(t, reason, "%s is exempt without a reason", key)
	}
	for key, service := range eventDelegates {
		assert.True(t, known[key], "%s delegates its event but is not a mutating method of a port", key)
		assert.NotEmpty(t, service)
	}
}

// useCasePortNames reads the names of the interfaces of the port package that are use cases.
func useCasePortNames(t *testing.T) []string {
	t.Helper()
	paths, err := filepath.Glob("../port/*.go")
	require.NoError(t, err)
	require.NotEmpty(t, paths)
	var names []string
	for _, path := range paths {
		if strings.HasSuffix(path, "_test.go") {
			continue
		}
		file, parseErr := parser.ParseFile(token.NewFileSet(), path, nil, 0)
		require.NoError(t, parseErr)
		names = append(names, useCaseInterfaces(file)...)
	}
	sort.Strings(names)
	return names
}

func useCaseInterfaces(file *ast.File) []string {
	var names []string
	for _, decl := range file.Decls {
		gen, ok := decl.(*ast.GenDecl)
		if !ok {
			continue
		}
		for _, spec := range gen.Specs {
			ts, isType := spec.(*ast.TypeSpec)
			if !isType {
				continue
			}
			if _, isIface := ts.Type.(*ast.InterfaceType); isIface && strings.HasSuffix(ts.Name.Name, "UseCase") {
				names = append(names, ts.Name.Name)
			}
		}
	}
	return names
}

// TenantUseCase changes a tenant without an actor, because AdminTenantService has checked one before it calls it. That is only safe
// while nothing else calls it: this looks for an adapter that does.
func TestAdminGuard_NoAdapterChangesATenantAroundTheAdminUseCase(t *testing.T) {
	paths, err := filepath.Glob("../../adapters/in/*/*.go")
	require.NoError(t, err)
	require.NotEmpty(t, paths)
	around := regexp.MustCompile(`\b(tenantUseCase|tenantService)\.(CreateTenant|UpdateTenant|DeleteTenant|ToggleSignup|FollowDomainChange)\(`)
	for _, path := range paths {
		if strings.HasSuffix(path, "_test.go") {
			continue
		}
		src, readErr := os.ReadFile(path)
		require.NoError(t, readErr)
		assert.Nil(t, around.Find(src), "%s changes a tenant around AdminTenantUseCase, so the change has no actor and no event", path)
	}
}
