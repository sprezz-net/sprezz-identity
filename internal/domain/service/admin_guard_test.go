package service_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"reflect"
	"sort"
	"testing"

	"sprezz-identity/internal/domain/port"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The rules of the audit trail of the administration, held by a test so that they hold for the use case that is written next year:
// every method of an administration port that changes something takes a command with an actor, refuses an actor that does not say who
// acts, and reaches a place that publishes an event. A method may be exempt, by name, with the reason.

// adminAllowList names the mutating methods of the administration ports that do not follow the rules, and why.
var adminAllowList = map[string]string{}

func TestAdminGuard_EveryMutatingMethodOfTheAdministrationFollowsTheRules(t *testing.T) {
	funcs := parseServiceSource(t)
	var all []string
	for _, p := range adminPorts() {
		all = append(all, violations(funcs, p, adminAllowList)...)
	}
	assert.Empty(t, all, "a method of the administration that changes something must take a command with an Actor, check it, and publish an event "+
		"(or be named in adminAllowList with the reason)")
}

// The guard is only worth having if it fails when it should: this gives it a use case that breaks each rule in turn.
func TestAdminGuard_ItCatchesAMethodThatBreaksTheRules(t *testing.T) {
	src := `package service
type Forgetful struct{}
func (s *Forgetful) NoActor(ctx int, cmd int) error      { return nil }
func (s *Forgetful) NoCheck(ctx int, cmd Carries) error  { publishAdminChange(); return nil }
func (s *Forgetful) NoEvent(ctx int, cmd Carries) error  { authorizeTenantActor(); return nil }
func (s *Forgetful) Follows(ctx int, cmd Carries) error  { authorizeTenantActor(); return s.save() }
func (s *Forgetful) save() error                         { publishAdminChange(); return nil }
func (s *Forgetful) GetSomething(ctx int) error          { return nil }
`
	file, err := parser.ParseFile(token.NewFileSet(), "forgetful.go", src, 0)
	require.NoError(t, err)
	funcs := readFuncs([]*ast.File{file})
	p := adminPort{iface: reflect.TypeOf((*forgetfulUseCase)(nil)).Elem(), service: "Forgetful"}

	got := violations(funcs, p, nil)

	sort.Strings(got)
	assert.Equal(t, []string{
		"forgetfulUseCase.NoActor: never checks the actor",
		"forgetfulUseCase.NoActor: never publishes an event",
		"forgetfulUseCase.NoActor: takes no command with an Actor, so it cannot say who acts",
		"forgetfulUseCase.NoCheck: never checks the actor",
		"forgetfulUseCase.NoEvent: never publishes an event",
	}, got, "a method that follows the rules through a helper passes, and a read is not looked at")
	assert.Empty(t, violations(funcs, p, map[string]string{
		"forgetfulUseCase.NoActor": "test", "forgetfulUseCase.NoCheck": "test", "forgetfulUseCase.NoEvent": "test",
	}), "the allow-list exempts by name")
}

// carries is a command that says who acts, as the ports of the administration have.
type carries struct{ Actor port.AdminActor }

// forgetfulUseCase has the methods of the synthetic source above.
type forgetfulUseCase interface {
	NoActor(ctx int, cmd int) error
	NoCheck(ctx int, cmd carries) error
	NoEvent(ctx int, cmd carries) error
	Follows(ctx int, cmd carries) error
	GetSomething(ctx int) error
}
