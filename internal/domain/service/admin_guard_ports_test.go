package service_test

import (
	"reflect"
	"strings"

	"sprezz-identity/internal/domain/port"
)

// readPrefixes are the methods that change nothing. Any other method of an administration port is taken to change something, so a new
// method has to follow the rules, or be named in the allow-list with a reason.
var readPrefixes = []string{"Get", "List", "Describe", "Discover"}

// actorChecks are the calls by which a service refuses an actor that does not say who acts, or that belongs to another tenant.
var actorChecks = []string{"authorizeTenantActor", "authorize", "Validate"}

// eventSinks are the calls that publish or write the event of an administration change. The names are the helpers of audit_admin.go
// and of the services; if one is renamed this list must follow, and every method fails until it does, which is the point.
var eventSinks = []string{
	"publishAdminChange", "appendAdminChange", "logAdminChange", "appendTenantChange", "publishTenantChange", "PublishAudit",
	"inAdminTransaction", "record", "recordUpdate", "recordProvider", "recordSave", "saveSection", "saveGroup", "inOneTransaction",
}

// eventDelegates are the methods that check the actor themselves and hand the change to another service, which publishes its event in
// the transaction of the change. The event check follows into that service, for that method only, and the actor check stays on the
// method of the port. The key is the method of the port, the value the service that publishes.
var eventDelegates = map[string]string{
	"AdminTenantUseCase.DeleteTenant": "TenantService", // the delete and its event are one transaction in TenantService.DeleteTenant
}

// adminPort is a use case of the administration and the service that implements it.
type adminPort struct {
	iface   reflect.Type
	service string
}

// adminPorts are every port by which something of a tenant can be changed from the console, or from any adapter that will manage a
// tenant. A new port has to be added here: TestAdminGuard_EveryUseCasePortIsEitherGuardedOrOnTheListOfThoseThatAreNot looks for one
// that was not.
func adminPorts() []adminPort {
	return []adminPort{
		{reflect.TypeOf((*port.AdminTenantUseCase)(nil)).Elem(), "AdminTenantService"},
		{reflect.TypeOf((*port.AdminUserUseCase)(nil)).Elem(), "AdminUserService"},
		{reflect.TypeOf((*port.AdminApplicationUseCase)(nil)).Elem(), "ApplicationService"},
		{reflect.TypeOf((*port.IdentityProviderUseCase)(nil)).Elem(), "IdentityProviderService"},
	}
}

func isRead(name string) bool {
	for _, p := range readPrefixes {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

// mutators are the methods of the port that change something.
func mutators(iface reflect.Type) []reflect.Method {
	var out []reflect.Method
	for i := 0; i < iface.NumMethod(); i++ {
		if m := iface.Method(i); !isRead(m.Name) {
			out = append(out, m)
		}
	}
	return out
}

// hasActorCommand reports whether the method takes a command, after the context, that carries an AdminActor.
func hasActorCommand(m reflect.Method) bool {
	actor := reflect.TypeOf(port.AdminActor{})
	for i := 1; i < m.Type.NumIn(); i++ { // an interface method has no receiver in its type, so 0 is the context
		in := m.Type.In(i)
		if in.Kind() != reflect.Struct {
			continue
		}
		for j := 0; j < in.NumField(); j++ {
			if in.Field(j).Name == "Actor" && in.Field(j).Type == actor {
				return true
			}
		}
	}
	return false
}

// violations are the rules a mutating method of the port breaks. The allow-list names the methods that are exempt, and why.
func violations(funcs []funcInfo, p adminPort, allow map[string]string) []string {
	var out []string
	for _, m := range mutators(p.iface) {
		key := p.iface.Name() + "." + m.Name
		if _, ok := allow[key]; ok {
			continue
		}
		if !hasActorCommand(m) {
			out = append(out, key+": takes no command with an Actor, so it cannot say who acts")
		}
		if !reaches(funcs, p.service, m.Name, actorChecks) {
			out = append(out, key+": never checks the actor")
		}
		publishes := reaches(funcs, p.service, m.Name, eventSinks)
		if delegate, ok := eventDelegates[key]; ok && !publishes {
			publishes = reaches(funcs, delegate, m.Name, eventSinks)
		}
		if !publishes {
			out = append(out, key+": never publishes an event")
		}
	}
	return out
}
