package port

import "strings"

// BodyClass says how large the body of a request to a route may be. A route belongs to exactly one class, so what a
// client may send is decided by what the route is for, and not by what a handler happens to read.
type BodyClass int

const (
	// BodyClassDefault is anything not named below. It fails small.
	BodyClassDefault BodyClass = iota
	// BodyClassOAuth is the token, pushed authorization, introspection, revocation and authorization endpoints: forms of
	// a few short fields (a code, a verifier, a secret), and for PAR possibly a request object.
	BodyClassOAuth
	// BodyClassRegistration is dynamic client registration, a JSON document of client metadata with a software statement.
	BodyClassRegistration
	// BodyClassForm is the public forms: sign in, sign up, the profile pages.
	BodyClassForm
	// BodyClassAdmin is the admin console, whose forms carry lists of redirect URIs, scopes and audiences.
	BodyClassAdmin
)

// BodyLimits are the largest request bodies the server reads, in bytes, per class, and how many form fields a form may
// have. They are the same on every node. A zero is never present: the configuration refuses it, because a limit of zero
// would not mean "none" to the reader but "nothing", and the opposite mistake, no limit at all, is the one this guards
// against.
type BodyLimits struct {
	Default      int64
	OAuth        int64
	Registration int64
	Form         int64
	Admin        int64
	// MaxFormFields is how many fields (name=value pairs) a form body or a query string may have. A body of a few
	// kilobytes can hold thousands of tiny fields, which costs CPU and memory to parse long before the bytes add up.
	MaxFormFields int
}

// For returns the limit of a class.
func (l BodyLimits) For(c BodyClass) int64 {
	switch c {
	case BodyClassOAuth:
		return l.OAuth
	case BodyClassRegistration:
		return l.Registration
	case BodyClassForm:
		return l.Form
	case BodyClassAdmin:
		return l.Admin
	}
	return l.Default
}

// ClassOfPath decides which class of body a route takes. The paths are the routes of this server (see routes.go); a
// path that is none of them is BodyClassDefault, so a route added later is limited from its first day and is raised
// only by saying so here.
func ClassOfPath(path string) BodyClass {
	switch {
	case path == RouteToken, path == RoutePAR, path == RouteIntrospect, path == RouteRevoke, path == RouteAuthorize, path == RouteFederationCallback:
		return BodyClassOAuth
	case path == RouteRegister:
		return BodyClassRegistration
	case path == RouteWebLogin, path == RouteWebSignUp, path == RouteWebLogout, path == RouteRoot:
		return BodyClassForm
	case path == RouteWebProfile, strings.HasPrefix(path, RouteWebProfile+"/"):
		return BodyClassForm
	case path == RouteAdmin, strings.HasPrefix(path, RouteAdmin+"/"):
		return BodyClassAdmin
	}
	return BodyClassDefault
}
