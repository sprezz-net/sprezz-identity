# Functional Design & Specification: Sprezz Identity Admin Interface

This document establishes the definitive functional and architectural design for the **Sprezz Identity Admin Interface**. This system operates as a secure, built-in administrative dashboard utilizing the **GOTTH stack** (Go, Templ, HTMX, Tailwind, Alpine.js) and adheres strictly to **Hexagonal Architecture (Ports and Adapters)**.

The Admin UI functions as an internal OIDC client executing the Authorization Code Flow with PKCE against the root `admin` tenant of the Sprezz Identity server itself.

The dashboard of **every** tenant works this way: a normal tenant's console is an OIDC client of the admin tenant, which is its upstream identity provider. See section 1.1.

## 1. Architectural Topology & Authentication Loop

The Admin UI is fully self-contained within the Sprezz Identity Go binary, acting as an internal OpenID Connect (OIDC) client. Rather than relying on separate infrastructure or specialized backdoors, it uses standard OIDC authorization channels to authenticate its administrators.

```mermaid
sequenceDiagram
    autonumber
    actor Admin as Administrator (Browser)
    participant AdminUI as Tenant Console (Admin HTTP Handler)
    participant Fed as Federated Login (shared use cases)
    participant IdPEngine as Admin Tenant (upstream OIDC provider)

    Admin->>AdminUI: GET /admin
    Note over AdminUI: No signed-in session behind the cookie?
    AdminUI->>Fed: Start a pending session in the sprezz_admin partition, then InitiateFederatedLogin(admin-sso)
    AdminUI->>Admin: Set cookie spz_session_sprezz_admin (pending), 302 to the admin tenant /oauth/authorize (PKCE, state)
    Admin->>IdPEngine: Sign in (local credentials, or any provider the admin tenant offers)
    IdPEngine->>Admin: 302 to /oauth/federation/callback?code=...&state=...
    Admin->>AdminUI: GET /oauth/federation/callback
    AdminUI->>Fed: ExecuteFederatedCallback (the state only redeems for the browser holding the pending cookie)
    Fed->>IdPEngine: POST /oauth/token (code + PKCE verifier), verify the ID token
    Fed-->>AdminUI: Local user profile (JIT provisioned in sprezz_admin)
    AdminUI->>AdminUI: Promote the pending session: same ID, fresh secret, 8 hour / 1 hour limits
    AdminUI->>Admin: 302 /admin
```

### 1.1 One Federation Flow for Every Upstream

The console is deliberately **not** a special case. It uses the same use cases, routes and storage as any tenant that signs its users in through an upstream OIDC provider (dogfooding the architecture):

- **The admin tenant is the upstream.** On every tenant, the `admin-sso` identity provider (a system-managed OIDC provider) points at the admin tenant. The console starts a federated login against it with `AdminLogonUseCase`, which only adds what is specific to the console (on-demand dynamic client registration through a software statement) and then calls the same `FederatedLoginUseCase.InitiateFederatedLogin` as any other provider.
- **One callback.** Every upstream, including the console's, returns to `/oauth/federation/callback`. There is no separate admin callback route. The admin client and its profile register that URI at bootstrap (and the tenant's redirect whitelist carries it).
- **`sprezz_admin` is a fixed partition.** `CreateTenant` creates it on every tenant, with the `admin-sso` provider in it. That is why the cookie of the console is always `spz_session_sprezz_admin` (`__Host-` prefixed outside local), why administrators are a separate population from the tenant's own users, and why `InitiateAdminLogon` refuses a tenant whose `admin-sso` provider lives anywhere else: the sign-in would complete and then fail the console's own guard.
- **Creating a tenant is all-or-nothing.** `TenantService.CreateTenant` writes the tenant and its default partition, the `sprezz_admin` partition, the `admin-sso` provider and the group the console of the tenant registers in (in the administrative tenant) inside one `InTransaction`. A failure at any step leaves none of it behind, so the same request can be made again; before, a failure after the first write left a tenant that held its domain and had no console group, and its console could never register. A domain that another tenant holds is refused with `port.ErrAlreadyExists`, which is what tells a caller not to retry. The Postgres methods that take part (`CreateTenant`, `CreateApplicationGroup`) go through `joinTx`, which joins the open transaction or opens one of its own.
- **Sign-in is bound to the browser.** The console starts a pending session before leaving for the upstream and the callback only redeems the state for the browser that holds it (architecture blueprint 4.1 and 8.3.2). Opening the console again while a sign-in is under way keeps the pending cookie instead of evicting it.
- **Sessions are the shared ones.** After the callback the session is an ordinary `sso_sessions` row in the administrative partition, with the shorter administrative limits (8 hours absolute, 1 hour idle), and the guard of the console resolves it with the same `ResolveSession` as every other signed-in page.

## 2. Bootstrapping Strategy & Chicken-and-Egg Resolution

A newly deployed instance has no tenant, and so no administrator and no console. `TenantBootstrapService.BootstrapAdminTenant` resolves that on startup, before the server accepts traffic. It is idempotent: it runs on every boot and repairs what is missing, so the first boot and the hundredth do the same thing.

### 2.1 What the Bootstrap Creates

It looks up the tenant of `ADMIN_TENANT_DOMAIN`. When there is none it is created through the same `TenantUseCase` as any tenant (all-or-nothing, section 1.1), with the `sprezz_admin` partition and the `admin-sso` provider. The bootstrap then makes it the administrative tenant, and everything it adds is flagged `is_system`:

1. **The tenant itself:** `is_system`, active, `allow_signup = true` (so the first administrator can register), the console and federation callback URIs in its redirect whitelist, `dcr_mode = software_statement` and the software statement anchor `sprezz_admin_ui_profile;sprezz_local_admin_group`.
2. **A local account directory:** the `username-password` provider ("Local Accounts") in the default partition.
3. **The `admin_ui` client**, with its profile and two groups:
   - profile `sprezz_admin_ui_profile`: a **public** client (`token_endpoint_auth_method = none`, so it has no secret to store, rotate or leak), authorization code and refresh token grants, PKCE required, refresh token rotation on, RS256;
   - group `sprezz_admin_ui_group`: allows the federated provider `admin-sso`, with the console callback, post-logout and front-channel logout URIs;
   - group `sprezz_local_admin_group`: allows only local accounts (the break-glass path), and is the template the group of every other tenant's console is copied from (architecture blueprint 5.4.1).

An administrative tenant that exists already is repaired in place on every boot, as far as the bootstrap owns the thing:

- the tenant is flagged `is_system`, and reactivated when it was switched off (nothing in the console can do that, so it can only be a manual change, and it would lock every administrator out);
- its redirect whitelist gets the console and federation callback URIs and the three console patterns back, and its default redirect is restored;
- a missing default partition link is set, and a missing local account provider is created;
- a missing `sprezz_admin` partition is created, and so is a missing `admin-sso` provider in it, the same one tenant creation makes. Without them the console cannot sign in at all. Every tenant created since creation became one transaction has both; the repair is for one whose creation stopped halfway before that, or whose provider was deleted by hand;
- the profile, the two groups and the `admin_ui` client are created only when `admin_ui` is missing. An existing one is left as it is, because an administrator may have changed the federated sign-in methods of the admin group (architecture blueprint 2.4).

The partition of a bootstrapped administrative tenant cannot be deleted from under it: the administrative groups point at the `admin-sso` provider in it, and the database refuses (`ON DELETE RESTRICT`).

### 2.2 Registration Lockdown Panel

Once the first administrator signs up and logs in, the dashboard of the administrative tenant shows a **Lockdown Panel** that links to the Signup card of the tenant page.

- The card holds a toggle for public registration. Saving it sends `PUT /admin/tenants/{id}/signup`, and the tenant service stores `allow_signup = false`.
- Subsequent sign-up requests are rejected, sealing the admin partition.
- Closing registration on the administrative tenant also ends every session and refresh token that was created while it was open (architecture blueprint 8.2).

## 3. Client Authentication at the Token Endpoint

A client is looked up by its ID inside the tenant of the request, and the same lookup serves every endpoint that authenticates a client (`/oauth/token`, `/oauth/par`, `/oauth/introspect`, `/oauth/revoke`):

1. **Credentials are read** from an HTTP Basic header (`client_secret_basic`) or from the form (`client_secret_post`). A request with neither is a public-client request (`none`).
2. **The method must match the profile.** A client registered for one method that authenticates with another is refused, and the answer is the same as for an unknown client or a wrong secret, so nobody learns which client IDs exist or how they sign in (architecture blueprint 8.5.1).
3. **A confidential client's secret is compared** with the stored Argon2id hash. A public client such as `admin_ui` has no secret, and its protection is PKCE and the exact redirect URIs of its group.
4. **Failed attempts are rate limited** per address and client, before the secret is compared (architecture blueprint 8.5.3).

There is no client that is exempt from these checks.

## 4. Hexagonal Architecture Compliance & Boundaries

The implementation strictly honors the hexagonal domain boundaries.

```text
internal/
├── domain/
│   ├── model/                         # tenant.go, application.go (IsSystem on every tier), federation.go
│   ├── port/
│   │   ├── admin.go                   # AdminApplicationUseCase, section Patch* commands, Create/Update/Delete commands
│   │   ├── errors.go                  # ErrSystemManaged, ErrInUse, ErrAlreadyExists, ValidationError
│   │   └── tenant.go                  # TenantUseCase incl. DeleteTenant
│   └── service/
│       ├── application_service.go     # Applications, profiles and groups; system guards; transactional secrets
│       ├── application_patch.go       # PatchGroup / PatchProfile: overlay one section, then the full validated update
│       ├── group_validation.go        # Redirect URI, scope and default rules
│       ├── profile_validation.go      # Lifetime, algorithm, auth method and grant rules
│       ├── tenant_bootstrap_service.go # Seeds the admin tenant, profile, groups and application (all is_system)
│       ├── tenant_service.go          # Tenant CRUD and guarded DeleteTenant
│       └── identity_provider_service.go
├── adapters/
│   ├── in/http/
│   │   ├── admin_middleware.go        # requireAdminSession guard for every /admin route
│   │   ├── admin_session.go           # Session resolution and cross-site request rejection
│   │   ├── admin_pages.go             # Fragment vs full page, section result mapping, parseBodyForm, domain error to status and safe message
│   │   ├── admin_application_*.go     # Application list, detail (with delete), create, secret
│   │   ├── admin_group_*.go           # Group handler (list, detail, delete), sections
│   │   └── admin_profile_*.go         # Profile list, detail, sections, delete
│   └── out/ (postgres, memory, federation, crypto)
└── views/
    ├── admin/                         # templ pages and components
    ├── public/                        # login, signup, profile, logout, error
    └── assets/                        # Embedded, versioned static files (see section 5.3)
```

## 5. Reusable UI Component Library (`/views/admin/`)

The admin UI is built from type-safe `templ` components, compiled Tailwind and CSP-safe Alpine.js components.

- **`AdminLayout`**: side navigation from a `[]NavItem` slice, a global spinner and a modal container. No admin page uses modals any more; the modal container remains in the layout for later use.
- **`ApplicationsSubNav`**: the Applications | Groups | Profiles tab strip. Active state comes from the route, so each tab has its own address and needs no client state.
- **`PageHeader`, `SystemBadge`, `SystemBanner`, `FlashMessage`, `EmptyState`**: page chrome. System objects always show the badge and a banner explaining why the page is read-only.
- **`SectionCard` and `SaveBar`**: one independently saved part of a detail page. Each card is its own form (`hx-put` to `.../{section}`) that swaps only itself, with "Unsaved changes" and "Saved" indicators.
- **`RedirectList`, `URLList`, `ScopePicker`, `TagListManager`, `ToggleRow`, `FieldError`**: field editors. The default redirect URI is a radio on its row and every allowed scope has a default checkbox, so a default can never point outside its list.
- **`ConfirmDelete`**: a danger zone whose button stays disabled until the typed name matches. The server checks the confirmation again. A used object shows why it cannot be deleted instead of a button.
- **`UsedBy`**: links from a group or profile to the applications that use it.
- **`StatusBadge`, `Badge`, `InputField`**: small display helpers.

### 5.1 Routes

```text
/admin/applications                      list (search q, filter type=static|dynamic)
/admin/applications/new                  create
/admin/applications/{clientID}           detail: general, policy, credentials, danger zone
/admin/applications/{clientID}/{section} PUT general | policy
/admin/applications/{clientID}/reset-secret  POST
/admin/applications/groups               list, /new, /{id}, PUT /{id}/{general|redirects|logout|scopes|signin}, DELETE /{id}
/admin/applications/profiles             list, /new, /{id}, PUT /{id}/{general|authentication|lifetimes}, DELETE /{id}
```

Static routes (`new`, `groups`, `profiles`, `generate-secret`) are registered before `/{clientID}`.

## 5.2 Strict Content Security Policy

Every script and stylesheet is served from this origin, so no third-party host is trusted. The policy (built in `buildCSP`):

```text
default-src 'self'; script-src 'self' 'nonce-<per request>'; style-src 'self'; img-src 'self' data:;
font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'
```

There is no `unsafe-inline` and no `unsafe-eval`. Two deliberate exceptions exist:

- `/oauth/logout` and `/logout` add `frame-src https: http:`, because the logout page embeds every client's front-channel logout URL in hidden frames.
- `/admin/logout` omits `frame-ancestors`, because the identity provider's logout page frames it. It only clears a cookie.

Responses also carry `X-Content-Type-Options: nosniff` and `Referrer-Policy: same-origin`, and admin responses send `Cache-Control: no-store`.

Because of this policy the UI follows these rules, which are enforced by template tests:

- No inline `<script>`, `style=""` attribute, `<style>` element or inline event handler. Behavior lives in `admin.js` and `logout.js`; hiding uses `x-cloak` and the stylesheet.
- Alpine runs in its CSP build, so attribute expressions stay simple: no arrow functions, template literals, globals or property assignments.
- Values reach components through `data-*` attributes read in `init()`, never through interpolated `x-data` expressions, so a value containing a quote cannot break out.

### 5.2.1 Scope Inheritance and Flat Callback Pattern

When designing nested forms or complex multi-component configuration pages, the standard Alpine practice of referencing variables from parent data scopes or utilizing complex JavaScript getters (e.g., `get isInvalid() { ... }`) inside element attributes is completely blocked by `@alpinejs/csp`.

To maintain full compliance, prevent parser deadlocks, and eliminate redundant window event overhead:

1. **Scope Inheritance**: Since nested sub-components reside directly inside the parent `<form>` layout tag, they inherit the parent manager (e.g., `applicationFormManager`) scope natively.
2. **Internal Event Dispatching**: Any necessary cross-component notifications are dispatched from within the compiled JavaScript context of the manager method itself using `this.$dispatch` securely (e.g., `this.$dispatch('grant-type-change', { authCode: checked });`). This keeps our HTML markup perfectly flat, simple, and 100% compliant under strict Content Security Policies.

### 5.2.2 Declarative Dataset Initialization Pattern

Under strict `@alpinejs/csp`, initializing Alpine data components with parameterized constructors containing Go interpolated dynamic variables (such as `x-data={ fmt.Sprintf("applicationFormManager('%s')", value) }`) will trigger dynamic code execution and be blocked by the browser.

To eliminate these critical CSP violations, the system enforces the **Declarative Dataset Initialization Pattern**:

1. **Zero-Argument Constructor**: Declare all Alpine data component factories with empty argument lists, registering them inside nonced script tags (e.g., `Alpine.data('applicationFormManager', () => ({ ... }))`).
2. **Data-Attributes Hydration**: Pass Go server-side configurations down to elements statelessly using native standard `data-*` fields on the parent container element.
3. **Dataset Evaluation on Initialization**: Inside the Alpine component's `init()` hook, access the configuration using `this.$el.dataset` keys directly to hydrate the local state variables.

```html
<form
    x-data="applicationFormManager"
    data-initial-auth-method={ string(props.Profile.TokenEndpointAuthMethod) }
    data-enforce-rtr={ fmt.Sprintf("%t", props.Profile.EnforceRTR) }
>
```

```javascript
Alpine.data('applicationFormManager', () => ({
    authMethod: 'client_secret_post',
    enforceRtr: false,
    init() {
        this.authMethod = this.$el.dataset.initialAuthMethod || 'client_secret_post';
        this.enforceRtr = this.$el.dataset.enforceRtr === 'true';
        this.$watch('authMethod', (val) => {
            if (val === 'none') {
                this.enforceRtr = true;
            }
        });
    }
}));
```

#### 5.2.3 Sub-Component CSP Hardening Examples

This dataset initialization constraint applies equally to all nested sub-components inside our views, ensuring **no parameterized constructor strings** are injected into HTML attributes.

##### A. Lifetime Calculator Sub-Component

To handle duration conversions for Access, ID, and Refresh Token configurations without raw inline string evaluations:

- **View Layer (`applications.templ`)**:

    ```html
    <div x-data="lifetimeCalculator" data-initial-seconds={ fmt.Sprintf("%d", int(props.Profile.AccessTokenLifetime/time.Second)) }>
        <input type="hidden" name="access_token_lifetime" :value="seconds"/>
        <!-- nested form inputs read/write this.value and this.unit -->
    </div>
    ```

- **Script Layer (`layout.templ`)**:

    ```javascript
    Alpine.data('lifetimeCalculator', () => ({
        seconds: 3600,
        value: 1,
        unit: 'hours',
        init() {
            this.seconds = parseInt(this.$el.dataset.initialSeconds) || 3600;
            const totalSec = parseInt(this.seconds) || 0;
            if (totalSec % 86400 === 0 && totalSec > 0) {
                this.value = totalSec / 86400;
                this.unit = 'days';
            } else if (totalSec % 3600 === 0 && totalSec > 0) {
                this.value = totalSec / 3600;
                this.unit = 'hours';
            } else if (totalSec % 60 === 0 && totalSec > 0) {
                this.value = totalSec / 60;
                this.unit = 'minutes';
            } else {
                this.value = totalSec;
                this.unit = 'seconds';
            }
        }
    }));
    ```

##### B. Client ID & Secret Generator

To generate safe randomized entity identifiers asynchronously:

- **View Layer (`applications.templ`)**:

    ```html
    <div x-data="idSecretGenerator" data-initial-value="">
        <input type="text" name="client_id" x-model="value" required />
    </div>
    ```

- **Script Layer (`layout.templ`)**:

    ```javascript
    Alpine.data('idSecretGenerator', () => ({
        value: '',
        showSecret: false,
        init() {
            this.value = this.$el.dataset.initialValue || '';
        },
        generate() {
            window.fetch('/admin/clients/generate-secret')
                .then(response => response.text())
                .then(text => { this.value = text; });
        }
    }));
    ```

### 5.3 Static Assets

The `assets` package embeds `app.css` (compiled Tailwind v4), `htmx.min.js` (1.9.12), `alpine-csp.min.js`, `admin.js` and `logout.js`, and serves them under `/assets/`. URLs carry a content hash (`?v=`) for one-year immutable caching. The route skips tenant resolution. `make css-gen` rebuilds the stylesheet from the templates, and the compiled file is committed so `go build` works without Tailwind installed.

htmx is configured in the page head with `allowEval`, `allowScriptTags` and `includeIndicatorStyles` off and `selfRequestsOnly` on. Delete confirmations rely on htmx 1.x sending DELETE form data in the body, and a test fails if htmx is upgraded past that assumption.

### 5.4 Hypermedia Render Loop

1. **Navigation**: sidebar, tab and list links use `hx-get` with `hx-target="main"`, `hx-swap="innerHTML"` and `hx-push-url="true"`, and keep a real `href`, so links also work without JavaScript and can be opened in a new tab.
2. **Tab highlighting**: the active Applications | Groups | Profiles tab is rendered by the server from the route (`aria-current="page"`). Only the layout's sidebar uses a small Alpine component (`adminShell`).
3. **Fragment or page**: `renderAdminPage` returns the content fragment for an htmx navigation and the complete layout for any other request, so every URL can be refreshed and bookmarked. History restores from htmx get the full page. Responses carry `Vary: HX-Request`.
4. **Section saves**: a card answers `PUT .../{section}` with that card only (`hx-target="#section-..."`, `hx-swap="outerHTML"`). Validation failures keep what the admin typed.
5. **Redirects after success**: create and delete answer with `HX-Redirect` (a full navigation) and a flash message. There is never an injected script.

## 6. Terminology Layer Adjustments (Clients to Applications)

To simplify the interface for end administrators while preserving strict conformance with the OpenID Connect (OIDC) specification, a clean mapping is applied between the domain models and the visual HTML/UI layer:

1. **Sidebar Navigation**: The sidebar navigation item is displayed as **"Applications"** (referencing the standard URL path `/admin/applications`).
2. **Page & Card Headers**: Headings are represented as **"OIDC Applications"** and the primary creation button is mapped to **"+ New Application"**.
3. **Core OIDC Fields**: The underlying technical standard terms, specifically **"Client ID"** and **"Client Secret"**, are strictly preserved as-is to remain clear and specification-compliant for developers.

## 7. Performance & Quality Targets

- **Cognitive Complexity**: No Go function in handlers or services must exceed **15** in cognitive complexity. Large structures should be broken down into clean, testable sub-functions.
- **Unit Testing**: complete path coverage for the bootstrap logic and for configuration updates, including the repair of a damaged administrative tenant.
- **Error Formatting**: Error messages remain strictly compliant with `.clinerules` (e.g. lowercase strings without punctuation).

## 8. Refresh Token Rotation (RTR) Integration in Admin UI

Sprezz Identity Admin UI provides interactive management toggles to control the RTR policy on applications.

### 8.1 Interactive RTR Configuration Toggle

- **The `applicationFormManager` State**: The Alpine form manager (`layout.templ`) tracks the client-side `enforceRtr` state natively and updates computed states in real-time.
- **Category Mandate Locking**: If the user selects the **Public** application category (determined by a `TokenEndpointAuthMethod` of `none`), the `enforceRtr` state is automatically set to `true` and locked (the checkbox input is disabled), strictly mandating RTR for native/SPA apps.
- **Conditional Configuration**: For **Confidential** applications, the input checkbox remains unlocked, allowing administrators to optionally enable or disable Refresh Token Rotation as required.
- **Form Preservation**: When saving or validation errors occur, the backend parses `enforce_rtr` from the form payload and correctly repopulates the UI toggle state on subsequent renders.

## 9. Operational Hardening & Horizontal Scaling (UI Integration)

This section maps out how the Inbound HTTP Adapter and the frontend views interface with the core cluster and security guardrails established in **Section 8 of the Sprezz Identity Server Architecture Blueprint**.

### 9.1 Horizontally Scaled Session Resiliency

- **Backend Alignment**: Complies with section 8.1 of the architecture blueprint by eliminating local memory caching in favor of the shared PostgreSQL single source of truth.
- **UI Behavior**: Because state is centralized in the database, view components automatically reflect real-time updates (such as newly created applications or active tenant status changes) across all replica nodes seamlessly without local cache clearing latency.

### 9.2 Lockdown Interactivity & Session Purge

- **UI Action**: Saving the "Open registration" switch on the Signup card (reached from the lockdown panel) sends `PUT /admin/tenants/{id}/signup`.
- **Security Purge**: As specified in section 8.2 of the architecture blueprint, transitioning this state to `false` triggers an atomic backend transaction that blacklists all active tokens for the admin tenant partition.
- **UX Outcome**: The browser executing the toggle, along with any other concurrent administrative sessions, will immediately have their session cookies rejected on the very next HTMX request, forcing an instantaneous redirect back to the OIDC login portal for security re-authentication.

### 9.3 Environment-Aware Cookie Defenses

- **Production Mode**: To enforce section 8.3 of the architecture blueprint, the console cookie is `__Host-spz_session_sprezz_admin` (the cookie of a partition is named after it, 8.3.1), `HttpOnly = true`, `Secure = true`, and `SameSite = Lax`.
- **Local Development Loop**: To maintain local debugging fluidity on `http://localhost` without forcing local SSL configurations, the cookie-setting handler applies the environmental guard clause: if and only if the global setting `APP_ENV` is `"local"`, the handler strips the `__Host-` prefix (falling back to plain `spz_session_sprezz_admin`) and flips `Secure = false`.

### 9.4 Hypermedia Semantic Validation Error Swapping

- **Semantic status codes**: a failed validation answers `422 Unprocessable Entity`, a system-managed object `403`, a missing object `404`, and a blocked delete or duplicate `409`. Unknown failures answer `500` with a generic message; the real error is only logged.
- **Swap listener**: htmx drops non-2xx responses by default. `admin.js` (loaded by `AdminLayout`) listens to `htmx:beforeSwap` and swaps a response when its status is `422` or when the server marked it with `X-Admin-Fragment: true`. The marker is set by `renderFragment` for every card or form fragment that is not a 200.
- **Field errors**: the domain returns a `ValidationError` keyed by form field name, and the handlers merge it into the card or form that failed. The key must equal the input's `name` attribute.

## 10. Multi-Partition User and Provider Isolation

Sprezz Identity supports dividing a single Tenant's space into multiple logical **Partitions**.

### 10.1 Partition-Aware Filtering & Form Controls

- **Admin Dropdown Filters**: Both the **Identity Providers** and **User Profiles** list pages in the Admin UI feature a select dropdown component matching the selected partition. Selecting a partition triggers an HTMX `GET` request reloading the content with the selected `partition_id` query parameter, filtering the data view.
- **Partition Assignment**: When creating or editing an Identity Provider or a User Profile, administrators choose which Partition the resource belongs to.
- **Validation Constraints**: Username-password IDP configurations are restricted to at most **1** per Partition.

## 11. Decoupled Three-Tier Administrative Architecture

To maximize structural flexibility and enforce strict security boundaries, the monolithic "Client Application" entity has been decomposed into a decoupled, standalone Three-Tier CRUD architecture.

### 11.1 Architectural Tier Decomposition

The system segregates application logic across three distinct, independent domain models:

1. **`Application` (Core Instance)**: Represents the high-level application registration, holding core metadata, identifier tokens (`ClientID`), status toggles, and UUID relational pointers to its current `Profile` and `Group`.
2. **`ApplicationProfile` (Security Lifetimes Policy)**: Encapsulates all transport-layer and credential validation rules, including token expiration durations (`AccessTokenLifetime`, `IDTokenLifetime`, `RefreshTokenLifetime`), signature algorithms, and authentication schemes (`TokenEndpointAuthMethod`).
3. **`ApplicationGroup` (Access Bounds Whitelisting)**: Manages routing and security constraints, including allowed OIDC scopes, upstream identity provider routings, front/back-channel single-sign-out targets, and client redirection whitelists (`RedirectURIs`).

### 11.2 Commands, Sections and Transactions

- **Separate commands per tier**: `Create/Update/Delete` commands exist for applications, profiles and groups. Each tier is edited on its own page, so no command spans tiers.
- **Section patches**: `PatchGroupCommand` and `PatchProfileCommand` name one section (`general`, `redirects`, `logout`, `scopes`, `signin` for groups; `general`, `authentication`, `lifetimes` for profiles). The service re-reads the stored object, overlays only that section and runs the same validated update as a full save. Two admins editing different cards therefore do not overwrite each other, although two edits of the same card are still last-write-wins.
- **Secrets**: creating an application and resetting its secret run inside a database transaction. The plaintext secret is written to the response from a delivery callback before the commit, and a failed write rolls the change back.
- **Enabled state**: `UpdateApplicationCommand.IsEnabled`, `UpdateGroupCommand.IsEnabled` and `UpdateProfileCommand.IsEnabled` are pointers. `nil` keeps the stored state, so an edit never re-enables a disabled object.

### 11.3 Defensive Struct Hydration (Preventing Nil-Pointer Panics)

When returning partial form views or error validation fragments, the Go driving adapters must defensively prepare view properties to satisfy type-safe `templ` parameters:

- **The Invariant**: All empty or unitialized collections inside models (e.g., PostgreSQL arrays or list properties) must never be sent as `nil`.
- **The Guard**: Form controllers must explicitly instantiate slices as empty arrays (`RedirectURIs: []string{}`, `AllowedScopes: []string{}`) and assign default durations to prevent the templates from triggering immediate nil-pointer dereference panics when accessing or looping through properties.

### 11.4 Strict Nomenclature Segregation (Metadata vs Credentials)

To prevent lexical confusion and ensure semantic clarity, a strict separation is enforced between high-level administrative descriptors and lower-level dynamic OIDC credential values:

1. **Application-Level Descriptors (`application_*`)**: Any inputs, fields, or validation handles managing the administrative identity, name, or metadata of the registered entity MUST strictly use the phrase **`application_name`** (mapped directly onto `ApplicationName`). The word *Client* is prohibited for descriptions to ensure end-administrators are not confused by technical developer values.
2. **Credential-Level Identifiers (`client_*`)**: Dynamic tokens, keys, secrets, and protocol identifiers MUST preserve the OIDC vocabulary standard using **`client`** prefixes (e.g. `client_id`, `client_secret`, and structural mappings to `ClientID` and `ClientSecretHash`).
3. **Form-to-Handler Validation Parity**: Every administrative flow must audit form parameter namespaces for perfect symmetry. The HTML input tag's `name` attribute, the Go handler's `r.FormValue(...)` parsing key, and the targeted component `Errors[...]` key must match this nomenclature flawlessly (e.g., changing legacy `client_name` lookups and errors to `application_name` on form invalidations).

### 11.5 System-Managed Objects and Deletion

Bootstrap objects carry `is_system` (see the architecture blueprint, section 2.4). The services return `ErrSystemManaged` for edits, toggles, secret resets and deletes, except that the admin group accepts federated sign-in changes. Groups and profiles that applications still use return `ErrInUse`, and the database foreign key repeats that check for a concurrent change. Every delete requires the object's name (the client ID for applications) to be typed back.

## Identity providers

Identity providers follow the same routed, section-card design as groups and profiles.

| Route | Purpose |
| --- | --- |
| `GET /admin/idps` | List with search (`q`), `partition_id`, `type` and `status` filters, plus linked users and allowing groups per provider |
| `GET /admin/idps/new[?type=]` | Type picker, then a short form for the chosen type |
| `POST /admin/idps` | Create, then redirect to the provider page |
| `GET /admin/idps/{id}` | Detail page with one card per section |
| `PUT /admin/idps/{id}/{section}` | Save one section (`general`, `connection`, `credentials`, `behavior`, `assurance`, `local-policy`); answers with that card only |
| `DELETE /admin/idps/{id}` | Delete after the alias is typed |

Rules the pages rely on, all enforced in the domain service:

- A section save re-reads the stored provider, overlays only that section and validates the whole, so configuration no card shows is never lost.
- The alias, type and partition are the storage conflict key and cannot be changed after creation.
- The issuer and the metadata snapshot are taken from the provider's discovery response when the connection is saved; the discovery endpoint must be https (http only for localhost).
- The client secret is write-only. The field is always empty; an empty submission keeps the stored secret.
- System providers (the admin tenant's local accounts and every tenant's `admin-sso`, flag `is_system`) are read-only and cannot be deleted. Only `CreateSystemIdentityProvider`, which is not on the admin use case port, can create one.
- A provider that an application group allows cannot be deleted. Deleting one that users have signed in with removes their link, and the danger zone says how many users that is.

## Users

| Route | Purpose |
| --- | --- |
| `GET /admin/users` | List with search (`q`), `partition_id` and `status` filters, in a stable order |
| `GET /admin/users/new` | Add form |
| `POST /admin/users` | Create, then redirect to the user page |
| `GET /admin/users/{partition}/{id}` | Detail page with one card per section |
| `PUT /admin/users/{partition}/{id}/{section}` | Save one section (`profile`, `status`, `password`); answers with that card only |
| `POST /admin/users/{partition}/{id}/unlock` | Clear a password lockout |
| `DELETE /admin/users/{partition}/{id}/identities/{idp}` | Remove one sign-in method |
| `DELETE /admin/users/{partition}/{id}` | Delete after the username is typed |

Rules, enforced in `AdminUserService` so every caller is covered:

- A user is always loaded by partition **and** ID. (Until this change the Postgres lookup ignored the ID and returned the first user of the partition, so an edit could overwrite the wrong user.)
- An administrator cannot block, deactivate or delete their own account, nor the last administrator who can sign in. A blocked administrator does not count as a remaining one.
- The last sign-in method of a user cannot be removed.
- The password is write-only: the field is never prefilled and the hash is never rendered. Setting a password also clears a lockout, and a failed save is reported to the administrator.
- Username and email are unique per partition and are reported against the field that caused the conflict.

## Tenants

| Route | Purpose |
| --- | --- |
| `GET /admin/tenants` | List with search (`q`) and the number of users and applications per tenant. A customer tenant sees only itself |
| `GET /admin/tenants/new`, `POST /admin/tenants` | Add a tenant (administrative tenant only) |
| `GET /admin/tenants/{id}` | Detail page with one card per section and a contents summary |
| `PUT /admin/tenants/{id}/{section}` | Save one section (`general`, `status`, `signup`, `redirects`, `scopes`); answers with that card only |
| `DELETE /admin/tenants/{id}` | Delete after the domain is typed (administrative tenant only) |

Rules, enforced in `AdminTenantService`:

- The administrative tenant may manage every tenant. Any other tenant may only see and edit itself; creating or deleting tenants is refused. A foreign or unknown ID is answered with "not allowed", never "not found".
- A section save re-reads the tenant and overlays only that section, so assurance levels, ACR mapping, DCR settings and encrypted secrets that no card shows survive every save.
- The administrative tenant's domain is fixed, and its redirect list must keep the console and federation callback URIs.
- Deletion is a hard cascade (migration 00028). It is refused for system tenants, for the tenant of the signed-in session and for a wrong confirmation, and it writes a final record to the application log. The audit trail of the tenant is kept (see the architecture blueprint, section 8.12).

### Switching a tenant off

The Status card (administrative tenant only, for other tenants only) sets `is_active`. The rule is enforced by the domain services, so it holds no matter how a request reaches them:

- Every entry point that signs somebody in, issues a token or a session, or serves protocol data calls `ensureTenantActive` / `requireActiveTenant` first and returns `ErrTenantInactive` before reading or changing anything. A tenant that arrives inside a command is checked as well.
- Introspection answers `active: false` and userinfo refuses the token, although the signature is valid.
- Signing out and revoking tokens stay available, since they only reduce access.
- The HTTP edge only translates the refusal: 403 with a plain page for browsers, `access_denied` JSON for API clients. It never names the tenant.
- Deactivating also purges the tenant's sessions and refresh tokens. Reactivating restores nothing.
- The administrative tenant cannot be switched off from the console and is forced back on at startup.
- `tenant_inactive_contract_test.go` fails when a use-case interface gains a method that is neither gated nor listed as exempt.

Limit: access tokens are stateless JWTs. This server stops accepting them immediately, but a relying party that verifies signatures locally keeps honouring one until it expires.
