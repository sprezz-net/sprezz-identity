# Architecture Blueprint: Sprezz Identity Server

This document establishes the definitive functional and technical architectural blueprint for **Sprezz Identity**, a standalone, high-performance Identity Provider (IdP) and Token Server. This system is engineered completely independently of any specific resource application, adheres strictly to **Hexagonal Architecture (Ports and Adapters)** principles, and natively provides multi-tenant execution boundaries.

The server implements **OAuth 2.0 with PKCE**, **OpenID Connect (OIDC)**, and **Dynamic Client Registration (DCR)** signing tokens with three asymmetric algorithms side by side (**RS256**, **ES256** and **EdDSA**).

## 1. System Foundation & Project Topology

### 1.1 Document Intent & AI-Optimization Protocol

This document serves a dual purpose: it is both the definitive technical blueprint for human engineering teams and a structured, high-utility Context Engine Asset explicitly optimized for Large Language Models (LLMs).

To ensure absolute fidelity during future automated refactoring, code generation, or architectural audits, all sections enforce explicit cryptographic boundaries, strict domain segregation, and non-negotiable multi-tenant constraints. Any AI interaction leveraging this document must treat these specifications as immutable protocol parameters, preventing hallucination or structural drift across the hexagonal architecture boundaries.

### 1.2 Global Topology & Boundary Context

Sprezz Identity operates as a decentralized, zero-trust cryptographic boundary layer. It strictly decouples user identity and authentication domains from downstream consumer resource applications.

```mermaid
graph TD
    Client[Public Internet / Native Client Apps] -->|Resolves Tenant via Host Header, e.g., https://auth.sprezz.net| Engine[SPREZZ-ID ENGINE Port 8100]
    Engine -->|JWKS Public Key Fetch| Resource[EXTERNAL RESOURCE SERVER / APPS]
    Resource -->|In-Memory Token Verification| Verification[Cryptographic Verification]
    Engine --> DB[(Database: sprezz_identity)]
```

### 1.3 Microservice Project Structure

The project topology forces strict perimeter isolation. Core business logic cannot contain dependencies on database drivers, HTTP web engines, or external serialization layers.

```text
sprezz-identity/
├── cmd/
│   └── sprezz-identity/                # Infrastructure Entrypoint & Dependency Injection Wire-Up; also the `rekey` command (8.11)
├── docs/                               # This blueprint and the admin blueprint (private working notes live in docs/private, which is not committed)
├── internal/                           # Private Code Perimeter (Enforced by Go Compiler)
│   ├── config/                         # Configuration Ingestion, YAML Parsers, & Environment Variable Mappings
│   ├── domain/                         # CORE BUSINESS LOGIC (Pure Go Boundary - Zero External Imports)
│   │   ├── model/                      # Pure Domain Entities & Invariants (Tenants, Profiles, Applications)
│   │   ├── port/                       # Driving (Inbound) & Driven (Outbound) Structural Abstract Interfaces
│   │   └── service/                    # Business Engines & Core Orchestration Use-Cases (OAuth/OIDC Workers)
│   ├── views/                          # Hypermedia Component Layer (Server-Rendered type-safe UI views)
│   │   ├── admin/                      # Central Administrator Forms, Component Grids, & Dashboard Layouts
│   │   └── public/                     # Public Redirection Interfaces, Sign-Up Pages, & Profile Portals
│   ├── pkg/                            # Shared Cross-Cutting Utility Packages
│   │   ├── httpclient/                 # Secure Network Transport Pool (SSRF & DNS-Rebinding Mitigations)
│   │   └── masterkey/                  # The one place SPREZZ_MASTER_KEY is parsed and checked (8.1, 8.11)
│   └── adapters/                       # INFRASTRUCTURE CORE (Fulfillment of Port Interfaces)
│       ├── in/                         # Inbound Infrastructure Resource Drivers
│       │   └── http/                   # HTTP Perimeter Handlers, Cookie Factories, & Request/Form Unpackers
│       └── out/                        # Outbound Infrastructure Resource Drivers
│           ├── clock/                  # Deterministic Whole-Second Truncated System Clock Provider
│           ├── crypto/                 # Multi-Algorithm JWT Signers (RS256/ES256/EdDSA) & Argon2id Hashing Engines
│           ├── logout/                 # Asynchronous Out-of-Band Single Logout HTTP Notification Dispatches
│           ├── federation/             # Outbound OIDC client toward upstream providers (discovery, token exchange; SSRF-safe)
│           ├── memory/                 # In-memory store that stands in for Postgres in the service tests; it keeps to the same rules (2.5)
│           └── postgres/               # Relational Database Persistence Frameworks
│               ├── db/                 # Auto-Compiled SQLC Strongly Typed Database Structures
│               ├── migrations/         # Transactional SQL Schema Evolution Control Scripts
│               └── query/              # Performance-Optimized Indexed Database Statements & Access Paths
├── .github/workflows/ci.yml            # make all against Postgres, and a build of the image (nothing is published)
├── .dockerignore                       # Keeps secrets, local binaries and notes out of a build
├── Dockerfile                          # Multi-stage build: Go builder, distroless static non-root runtime
├── go.mod                              # Go module specifications
├── Makefile                            # Multi-target build and test orchestrations
└── sqlc.yaml                           # Custom SQL compiler configurations
```

### 1.4 Pure Domain Model Strategy (`internal/domain/model/`)

All domain entities use native Go primitives (with `github.com/google/uuid` as the only permitted external dependency). They are entirely independent of third-party libraries (e.g., zero imports of JWT libraries, password hashers, or database drivers). Cryptographic token encoding, claims wrapping, and decoding are strictly isolated behind port contracts and handled inside adapter rings (`internal/adapters/out/crypto/`). Domain models also remain un-annotated by framework database tags, validation micro-framework anchors, or JSON serialization metadata to safeguard domain core purity.

- **`tenant` Component**: Holds internal high-entropy tracking keys, human-readable organization identifiers, and structural canonical tracking domains.
- **`crypto_types` Component**: Maintains definitions for asymmetric algorithms (`RS256` / `ES256` / `EdDSA`, listed once in `model.SupportedSignatureAlgorithms`) and structure maps for signing key registries.
- **`application` Component Space**: Split into three decoupled architectural entities to isolate security policies from network routing parameters:
  - **`application`**: Represents the unique identity instance, housing immutable Client IDs, cryptographic client secret hashes, and ownership links to its parent Tenant. It remains completely agnostic of internal data partitions.
  - **`application_profile`**: Enforces strict security policy parameters, governing token endpoint authentication methods, allowed grant/response types, and explicit token lifespan matrices (TTL).
  - **`application_group`**: Dictates authorization scopes and network boundaries, managing white-listed redirect URIs, permitted OIDC scope arrays, resource audiences, and authorized Identity Provider mappings (`AllowedIDPIDs`).
- **`auth_session` Component**: Manages temporal storage variables during active validation lifecycles, locking active PKCE challenge state matrices down to explicit users.
- **`oidc_claims` Component**: Handles structural schemas tracking access token lifespans, standard dynamic payload values, and core user-profile field vectors.

### 1.5 Port Boundaries (`internal/domain/port/`)

Ports define the rigid, un-compromised structural abstract contracts of the system boundary.

#### 1.5.1 Inbound Ports (Driving / Use Cases)

- **Dynamic Client Registration Contract**: Controls external client engine enrollment processing, mapping unauthenticated registration data to targeted entity spaces safely.
- **OAuth Flow Contract**: Governs authorization state allocations and structural authorization code trade workflows.
- **Tenant Resolution Contract**: Maps routing lookups using inbound layer variables down to verified workspace contexts.

#### 1.5.2 Outbound Ports (Driven / Infrastructure)

- **Identity Storage Contract**: Abstracts state interactions, decoupling the business engine from physical databases for clients, sessions, and profile tracking.
- **Asymmetric Crypto Engine Contract**: Encapsulates token minting tasks, raw payload cryptographic signing, and public signature set distributions.
- **Clock Contract**: Abstracts time generation to ensure deterministic service calculations, support precise unit testing of temporal boundaries (e.g. token expirations), and resolve sub-second database/JWT comparison flakiness.

## 2. Multi-Tenant Tenant Context & Database Persistence

### 2.1 Domain-Based Tenant Resolution Workflow

To allow human users and automated clients to interact seamlessly with their specific identity container without passing raw system UUID parameters over wire query variables:

1. The Inbound HTTP Adapter intercepts the browser connection flow at `/oauth/authorize`.
2. The middleware inspects the incoming request's `r.Host` parameter (e.g., `localhost:8100`).
3. The server calls the `TenantResolutionUseCase`, driving an immediate O(1) indexed lookup against the persistence layer.
4. If valid, the engine assigns the specific `TenantID` directly to the running context thread (`context.Context`), locking all downstream logins, clients, and cryptographic signatures to that partition.

### 2.2 Multi-Tenant Relational Identity Schema Strategy

The persistence architecture isolates records by forcing a primary composite multi-tenant index lock across all lookup rows.

- **`tenants` Engine Domain**: Isolates the global identity landscapes. Employs a partial index on domains to provide zero-latency workspace routing for active accounts.
- **`applications` Engine Domain**: Stores tenant client details. Includes an algorithm identifier (`RS256`, `ES256` or `EdDSA`) and tracks application details via primary composite multi-tenant matrix structures.
- **`auth_sessions` Engine Domain**: Tracks high-entropy short-lived validation codes, state parameters, scopes, and expirations.
- **`client_sessions` Engine Domain**: Tracks the footprint of client applications accessed by a user within a single single-sign-on lifecycle. It provides an immediate look-up mapping to identify exactly which external resources must be notified when that specific browser session is terminated.

Internally a tenant is represented by an integer, externally (inside tokens for example) by a UUIDv4.

### 2.3 Tenant Deletion & Referential Integrity

Hard-deleting a tenant removes everything that belongs to it. Database-level referential integrity is configured accordingly:

- **Cascading Deletes**: `tenant_signing_keys`, `outbound_handshake_sessions` and `federated_sessions` reference their tenant (or partition) with `ON DELETE CASCADE`.
- **The Audit Trail Is Not Deleted**: `audit_event_log.tenant_id` has no foreign key (migration 00042). Deleting a tenant neither deletes its audit trail nor is blocked by it; rows name the tenant by `tenant_uuid` and `tenant_domain`, which stay meaningful afterwards. The trail is removed only by retention, a partition at a time (section 8.12.4).
- **System Tenant Protection**: The administrative tenant is flagged `is_system` by the bootstrap service and can never be deleted, by any caller. Enforcement lives in the domain service layer, not only in the UI.
- **Typed Confirmation**: Deleting any other tenant requires the administrator to type the tenant's domain name. The domain service verifies the confirmation, so every caller is covered. The confirmation dialog states that signing keys, sessions, applications, identity providers and users are deleted with the tenant, and that its audit trail is kept.
- **Final Record**: The delete and its `TenantDeletedEvent` are one transaction: a tenant is not deleted without the record that says who deleted it, and the record is not left behind for a delete that failed. The event is a warning, it is in the trail of the tenant that is gone (which outlives it) and in the trail of the system tenant that deleted it, and it names the administrator, the tenant and its domain. A structured log record is written before the delete as well (section 8.12).
- **Soft-Deletion**: Deactivation by setting `is_active = FALSE` remains available and preserves all data, client records and blacklists.

### 2.4 System-Managed Objects

Objects provisioned by the bootstrap service carry an `is_system` flag on `tenants`, `application_profiles`, `application_groups` and `applications`:

| Object | Editable | Locked |
| :--- | :--- | :--- |
| Admin profile (`sprezz_admin_ui_profile`) | nothing | fully read-only |
| Admin application (`admin_ui`) | nothing | no edit, delete, toggle or secret reset |
| Admin group (`sprezz_admin_ui_group`) | federated identity providers and their default | name, URIs, scopes, audiences, local accounts, delete |
| Local admin group (`sprezz_local_admin_group`) | nothing | fully read-only (break-glass path) |
| Administrative tenant | nothing | cannot be deleted |

The domain services return `ErrSystemManaged` (HTTP 403) for blocked operations. The admin group must always keep at least one sign-in method, its default must be one of the allowed providers, and `uuid.Nil` is never stored as a default.

### 2.5 Storage Rules and Transactions

`port.Storage` is one contract with two implementations, the Postgres adapter and the in-memory one. The service tests run against the in-memory store, so it is held to the rules of the database, and a test asks the same question of both (`memory_*_test.go` beside `integration_*_test.go`). Where the two ever differed, the database was right and the memory store was changed.

- **`InTransaction(ctx, fn)`** runs `fn` on a storage whose writes are one unit. A returned error or a panic undoes every write of `fn`, including a row that was changed in place or removed. Nothing `fn` wrote is visible to anybody else until it returns without an error. The services use it where a failure halfway must leave nothing behind: creating a tenant (its record, its partitions, the `admin-sso` provider and the console group), creating an application or resetting its secret together with delivering the secret, and decoupling an identity together with revoking what it granted.
- **Nesting joins.** A transaction started inside another is the same transaction: the inner call neither commits nor rolls back by itself, and the outer one decides.
- **What the Postgres adapter does.** `InTransaction` begins a transaction and hands `fn` a copy of the adapter whose queries run on it. A method that writes several rows goes through `joinTx`, which joins the open transaction or, outside one, begins and commits its own. A single statement goes through `s.queries` or `s.db()`, which is the transaction when there is one and the pool when there is not. Nothing else uses the pool (only `Begin` and `Ping` in `postgres.go`), because a statement sent to the pool from inside `InTransaction` runs on another connection: it cannot see what the transaction wrote, and a rollback does not undo it. A test reads the source and fails when a statement goes to the pool, and another runs every method that used to inside a transaction that fails. A method that reads a list and then something for each row reads the second thing in one statement after the first: a transaction has one connection, and it cannot run a statement while the rows of another are still being read.
- **What the in-memory adapter does.** It runs `fn` on a copy of the store and, on success, applies only what `fn` changed to the live store, key by key. Rows that other callers wrote in the meantime survive. Two transactions that change the same key do not exclude each other (the later commit wins), where Postgres, with its row locks and unique indexes, refuses the second; the concurrency tests therefore run against the database.
- **One error per cause.** Both adapters return the same `port` errors, and callers test them with `errors.Is`: `ErrAlreadyExists` for a taken name or identifier (a client ID in the tenant, a profile or group name, a tenant domain), `ErrInUse` for a delete that other objects still reference, `ErrSystemManaged` for a system object, and the `Err...NotFound` family for a missing row, including an update or delete that matched nothing. A referenced profile or group of another tenant is `ErrProfileNotFound` or `ErrGroupNotFound`, never a raw constraint message.
- **Every generated query is checked against the schema.** `sqlc` verifies a query against the schema it reads, but not everything: a name that no `FROM` clause brings in, or a join of two columns of different types, passes it and fails the first time a user runs it. `integration_queries_test.go` asks Postgres to analyse every generated query against the migrated schema. Run it after every migration.
- **Migrations are history.** An applied migration is never edited. A later one changes what an earlier one made, and goose records which ran.

## 3. Identity Providers, User Profiles & Authentication

### 3.1 Tenant-Wide Application Topology & Partition Routing Principles

The system isolates partition-agnostic client application spaces from user access silos using a decoupled three-tier boundary layout. Applications remain completely independent of internal database partitions, while user profiles and authentication directories are strictly locked within them.

```text
Tenant Boundary (Root Scope)
├── Applications (Tenant-Global, Partition-Agnostic)
│    └── Application Group (The Gateway Bridge)
│         └── Implicitly authorizes partition routing via AllowedIDPIDs
└── Partitions (Isolated Compliance Shards)
      └── Identity Providers (Partition-Confined Anchor)
          └── User Profiles (Data Shard Sandbox)
```

#### 3.1.1 Tenant Scope (Root Perimeter)

- Holds global whitelists, allowed token signature definitions, cryptographic master keys, and platform ceiling settings.
- Acts as the ultimate multi-tenant data isolation anchor via the `TenantID` primary index.

#### 3.1.2 Applications (Tenant-Global, Partition-Agnostic)

- Applications are registered at the root Tenant level and remain entirely independent of internal user partitions.
- This design allows any application (e.g., an internal corporate service portal or public Single Page Application) to request an authentication handshake regardless of where the target user's physical profile resides.

#### 3.1.3 Partitions (Isolated Physical Data Shards)

- Explicit storage boundaries created dynamically to enforce strict compliance and regulatory perimeters (e.g., localized regional hosting profiles like `sprezz_admin` or `eu-west`).
- **`UserProfiles`** and **`IdentityProviders`** are strictly bound to a static, immutable `PartitionID`. Data from one partition cannot be accidently accessed, compared, or leaked with another during standard hot login paths, completely neutralizing cross-partition timing and index-scanning attack loops.

#### 3.1.4 Application Groups (The Topology Gatekeeper)

- The explicit relational bridge that safely links partition-agnostic client application entrance requests to partition-confined user profile directories.
- Each `ApplicationGroup` contains a dedicated slice of `AllowedIDPIDs`.
- **The Routing Loop:** When an authorization request hits the perimeter, the engine inspects the application's bound group. By tracing the selected or hinted identity provider from `AllowedIDPIDs` straight to its static database partition, the core engine determines exactly which localized directory shard to query for password validation and profile ingestion.

### 3.2.1 Architectural Domain Model

- **User Profile**: A singular representation of the human identity within a tenant, identified by a UUIDv4. It holds standard claim values (display name, email address, verification status) and belongs to a specific Partition.
- **Identity Provider (IdP)**: A configured mechanism of authentication for a tenant (e.g., `"username-password"`, and future OIDC/SAML configurations).
- **User Identity**: A verified coupling record mapping a User Profile to a specific Identity Provider. Successful authentication on an IdP couples that user profile to the identity. It tracks:
  - `coupled_at` (First login/coupling time)
  - `last_login_at` (Last login time)
  - `login_count` (Logins tally)
  - `external_identity_id` (Unique subject ID from the provider; for `"username-password"` it maps to the User Profile UUID; for future federated IdPs, it maps to their external `sub` claim).

### 3.2.2 Client-Level IdP Access Controls

To support granular security policies, Client Applications govern IdP execution:

- **Allowed IdPs**: A client configuration option specifying which IdP aliases are permitted for authentication.
- **Default IdP**: The default IdP alias utilized when no explicit choice is specified.
- **IDP Hint (`idp_hint`)**: Client applications can bypass general selection by specifying an explicit IdP alias via the `idp_hint` authorize query parameter. The server strictly asserts that the hint exists within the client's allowed IdPs list.
- **Alias Uniqueness**: A provider alias identifies exactly one provider in a tenant, whatever its type or partition. The `idp_hint` of an authorize request, the login page and the administrative console (`admin-sso`) all resolve a provider by alias alone, without naming a partition, so the identity provider service rejects a second provider with the same alias and the database backs it with `UNIQUE (tenant_id, alias_name)` (migration 00033). The `admin-sso` provider created with every tenant therefore holds its alias for good, and `GetIdentityProviderByAlias` can never be ambiguous.
- **A Provider Lives in a Partition of Its Own Tenant**: the database refuses a provider whose partition belongs to another tenant (`(tenant_id, partition_id)` references `partitions (tenant_id, id)`, migration 00041, which stops with the name of the provider and the tenant when existing data breaks the rule). Without it a provider of one tenant could be put in the partition of another and would then show up in that tenant's sign-in choices. Storing a provider for a tenant that does not exist is `ErrTenantNotFound`, and for a partition that is not one of the tenant's `ErrPartitionNotFound`, in the memory adapter as in Postgres.

```mermaid
sequenceDiagram
    autonumber
    actor User as User (Browser)
    participant Client as Client Application (Relying Party)
    participant IDP as Sprezz Identity Server (OP)

    User->>Client: Click "Log In"
    Client->>User: 302 Redirect to /oauth/authorize (with PKCE, state, client_id)
    User->>IDP: GET /oauth/authorize
    IDP-->>User: Render Login Interface (Partition default)
    User->>IDP: POST /login (Submit Credentials)
    IDP->>User: 302 Redirect to Client redirect_uri with Auth Code
    User->>Client: GET /callback?code=CODE&state=STATE
    Client->>IDP: Back-channel POST /oauth/token (Exchange Code + PKCE Verifier)
    IDP-->>Client: Return Token Set (ID, Access, Refresh Tokens)
    Client->>User: 302 Redirect to Application Dashboard (Access Granted)
```

### 3.2.3 Single-Hop Administrative OIDC Federation & JIT Provisioning Loop

Sprezz Identity features a specialized administrative OIDC federation pathway for logging administrators into the sandboxed `sprezz_admin` partition. This flow is highly optimized to bypass several browser-facing redirection hops that occur in standard OIDC implementations, achieving extreme performance and heightened security.

#### 1. Single-Hop DCR On-Demand Initialization

In textbook OIDC flows, an unprovisioned client would redirect the user's browser back and forth to perform client registration. In Sprezz Identity, when an administrator accesses `/admin` on a newly booted tenant, the backend intercepts this call and dynamically performs Dynamic Client Registration (DCR) **in-process/back-channel** against the Central IDP. The server directly returns the final, dynamic Central IDP authorize URL (`dyn_...`) in a single roundtrip, saving a redundant browser redirect.

#### 2. Single-Hop Callback Optimization

Standard federated flows require two separate callback browser-redirects (one for the IDP to the Client Server, and another for the Client Server to the Client App UI). Since the Sprezz Identity Admin UI is built-in (self-contained in the same process binary), the callback handler `/oauth/federation/callback` handles the central OIDC response, executes back-channel token exchange, JIT-provisions the user's profile inside the `sprezz_admin` sandbox partition, and sets the secure session cookie `spz_session_sprezz_admin`—all within a single callback request, redirecting the browser directly to `/admin` to load the dashboard.

#### 3. Administrative Federation Sequence Flow

Suppose user `admin@sprezz.net` wants to login to the admin dashboard of tenant B which resides in the `sprezz_admin` partition `18`. The local credentials are in the administrative tenant A in the `default` partition `17`.

```mermaid
sequenceDiagram
    autonumber
    actor Admin as Platform Admin (Browser)
    participant LocalHTTP as Tenant B HTTP Adapter (Client)
    participant LocalCore as Tenant B Domain Service (Sprezz-IDP)
    participant CentralIDP as Tenant A Central IDP (Auth Server)
    participant CentralCore as Tenant A Domain Service (Admin Tenant)

    Note over Admin,LocalHTTP: [1. Access Attempt]
    Admin->>LocalHTTP: GET /admin
    Note over LocalHTTP: Evaluate Cookie: spz_session_sprezz_admin
    LocalHTTP-->>Admin: No live session behind the cookie -> Trigger OIDC Loop

    Note over LocalHTTP,LocalCore: [2. On-Demand DCR Registration]
    LocalHTTP->>LocalCore: Initiate Admin Logon Intent
    Note over LocalCore: Check if ClientID for admin-sso is cached

    critical When ClientID is unprovisioned
        LocalCore->>LocalCore: Mint Software Statement JWT (aud = Tenant A Central URL)
        Note over LocalCore: SoftwareID = sprezz_admin_ui_profile | sprezz_admin_console_<tenant id>
        LocalCore->>LocalCore: Sign JWT with Tenant Keys via Crypto Port
        LocalCore->>CentralIDP: POST /oauth/register (Dynamic Payload + Software Statement)
        Note over CentralIDP: Validates cryptographic signature & audience against Tenant Keys
        Note over CentralIDP: Maps client to the group of this tenant's console (allows username-password)
        CentralIDP-->>LocalCore: Return unique ClientID (dyn_...) & ClientSecret
        LocalCore->>LocalCore: Persist client metadata to local identity_provider configs
    end

    Note over LocalCore,LocalHTTP: [3. Federated Redirection]
    LocalCore-->>LocalHTTP: Return OIDC Authorization Intent URL & State
    LocalCore->>LocalCore: Start pending session (no user), STATE bound to its ID
    LocalHTTP->>Admin: Set Cookie spz_session_sprezz_admin (opaque secret of the pending session)
    LocalHTTP->>Admin: 302 Redirect to Central Admin Tenant (Tenant A)
    Admin->>CentralIDP: GET /oauth/authorize?client_id=dyn_...&state=STATE&...

    Note over CentralIDP,CentralCore: [4. Central Authentication on Tenant A]
    CentralIDP->>CentralIDP: Resolve Client (dyn_...) group -> sprezz_admin_console_<tenant id>
    Note over CentralIDP: Group whitelists strictly 'username-password' (no OIDC buttons -> no loops!)
    CentralIDP->>Admin: 302 Redirect to /login?tx=INTERACTION_ID
    Admin->>CentralIDP: GET /login?tx=INTERACTION_ID
    CentralIDP-->>Admin: Render local username-password form (strictly Central Tenant default partition 17)
    Admin->>CentralIDP: POST /login (Enter credentials)
    CentralIDP->>CentralCore: Verify local credentials (partition 17)
    CentralCore-->>CentralIDP: Valid user profile (admin@sprezz.net, email_verified = true)
    CentralIDP->>Admin: 302 Redirect to Tenant B Callback URI with auth code
    Admin->>LocalHTTP: GET /oauth/federation/callback?code=CODE&state=STATE

    Note over LocalHTTP,LocalCore: [5. Callback & Local Token Exchange]
    LocalHTTP->>LocalCore: Redeem STATE only for the pending session behind the browser's cookie (else refused)
    LocalHTTP->>CentralIDP: Back-channel POST /oauth/token (Exchange CODE + PKCE verifier)
    CentralIDP-->>LocalHTTP: Return upstream Token Set (ID Token with email_verified=true)
    LocalHTTP->>LocalCore: ExchangeExternalToken(Tenant B, "admin_ui", ID Token)
    Note over LocalCore: Verify ID Token signature against Tenant A JWKS
    Note over LocalCore: Assert local client "admin_ui" group (sprezz_admin_ui_group) whitelists "admin-sso"

    Note over LocalCore: [6. JIT Provisioning strictly inside sandbox partition 18]
    LocalCore->>LocalCore: FindProfileByEmail(partition 18, "admin@sprezz.net")
    alt Profile not found
        LocalCore->>LocalCore: JIT-provision UserProfile in partition 18 (SaveUserProfile)
        LocalCore->>LocalCore: UpsertUserIdentity to link external 'sub' to new partition 18 profile
    else Profile exists
        LocalCore->>LocalCore: Resolve existing partition 18 profile
    end
    LocalCore-->>LocalHTTP: Return native local Token Set

    Note over LocalHTTP,Admin: [7. Access Granted]
    LocalCore->>LocalCore: Promote the pending session: same session ID, fresh secret, full lifetime
    LocalHTTP->>Admin: Overwrite Cookie spz_session_sprezz_admin with the new secret
    LocalHTTP->>Admin: 302 Redirect to /admin (Dashboard Access Granted!)
```

### 3.3 Cryptographic Argon2id Storage

The `"username-password"` provider stores credentials utilizing Argon2id in a standard PHC-formatted string:
`$argon2id$v=19$m=65536,t=3,p=2$salt$hash`
This format inherently prefixes the signature algorithm identifier, ensuring smooth algorithm migration support in the future.

### 3.4 Password Blocking and Lockout Safeguards

Sprezz Identity implements standard password blocking and lockout controls to safeguard user credentials against brute-force attacks.

- **Failed Attempts Logging**: The `VerifyPassword` service (utilised dynamically across login, email updates, and credential updates) logs every verification attempt. It updates the `last_verification_attempt` timestamp and increments `failed_verification_count` in the database upon failure.
- **Identity Blocking**: When `failed_verification_count` reaches a configured threshold (`max_failed_verification_count`, defaulting to `5` for local databases), the system marks the identity status as blocked (`blocked = true`). All subsequent verification attempts are rejected instantly while the block remains active.
- **Audited Successful Logins**: When a sign-in has happened (the browser session exists, `SSOSessionService.PromoteSession`), the authentication server updates the timestamp in `last_login_at` and increments the total verified login counts (`login_count`) in the database, once for each sign-in. The services that check the credentials or the provider's assertion (`LocalAuthService`, `FederationService`) decide and return who the user is and under which identifier; they count nothing, so a refused sign-in, or one that produces no session, counts nothing and links nothing. A token exchange that has no browser session (`ExchangeExternalToken`) counts after the same account gate.
- **Temporal Lock Release (Cool-off window)**: To restore user access without administrator intervention, a temporary block automatically expires after the cool-off interval (`password_blocked_time`, defaulting to `900` seconds / 15 minutes). If the correct credentials are submitted after this cool-off window has elapsed, the identity is automatically unblocked, resetting `failed_verification_count` to `0`.
- **Strict Leak Prevention**: To prevent user enumeration or state leaks, all password verification and authentication failures consistently render the generic message `"Invalid username or password"` on the user interface. The server strictly suppresses any specific details indicating whether a password was wrong, the username was not found, or the account has been blocked.

## 4. User Sessions & Interactive Profile Management

### 4.1 Secure Pre-Authentication Interaction Sessions

To maintain architectural purity, separation of concerns, and clean views:

1. When `/oauth/authorize` is accessed unauthenticated, the server stores the incoming OAuth context (`client_id`, `redirect_uri`, `code_challenge`, `state`, `nonce`, `acr_values`, the partition) in a short-lived `interaction_sessions` record (10 minutes) and redirects to `/login?tx=<interaction id>`.
2. The same step starts, or reuses, the browser's **pending SSO session** (see 8.3.2) and binds the interaction to it (`interaction_sessions.session_id`). The `?tx=` identifies *which* sign-in; the pending session proves *whose* it is. Both are needed: `tx` alone is only a bearer reference that anybody holding the URL could use.
3. The login view template (`login.templ`) is completely decoupled and receives zero OIDC parameters beyond the `tx`.
4. Login, sign-up and the federation callback only proceed when the request carries the cookie of the pending session the flow was bound to. A login URL, a form post or a callback URL that reaches another browser finds no matching cookie and is refused (this closes login CSRF).
5. On success the pending session is **promoted** to the signed-in session, and the authorization code grant completes.

### 4.2 Content Security Policy & Cryptographic Nonce Propagation

To mitigate Cross-Site Scripting (XSS) and injection vectors on server-rendered pages (e.g., login and logout forms):

- **Strict CSP Header**: Every response serves a `Content-Security-Policy` header built by `buildCSP`:
  `default-src 'self'; script-src 'self' 'nonce-[nonce]'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'`
  Styles come from the ahead-of-time compiled Tailwind stylesheet and scripts from embedded files served under `/assets/`, so there is no `unsafe-inline`, no `unsafe-eval` and no third-party host. The logout pages additionally allow `frame-src https: http:` for front-channel logout frames.
- **Secure Per-Request Nonce Generation**: A dedicated HTTP middleware generates a secure, high-entropy 16-byte cryptographically random value (using `crypto/rand` and base64-encoded) for every request.
- **Contextual Nonce Injection**: The middleware injects this unique nonce into the request context via `templ.WithNonce(ctx, nonce)`. The `a-h/templ` rendering system automatically extracts this nonce and applies the `nonce="..."` attribute to all `<script>` blocks (the `<script src>` tags of the shared asset head), satisfying the browser's strict script execution safety checks.

### 4.3 User Profile Dashboard & Custom Trust Verification

Sprezz Identity features a built-in user profile dashboard at `/profile` alongside secure credentials management forms for changing display name, email address, and account password. These resources operate under a strict, multi-tiered trust framework.

- **Profile Security Gating (AAL/IAL Checks)**: To enforce custom security requirements, the tenant's configuration manages trust thresholds for access:
  - `profile_aal`: The Authenticator Assurance Level (AAL) required to access the profile overview page (`/profile`).
  - `name_aal`: The AAL required to update the user's display name (`/profile/name`).
  - `email_aal`: The AAL required to change the account email address (`/profile/email`).
  - `password_aal`: The AAL required to change the user's password (`/profile/password`).
  - `default_ial`: The minimum Identity Assurance Level (IAL) required across all user-facing profile modification actions.
  - If a logged-in user's AAL/IAL levels derived from their active session IDP do not meet these thresholds, access is strictly blocked (yielding an HTTP `403 Forbidden` response).
- **Coupling Enforcement**: The user forms for name, email, and password changes are accessible *only* if the user's profile has an active, coupled identity linked to the `"username-password"` identity provider type.
- **Email Verification & Reset**: When a user changes their email address through the secure `/profile/email` subpage, the profile's `email_verified` status is instantly reset to `false` in transactional storage, invalidating previous verifications.
- **Credentials Hashing & Current Password Verification**: Password updates and email address changes mandate the submission and verification of the user's `current_password`. These checks are computed strictly inside the domain's `IdentityProviderService` using the Argon2id hashing algorithms before allowing any modifications.
- **Identity Decoupling**: Users can decouple connected identities. Decoupling invokes the `UserProfileService.DecoupleUserIdentity` domain method, which removes the link between the user and the provider and, in the same transaction, revokes what the user was granted through that provider: the authorization codes not yet exchanged and the refresh tokens, whole families of them (`RevokeProviderGrants`). A link that is gone while its refresh tokens still work, or the other way round, is what the user asked not to have. Open browser sessions and access tokens already issued are not touched. A user keeps at least one link, and the provider must allow decoupling. This behavior is restricted by the `allow_decoupling` configuration field on the identity provider. When disabled (default for `username-password` credentials), decoupling is strictly prohibited, and the corresponding user interface options are hidden.

### 4.4 Trust Tiering: IAL, AAL, and ACR Mapping

Sprezz Identity implements OIDC-compliant trust tiering by introducing the concepts of **Identity Assurance Level (IAL)** and **Authenticator Assurance Level (AAL)**.

- **Assurance Assignments**: Every `IdentityProvider` configured under a tenant has assigned `IAL` and `AAL` levels (ranging from 1 - lowest, to 4 - highest) indicating the degree of confidence in authentication. By default, standard username-password logins carry an assurance level of `1`.
- **ACR Mapping Engine**: Tenant administrators configure a master lookup dictionary (`ACRToLevels`) mapping standard primitive string keys (e.g. `"aal2"` mapping to `{AAL: 2}`, `"ial3"` mapping to `{IAL: 3}`) to specific required IAL and AAL levels.
- **Complex Constraints Verification**: Requested OIDC Authentication Context Class References (ACR) passed via the `acr_values` query parameter (space-separated OR options, dash-separated AND options) or parsed securely from the OIDC JSON `claims` parameters are verified at runtime:
  - **Dynamic Decomposition of AND conditions**: Compound requested values joined by dashes (`"ial3-aal2"`) are parsed and decomposed dynamically into their primitive parts (`"ial3"` and `"aal2"`). Both constituent parts are evaluated together against the Identity Provider's levels. This means composite keys do not need to be configured inside the tenant's `ACRToLevels` map.
  - **Essential Constraint (Default Fallback)**: If `essential` is `true` (or defaults to the tenant-configured `ACREssential` default), the IdP must satisfy the minimum required IAL/AAL, otherwise the authentication is forcefully rejected (returning 403 Forbidden).
  - **Non-Essential/Reached Claims**: If `essential` is `false`, authentication succeeds, and the server dynamically calculates all tenant-mapped ACR keys satisfied by the login.
- **Dynamic ACR Minting**: Reached ACR claims are dynamically embedded inside minted Access Tokens, ID Tokens, and UserInfo responses under the standard `"acr"` claim.

## 5. OAuth 2.0 & OpenID Connect Flow Control Engine

### 5.1 OIDC Discovery & OAuth 2.0 Metadata Compliance

Sprezz Identity Server publishes server capabilities on both the OpenID Connect Discovery 1.0 endpoint and the OAuth 2.0 Authorization Server Metadata (RFC 8414) endpoint:

- **OIDC Discovery**: `/.well-known/openid-configuration`
- **OAuth 2.0 Metadata**: `/.well-known/oauth-authorization-server`

To completely eliminate duplication, both endpoints delegate metadata generation to a unified helper function `getDiscoveryMetadata` that compiles all supported scopes, grant types, signing algorithms, and endpoint paths.

### 5.2 Authorization Code Flow with PKCE (RFC 7636) & Issuer Parameter (RFC 9207)

Protects public, native mobile clients from intercept attacks by forcing runtime cryptographic proofs.

```mermaid
sequenceDiagram
    autonumber
    actor User as User/Browser Engine
    participant Client as Mobile Client App
    participant Server as Sprezz Identity Server

    Note over Client: Generate PKCE verifier & challenge
    Client->>User: Direct user to browser
    User->>Server: GET /oauth/authorize?response_type=code&client_id=client_123&code_challenge=XYZ...&code_challenge_method=S256
    Note over Server: Renders Login/Consent UI
    Server-->>User: Authenticates user & tenant credentials
    Server->>User: Redirects with 302 Found to client redirect_uri?code=abc&state=xyz&iss=https%3A%2F%2Fserver.com
    User->>Client: Redirect to client redirect_uri?code=abc&state=xyz&iss=https%3A%2F%2Fserver.com
    Note over Client: Extracts code, state, & iss parameters
    Client->>Server: POST /oauth/token (Payload: code, client_id, code_verifier)
    Note over Server: Core Service Engine Validation:<br/>- Recomputes SHA256 of verifier<br/>- Compares against challenge<br/>- Mints Access, ID, & Refresh tokens
    Server-->>Client: Returns 200 OK (JSON Token Set containing access_token, id_token, refresh_token)
```

- **Client Session Linkage Registration**: During the back-channel token trade step, if the authorization session is bound to a parent browser single-sign-on container, the server logs the association between that session and the requesting client application inside the client sessions store. This tracking happens atomically before token issuance to build the lineage required for targeted sign-out notifications.
- **Issuer Parameter Redirection (RFC 9207)**: To shield client applications against authorization server mix-up attacks, successful authorization code redirects dynamically append the `iss` parameter containing the exact issuer identifier of the authorization server (e.g. `&iss=https%3A%2F%2Ftest.com`).

The mathematical evaluation inside the business layer service strictly asserts:

```math
\text{Base64URL}(\text{SHA256}(\text{code\_verifier})) == \text{code\_challenge}
```

#### 5.2.1 When PKCE Is Required, and What Is Checked

PKCE ties an authorization code to the client that asked for it. A public client has no secret, so without PKCE a code taken from the redirect (a custom URI scheme, a malicious browser extension, a log) can be redeemed by whoever took it. Only the **S256** method is supported, and discovery advertises exactly that (`code_challenge_methods_supported: ["S256"]`). `plain` is deliberately not offered: its challenge is the verifier itself, so anyone who can see the authorization request can redeem the code and nothing is protected. OAuth 2.1 and RFC 9700 say the same.

- **The profile decides** (`application_profiles.require_pkce`, the "Require PKCE" toggle of the profile page). A public client (`token_endpoint_auth_method = none`) cannot be saved with it off: the service puts it back on, the form shows it checked and disabled, and a profile made now has it on. A confidential client follows the setting, and a new profile starts with it on.
- **Existing clients are left alone.** Migration 00039 adds the column with `false` for every profile that exists, so a client that works today keeps working, except the profiles the server makes itself (the console's), which already send PKCE and get `true`. A public client left in that state is reported: the server logs a warning for each authorization request that arrives without a challenge, naming the client and the setting, and the profile page shows a note ("This public client can still skip PKCE"). Switching the setting on closes it.
- **What is checked, and where**: at `/authorize` and at PAR (`/oauth/par`) a request is refused with `invalid_request` (RFC 7636 section 4.4.1) when a required `code_challenge` is missing, when `code_challenge_method` is anything but `S256` (an omitted method too: RFC 7636 would read it as `plain`, so the pushed-authorization handler no longer fills `S256` in), when a method comes without a challenge, or when the challenge is not a base64url SHA-256 digest (exactly 43 characters). The refusal names the parameter and never echoes a value.
- **The token endpoint is the check that protects a code.** A code with a stored challenge is redeemed only with a `code_verifier` of 43 to 128 characters from `A-Z a-z 0-9 - . _ ~` (RFC 7636 section 4.1) whose S256 matches, compared in constant time; any other verifier is `invalid_grant` (section 4.6). A code stored **without** a challenge is refused (`invalid_grant`) when the client's profile requires PKCE, which also covers a code issued before the setting was switched on. A client that did send a challenge is held to it whether or not its profile requires PKCE: sending one is a promise.
- **Where it lives (hexagonal)**: the rules about the shape of the data are pure and live in the domain (`model/pkce.go`: which profiles require PKCE, the method, the 43-character challenge, the 43 to 128 character verifier), and the service maps what they find to protocol errors (`port.ErrPKCE...`). The digest itself, SHA-256 in base64url and the constant-time comparison, is a cryptographic operation and sits behind `port.Crypto` (`PKCEChallenge`, `VerifyPKCEVerifier`), implemented in the crypto adapter. The `ath` claim of a DPoP proof (section 6.6) is computed the same way (`HashAccessToken`), so no domain package hashes anything for a protocol.
- **Tests** check the digests against vectors the RFCs publish, not ones this code made: the verifier and challenge of RFC 7636 appendix B, and the access token and `ath` of RFC 9449 section 7. A mistake that the code and its tests would share cannot hide behind them. The rules of the domain are tested in the model, the digests in the crypto adapter, and the whole flow in the service.

#### 5.2.2 PKCE Toward an Upstream Provider

When Sprezz itself signs in through an upstream OIDC provider (federation), it sends PKCE (always S256, never `plain`) when the provider's discovery document lists `S256` **or** the provider's `pkce_enabled` setting is on. `pkce_enabled` is **on for every provider added from now on**, and for the `admin-sso` provider every tenant gets for its console. The absence of `code_challenge_methods_supported` does not mean a provider lacks PKCE: the field is optional and many providers leave it out, and one that does not know PKCE ignores the parameters. A provider that really cannot handle it is switched off on its page (Protocol features, PKCE). Existing providers keep the value they have.

### 5.3 Pushed Authorization Requests (PAR - RFC 9126)

Sprezz Identity implements standard RFC 9126 Pushed Authorization Requests (PAR) at the POST endpoint `/oauth/par` to increase authorization security and compatibility with native application types.

- **Secure Param Delegation**: Clients push all OIDC parameters (`client_id`, `redirect_uri`, `scope`, `state`, `nonce`, `idp_hint`, `acr_values`) via a secure, authenticated back-channel request to `/oauth/par`.
- **Request URI Generation**: The PAR engine validates the redirect URI and scope subsets and, if correct, stores the authorization parameters in our transactional storage, generating a unique, short-lived `urn:ietf:params:oauth:request_uri:<uuid>`.
- **Decoupled Browser Navigation**: The client redirects the user to `/oauth/authorize?request_uri=<request_uri>`. The HTTP adapter resolves the tenant, consumes (deletes) the request parameters from storage, and executes the user login/authentication interaction, fully shielding downstream OIDC parameters from network query string interception or user manipulation.

### 5.4 Dynamic Client Registration (DCR - RFC 7591)

Enables native apps (like mobile clients or single-page applications) to register themselves dynamically over an unauthenticated boundary.

- **Rule 1 (Public Client Stripping)**: If the registration payload specifies a native mobile or browser client application type (or `TokenEndpointAuthMethod == "none"`), the engine **must not** generate or return a `client_secret`. The application instance is persisted with a null secret hash and locked out of confidential client executions.
- **Rule 2 (Policy-Driven Group Scope Boundary)**: Under the Three-Tier Client Architecture (§5.5), applications do not hold ad-hoc scope grants. Inbound dynamic client registrations are bound directly to a target `ApplicationGroup` resolved via the Software Statement or tenant anchor. Permitted scope limits and audience boundaries are governed by the bound group (`group.AllowedScopes`), and runtime authorization and token issuance strictly enforce that all granted scopes fall within both `group.AllowedScopes` and the tenant's predefined scopes (`tenant.Config.PredefinedScopes`).

### 5.4.1 Unified Multi-Tenant Software Statement Trust

The Dynamic Client Registration (DCR) engine (`/oauth/register`) operates as a shared infrastructure plane across all tenants. Rather than relying on a separate hardcoded platform master key, **the central admin tenant is treated as a regular tenant** with its own asymmetric keyrings and standard discovery metadata. Software statements can be cryptographically signed by any authorized tenant and submitted for DCR against any tenant that permits statement-driven registration (`DCRModeSoftwareStatement` or configured statement anchors).

The validation engine processes inbound `software_statement` JSON Web Tokens (JWTs) using a unified tenant-anchored verification pipeline:

#### 1. Dynamic Key Resolution & Signature Verification

- **Issuer (`iss`):** The canonical base URL or domain identifier of the signing tenant authority.
- **Cryptographic Verification:** Validated dynamically by fetching the live, active public JSON Web Key Set (JWKS) belonging to the target tenant using the key ID (`kid`) in the statement header (supporting `ES256`, `RS256`, and `EdDSA`).
- **Administrative Cross-Tenant Loops:** When a local tenant initiates administrative logon, it mints a software statement targeting the admin tenant (`centralAdminIssuer`) with `software_id = "sprezz_admin_ui_profile;sprezz_admin_console_<tenant id>"`. The admin tenant validates this assertion against its own standard JWKS keyset and registers the console client in that group.
- **One group per console:** creating a tenant also creates `sprezz_admin_console_<tenant id>` in the admin tenant. It is a copy of `sprezz_local_admin_group` (scopes, sign-in methods) holding only the exact URIs of that tenant's console: the federation callback, `/admin` as post-logout URI, and `/admin/logout` as front-channel logout URI. The name uses the tenant id, not the domain, so a domain change only rewrites the URIs. Deleting the tenant deletes the group and its client in the same step. A tenant without such a group cannot register its console: the registration fails and names the missing group.
- **Ceiling and exact match:** the admin tenant's redirect whitelist holds its own console URIs and three patterns (`<scheme>://*/oauth/federation/callback`, `<scheme>://*/admin`, `<scheme>://*/admin/logout`), so the list does not grow with every tenant. The patterns are only a ceiling. A URI must also match an entry of the client's own group exactly, and groups never hold wildcards.
- **Standard Integration Loops:** Any tenant can configure public or authenticated software statement anchors (`profile_name;group_name`), allowing clients to dynamically onboard jailed within that specific tenant's security boundary.

```mermaid
graph TD
    A[Inbound DCR Request at /oauth/register] --> B[Inspect Software Statement Header 'kid' & Claims]
    B --> C[Fetch Live JWKS of Target Tenant Context]
    C --> D{Locate 'kid' & Verify Signature?}
    D -->|No| X[400 Bad Request / Validation Failure]
    D -->|Yes| E{Validate Audience 'aud' == Target Tenant Base URI?}
    E -->|No| X
    E -->|Yes| F{Validate Temporal Claims: exp, iat, nbf?}
    F -->|Invalid| X
    F -->|Valid| G[Resolve SoftwareID: 'profile;group']
    G --> H{Profile & Group Active & Compatible?}
    H -->|No| X
    H -->|Yes| I[Persist Application Instance Bound to Group & Profile]
```

#### 5.4.2 Cryptographic Replay and Audience Enforcement

To protect the centralized registration plane from cross-tenant token replay attacks, audience validation is non-negotiable:

- The token's `aud` array must contain an exact match for the base URI (`tenant.GetBaseURI()`) of the tenant handling the registration request.
- If a valid, signed software statement is intercepted on the network, any attempt to replay it against another tenant endpoint will be rejected immediately due to mismatched audience.
- Standard temporal lifecycle bounds (`iat`, `exp`, `nbf`) and the presence of `software_id` are strictly validated prior to provisioning.

### 5.5 Policy-Driven Client Architecture (Applications, Profiles & Groups)

To eliminate configuration sprawl and enforce strict compliance templates across tenants, client representations are structurally decoupled into three distinct layers of concern:

1. **Applications (The Identity Layer):** Represents the unique client instance. It holds the immutable Client ID (unique **within its tenant**, not across tenants: every lookup of a client names the tenant, and two tenants are separate installations as far as their clients go; the console client of each tenant is called `admin_ui`; migration 00040), cryptographic secret hashes, and ownership links to its parent Tenant and Partition.
2. **Application Profiles (The Security Policy Layer):** Defines the behavioral mechanics of the authentication channel. It enforces token expiration lifecycles (TTL matrices), permitted grant types, and token endpoint authentication methods.
3. **Application Groups (The Authorization & Routing Layer):** Defines the physical network and scope boundaries. It governs whitelisted redirect URIs, allowed scopes, target audiences, and claims-mapping profiles.

#### 5.5.1 DCR Ingestion Mapping Behavior

During a Dynamic Client Registration execution flow, the engine uses these boundaries to isolate risk:

- Standard tenant developer requests are mapped to default business profiles and restricted tenant-scoped groups.
- Platform administrative loops automatically map the dynamically generated Application into the highly privileged 'Platform Admin UI' Profile and Group, locking down token lifespans and scoping audiences strictly to the root control directory.

#### 5.5.2 Inbound UI & Admin Form Alignment Constraints

To support this tenant-wide global application topology cleanly without introducing configuration sprawl, both administrative adapters and view templates must observe the following constraints:

- **The Administrative Selection Exclusion:** Because applications exist globally within the tenant, the application creation and modification forms must *not* capture a partition selection drop-down. Partition assignment is strictly isolated to **Identity Provider Setup** and **User Profile Modification Views**.
- **The Group-to-IdP Authorization Toggle:** When configuring an `ApplicationGroup`, the user interface must render the permitted Identity Providers organized clearly by their parent Partitions. This makes the cross-boundary data lineage immediately visible to administrators, showing exactly which user shards will be allowed to log into that application group footprint.

### 5.6 Protocol Compliance Interface Map

To maintain complete compatibility with off-the-shelf native app clients, the HTTP Inbound Adapter layer translates protocol transport wire conventions down to domain primitives.

1. **Scope Tokenization Check**: On the HTTP wire, scopes pass as space-delimited string vectors (`"openid profile email"`). The inbound controller must intercept this parameter and tokenize it immediately, routing only a pure Go slice array to the ports layer.
2. **Extended Boundary Constraints**: The IDP serves strictly as an access gatekeeper mapping identities down to an un-alterable `sub` URI or resource pointer. It **does not** function as an expansive CRM, contact manager, or corporate directory table. Any future requirement for semantic contact mapping via RDF or triple stores must reside in an entirely detached, isolated application container.

#### 5.6.1 Token Endpoint Route Requirements

| Route Endpoint | HTTP Method | RFC/Specification Context | Functional Responsibility |
| --- | --- | --- | --- |
| `/.well-known/openid-configuration` | `GET` | OpenID Discovery 1.0 | Aggregates all protocol server metadata paths and crypto capabilities. |
| `/.well-known/oauth-authorization-server` | `GET` | RFC 8414 | The same metadata, without the OIDC-only members (5.1). |
| `/.well-known/jwks.json` | `GET` | RFC 7517 (JWK) | Distributes concurrent public signing parameters to external servers. |
| `/oauth/register` | `POST` | RFC 7591 (DCR) | Executes dynamic onboard profiles for untrusted mobile native clients. |
| `/oauth/authorize` | `GET`/`POST` | RFC 6749 / RFC 7636 | Orchestrates credentials authentication, tenant isolation, and consent UI. |
| `/oauth/par` | `POST` | RFC 9126 | Takes the parameters of an authorization request over the back channel (5.3). |
| `/oauth/token` | `POST` | RFC 6749 / PKCE Swap | Validates verifiers, confirms code constraints, and issues the token payload. |
| `/oauth/revoke` | `POST` | RFC 7009 | Revokes an active Access Token or Refresh Token (adds JTI to database-backed blacklist). |
| `/oauth/introspect` | `POST` | RFC 7662 | Validates cryptographically and checks the status of an active Access Token (or Refresh Token). |
| `/oauth/logout`, `/logout` | `GET`, `POST` | OIDC RP-Initiated Logout 1.0 | One handler on two paths: ends the browser session, asks the End-User when it has to, and propagates single logout to the clients that took part (7.1). |
| `/oauth/federation/callback` | `GET` | OIDC Core 1.0 (as a relying party) | Where every upstream identity provider returns the browser, including the console's (3.2.3). |
| `/oauth/userinfo` | `GET`, `POST` | OIDC Core 1.0 | Authenticated user profile retrieval interface (`Authorization: Bearer` or `DPoP`). Served at the domain of the tenant that issued the token, like every other route: the tenant comes from the `Host`, and a token of another tenant is inactive. |
| `/healthz`, `/readyz` | `GET`, `HEAD` | none | Liveness and readiness, outside every tenant (8.10.2). |
| **Dynamic Routing Middleware** | `Intercept` | HTTP Host Header Context | Resolves incoming raw server domains (`Host`) to a valid internal `tenant_id` state. |

### 5.7 OAuth 2.0 Token Exchange (RFC 8693)

Sprezz Identity implements OAuth 2.0 Token Exchange (RFC 8693) via the custom grant type `urn:ietf:params:oauth:grant-type:token-exchange` at the `/oauth/token` POST endpoint. This enables standard federated logins by allowing trusted clients to trade an external token (e.g., an OIDC ID Token from Google or GitHub, or a legacy system token) directly for native Sprezz Identity Access and ID tokens.

- **Client Authentication**: Confidential clients are authenticated via standard HTTP Basic Authentication or form parameter checks. Public clients are checked for validity by resolving their registrations.
- **Token Validation**: The service decodes and extracts claims (e.g., `iss`, `sub`, `email`, `name`, `preferred_username`, `email_verified`) from incoming OIDC JWT tokens or custom legacy string formats.
- **Federated Identity Mapping**: The server matches the token's `iss` issuer exactly on `p.Issuer == iss` to an enabled, configured `IdentityProvider` in the tenant context. If direct issuer matching fails, the engine falls back to matching the email's domain alias against the configured provider's `DomainAliases`.
- **Prioritized Profile Matching, JIT Auto-Provisioning & Verification Safety Gating**:
  - **Stage 1 (Identity External ID Match)**: The engine takes the `sub` of the verified token as the external subject and looks for an identity of the matched provider that holds it (`GetUserIdentityByProviderAndExternalID`, in the partition of the provider). If a matching coupled identity exists, the linked `UserProfile` is resolved and returned immediately.
  - **Stage 2 (Email Verification Gate)**: If no identity match is found, the engine evaluates the `email_verified` claim of the incoming token. If `email_verified` is false or missing, the exchange is immediately denied with an `invalid_grant` error (`ErrExternalEmailNotVerified`) to prevent account takeover via spoofed external identities.
  - **Stage 3 (Verified Email Match, Auto-Link & JIT Fallback)**: If email verification passes, the engine queries the `user_profiles` table using `FindProfileByEmail` matching the partition.
    - **Existing Match**: If a verified matching profile is found, the exchange goes on with it. The identity is linked to it when the login is counted (`TrackUserLogin`, below), so subsequent exchanges resolve instantly via Stage 1.
    - **JIT User Provisioning**: If no profile exists, but the identity provider configuration has `AutoProvisionUser` set to `true`, the engine automatically provisions a new, clean JIT `UserProfile`. The new profile's `EmailVerified` is populated based on whether `AutoVerifyEmail` is enabled and the external assertion's `email_verified` is true. The profile is committed via `SaveUserProfile` and linked to the external identity when the login is counted, like an existing one.
  - **Stage 4 (Deny Token Exchange)**: If no user profile matches any of these stages and JIT provisioning is not configured, the token exchange is strictly denied.
- **The Sign-In Gate**: The user that was resolved has to be allowed to sign in, as for a password sign-in and for the federated callback: a user that is blocked, deactivated, not yet approved or not yet activated gets no tokens (`invalid_grant`), however the provider vouches for them, and the external identity is **not** linked to that account. An administrator who blocks a user therefore stops the tokens obtained through a provider too.
- **Counting the Login and Linking**: Only after the gate, the login is counted on the identity (`TrackUserLogin`), which creates the link between the provider subject and the user on the first exchange. For a browser sign-in the count is written when the session is promoted (5.7 above), never at the callback or at the code exchange: a session with several clients has several exchanges, and counting them made the login count of a user a number of token exchanges. Counts that were written that way before stay as they are.
- **Answers**: Everything that is wrong with the request is `400 invalid_grant`: a token that cannot be trusted (an unknown or switched-off provider, a provider the group does not allow, a bad signature, a missing subject or address, an address the provider did not verify), a client or its group or profile that is switched off, and a user who may not sign in. A deactivated tenant is `403 access_denied`, and only a fault of the server is `500 server_error`. (The authorization endpoint answers a switched-off client `invalid_client`.)
- **Token Issuance**: The server mints a secure, native Access Token (and ID/Refresh Token as per client capabilities and configuration) bound to the newly resolved native subject.
- **Interactive Federation Client Session Registration**: When processing a token exchange that facilitates an interactive browser-facing user transition, the service registers the newly joined client application under the active session identifier inside the client sessions store using `RecordClientSessionLink`. This binds the application to the single-sign-on logout boundary. Headless server-to-server or machine-to-machine token exchanges bypass this registration entirely.

### 5.8 Client Credentials Grant (RFC 6749 section 4.4)

A backend service that acts for itself, and for no user, exchanges its client credentials for an access token at `/oauth/token` with `grant_type=client_credentials`.

- **Who may use it.** The client must be confidential and authenticate with the method its profile names (`client_secret_basic` or `client_secret_post`). Authentication happens before the grant is looked at, exactly as for every other grant (admin blueprint 3): a missing, wrong or mismatched credential is `401 invalid_client`, the same answer as for an unknown client. The profile of the client must also list the grant, and a client whose profile does not is refused with `invalid_grant`. A profile that lists the grant together with the `none` authentication method is refused when it is saved ("a public client cannot use the client credentials grant"). Discovery advertises the grant.
- **What is issued.** One access token, signed with the algorithm of the profile. No refresh token and no ID token, because no user is involved. `sub` is the client ID itself, and there is no `pid`, `acr` or `amr`, since no partition or sign-in is involved. `tid` and the lifetime (`access_token_lifetime` of the profile) are as for every other token. The audiences are the ones the group allows (6.1.2); when it allows none, the audience is the client itself.
- **Scopes are not requested.** The token carries the **default scopes of the group**. When the tenant lists predefined scopes, only the ones on that list are kept, and when none is left the token carries no scope: it is never given a scope outside the tenant's list.
- **Sender-constraining works as usual.** A valid `DPoP` proof binds the token to its key (6.6).
- **A deactivated tenant issues nothing** (`invalid_grant`).

## 6. Token Lifecycle, Governance & Asymmetric Cryptography

### 6.1 Audience Governance and Token Minting

Sprezz Identity implements Audience Governance to restrict the intended recipients (Resource Servers) of minted Access Tokens and ensure least privilege access.

#### 6.1.1 Tenant-Level Predefined Audiences

To enforce centralized security policy, Tenants configure a master list of trusted resource audiences (`PredefinedAudiences []string`). This ensures that only authorized resource API identifiers can be introduced into the identity partition.

#### 6.1.2 Client-Level Allowed Audiences

Client Applications govern access to these APIs using `AllowedAudiences []string`. The system enforces that a client's allowed audiences list must be a subset of the tenant's predefined audiences. When an access token is minted, the token's `"aud"` claim is populated using the configured allowed audiences, restricting the token's validity to only the authorized resource servers.

### 6.2 Token Introspection (RFC 7662)

Sprezz Identity exposes standard RFC 7662 Token Introspection at the POST endpoint `/oauth/introspect`.

- **Cryptographic Integrity**: The token server verifies the signature of the incoming token using the tenant's public key (retrieved by matching the token's header `kid`).
- **Active Evaluation**: The server dynamically asserts that the token:
  1. Has a valid signature.
  2. Is not expired (`time.Now().Before(expires_at)`).
  3. Is not blacklisted inside the database `revoked_tokens` table.
  4. Belongs to a tenant that is active and, for a token of a user, to a user who may still sign in (not blocked, deactivated, not
     yet activated or deleted: the same gate, `IsLoginAllowed`, as every other way in). A block ends the access tokens of the user
     at once for every resource server that introspects, and the tokens are the same ones again when the account is given back,
     because nothing was revoked. A token that is not a user's (client credentials) has no account to gate.
- **Who may ask.** Introspection tells what a token grants and to whom it was issued, so it is for the resource servers, which keep a
  secret: only a client that authenticates with a secret (`client_secret_basic` or `client_secret_post`) may introspect. A public client
  (`none`) is let through the perimeter as authenticated, because there is nothing to compare, and is refused here all the same, and an
  empty method counts as public. The answer is `401 invalid_client` with the `WWW-Authenticate: Basic` challenge of the token endpoint
  (RFC 7662 section 2.3, RFC 6749 section 5.2), published as an `IntrospectTokenFailedEvent` with the reason `public_client` (or
  `client_not_authenticated` when there were no credentials at all). It is decided before the token is looked at, so a refused client
  learns nothing and the server reads nothing for it.
- **Which tokens.** A client is told about a token only when it is the client the token was issued to (`client_id`), or when the
  token names it in its audience (`aud`). Any other token is answered as an unknown one, `{"active": false}` and nothing else, so the
  client does not even learn that it exists, and the refusal is published as an `IntrospectTokenFailedEvent` with the reason
  `not_for_client` (the call is still counted in the rollup as an inactive answer). The check comes before anything is read for the
  user. A resource server is given the tokens of the clients that call it by adding **its client ID to the allowed audiences of their
  group** (the console, "Scopes and audiences"); the audience of a token is the client it was issued to and the audiences of that
  group. Naming a resource server by a URL is in the backlog. The answer holds the members of RFC 7662: `client_id` (the client the
  token was issued to; the tokens themselves keep the `azp` of OIDC) and `aud`.
- **What each answer means.** `200` with `active` is an answer about the token, and an inactive token is never an error. `401` is a
  client that may not ask, `400` a request without a token, and `503` a server that could not tell. An error that nobody expected is a
  `503` too, and never `active: false`.
- **Fail closed.** What the server cannot read (the revocation list, the tenant, the user) is neither an answer of "active" nor of
  "inactive": introspection answers `503 temporarily_unavailable` (no `active` member, `Cache-Control: no-store`, nothing of the
  cause) and userinfo answers the same 503 without a challenge, since no token was refused. The revocation endpoint already answered
  503 for a fault, and it no longer takes a failed read of the list for "not revoked". A resource server that treats any answer
  that is not a 200 as "deny" is safe; one that caches active answers delays a block by the length of its cache. A resource server that
  validates the JWT locally never asks, and honours the token until it expires: that is inherent to a stateless token.
- **Metadata Response**: For active tokens, the endpoint returns a JSON payload containing:

  ```json
  {
    "active": true,
    "scope": "openid profile email",
    "client_id": "test-client",
    "sub": "user-uuid",
    "exp": 1740000000,
    "iat": 1730000000,
    "iss": "https://idp.com",
    "token_type": "Bearer",
    "tid": "tenant-uuid"
  }
  ```

  For invalid, revoked, or expired tokens, the server simply returns `{"active": false}`.

### 6.3 Token Revocation, Stale Session and Interaction Session Pruning (Redefined to 15-Minute Ticks)

Sprezz Identity implements RFC 7009 Token Revocation to invalidate stateless JWT access tokens prior to their physical cryptographic expiration. To maintain O(log N) indexing speeds and prevent Postgres index degradation, a background cleanup routine periodically prunes stale data.

- **What is revoked, and how it is checked.** `ProcessTokenRevocation` takes what a client presents and does one of two things, never reading a claim that nobody verified:
  - **A JWT** (an access token) is verified first (signature, key, expiry). Its tenant (`tid`) and its client must be those of the request, and only then does its `jti` go on the blacklist. A token that does not verify (forged, foreign, expired) is answered with a success, as RFC 7009 asks, and revokes nothing: the answer must not tell whether a token exists. The blacklist holds a `jti` for 24 hours, longer than an access token lives.
  - **Anything else** is a refresh token: an opaque value that names a row. The row must be of the tenant and the client of the request, and its **whole family** is deleted, because the tokens of a rotation are one grant. The browser session is not ended: an application that gives up its tokens is not signing the user out of the provider. An access token that was already issued from that family stays valid until it expires (there is no map from a family to its access tokens), which is why access tokens are short.
  - **Another client's token is the one refusal** (`invalid_client`, in the words of the protocol and nothing more). A fault of the server is a `503` that says nothing about its cause.

  Until this was fixed a refresh token was never revoked (it is not a JWT, so nothing could be read from it, and the request was answered with a success), and the client that owned a token was read from the token before it was verified, so a token made up with the right client and somebody else's `jti` could blacklist it. Tests put each bug back and check that they fail.
- **The Blacklist Mechanism**: Revoking a token parses its unique JWT ID (`jti` / `TokenID`) and commits the `token_id` alongside its absolute expiration timestamp (`expires_at`) into a PostgreSQL-backed `revoked_tokens` table.
- **Introspection Verification**: Any cryptographic validation or introspection checks assert that the token's `jti` is not present within the active revoked blacklist database.
- **Automated Periodic Pruning (15-Minute Ticks)**: A background worker execution routine continuously sweeps state tracking memory stores on 15-minute intervals. One run, in this order, removes: revoked-token records past their expiry, expired authorization codes, expired interaction sessions, expired pushed authorization requests, DPoP proofs past their window, and browser sessions past their absolute or idle deadline. **Last**, it removes the client links (`client_sessions`) whose browser session is gone. A link is made when a client exchanges its code, and that consumes the code, so a link belongs to the browser session and not to a code: it lives exactly as long as its session and goes with it, which is why this runs after the sessions are pruned. Tying a link to the code instead would remove it within 15 minutes of the sign-in, and single logout would stop reaching the client. Single logout reads these links (7.1, 7.2).

### 6.4 Refresh Token Rotation (RTR) with Family Tracking & Breach Detection

Sprezz Identity implements full Refresh Token Rotation (RTR) with Token Family tracking and Breach Detection to protect against token replay attacks and browser-based token hijacking.

#### 6.4.1 Zero-Trust Client Policies

- **Public Clients**: Strictly mandate RTR by default. The RTR flag is forced to `true` and locked to mitigate high browser hijacking risks.
- **Confidential Clients**: Allow RTR to be configured optionally (defaulting to `false`).

#### 6.4.2 Token Family Tracking

Every rotated refresh token chain is bound to an immutable `token_family_id`. This ID maps a sequence of rotated tokens back to the original human authentication event context.

#### 6.4.3 What a Refresh Token Is

A refresh token is an opaque random string (32 bytes, base64url) and is **not** a JWT: it names a row of `refresh_tokens`, and that row holds everything the next tokens are built from. A refresh request brings nothing but the token (the old access token has usually expired, and there is no browser cookie), so the row keeps what the first access token carried besides the subject and scopes: the partition alias (`pid`), the assurance the user signed in with (`acr`, `amr`), the audiences resolved at the first issue, and the key the tokens are bound to (`cnf.jkt`, migration 00038). The audiences are the ones the user authorised then, not the ones the group allows now, so a group that changes in between does not widen a refresh. A token stored before migration 00038 has no audiences and is refused with `invalid_grant` ("sign in again").

The browser session is deliberately **not** consulted: it lasts hours, a refresh token lasts days to months, and a refresh must keep working after the browser is closed. It is ended only when a family is compromised.

#### 6.4.4 Breach Detection and Eviction

When a client requests a token exchange using `grant_type=refresh_token`, the server looks the token up by its value and refuses it unless it belongs to this tenant and this client, has not expired, and the client, its group and its profile are enabled and the profile still allows the refresh grant. Then:

- **Unused Token**: the server marks the token as used with one conditional update (`WHERE NOT is_used`), generates a brand-new Refresh Token inheriting the same `token_family_id`, and returns the newly rotated token set. Of several requests that present the same token at the same moment exactly one wins the update and the others are treated as replays.
- **Used Token (Replay Attack Detected!)**: if the token was used already, or a concurrent request used it first, a replay is detected. The server deletes every token that shares the `token_family_id` (the child that replaced the used token included) and ends the browser session the family came from, and returns `invalid_grant`, evicting both the attacker and the legitimate user.
- **Deactivated tenant**: nothing is exchanged and the token stays unused, so it works again when the tenant is reactivated.

### 6.5 Cryptographic Strategy, Universal JWKS Layout & Key Rotation

Sprezz Identity implements concurrent asymmetric dual-signing. It uses an internal Key Registry pattern mapping keys by Key ID (`kid`) and signature algorithm type (`alg`).

- **Egress Token Evaluation**: When minting tokens, the service queries the application profile and signs with the active key of the profile's `signing_algorithm`: `RS256` uses the **RSA-2048** key (the default, for compatibility), `ES256` the **ECDSA P-256** key and `EdDSA` the **Ed25519** key (RFC 8037, published as `kty: "OKP"`, `crv: "Ed25519"`). Every tenant has one active key of each algorithm. An algorithm without an active key is an error and never a token signed with another key.
- **One List of Algorithms**: `model.SupportedSignatureAlgorithms` is the only list. Profile validation, the admin form and `id_token_signing_alg_values_supported` read it, and a test signs and verifies with every entry, so an algorithm cannot be offered without being signable.
- **Tenants Created Before an Algorithm**: When a keyring loads and the tenant has no active key of a supported algorithm, the key is created and stored, all missing keys together or none. Nodes that do this at once keep the first key stored (the unique index of §6.5), and the others use it.
- **The Single-GET JWKS Route**: The infrastructure exposes `/.well-known/jwks.json`, grouping both signatures into an immutable pre-computed memory byte array. To protect against Denials of Service (DoS) and optimize verification latency, the handler explicitly serves a strict cache optimization header: `Cache-Control: public, max-age=600, stale-while-revalidate=86400`.
- **Dynamic OIDC Issuer Claim Matching**: When minting an identity payload certificate (the ID Token), the crypto engine no longer pushes a static server-wide root domain string. It reads the specific resolved tenant parameters to generate distinct, isolated identity issuers dynamically matching the client's origin (e.g., `"iss": "https://idp.com"`).
- **The `"tid"` Tenant ID Claim**: Every minted Access Token and ID Token contains a **`"tid"` (Tenant ID) claim** populated with the string representation of the resolved Tenant UUIDv4, allowing downstream resource servers to perform stateless, multi-tenant boundary checks.
- **Automatic Key Rotation (OIDC Compliant)**: Sprezz Identity implements automatic key rotation to cycle signing keys on a regular timeline without downtime or invalidating active sessions.
  - **Multi-Key Ring Mapping**: For each tenant, the engine maintains a keyring tracking the current `ActiveKid`, a registry of private keys (`Keys map[string]any`: an RSA, an ECDSA or an Ed25519 key, by `kid`), and a pre-computed array of public JWKs (`JWKS []map[string]any`).
  - **No-Downtime Token Verification**: Incoming tokens are verified dynamically by extracting the `kid` from their header and querying the tenant's registry of active and retired keys. This ensures tokens minted prior to rotation remain perfectly valid until they naturally expire.
  - **Automated Background Worker**: see Two-Phase Rotation and Every Tenant, Every Node below. The keys of every tenant are maintained, not only those of the administrative tenant.
  - **Two-Phase Rotation**: A key is never published and used in the same moment, because clients keep a copy of the published key set for up to ten minutes (`model.JWKSCacheMaxAge`, the `max-age` of the JWKS response) and a copy from before would not contain it. When the keys that sign reach `key_rotation_interval` of age (`24h` by default), the next keys are created and *staged*: they are published and they verify, and they do not sign. They start signing `key_lead_time` later (`15m` by default; the server refuses to start with less than the cache lifetime). Only then are the keys they replace demoted. A key therefore moves through four states: staged, active, demoted (still verifying what it signed) and retired.
  - **Every Tenant, Every Node**: One maintenance worker runs on every node every `key_maintenance_interval` (`1m`) and does all of it for every tenant: stage the next keys of the tenants that are due, start signing with the staged keys whose time has come, retire the keys demoted longer than `key_retention` ago, and bring this node's in-memory keyrings in line with storage (so a node that did not do the work itself signs with the new keys and forgets the retired ones). Per run at most 100 tenants are staged, so a long-idle server catches up over a few runs, and a tenant that fails is reported without holding up the others.
  - **Atomic and Race-Safe**: Staging stores the next keys of a tenant all together or not at all, and a unique index (migration 00037) allows one staged key per algorithm and tenant. Activation demotes and promotes in one transaction, and the unique index on active keys (migration 00035) allows one signing key per algorithm and tenant. Nodes that do the same step at the same moment therefore agree: one of them stages, one of them activates, and the others find the work done and use the result.
  - **Key Retirement**: The activation of the next keys dates the demotion of the keys it replaces (`demoted_at`, migration 00036). A demoted key keeps verifying, and stays in the JWKS, for `key_retention` (`72h` by default); then a background worker on every node retires it: it stops verifying, leaves the published key set and its private key leaves memory. A key that still signs is never retired. The configuration is refused at startup when `key_retention` is shorter than the longest an access or ID token can live (24 hours), or than the longest browser session, because the ID token of a session is still used as a logout hint until the session ends.
- **Zero-Lookup Partition Propagation in Tokens:** When the Token Endpoint trades a single-use authorization code for token sets, the engine resolves the user's explicit partition internal key down to its stateless wire-level `PartitionAlias` (e.g., `pid="eu-west"`). This partition name is baked directly into the access and ID tokens under the `"pid"` claim, allowing downstream resource servers to isolate data queries instantly without hitting the main database cluster for lookup validations.

### 6.6 Demonstrating Proof-of-Possession at the Application Layer (DPoP - RFC 9449)

A client that holds a key pair can have its tokens bound to that key, so a stolen token is of no use without the key. The binding is opt-in per request: a client that sends no `DPoP` header gets the bearer tokens it always got.

- **Where a Proof Is Accepted**: At `/oauth/token` for every grant that issues tokens (authorization code, refresh token, client credentials), and at `/oauth/userinfo` together with a DPoP-bound access token. The token endpoint accepts one `DPoP` header only; a second one is refused.
- **The Proof Itself (crypto port, `VerifyDPoPProof`)**: The JWT is typed `dpop+jwt`, signed with one of the algorithms in `model.SupportedSignatureAlgorithms` (RS256, ES256, EdDSA; never `none` or a MAC) and verified with the public key in its own `jwk` header. A `jwk` that holds a private member, a key of another family than the algorithm, an RSA key under 2048 bits, a curve other than P-256 and a point that is not on the curve are refused. The proof must carry `jti`, `htm`, `htu` and `iat`, and may not exceed 8 KiB.
- **The Request It Was Made For (domain service)**: `htm` must be the method of the request; `htu` must be the URL of the endpoint, compared without query and fragment and with scheme, host and default port normalised; `iat` must be within 2 minutes of the server clock in either direction; and at a resource `ath` must be the base64url SHA-256 of the access token. The URL of the endpoint is built from the tenant, never read from the request, where a proxy could have changed it.
- **Replay Prevention**: The `jti` is recorded in `dpop_proofs` by one atomic statement (`INSERT ... ON CONFLICT DO UPDATE ... WHERE expires_at <= NOW()`) until `iat` + 2 minutes, which is as long as the proof could still be accepted. Of two requests that carry the same proof at the same moment exactly one wins, on every node, and a record whose window closed is taken over without waiting for the pruning job. The proof is recorded last, after every other check, so a proof refused for another reason is not spent.
- **Deterministic RFC 7638 Thumbprint (`jkt`)**: Computed from the parsed key, not from the text the client sent, so one key has one thumbprint however it was written. The members are the required ones in lexicographic order (RSA `{"e","kty","n"}`, EC `{"crv","kty","x","y"}` with 32-byte coordinates, OKP `{"crv","kty","x"}`). The tests check it against the vectors of RFC 7638, RFC 8037 and RFC 9449.
- **Binding**: A valid proof at the token endpoint puts `"cnf": {"jkt": "..."}` in the access token and the ID token, stores the thumbprint with the refresh token (`confirmation_jkt`), and makes the response `token_type` `DPoP`. A wrong proof is answered `400 invalid_dpop_proof`, and the authorization code is not consumed, so the client may try again.
- **Refresh Tokens**: A refresh token bound to a key is exchanged only together with a proof of that same key, checked before the token is used: a thief with the token but not the key gets `invalid_dpop_proof`, and the token stays unused for its owner. The new tokens stay bound to the key. A refresh token that was not bound is never bound by a later proof (whoever held it could otherwise lock its owner out); it stays a bearer token.
- **Protected Resource (`/oauth/userinfo`)**: A bound token is honoured only with the `DPoP` authentication scheme and a proof of its key, made for this method and URL and for this token (`ath`). A bound token presented as `Bearer`, without a proof, with a proof of another key or with a replayed proof is refused. A token bound to no key presented as `DPoP` is refused too. A refused proof is a `401` with `WWW-Authenticate: DPoP error="invalid_dpop_proof", algs="RS256 ES256 EdDSA"`; any other failure keeps the Bearer challenge.
- **Discovery**: `dpop_signing_alg_values_supported` is derived from the same algorithm list as the signing keys.
- **Not Implemented**: Server-provided nonces (RFC 9449 section 8) and binding an authorization code to a key with `dpop_jkt` (section 10). Without nonces a proof is bounded by the 2-minute window and the replay record, which RFC 9449 section 11.1 allows.

## 7. Single Logout

Ending a session has to reach the browser, the clients that took part in it and, for the administrative console, the provider it signed in through. This section describes the three parts: the front channel (7.1), the back channel (7.2) and the sign-out of the console (7.3).

### 7.1 OIDC Front-Channel Logout 1.0

Sprezz Identity implements OIDC Front-Channel Logout 1.0 to clear browser cookie sessions across multiple logged-in client applications.

- **Two paths, one handler:** `/oauth/logout` and `/logout` are served by the same handler (`ProcessLogoutRequest` in the domain). `/logout` is the path of the sign-out link on the profile page and of local web portals, `/oauth/logout` the one discovery advertises as `end_session_endpoint`. Neither is a shortcut around the rules below: a bare request to `/logout` is asked about like any other, and the answer is the same page.
- **The Partition-Scoped Session Cookie:** In alignment with Section 8.3.1, the active SSO session details are isolated within a single first-party cookie namespaced by the partition (e.g., `spz_session_default` or `spz_session_sprezz_admin`). This cookie securely encapsulates states via explicit protocol value prefixes.
- **The "sid" Session Claim:** Issued ID Tokens contain a unique, stable `"sid"` (Session ID) claim populated directly from the underlying session tracking database row. This links the client's token directly to the active login browser session, making back-channel session trackability possible.
- **The Iframe Rendering Flow:** Upon receiving a valid GET request at `/oauth/logout`, the HttpAdapter clears the respective partition-scoped cookie and queries the usecase for front-channel logout URLs. If present, it serves `views.Logout`, rendering a hidden `<iframe>` targeting each client's registered `front_channel_logout_uri`.
- **Where the browser goes afterwards:** `post_logout_redirect_uri` is honoured only for a known client, and only when the URI is an exact entry of that client's group (`post_logout_redirect_uris`) and also passes the tenant's redirect whitelist, which may use wildcards. The client is the audience of the verified `id_token_hint`; a `client_id` parameter may name it when there is no usable hint, but if both are present they must agree. A request without a client, with an unknown or disabled one, or with a URI the client did not register is not refused: the browser goes to the tenant's default redirect URI, or the login page when there is none. The sign-out itself always happens.
- **Asking the End-User (RP-Initiated Logout 1.0, section 2):** the end-session endpoint (`/oauth/logout`, also served as `/logout`) accepts `GET` and `POST`. A session is ended at once only when the request proves it is the user's own: a verified `id_token_hint` whose `sid` is the session of the browser, or a request one of our own pages made (`Sec-Fetch-Site: same-origin`, or a matching `Origin`), such as the sign-out link of the profile page. Every other request, one without a hint, with a hint that fails verification, or with one that names another session, gets a page that asks "Sign out?" and ends nothing: no session is revoked, no cookie cleared, no client notified and no redirect made. The page is a form that posts the same parameters back with `confirm=yes`; the answer counts only when the browser says the form is ours, so a `confirm=yes` posted from another site, or from a client that says nothing about where it came from, is asked about again. With no session to end there is nothing to ask and the browser is simply sent on. Without a verified hint, the destination is still checked as before (known client, exact registered URI).
- **The answer is a POST:** it is answered with the page that navigates by script (`logout.js`), with or without front-channel frames, and not with a `302`, because a browser applies the `form-action 'self'` of the page to the redirect that follows a form post and would refuse a destination on another site.
- **Cookie eviction:** whichever session is ended, the adapter expires the cookie that carried it with `Max-Age = -1` and an empty value, only that cookie and no other. The partitions other than the default one (the administrative one) are searched first for the live session, then the default one.
- **Robust Redirection Timeout:** To guarantee browser navigation, the template implements a dual-timer scheme: an unconditional 2-second safety timeout coupled to a faster `window.onload` callback, ensuring a reliable user redirect to the validated `post_logout_redirect_uri` even if client endpoints are slow or offline.

### 7.2 OIDC Back-Channel Logout 1.0

Sprezz Identity implements OIDC Back-Channel Logout 1.0 to trigger secure, out-of-band single logout actions directly at client endpoints.

- **Targeted Client Sessions Propagation**: Upon receiving a logout request, the single-sign-out engine queries the client sessions store using the active session identifier to resolve the specific list of client applications that were actually authorized during that browser lifecycle. The server dispatches signed logout tokens and front-channel iframe blocks **strictly to the subset of applications the user actually interacted with**, leaving unvisited systems untouched and reducing redundant cross-network load.
- **Cryptographic Token Verification**: The server generates a unique, cryptographically signed `logout_token` (JWT) for each client. This token contains the standard claims (`iss`, `sub`, `aud`, `iat`, `jti`) and the mandatory `events` claim:
  `"events": { "http://schemas.openid.net/event/back-channel-logout": {} }`
- **Non-Blocking Asynchronous Propagation**: To keep logout execution extremely fast for the browser, the usecase invokes our SSRF-protected `port.LogoutNotifier` adapter asynchronously inside separate background goroutines, shielding client-to-server HTTP request times from the user.

### 7.3 Console Sign-Out and the Provider's Session

The administrative console of a tenant signs in through the administrative tenant (3.2.3), so signing out has two sessions to end: the console's own, and the one the administrative tenant (the provider) keeps for the browser. Ending only the first is not a sign-out. The provider's silent SSO would sign the browser straight back in the next time the console starts a sign-in, and the user would still be signed in after clicking "Sign out".

```mermaid
sequenceDiagram
    autonumber
    actor Admin as Administrator (Browser)
    participant Console as Tenant B console (/admin/logout)
    participant Core as Admin Logon Service
    participant Provider as Administrative tenant (provider)

    Admin->>Console: GET /admin/logout
    Console->>Console: Find the session behind spz_session_sprezz_admin
    Console->>Core: EndAdminSession(session)
    Note over Core: Read the stored upstream session (the ID token the provider issued)
    Core->>Core: Build the end_session_endpoint URL with id_token_hint and post_logout_redirect_uri
    Core->>Core: Delete the stored upstream session (on every path)
    Core->>Core: End the console session, publish SignOffEvent
    Core-->>Console: Provider logout URL (or empty)
    Console->>Console: Expire the cookie (Max-Age -1)
    Console-->>Admin: 302 to the provider's end_session_endpoint
    Admin->>Provider: GET /oauth/logout?id_token_hint=...&post_logout_redirect_uri=.../admin
    Note over Provider: Verify the hint, end its session, notify the clients that took part (7.1, 7.2)
    Provider-->>Admin: Front-channel frames, then the browser returns to /admin
    Provider-->>Console: (in a hidden frame) GET /admin/logout
    Console-->>Provider: 200 OK, no redirect
```

- **`/admin/logout` is outside the session guard on purpose.** The provider calls it from a hidden frame when its own session ends (front-channel logout, 7.1), and that request carries no administrator session worth checking. It only ends the session of the caller's own cookie. Its content security policy leaves out `frame-ancestors` for the same reason (admin blueprint 5.2).
- **Two callers, two answers.** A request that is a frame (`state` is set, or `Sec-Fetch-Dest: iframe`) is answered `200 OK` and never redirected: a redirect would loop through the provider's own logout page. A person who clicks "Sign out" is sent to the provider's end-session endpoint, and when there is nothing to end there (single logout is off, no endpoint, no stored token) to `/admin`, which starts a new sign-in.
- **`EndAdminSession` (`port.AdminLogonUseCase`)** is the whole sign-out of the console, in the domain: the handler finds the session behind the cookie, calls it once, and clears the cookie. It first builds the provider step (below), then ends the console session, and publishes the sign-off (`SignOffEvent`, `via` = `console`, or `front_channel` when the provider itself called from its frame; a frame skips the provider step, so it can never loop). The person is sent on whatever happened: the URL is returned together with an error that the handler logs. The provider step reads the upstream session stored for this console session (`federated_sessions`), loads the provider, and builds the URL from the provider's `end_session_endpoint` with the ID token the provider issued as `id_token_hint` and the console as `post_logout_redirect_uri`. It returns an empty URL when there is nothing to end. The stored upstream tokens are forgotten on every path from there on.
- **Provider settings.** `slo_enabled` switches the provider hop on and `end_session_endpoint` names where it goes. Both are set on the `admin-sso` provider when a tenant is created, and migration 00034 set them on the providers that existed (the endpoint is the `/oauth/logout` of the host the discovery document comes from). The endpoint must be an absolute `https` URL; plain `http` is accepted only in the `local` profile, because the browser carries the ID token to that address.
- **The hint is checked like any other (7.1), with one allowance.** `Crypto.VerifyLogoutHint` accepts an expired ID token, because a user signs out hours after the token was issued: it waives `exp`, `nbf` and `iat` and nothing else. The signature, the algorithm and the key are verified as for any token, and the `typ` header must be `JWT`, so the access tokens (`at+jwt`) and logout tokens (`logout+jwt`) this server signs with the same keys are refused.
- **Discovery.** Every OIDC tenant publishes `end_session_endpoint` (`/oauth/logout`) and says it supports front-channel logout with the `sid` parameter (5.1).

## 8. Security Hardening & Horizontal Scaling

To transition Sprezz Identity from a secure single-instance architecture to an enterprise-ready, horizontally scalable solution, the following operational and cryptographic guardrails must be strictly enforced across the domain and infrastructure layers.

### 8.1 Horizontal Scaling & Distributed Clusters (State Resilience)

Sprezz Identity is engineered from the ground up as a stateless cluster layer. Coordinating active runtime states inside isolated server processes introduces split-brain vulnerabilities during rolling updates or across auto-scaled replica infrastructure.

- **Database-Centric Cluster Architecture:** Sprezz Identity coordinates all active runtime states—including active OAuth2 authorization codes, user login sessions, outbound federation handshakes, and token validations—strictly through the centralized, transactional PostgreSQL database layer. This eliminates the need for complex distributed memory cache synchronization grids.
- **Stateless Execution Workers:** Each auto-scaled application replica node operates as a completely stateless execution worker. Upon system boot or container launch, every node queries the single shared source of truth (PostgreSQL) to read the active tenant configuration parameters.
- **Master Secret Encryption (Envelope Encryption):** The private signing keys of every tenant are stored encrypted, and every node must be able to open them without a plaintext key ever being kept on disk. The system uses envelope encryption with three layers (the layers are described in 8.11):
  1. The production environment configuration must share a single, identical `SPREZZ_MASTER_KEY` environment variable (32-byte AES key) across all running instances. The value names its encoding with a prefix, `hex:<64 hex characters>` (`hex:$(openssl rand -hex 32)`) or `base64:<base64 of 32 bytes>` (`base64:$(openssl rand -base64 32)`), so nothing is guessed from its length. It must decode to exactly 32 bytes and must look random (at least 16 different byte values); a bare passphrase, a key of 16 or 24 bytes and a value without a prefix are refused at startup. The same check (`internal/pkg/masterkey`) runs when the configuration is loaded and when the signer is built. Replacing the key, and what to do when it or the database leaked, is section 8.11.
  2. The first node that needs the keys of a tenant creates a random 32-byte **data encryption key (DEK)** for it, wraps it with **AES-256-GCM** under the `SPREZZ_MASTER_KEY` and a random nonce, and stores the ciphertext and the nonce in `tenants` (`encrypted_dek`, `dek_nonce`). Nodes that start together all try; the first one to store a key wins (`InsertTenantDEK` stores only while the tenant has none, and the others get `ErrTenantDEKExists` and read it).
  3. The DEK seals the private signing keys of that tenant (`tenant_signing_keys.encrypted_private_key`). On every restart or scale-out each node reads the wrapped DEK, unwraps it with its own `SPREZZ_MASTER_KEY`, and opens the signing keys it needs into memory. The master key never touches a signing key directly, and the plaintext DEK is never stored.

### 8.2 Session Revocation on Administrative Lockdown

Modifying the `allow_signup` flag to `false` prevents future rogue registration queries across targeting tenants. However, the system must treat the root Administrative Tenant boundary with heightened operational security constraints.

- **Administrative Tenant Post-Bootstrap Isolation Rule**: The HTTP or service handler processing registration state mutations must evaluate both tenant scopes and parameters. If `allow_signup` transitions from `true` to `false` specifically inside the root "Administrative Tenant", the core database context layer must execute an atomic transaction that blacklists, revokes, and invalidates all active OIDC Session cookies, Access Tokens, and Refresh Tokens issued to that platform control partition.
- **Where the flag is enforced**: the user registration service (`requireOpenSignup`), not only the login page that hides the link. `RegisterUser` and `GetSignupContext` answer `ErrRegistrationDisabled` for a tenant whose `allow_signup` is `false`, so a form posted by hand to `/sign-up` creates nothing and the page shows no form. Hiding the link was the whole gate before, and a closed tenant still took accounts from anybody who knew the URL.
- **Multi-Tenant Exclusion Isolation**: Standard business tenant instances toggling their local registration capabilities are strictly excluded from this purging constraint. This preserves the runtime continuity of active client user channels under normal operational shifts.

### 8.3 Watertight Cookie Session Defenses

To prevent Session Hijacking, Cross-Site Scripting (XSS) extraction, and Cross-Site Request Forgery (CSRF) token subversions, the session cookie handler must explicitly enforce strict cryptographic and transport storage parameters on the first-party session cookie, one per partition (`spz_session_[partition_alias]`, 8.3.1):

- **`HttpOnly = true`**: Restricts access to the cookie parameter block strictly to the network layer, preventing execution readouts by client-side JavaScript fragments (essential defense-in-depth against malicious XSS vectors).
- **`Secure = true`**: Forces transmission of the authentication session context strictly over TLS-encrypted HTTPS transport layers.
- **`SameSite = SameSiteLaxMode`**: Mitigates malicious cross-origin parameter forging attempts while maintaining fast, smooth OIDC cross-app hypermedia navigation loops.
- **Prefix Enforcement**: In all non-development environments, the partition-based cookie identifier must be explicitly declared with the `__Host-` structural prefix (i.e., `__Host-spz_session_default`). This guarantees the token pool is bound exclusively to the exact hostname domain grid, prevents cross-contamination across broader organizational sub-domains, and mandates a strict root path definition.
- **Local Development Exception Loop**: To support local unencrypted debugging workflows on `http://localhost`, the cookie generation factory incorporates a clean environmental runtime validation check:
  - **The Environmental Gate**: The engine asserts that the centralized operational configuration parameter `APP_ENV` is explicitly set to `"local"`.
  - **The Execution Rule**: If and only if this environmental criterion is satisfied, the engine is permitted to dynamically strip the `__Host-` prefix wrapper (falling back to plain `spz_session_[partition_alias]`) and flip `Secure = false` to enable cookie persistence over unencrypted local channels. If `APP_ENV` is set to anything else (e.g., `staging`, `production`), the engine applies zero-trust defaults, strictly prepending `__Host-` prefix wrappers and requiring HTTPS transport.

### 8.3.1 Dynamic Partition Namespacing Strategy

To satisfy strict compliance, data minimalization, and audit guidelines, the platform enforces a single functional cookie footprint per security boundary. To allow administrators and standard users to maintain concurrent independent sessions on the same vanity domain (e.g., holding a standard user session in one browser tab and an open administrative pane on the `/admin` route in another) without collision, cookie identifiers are dynamically namespaced by partition:

`Cookie Identity Matrix = spz_session_[partition_alias]`

This configuration forces the browser to sandbox storage contexts natively (e.g., `spz_session_default` running concurrently beside `spz_session_sprezz_admin`), eliminating state overwrites.

`sprezz_admin` is a fixed partition that exists on every tenant, so the console of every tenant uses the same cookie name. The console signs in through the same federated login flow and `/oauth/federation/callback` as any upstream identity provider, with the admin tenant as the upstream (see the admin blueprint, section 1.1).

### 8.3.2 Session Lifecycle: Pending, Active, Cleared

There is exactly one cookie per partition (`spz_session_[partition_alias]`, `__Host-` prefixed outside local), and its value is always an **opaque random secret** (256 bits from `crypto/rand`, base64url). It carries no identity and no claims, so it cannot be forged, guessed or decoded. The server keeps the session in the `sso_sessions` table, keyed by the **SHA-256 hash** of the secret, so a database leak cannot be replayed. The randomness is drawn by the session service, and the hash is computed behind `port.Crypto` (`HashSessionSecret`, implemented in the crypto adapter), so no domain package hashes anything: a fast hash is right here because the secret is 256 bits of randomness, not a password. The hash is the plain SHA-256 of the cookie value and must never change, because every live session holds the hash it was issued with; a test pins it against a value computed by an independent tool. A cookie value that cannot be a secret this server issued (wrong length or alphabet) is refused before anything is hashed or looked up. The row's public `id` (never the secret) is the `sid` claim and the anchor of client session links.

A session is in one of two states:

- **Pending (a sign-in in progress).** Created when `/authorize`, the login page or the admin console starts a sign-in and the browser has no live session cookie for the partition. It names **no user** and authenticates nothing: it exists only to bind the flow to the browser that started it. It lives 15 minutes and does not slide, so a sign-in cannot be kept alive forever. A browser that already holds a pending session (a second tab) keeps it, so tabs share one binding and each flow keeps its own `tx` or `state`.
- **Active (signed in).** Signing in **promotes the pending row in place**: the session ID stays (so other tabs' flows stay bound), the secret is replaced (so the cookie the flow ran under is dead, and a planted cookie never becomes a session: no fixation), and the full lifetime starts. Promotion is a conditional update on a pending, unexpired session of that tenant and partition, so a double submit or replayed callback signs in once.

The invariant that keeps this safe: **`ResolveSession` only ever returns active sessions.** Everything that needs a signed-in user (authorize, the profile pages, the admin guard) goes through it, so a pending session can never authenticate anything. Only the login, sign-up and federation-callback handlers use the flow-aware lookups, and the database enforces the shape (`state = 'active'` requires a user, `'pending'` forbids one).

- **Session limits:** a signed-in session lasts 24 hours absolute and 8 hours idle; the administrative partition (`sprezz_admin`) 8 hours and 1 hour. All four are configurable (`SESSION_ABSOLUTE_LIFETIME`, `SESSION_IDLE_TIMEOUT`, `ADMIN_SESSION_ABSOLUTE_LIFETIME`, `ADMIN_SESSION_IDLE_TIMEOUT`). "Last seen" is written at most once a minute per session, so a busy session does not cause a write per request. A pending session lasts 15 minutes.
- **Where the state lives, and why:** the identity server stays stateless where a resource server verifies a token on its own (access tokens: only revoked `jti` values are tracked). The browser session is read only by this server, on one primary-key lookup per browser request, so server-side state costs little there and buys real sign-out, idle and absolute timeouts, "sign out everywhere" and a tenant deactivation that takes effect at once. Resolving a session is a single tenant-scoped query; expired, idle and pending sessions are invisible to it even before the 15-minute housekeeping sweep deletes them.
- **Revocation:** sign-out deletes the row (`ProcessLogoutRequest`, `/admin/logout`), deactivating a tenant purges all of its sessions, and a user's sessions can be ended together (`RevokeUserSessions`). Deleting a user, partition or tenant cascades to its sessions.
- **Binding checks:** the interaction session and the outbound OIDC handshake both store the pending session ID (`ON DELETE CASCADE`, so a deleted or pruned session takes its flows with it). The login and sign-up submit resolve the cookie of the interaction's partition and require it to be *that* session. The federation callback offers the pending sessions behind the request's cookies to the storage, and the state only redeems when the handshake was started by one of them (at most 8 session cookies are examined per request).
- **Already signed in:** an authorize request with an active session keeps its silent SSO. A login or sign-up page or submit from a signed-in browser does not sign in again: it is sent back to `/authorize` (or the landing page), where the existing session completes the request.
- **No cookies:** a submit without its cookie is refused with a message that cookies are required; there is no fallback to `tx` alone.
- **Expiry:** an unknown or expired `tx` shows "your sign-in took too long, start again".
- **Constraint:** the federation callback is a GET, which carries `SameSite=Lax` cookies on a top-level navigation. An upstream provider configured for `form_post` would send a POST and drop the cookie, which would break the binding; `form_post` is not supported.
- **Limits:** a client that sends no cookies creates a pending row per request. Reusing the browser's pending session bounds a normal browser, but unauthenticated writes still need rate limiting (todo).
- **Clear/Evict:** when terminating or revoking a session, the adapter expires the partition cookie with `Max-Age = -1` and an empty value, and deletes the row.

### 8.4 Hypermedia Functional Validation and Error Delivery Strategy

This section establishes the definitive functional protocol for user input validation, field-level error routing, and network signaling responses. To balance edge observability in privileged scopes with zero-dependency structural safety on the public perimeter, the server operates a gehybridized, split error delivery model.

```mermaid
graph TD
    Request[Inbound Request Form Validation Failure] --> Gate{Evaluate Route Context}

    Gate -->|Public Gateway: /login, /signup| Public[Public Fragment Delivery Path]
    Gate -->|Admin Console: /admin/*| Admin[Admin Semantic Compliance Path]

    Public --> PublicStatus[Issue HTTP 200 OK Response]
    Public --> PublicSwap[Render Lean Form Component Partial Only]
    Public --> PublicHTMX[Browser Hot-Swaps Form Instantly with Zero Custom Script]

    Admin --> AdminStatus[Issue HTTP 422 Unprocessable Entity]
    Admin --> AdminSwap[Render Complete Form with Error Dictionary]
    Admin --> AdminHTMX[Global Layout Listener Forces Swap Processing]
```

#### 8.4.1 Public Gateway Validation Flow (Zero-Dependency Consumer Isolation)

Public-facing unauthenticated endpoints—specifically the self-service user registration loop (`/signup`) and the local credential authentication gate (`/login`)—must remain completely lightweight, functional, and isolated from external front-end layout scripting dependencies, custom hooks, or event listeners.

- **HTTP Status Code Functional Protocol**: When user input fails domain validation checks or credential verification gates on a public route, the inbound transport adapter must return a standard HTTP Status Code of **`200 OK`**.
- **Hypermedia Form Component Partial Delivery**: Instead of re-rendering the full document page skeleton framework (which triggers layout duplication or nesting artifacts under immediate swaps), the backend streams back **only the isolated form sub-component partial markup** (e.g., `public.SignUpForm` or `public.LoginForm`).
- **Browser-Native Input State Retention**: Because the server returns a successful `200 OK` network token, the browser's native HTMX processing layer evaluates the transaction as a normal execution. It fires its standard `hx-target="this"` and `hx-swap="outerHTML"` rules automatically. This ensures that the user's previously typed input strings (excluding secure password fields) are preserved in place, while targeted red input highlighting frames and text alerts render instantly without requiring global JavaScript event interceptors, custom `nonce`-stamped script tags, or extra front-end script assets.

#### 8.4.2 Administrative Backend Validation Flow (Forensic Observability & Compliance)

Unlike public lanes, the administrative management console (`/admin/*`) processes highly sensitive workspace mutations (dynamic client enrollment, tenant configuration adjustments, profile security policy shifts) that require strict edge monitoring and forensic trackability.

- **Semantic Error Diagnostics Tracking**: Administrative input verification failures or schema constraint violations processing backend updates must issue an HTTP Status Code of **`422 Unprocessable Entity`**. This allows edge gateways, reverse proxies, and cloud firewalls to immediately flag, log, and rate-limit anomalous administrative behavior or fuzzing attempts based on automated non-200 transaction metrics.
- **Master Admin Shell Interceptor Integration**: Because the front-end hypermedia engine naturally discards non-200 responses, the central administrative layout wrapper framework must incorporate a localized, cryptographically `nonce`-stamped listener to allow the `422` error stream to finalize:

  ```javascript
  document.body.addEventListener('htmx:beforeSwap', function (evt) {
      if (evt.detail.xhr.status === 422) {
          // Explicitly instruct the engine to process the validation update natively
          evt.detail.shouldSwap = true;
          // Force execution over the specific target defined on the originating form element
          evt.detail.isError = false;
      }
  });
  ```

This hybrid functional architecture keeps public endpoints fast, isolated, and safe from cross-site injection parameters, while providing the admin console with deep network logging compliance without disrupting partial layout updates.

### 8.5 Brute-Force Resistance: Constant-Time Refusals, Hash Capacity and Rate Limiting

What an attacker can try again and again is bounded in three layers. None of them tells a visitor anything about which accounts or clients exist.

#### 8.5.1 A Refusal Costs the Same Whether or Not Anything Exists

- **Password sign-in**: A request for an unknown user, an unknown provider, a missing credential or a locked account does the work of a real comparison against a dummy hash before it answers (`port.Crypto.CompareAgainstDummy`). The dummy hash is made once with the same Argon2id parameters as every real hash (`HashCredential`), so its cost cannot drift from the real one. A test fails when the dummy hash does not parse, because a hash that is rejected at once takes microseconds and defeats the point.
- **Client authentication** (`/oauth/token`, `/oauth/par`, `/oauth/introspect`, `/oauth/revoke`): An unknown client, a client registered for another authentication method, a confidential client with no stored secret and a wrong secret all give the same `401 invalid_client` with the same body and the same `WWW-Authenticate` challenge, and the first three spend the time of a comparison. A request that presents no secret never reaches a comparison, for a known client and an unknown one alike, so neither is slowed down. A missing `client_id` stays a `400`, because that answer does not depend on any lookup.
- **Lockouts**: The login page shows "Invalid username or password" for every failure, including a locked or blocked account. The service keeps the reasons apart (`ErrAccountTemporarilyLocked`, `ErrAccountBlocked`) for the log, so the audit trail can tell them apart and the page cannot.
- **Tenants**: The tenant is chosen by the `Host` header, so whether a hostname is a tenant is not hidden. This is inherent to a hostname being the identifier and is accepted.

#### 8.5.2 Hash Capacity (Per Node)

Each Argon2id computation takes 64 MiB, so unlimited parallelism is a way to exhaust the memory of a node. `HashCredential` and `CompareCredential` take one of a fixed number of slots (one per CPU, at least two; `JWTSigner.WithHashLimit` changes it) and wait up to two seconds for one. When none comes free the call returns `port.ErrBusy`.

A busy node gives **no verdict**. Sign-in and password change do not count it as a failed attempt, which would let a flood of requests lock accounts out. Client authentication answers `503 temporarily_unavailable` with `Retry-After`, never `invalid_client`, and does not count it against the client. The dummy comparison is skipped on a full node instead of queueing more work. The bound is per node, because it protects that node's own memory.

#### 8.5.3 Rate Limiting

Counted per client address, with a token bucket per key (`port.RateLimiter`, in-memory adapter `memory.RateLimiter`):

| Limit | Key | What is counted | Default |
| --- | --- | --- | --- |
| `login` | tenant, address | every password submission | 30 per 5 min |
| `login_account` | tenant, address, username (lower-cased) | every password submission | 10 per 15 min |
| `signup` | tenant, address | every sign-up submission | 10 per hour |
| `register` | address | every dynamic client registration request | 10 per hour |
| `client_auth_failure` | tenant, address, client ID | **failed** client authentication only | 20 per 5 min |
| `session_start` | address | a request with **no session cookie** to a page that starts a session (`/authorize`, `/login`, `/sign-up`, the console sign-in) | 60 per 5 min |
| `password` | tenant, user, address | password changes in the profile | 10 per 15 min |
| `oversized_request` | address | a request the body gate refused (over its limit, multipart, too many fields) | 20 per 5 min |
| `unknown_host` | address | a request whose host is no tenant, or is not a host name (section 8.9) | 30 per 5 min |
| `introspect` | tenant, client ID | **every** call of an authenticated client to `/oauth/introspect`, the good ones too | 600 per minute |
| `revoke` | tenant, client ID | every call of an authenticated client to `/oauth/revoke` | 120 per minute |
| `userinfo` | tenant, address | every call to `/oauth/userinfo`, counted before the token is looked at | 120 per minute |

- **Introspection, revocation and userinfo are counted per client, and every call**: An introspection costs up to three reads of the storage (tenant, revocation list, user) whoever asks, so the good calls are counted too. A resource server is one client behind one gateway, so the key is the tenant and the **authenticated client**, not the address: one busy resource server does not use the budget of another behind the same gateway, and a client cannot get more by calling from more addresses. The limit runs after client authentication, so somebody who guesses a client ID and fails to authenticate is refused by the perimeter (and counted by `client_auth_failure`) and does not spend the budget of that client. Userinfo has no client (its caller holds an access token), so it is counted by tenant and address, before the token is verified. Past a rule the answer is a `429` with `Retry-After`: it is no answer about a token, neither `active` nor inactive, so a resource server treats it as "try again" and not as a revocation. The refusal is published as a `RateLimitExceededEvent` with the limit and, for the two that count a client, the client, and never the key. The default for introspection is wide on purpose (it is there to stop a client that loops, not to meter a busy API) and the burst is the rule itself unless `burst` says otherwise; a resource server behind a gateway that sends a lot should set `introspect` higher. The token endpoint and PAR are not limited this way yet.
- **Failures only where that matters**: A successful client authentication is never counted, so a busy client is not slowed by its own traffic. The limit is checked before the secret is compared, so a refused attacker costs no hashing. Unknown clients are counted too, or probing client IDs would be free. A request the node had no capacity for (`ErrBusy`) is not a failure and is not counted.
- **Cookie-less requests only**: A request without a session cookie creates a session row. A browser that has a cookie reuses its session and is never held up, however often it reloads.
- **Responses**: API endpoints answer `429` with `Retry-After` and a JSON error. Pages show "Too many attempts. Please wait a moment and try again." in the form, the same text for every limit. The limit is applied before the account is looked up, so it reveals nothing about accounts.
- **A broken limiter never locks everyone out**: An error from the limiter is logged and the request goes on. A rule with a zero rate or window, which is a configuration mistake, allows everything.
- **Memory**: The in-memory limiter keeps at most 100,000 keys. When it is full it drops a key that has refilled completely (it remembers nothing), otherwise the least recently used of a small random sample, so a flood of new addresses can neither grow memory nor make each new key cost a pass over the whole map.

#### 8.5.4 The Client Address and the Reverse Proxy

The server must know who sent a request, or every client behind a proxy is counted as the proxy.

- **Default**: the address of the connection (`RemoteAddr`). The `X-Forwarded-For` header is **ignored**, because any client can write it.
- **Behind a reverse proxy**: set `http_server.trusted_proxies` (or `HTTP_TRUSTED_PROXIES`, comma separated) to the networks or addresses of the proxies, for example `10.0.0.0/8` or `2001:db8::1`. The header is then believed **only when the connection comes from one of them**, and its entries are read **from the right**: trusted proxies are skipped, and the first address that is not trusted is the client. Reading from the left would let a client write its own address into the header and be counted as somebody else. A header that cannot be read, or that names only trusted addresses, falls back to the address of the connection.
- **It moved**: this setting was `identity_server.rate_limit.trusted_proxies` (`RATE_LIMIT_TRUSTED_PROXIES`). It lives under `http_server` now, because a trusted proxy is believed about more than the address of a client (section 8.9). The old key is not read: a configuration that still has it fails at startup and says where it went, so nobody runs without proxies they believe they set.
- **What the proxy must do** is in section 8.9.1.

#### 8.5.5 Several Nodes

The counters live in the memory of each node and are lost on a restart. With N nodes an attacker's requests are spread over them, so the effective limit is up to N times the rule. Set `identity_server.rate_limit.nodes` (`RATE_LIMIT_NODES`) to the number of nodes: every rule is divided by it (never below one request), which keeps the total about what is configured when the balancer spreads clients evenly. A balancer that pins a client address to one node makes the limit exact.

What is already shared between nodes is not affected: the lockout of an account, refresh-token use and DPoP replay protection are enforced by the database. A limiter shared through Postgres or Redis can replace the memory one behind the same `port.RateLimiter` without touching the handlers.

#### 8.5.6 Configuration

```yaml
identity_server:
  rate_limit:
    enabled: true          # default: on, except when app_env is "local"
    nodes: 2               # default 1
    login:               { requests: 30, window: 5m }
    login_account:       { requests: 10, window: 15m, burst: 10 }
    signup:              { requests: 10, window: 1h }
    register:            { requests: 10, window: 1h }
    client_auth_failure: { requests: 20, window: 5m }
    session_start:       { requests: 60, window: 5m }
    unknown_host:        { requests: 30, window: 5m }
    password:            { requests: 10, window: 15m }
    oversized_request:   { requests: 20, window: 5m }
    introspect:          { requests: 600, window: 1m }
    revoke:              { requests: 120, window: 1m }
    userinfo:            { requests: 120, window: 1m }
```

A rule left out takes its default; a rule that is given needs both `requests` and `window`. The server refuses to start with a proxy that is not a network or an address, fewer than one node, or half a rule.

**Not covered yet**: successful grants at the token endpoint (and PAR), and the admin console after sign-in. An account can still be locked on purpose by someone who can fail logins for a known user; the per-address limit slows that down but does not remove it.

### 8.6 HTTP Server Timeouts and Graceful Shutdown

A client must not be able to hold a connection open by being slow. Without limits, a client that sends its headers a byte at a time (slowloris), or promises a body it never sends, or opens a keep-alive connection and says nothing, occupies a connection and a goroutine for as long as it likes, and enough of them exhaust the server. `NewServer` (`internal/adapters/in/http/server.go`) sets every limit of `net/http`, from `http_server` in the configuration:

| Setting | Default | Ends |
| --- | --- | --- |
| `read_header_timeout` (`HTTP_READ_HEADER_TIMEOUT`) | 10s | a client that does not finish the request line and headers, however steadily it sends. The deadline is for the whole header, not for each read, so dripping bytes does not help. |
| `read_timeout` (`HTTP_READ_TIMEOUT`) | 30s | a request whose body does not arrive in time |
| `write_timeout` (`HTTP_WRITE_TIMEOUT`) | 60s | a handler or a reader that is too slow. It must outlast the slowest legitimate handler: up to 2 s waiting for a hash slot (8.5.2), the hash, and a call to a federated provider (10 s). |
| `idle_timeout` (`HTTP_IDLE_TIMEOUT`) | 120s | a keep-alive connection that sits unused |
| `max_header_bytes` (`HTTP_MAX_HEADER_BYTES`) | 65536 | a request whose headers are too large (`431`). OAuth requests with cookies and DPoP proofs are far smaller than the 1 MiB default of Go. |
| `shutdown_timeout` (`HTTP_SHUTDOWN_TIMEOUT`) | 15s | the time requests that are being served have to finish after a stop |

- **Zero is refused, not passed on**: in `net/http` a zero duration means no limit, which is exactly what these settings guard against. The server refuses to start when a duration is zero or negative, when `max_header_bytes` is under 4 KiB (a browser request with cookies would not fit) or zero (Go would then use its 1 MiB default), when `read_header_timeout` exceeds `read_timeout`, or when `read_timeout` exceeds `write_timeout` (a request that took the whole read time would have no time left to be answered).
- **Behind a reverse proxy**: keep `idle_timeout` longer than the proxy's upstream keep-alive timeout (nginx defaults to 60s). If it is shorter, the proxy can send a request down a connection this server has just closed, and the client sees a `502`.
- **Graceful shutdown**: on `SIGTERM` or `SIGINT` the listener is closed at once, so no new connection is taken, and requests already being served get up to `shutdown_timeout` to finish, so a token exchange is not cut off half-way. A request that outlasts the time is cut off and the stop reports it. The background workers keep running until the server has stopped. A listener or server failure is logged and ends the process with a non-zero status.
- **Request bodies are not limited here**: `read_timeout` bounds how long a body may take, not how large it may be. A size limit is separate work.

### 8.7 Request Body Limits

A client must not be able to make the server read, parse and hold as much as it likes. Go's `ParseForm` reads up to 10 MiB per request when nothing says otherwise, and a JSON decoder reads whatever it is given. The body gate (`internal/adapters/in/http/body_limit.go`) is the first middleware of the router, ahead of the tenant lookup and of client authentication, which parses the form of every OAuth request, so nothing reads a body before it is capped.

| Class | Routes | Default | Setting (`http_server.`, env `HTTP_`) |
| --- | --- | --- | --- |
| OAuth | `/oauth/token`, `/oauth/par`, `/oauth/introspect`, `/oauth/revoke`, `/oauth/authorize`, the federation callback | 64 KiB | `max_oauth_body_bytes` (`MAX_OAUTH_BODY_BYTES`) |
| Registration | `/oauth/register` (a JSON document) | 64 KiB | `max_registration_body_bytes` |
| Forms | `/login`, `/sign-up`, `/logout`, `/`, `/profile/...` | 16 KiB | `max_form_body_bytes` |
| Admin console | `/admin/...` (lists of URIs, scopes and audiences) | 256 KiB | `max_admin_body_bytes` |
| Anything else | every route not named above, including one added later | 64 KiB | `max_body_bytes` |
| Fields | a form body or a query string | 200 fields | `max_form_fields` |

- **Which class a route is in** is decided in one place, `port.ClassOfPath`, by what the route is for. A route that is not named there is limited from its first day and is raised only by saying so.
- **How a body is capped**: a request that declares a length over its limit is refused at once with `413`, before a byte of it is read. Otherwise the body is wrapped in `http.MaxBytesReader` with the real `ResponseWriter`, so `net/http` closes the connection after the answer and does not read on through the rest of an oversized upload; a chunked body with no declared length is cut off when it reaches the limit, and whoever read it sees the error. The declared length is never trusted to be the real one.
- **Multipart is refused** (`415`) on every route: no handler parses it, and `ParseMultipartForm` would hold 32 MiB in memory by default.
- **The number of fields is capped too.** A form of a few kilobytes can hold thousands of one-letter fields, which costs CPU and memory to parse long before the bytes add up, and `net/http` has no limit on their number. The reader counts the `&` separators of an `application/x-www-form-urlencoded` body as it is read, and a query string is counted before anything parses it. An encoded ampersand (`%26`) is not a separator, and a JSON body is never counted, so a registration with a redirect URI that has a query string is not mistaken for a form.
- **What a refused client is told**: `413` with `{"error":"invalid_request", ...}` on the OAuth and registration endpoints (OAuth has no error code for size), and the error page on the others. The message names no limit and no field. A body that was cut off while it was read is answered the same way by the endpoint that read it, and client authentication does not take it for a form without a `client_id`.
- **Bounds**: the server refuses to start with a limit under 1 KiB (too small for any form), over 10 MiB (no limit at the scale of one request in memory, and the point at which Go itself stops) or zero, and with a field limit outside 1 to 10000.
- **Behind a reverse proxy** keep every one of these at or below its own limit (nginx `client_max_body_size` is 1 MiB by default), so the proxy never refuses what this server would have accepted. Header size is separate (section 8.6, `max_header_bytes`).
- **A refused request is counted** (`oversized_request`, section 8.5.3): every request the gate refuses, for its size, its kind (multipart) or its number of fields, spends one event of the sender's address. Past the rule the answer is `429` with `Retry-After` (JSON on the API endpoints, the error page on the others) and is given before the request is looked at, so sending oversized bodies is not free. Requests within their limits are never counted, and the count is of the sender, so another address is not affected. The rate gate is optional: without a limiter the body gate still refuses, and counts nothing.
- **Not covered**: the size of one field. A single field of 60 KiB fits a 64 KiB form, and the domain limits what it accepts (usernames at 64 characters, email at 255) after it is read.

### 8.8 Cross-Site Requests

The session cookie is `SameSite=Lax`, which keeps it off most cross-site `POST`s. That is one layer; the server adds a second that does not depend on the cookie rules of the browser (`internal/adapters/in/http/csrf.go`), and it is strict.

- **What is checked**: a state-changing request (anything but `GET`, `HEAD` and `OPTIONS`) must come from a page of this site, or it is refused with `403` before anything else is looked at, the session included. `Sec-Fetch-Site: same-origin` passes. When that header is absent, an `Origin` header passes only when its host is the host of the request. Everything else is refused: `cross-site`, `same-site` (a sibling subdomain is another origin), `none` (the address was typed in, which a form post never is), `Origin: null`, a foreign `Origin`, and **a request that says nothing at all**. The pages this guards are used by browsers and only by browsers, and every current browser sends one of the two headers on a state change. Something that is not a browser and needs to change tenants, applications or users belongs on an API with its own authentication, not on these pages.
- **Where it applies**: `POST /login`, `POST /sign-up`, every `POST` and `DELETE` under `/profile`, and the admin console (through `requireAdminSession`). A test walks the router and fails for any state-changing route that is neither guarded nor on the list of named exemptions, so a route added later cannot be forgotten.
- **Where it does not, and why**: the token, introspection, revocation, PAR, registration and userinfo endpoints are called by other sites and servers by design and are authenticated by client credentials or a bearer token. `/oauth/authorize` may be posted by an RP (OIDC Core 3.1.2.1). The end-session endpoint may be posted by an RP too; it asks the End-User instead (section 7.1). Static files only read.
- **No tokens**: forms carry no CSRF token. Fetch metadata is sent by every current browser on every request, and a token would need a field in every form, a store or a signature, and rotation. What is given up is a defence that does not depend on the browser and the proxy: if a proxy removes both headers, every guarded post is refused (the safe way to fail), and if a browser sent neither on a cross-site post it would be refused too. `SameSite=Lax` on the session cookie is a separate layer under this one.
- **Behind a reverse proxy** the proxy must pass `Sec-Fetch-Site` and `Origin` through untouched, and pass the host the browser used (section 8.9.1), which the `Origin` fallback compares with. A proxy that strips the fetch metadata headers makes every guarded form post fail with `403`. Browsers send `Sec-Fetch-*` only to HTTPS origins and to `localhost`, which is where this runs.
- **One definition**: `isSameOriginRequest` answers "did one of our pages send this", and a request that says nothing is not taken for one of ours. The guard refuses every state change for which it is false, and the end-session endpoint uses the same answer to decide whether it may sign out *without asking* (section 7.1).

### 8.9 Host, Scheme and the Reverse Proxy

The tenant is chosen by the `Host` header, and the tenant is the isolation boundary of the whole server, so the host is the one input that is trusted for nothing. This server also never speaks TLS: a reverse proxy does, and passes the request on as plain `http`.

#### 8.9.1 What the Reverse Proxy Must Do

```text
browser --https--> reverse proxy --plain http--> Sprezz
```

1. **End TLS and pass the host the browser used** in `Host`. The tenant is looked up from it. A proxy that sends its own name, or the name of the backend, makes every request an unknown host.
2. **Set `X-Forwarded-Proto`** to the scheme the browser used, and never pass a value through that a client wrote. When several proxies are in a row only the last entry is read, the one of the proxy next to this server.
3. **Set `X-Forwarded-For`** the way section 8.5.4 describes.
4. **Pass `Sec-Fetch-Site` and `Origin` through untouched.** The cross-site check (section 8.8) refuses every state change without them, so a proxy that removes them breaks every form.
5. **Redirect port 80 to https itself.** What is described in 8.9.3 is only the backstop for a proxy that does not.
6. **Be listed** in `http_server.trusted_proxies`. A proxy that is not listed is a client: its headers are ignored.

The hop from the proxy to this server is plain `http`, which is fine on one host or on a private network and is not on an open one. TLS passthrough (the proxy forwards the encrypted stream) is not an option, because the proxy then cannot set any of these headers.

#### 8.9.2 The Host Gate

`tenantOfRequest` (`internal/adapters/in/http/host_gate.go`) runs before anything else that needs a tenant:

- **The host is normalised** (`model.NormalizeHost`): lower-case, trimmed, and without the dot of an absolute name, so `ID.Example.COM.` and `id.example.com` reach one tenant. A **port is kept**, the default one included: a tenant on `localhost:8100` is not the tenant `localhost`.
- **It has to be a host name** (`model.HostProblem`), the same definition a tenant domain is saved with, so what can be requested and what can be stored cannot drift apart. A list (a comma, as a chain of proxies writes it), credentials, a path, a space, an empty or over-long label, a bad port, non-ASCII and IPv6 literals are refused **before the lookup**, which then only ever sees a plausible name.
- **One answer for every miss**: `404` with a fixed body that echoes nothing (the host is not repeated, no internal name is given away), as JSON for the endpoints and `/.well-known/` and as a page for the rest. A name nobody has, a name that is not a name and no host at all are not told apart. The reason goes to the log, with the host cut to 64 characters.
- **Misses are counted** per address (`unknown_host`, section 8.5.3): asking for hosts that do not exist is how tenants are guessed. Past the rule the answer is `429`. A request for a real tenant is never counted.
- **A tenant that is switched off** keeps its own answer (`403`, section 5): it exists, and section 8.5.1 accepts that a hostname shows whether it is a tenant.
- **A failing lookup** (the database) is a `503` and says nothing about the host. It is not taken for a miss, so an outage does not look like "no such tenant" and does not fill the miss counter.
- **Every route** is behind it, `/oauth/userinfo` included. Only static files (`/assets/`) belong to no tenant. Until recently userinfo was exempt, which left the handler comparing every token with the nil tenant and refusing all of them.
- **The cost** of an unknown host is one indexed lookup, the same as for a known one. The gate saves the lookup only for what is not a host name.

#### 8.9.3 Plain http Behind the Proxy

`secureTransport` is a backstop, not the redirect: the proxy should answer port 80 itself.

- **It acts only** outside the `local` profile, only when the connection comes from a trusted proxy, and only when that proxy says (`X-Forwarded-Proto`, last entry, case-insensitive) that the browser used `http`. Without a trusted proxy the scheme cannot be known and nothing happens.
- **A read** (`GET`, `HEAD`) is redirected with `308` to the same path and query on `https`. The target is built from the **domain of the tenant that was found**, never from the `Host` header, so a hostile `Host` or a path like `//evil.example` cannot choose where the browser goes.
- **Anything else** is refused with `403`, and not redirected: a form or a token request that went over plain `http` has already exposed what it carried, and repeating it over `https` from a redirect would hide that. A proxy that sends these is misconfigured, and the log says so.
- **A host that is no tenant** is answered by the host gate first: it is never redirected, so a redirect cannot be used to find out which names are real.
- **It does not change** any URL the server issues, any cookie flag or any DPoP `htu`. Those come from the configuration (`https` outside `local`) and never from a header, so no header can move an issuer.
- **A proxy that wrongly reports `http`** would loop a browser forever on `GET`. That is a setup mistake and is easy to see: the redirect appears in the log with the path.

#### 8.9.4 Strict-Transport-Security

Outside the `local` profile every answer carries `Strict-Transport-Security: max-age=31536000` (`http_server.hsts_max_age`, `HTTP_HSTS_MAX_AGE`; zero switches it off). A browser ignores the header on a plain `http` response, so it is sent without knowing the scheme, and on refusals too. There is no `preload`, and `includeSubDomains` is **off** (`http_server.hsts_include_subdomains`) because tenant domains can share a parent domain with hosts this server does not serve; a host that only speaks `http` would be locked out. **A browser keeps the rule for the whole age**, so turn TLS off on a tenant domain only after it has run out. The `local` profile never sends it: a browser that took the rule for `localhost` would refuse the next plain request there.

#### 8.9.5 Configuration

```yaml
http_server:
  trusted_proxies: ["10.0.0.0/8"]    # default: none; HTTP_TRUSTED_PROXIES, comma separated
  hsts_max_age: 8760h                 # default 8760h (a year); 0 switches the header off
  hsts_include_subdomains: false      # default false
```

The server refuses to start with a proxy entry that is not a network or an address, and with a negative `hsts_max_age`. At startup it logs how many proxies are trusted, and warns when there are none outside `local`.

### 8.10 Build, Image and Continuous Integration

#### 8.10.1 The Image

`Dockerfile` has two stages. The build stage (`golang:1.27-alpine`) downloads the modules first, so that layer is reused until `go.mod` or `go.sum` change, and builds a static binary (`CGO_ENABLED=0`, `-trimpath`, stripped). It runs **no generator**: the sqlc, templ and minimock output and the compiled stylesheet are committed, and CI checks that they are current. The run stage is `gcr.io/distroless/static-debian13:nonroot`: the binary only, no shell and no package manager, running as a user that is not root. The migrations and the web assets are embedded in the binary, so nothing is read from disk at run time.

- **Size**: about 6 MB.
- **No secrets in the image.** `SPREZZ_MASTER_KEY`, `POSTGRES_PASSWORD` and `DATABASE_URL` are set when the container starts. `.dockerignore` keeps `.env`, `local.yaml`, binaries, captures and notes out of the build context.
- **The profile is production unless `APP_ENV` says otherwise** (8.10.3), and the image sets no `APP_ENV`.
- **TLS**: the server listens on `PORT` (default `8080`) and speaks plain `http`. A reverse proxy ends TLS and is configured as section 8.9.1 says.
- **No `HEALTHCHECK` instruction**: the image has no shell and no `curl`. An orchestrator or load balancer probes `/healthz` and `/readyz` (8.10.2).

```bash
docker build -t sprezz-identity .
docker run --rm -p 8080:8080 \
  -e POSTGRES_HOST=db -e POSTGRES_USER=sprezz -e POSTGRES_PASSWORD=... -e POSTGRES_DB=sprezz \
  -e POSTGRES_OWNER_USER=sprezz_owner -e POSTGRES_OWNER_PASSWORD=... \
  -e SPREZZ_MASTER_KEY=hex:$(openssl rand -hex 32) -e ADMIN_TENANT_DOMAIN=id.example.com \
  -e HTTP_TRUSTED_PROXIES=10.0.0.0/8 \
  sprezz-identity
```

Building behind a corporate proxy: Docker reads the proxy from its own client configuration (`~/.docker/config.json`), not from the shell, and a proxy that intercepts TLS needs its root certificate in Docker's trust. Neither belongs in the Dockerfile, and the image holds no proxy setting.

#### 8.10.2 Probes

`GET /healthz` and `GET /readyz` (`health_handler.go`) belong to no tenant. They are the first thing the router sees, ahead of the body limit, the host gate and every other middleware, so a `Host` that is an address or a service name is answered.

- **`/healthz`** is liveness: the process is serving. It touches nothing, so a database that is down does not make an orchestrator restart a server that would be fine again when the database is back.
- **`/readyz`** is readiness: the database answers (`port.ReadinessChecker`, implemented by the Postgres adapter with a ping). The check is given two seconds. A server that is not ready is taken out of rotation, not restarted.
- **They say nothing about the server**: the body is `ok` or `not ready`, with no version, tenant, host or reason, and the answer is never cached and sets no cookie. What is wrong is in the log. Only `GET` and `HEAD` are answered; anything else is `405`.
- **Exact paths only**: `/healthz/x`, `/HEALTHZ` and `/healthz.json` are ordinary requests and meet the host gate.

#### 8.10.3 Configuration and the Profile

**`APP_ENV` is `production` when nothing says otherwise.** A deployment that forgets to name its environment gets secure cookies with the `__Host-` prefix, rate limiting, HSTS and `https` tenant URLs, and not the relaxed rules of a developer's machine. The profile is taken from `-env`, then `APP_ENV`, then `production`. Developing locally takes `-env=local` or `APP_ENV=local` (in `.env`, which `make run` loads), and loads `local.yaml`.

The variables a container needs: the database connection of the server (`POSTGRES_HOST`, `POSTGRES_PORT`, `POSTGRES_USER`, `POSTGRES_PASSWORD`, `POSTGRES_DB`, or one `DATABASE_URL`, which wins), the owner connection (`POSTGRES_OWNER_USER` and `POSTGRES_OWNER_PASSWORD`, or one `DATABASE_OWNER_URL`, which wins; 8.12.4), `SPREZZ_MASTER_KEY` (`hex:` or `base64:` followed by 32 random bytes), `ADMIN_TENANT_DOMAIN`, and `HTTP_TRUSTED_PROXIES` behind a reverse proxy. `SPREZZ_MASTER_KEY_PREVIOUS` is set only while the master key is being replaced (8.11). Everything else has a default. The image runs `sprezz-identity rekey` as well as the server, with the same environment (8.11.2).

#### 8.10.4 Continuous Integration

`.github/workflows/ci.yml` runs on pull requests, on pushes to `main` and on request.

- **`make all` against a real Postgres 18** (a service container). `SPREZZ_TEST_DATABASE_URL` is set, so the integration tests run and do not skip. The tools are pinned at the versions the project is developed with (sqlc, templ, tailwindcss, golangci-lint, gotestsum), and the Go version is read from `go.mod`, so the module and the pipeline cannot drift apart.
- **The tree must be unchanged afterwards.** `make all` rewrites files (`go mod tidy`, `go fmt`, the generators). If it changed anything, the committed code is not what the tools produce and the job fails.
- **The race detector is on** (`-race` in `make test`).
- **Coverage has a floor** (`make cover-check`, the last step of the job). It runs the tests once more, with every package's tests counted against all of the code (`-coverpkg`, as Sonar reads it) and the generated code left out (templ, sqlc, minimock), and fails under `COVERAGE_MIN` in the Makefile, which is **85%**. The floor is a ratchet: it goes up when the coverage does and is never lowered to let a change through. The number is only comparable with the Postgres tests in it (about 10 points higher than without), so the target refuses to run when `SPREZZ_TEST_DATABASE_URL` is not set; `make cover` gives the same report without the check, for a machine that has no database. Measured when the floor was set: 87.4%, which leaves a margin for the change that adds code before its tests, and not for one that skips them.
- **The image is built** after that, from the same commit, and started against the database: `/healthz` and `/readyz` must answer, and an unknown host must be a `404`.
- **Nothing is published.** The workflow has read-only permissions (no `packages: write`), never logs in to a registry and gives the image no tag. Publishing is for the first release, and is a separate change: a login step, `packages: write`, and a trigger such as a version tag.

### 8.11 Key Compromise and Rotation

Three layers of keys protect a tenant, and each can be replaced on its own:

| Layer | What it is | Protects | Replaced by |
| --- | --- | --- | --- |
| Master key | `SPREZZ_MASTER_KEY`, 32 bytes, held outside the database | the wrapped data encryption key (DEK) of every tenant | `rekey` (step 1) |
| DEK | a random 32-byte key per tenant, stored wrapped in `tenants.encrypted_dek` | the private signing keys of that tenant (every row of `tenant_signing_keys`) | `rekey --rotate-deks` (step 2) |
| Signing keys | RS256, ES256 and EdDSA key pairs per tenant | the tokens clients hold | `rekey --rotate-signing-keys` (step 3), and on a schedule by the key maintenance worker (6.5) |

Replacing a layer protects the data from then on. It does not undo what an attacker already copied. What to replace depends on what was exposed.

#### 8.11.1 Which Scenario Is It

| What was exposed | What the attacker can do | Response |
| --- | --- | --- |
| Nothing known; a person who knew the key left, or a yearly routine | nothing | scenario A, as routine |
| **The master key only** (`.env` committed, a CI log, a lost laptop) | nothing yet: the wrapped DEKs are in the database, and without a copy of it the key opens nothing | scenario A |
| **The database only** (a dump, a backup, a replica, read access through SQL injection) | nothing with the keys: the DEKs are wrapped with AES-256-GCM under a key that is not in the database | scenario C: no rotation; fix the leak and rotate what the copy held |
| **Both**, in any order | unwrap every DEK, decrypt every private signing key, sign valid tokens for every tenant | scenario B |
| Not sure whether a copy of the database was exposed | assume both | scenario B |

"A copy of the database" includes backups, snapshots, replicas, dumps on a laptop, and the access of a cloud provider or a DBA. When the key and the database were kept in the same place (the same host, the same backup bucket), the exposure was of both.

#### 8.11.2 How a Rotation Runs Without Downtime

**The previous key.** `SPREZZ_MASTER_KEY_PREVIOUS` names the key that `SPREZZ_MASTER_KEY` replaces, in the same format (`hex:` or `base64:`, 32 random bytes, and different from the current key; the server does not start otherwise). While it is set, a node opens a wrapped DEK with `SPREZZ_MASTER_KEY` first and with the previous key when that fails. AES-GCM authenticates, so a wrong key is always refused and never yields a wrong answer. A node never wraps anything with the previous key. Nodes with both keys therefore work whether a tenant is wrapped with the old key or the new one, and a rolling deployment needs no maintenance window. A node logs a warning at startup and the first time it has to use the previous key.

**The command.** `sprezz-identity rekey` is a one-shot command of the same image and the same configuration; it runs the steps and exits, and it starts neither the server nor the workers. It writes nothing without `--apply`: without it, it reads every key it would change, which proves that each one can be opened, and reports what it would do.

| Flag | Effect |
| --- | --- |
| (none) | step 1: wrap the DEK of every tenant with `SPREZZ_MASTER_KEY`. A tenant that is wrapped with it already is skipped. No signing key changes |
| `--rotate-deks` | step 2, and it includes step 1: generate a new DEK for each tenant, encrypt every signing key row of the tenant again with it (the active, the staged and the demoted ones) and wrap the new DEK with `SPREZZ_MASTER_KEY`, in one transaction |
| `--rotate-signing-keys` | step 3, first half: stage new signing keys for every tenant now, whatever the age of the current ones. They are published at once and start signing after `key_lead_time` (15 minutes by default). Keys staged earlier are replaced |
| `--retire-demoted` | step 3, second half: stop every demoted signing key from verifying now, instead of after `key_retention` (72 hours by default). Tokens those keys signed are refused from then on |
| `--tenant <domain>` | limit the run to one tenant, to try it first |
| `--apply` | do it |

The flags combine. The DEK is replaced first, so the signing keys staged in the same run are encrypted with the new one.

**Safe to stop and to repeat.** Each step of a tenant is one transaction: the new wrapped DEK and the re-encrypted signing keys are stored together or not at all, so a run that is interrupted leaves every tenant readable. Running the command again does what is left; a tenant that is done is skipped (a repeated `--rotate-deks` replaces the DEK again, which is harmless). A tenant that fails is reported with the reason and does not stop the others, and the exit code is not zero.

**Concurrent writers.** A node that creates or stages keys at the moment a DEK is replaced would store keys encrypted with a DEK that is gone, which nothing could open. Every key a node stores names the wrapped DEK it was encrypted with, and storage refuses the key (`ErrDEKChanged`) when the tenant has another one by then; the replacement itself is refused when keys were stored after it read them. Either way the loser reads the DEK again and repeats. This is covered by tests against PostgreSQL, where the two run at the same moment.

**Rolling out the new key.** Every node must have both keys before the command runs: a node that has only the old key cannot read a tenant that was wrapped with the new one.

#### 8.11.3 Scenario A: the Master Key Was Exposed, the Database Was Not

Examples: the `.env` file was committed, the key appeared in a CI log, a laptop with the file was lost, someone who knew it left.

Re-wrapping every DEK under a new key closes the exposure completely, because the old key never met a copy of the database. Nothing changes for tokens or clients: no signing key is touched.

1. Generate the new key and keep the old one at hand:

   ```bash
   NEW=hex:$(openssl rand -hex 32)
   OLD=$SPREZZ_MASTER_KEY
   ```

2. Deploy every node with both keys. Nothing breaks yet: every DEK is still wrapped with the old key and is opened through the previous key.

   ```bash
   SPREZZ_MASTER_KEY=$NEW
   SPREZZ_MASTER_KEY_PREVIOUS=$OLD
   ```

3. Look at what would change, then do it, with the same environment as the nodes:

   ```bash
   docker run --rm --env-file prod.env sprezz-identity rekey
   docker run --rm --env-file prod.env sprezz-identity rekey --apply
   ```

   The first prints one line per tenant and writes nothing:

   ```
   rekey: dry run, nothing was written (add -apply to do it)
     id.example.com                           would wrap the data encryption key with the master key
     acme.example.com                         would wrap the data encryption key with the master key
   rekey: 2 tenant(s), 2 changed, 0 failed
   ```

   After `--apply`, the report says `wrapped` and the command ends with: `every data encryption key is wrapped with SPREZZ_MASTER_KEY now; remove SPREZZ_MASTER_KEY_PREVIOUS and deploy again`. If a tenant failed, fix the cause and run the command again.

4. Remove `SPREZZ_MASTER_KEY_PREVIOUS` and deploy again. The old key opens nothing now.

Do step 4 promptly. While the previous key is set, the exposed key still opens the DEKs. Destroy the old key when no backup that predates the rotation is needed.

#### 8.11.4 Scenario B: the Master Key and a Copy of the Database Were Exposed

Examples: a backup and the key were kept in the same bucket, a host was taken over, an administrator's access was abused.

The attacker may hold plaintext DEKs and with them the private signing keys of every tenant. Re-wrapping alone does not help: the DEKs and the signing keys have not changed. All three layers are replaced, and the last step is what makes the stolen keys useless.

1. Do steps 1 and 2 of scenario A (a new key, both keys on every node).

2. Replace the DEKs and the signing keys in one run:

   ```bash
   docker run --rm --env-file prod.env sprezz-identity rekey --apply --rotate-deks --rotate-signing-keys
   ```

   ```
   rekey: applied
     id.example.com                           replaced the data encryption key (6 signing key(s) encrypted again); staged 3 new signing key(s)
   rekey: 1 tenant(s), 1 changed, 0 failed
   ```

   The new signing keys are encrypted with the new DEK. They are published at once and start signing after `key_lead_time`. Until then the stolen keys still sign. From then on they sign nothing new, but they still verify what they signed.

3. Wait until the new keys sign: `key_lead_time` plus `key_maintenance_interval` (16 minutes with the defaults; use your configured values). Check the key set of a tenant: the new `kid` values are published, and a fresh access token carries one of them in its header.

4. Stop the old keys from verifying. Without this, a token forged with a stolen key stays valid until `key_retention` is over (72 hours by default):

   ```bash
   docker run --rm --env-file prod.env sprezz-identity rekey --apply --retire-demoted
   ```

   Every client that holds a token signed by an old key is refused from this moment. Access tokens live up to a day, so expect clients to sign in or refresh again. Run it at once when you believe the stolen keys are in use; otherwise pick a quiet hour, because it is the only step that logs people out. Nodes drop the retired keys from memory at their next maintenance run (`key_maintenance_interval`, one minute by default).

5. Remove `SPREZZ_MASTER_KEY_PREVIOUS` and deploy again.

What this does not undo: whatever the attacker read in the copy of the database that this scheme does not encrypt. User profiles, client registrations, password hashes, sessions and refresh tokens were readable, and rotating keys does not change that. Revoke sessions and refresh tokens, and reset what must be reset, separately.

#### 8.11.5 Scenario C: the Database Was Exposed, the Master Key Was Not

No key rotation is needed: the private signing keys are encrypted, and the key to them was never available. Fix the cause of the exposure and rotate what the copy contained (passwords, client secrets, sessions). If there is any doubt that the master key stayed secret, run scenario B.

#### 8.11.6 Trying It First, and Routine Rotation

- To try a rotation on one tenant, add `--tenant id.example.com`. A dry run of `--rotate-deks` decrypts every key the real run would encrypt again, so a key that cannot be opened is found before anything is written.
- Rotate the master key on a schedule (for example once a year) and whenever a person who knew it leaves: scenario A. DEKs and signing keys need no schedule of their own. Signing keys already rotate every `key_rotation_interval` (24 hours by default, 6.5), and a DEK only matters together with a copy of the database.
- `rekey` needs the configuration of the server (the database and the keys) and uses two database connections. It does not run migrations: the server does.

#### 8.11.7 What Rotation Cannot Do

- **Losing the master key loses every tenant's signing keys.** The wrapped DEKs cannot be read, so nothing can be signed or verified. Recovery is to restore the key from wherever it was kept, or to create new keys for every tenant, which invalidates every token. Keep an offline copy of the current key, and of the previous one until step 4 is done.
- **Old backups keep what they held.** A backup from before a rotation holds the old wrapped DEKs and the old signing keys, readable with the old master key. Rotation protects the live data. Destroy or re-encrypt the old backups when the old key was exposed.
- **A DEK that neither key opens** is reported by `rekey` for the tenant it belongs to. It means the tenant was wrapped with a key that is neither `SPREZZ_MASTER_KEY` nor `SPREZZ_MASTER_KEY_PREVIOUS`; find that key before anything else is done to the tenant.

### 8.12 Audit Events

An incident has to leave something to investigate. Every event worth investigating is published through the `port.Event` port (`internal/domain/port/event.go`) as a `port.AuditEvent`, and goes to two places. The event types are the constants of `internal/domain/model/audit_event_type*.go`; every name ends in `Event`.

#### 8.12.1 Where events go

| Sink | Role |
| --- | --- |
| Table `audit_event_log` (append-only) | The record that can be queried. Read per tenant by the console. |
| Structured JSON on stdout (`slog`) | The copy for the log collector and alerting. It survives the loss of the database and of a tenant. |

`audit.CompositePublisher` writes to both, the log first, so an event is on record even when the database fails.

**Which events block.** An event an attacker can repeat at will (`model.AuditEventType.Noisy()`: rate-limit refusals,
failed client authentication, failed sign-ons, DPoP refusals, public client without PKCE, a refused redirect URI,
unknown host, cross-site and oversized requests) is written to the table in the background through a bounded queue and
is dropped, and counted (`StorePublisher.Dropped()`), when the queue is full. Every other event is written before the
caller goes on, in the transaction of the caller when the storage is one, and a failure is returned.

**A flood of the same refusal is a few events.** The noisy events also go through a throttle (`audit.Throttle`, in front
of both sinks): the first event of a kind from one address, for one actor, with one reason, in one tenant passes, and the
repeats in the next minute are counted and held back. The count is added to the next event that passes, as
`details.suppressed`. Two addresses, two clients or two reasons are never merged, so one address refused for fifty accounts
is fifty events. An event that is not noisy (a lockout, a key rotation, a token reuse) is never throttled. The state is in
memory, per node, like the rate limiter, and holds at most 10 000 keys: an event that finds no free slot is let through
untracked, because reporting too much is better than hiding something new. What is held back and not followed by another
event of its key is not in the trail; the count is in memory until the process ends. So the log line of a noisy event is
not "never dropped" any more: it is one per minute per key, with the count of the rest.

**The trail says when it is not complete.** A noisy event that the queue has no room for is dropped and counted, and an event
that the store refuses is counted: both counts used to be read by nobody, so a trail that had lost events looked complete.
`audit.StatsReporter` reads them (with the count of calls that a rollup had to fold under `(other)`) every five minutes and,
**only when something changed**, publishes one `AuditPublisherStatsEvent`: `dropped`, `failed` and `folded` since the last report,
the `window_seconds` they cover and the `node` that lost them (a healthy server writes none). It is published in the trail of
the **administrative tenant**, because the numbers are about the server and not about one tenant, with the system as actor, a
warning, and the outcome `failure`. It is a standard event, so it goes straight to the sinks and is never queued or dropped by the
mechanism it reports on. Losing events usually means the database is slow or down, so the report can fail too: the log goes
first, and a report that a sink refused is carried by the next one (`details.includes_earlier_report`), so nothing is
forgotten. A reader of the log takes the latest of such a run and not the sum. The numbers are per node, so a reader adds the
nodes. The events that the throttle holds back are not lost in this sense: their count is in the next event that passes
(`details.suppressed`).

**The table is append-only.** A trigger (migration 00042) refuses `UPDATE` and `DELETE`. Retention is the one
exception and has to set `sprezz.audit_purge = 'on'` in its transaction.

**The trail outlives the tenant.** `tenant_id` has no foreign key, so deleting a tenant neither deletes its trail nor is
blocked by it. Rows name the tenant by `tenant_uuid` and `tenant_domain`, which stay meaningful afterwards. Nothing in
the console can show the trail of a deleted tenant (there is no tenant to sign in to); the log and the database still
hold it until retention removes it.

**Reading is per tenant.** `AuditStore.ListAuditEvents` always takes one tenant, from the session of the person who
reads; there is no query across tenants. To investigate tenant X, sign in to tenant X. The admin tenant shows only the
events of the admin tenant. Events about the whole server (key activation and retirement, which storage does for every
tenant at once) are written to the admin tenant.

#### 8.12.2 The shape of an event

Generic metadata, on every event: `event_id`, `schema_version`, `type`, `occurred_at` (from `port.Clock`, UTC), `tenant`
(id and domain), `outcome` (`success`, `failure`, `denied`), `severity`, `actor` (kind and id), `target` (kind and id),
`client_id`, source (`ip`, `user_agent`, `request_id`), `aal`, `ial`, `acr`, `reason` (a code).

Event-specific metadata: `changes` (attribute, old, new) and `details` (a small map, for example the name of a limit or
the key ids of a rotation). Both live in the `payload` column. `hash` and `prev_hash` are reserved for a hash chain
(phase 2: it makes a deleted row detectable).

The address of the client comes from the HTTP adapter (`WithAudit`), which puts a `port.RequestSource` on the context
with the same trusted-proxy logic as the rate limits; services read it through `port.PublishAudit`.

#### 8.12.3 What is never logged

`AuditEvent.Sanitized()` is applied by every publisher, so a publisher that forgets cannot leak:

- details with a key that names a credential (`password`, `secret`, `authorization`, `cookie`, `verifier`, `token`,
  `refresh_token`, `code`, `proof`, `dpop`, `request_uri`, `state`, `nonce`, `key`, ...) are dropped;
- a value that looks like a JWT is replaced (a whole token is never kept);
- the old and new value of a sensitive attribute (`password`, `secret`, `mfa`, `totp`, `recovery`, ...) are not kept, only
  the fact that it changed;
- control characters are removed (no forged log line) and every value is cut at 256 characters; an event keeps at most 32
  details and 32 changes.

Beyond that, by rule of the publisher: no private keys, key material or DEKs (only `kid`), no request bodies, no
redirect URIs with their query. **The name typed on a failed sign-on is not recorded** (it is often a password typed in
the wrong box): the event names the account when there is one, and the sign-on handler no longer logs it.

#### 8.12.4 Retention and the Protection of the Trail

Retention is the dropping of whole partitions, never of rows.

- **Two levels of partitions.** `audit_event_log` is partitioned by retention class (`standard`, `noisy`) and then by month on `occurred_at` (migration 00043). The class of an event is `AuditEventType.RetentionClass()`, so the list of noisy events (`Noisy()`) stays in one place. The primary key is `(event_id, retention_class, occurred_at)`; the indexes lead with `tenant_uuid`, because the trail is read per tenant.
- **Retention per class.** `audit.retention_standard` (default 400 days) for administration, key, lockout and token events, and `audit.retention_noisy` (default 90 days) for what an attacker can repeat at will. Both must be at least 30 days (`model.MinAuditRetention`), and noisy must not be longer than standard; the server does not start otherwise.
- **A month is dropped when all of it is past the cutoff of its class**, so an event is kept up to a month longer than configured. There is one policy for the server: no per-tenant retention and no legal hold, because a partition holds every tenant's events of a month.
- **The maintenance run** (`AuditRetentionService.Maintain`, every `audit.maintain_interval`, default 6h, once at start) runs in one transaction under an advisory lock, so one node at a time does it and the others skip the run. It creates the partitions of this month and of `audit.partitions_ahead` (default 3) more for both classes, counts the events per tenant of each expired partition, drops it, and then publishes an `AuditRetentionPurgedEvent` in the trail of every tenant that lost events (the counts per class and the cutoffs are in `details`). What was dropped of tenants that no longer exist is published once, in the trail of the administrative tenant, with `scope=deleted_tenants`. An idle run publishes nothing. A failed run is logged and tried again at the next tick; the pre-created months give three months of room.
- **A month without a partition refuses the event** instead of losing it silently: the caller hears of the failure, and the copy in the log exists.

The trail is protected twice:

- **The table refuses every change.** A trigger refuses `UPDATE`, `DELETE` and `TRUNCATE` for everybody, with no exception (the `sprezz.audit_purge` switch of migration 00042 is gone). Dropping a partition fires no row trigger, which is why retention can work.
- **A role split** (`docs/audit_roles.sql`). The server connects as a role that can add events and read them, and has no right to update, delete or truncate them or to create or drop partitions. A second role, the **owner** of the tables, runs the migrations at the start of every node and creates and drops the partitions; the maintenance run uses a small pool of its own on it, without a statement timeout. A compromised server therefore cannot erase the evidence of what it did.
- **Two ways to configure each connection.** The connection of the server is `DATABASE_URL` (`database.url`), which wins, or the parts `POSTGRES_HOST`, `_PORT`, `_USER`, `_PASSWORD`, `_DB`, `_SSLMODE`. The owner connection is `DATABASE_OWNER_URL` (`database.owner_url`), which wins, or `POSTGRES_OWNER_USER` and `POSTGRES_OWNER_PASSWORD` laid over the connection of the server: the two roles talk to the same database, so the owner's parts are only a user and a password, and it keeps the host, the database and every parameter of the main connection. The owner password is optional (trust and peer authentication are legitimate); a password in a URL must be percent-encoded, which the parts do themselves.
- **What the server refuses at start.** Outside the local profile, no owner connection (the local profile has one connection that does everything); an owner that is the same database role as the server (the split would protect nothing; the users are compared after both connections are read, however they were written); an owner connection to another database; an owner URL set together with `POSTGRES_OWNER_USER` or `POSTGRES_OWNER_PASSWORD` (the URL would win and the parts be ignored in silence); and a URL that is not a `postgres://` URL with a host. A refusal names the setting and never prints a URL or a password.
- **The startup check.** Outside the local profile the server asks the database what its role may do to the trail (`AuditProtection`) and logs a warning that names every right it should not have. After applying `docs/audit_roles.sql` and after the first migration, the owner runs `close_audit_trail('<server role>')` once; it revokes the rights on the table and on every partition that exist then. The maintenance run does not know the server role, so run it again after new partitions were made (they get the default privileges, which allow the server role to write to them by name; the server only ever names `audit_event_log`, whose rights are revoked).

What this does not protect against: the owner role (keep its connection string away from the process that serves requests), a database superuser, and the loss of the database, for which the copy in the log of the process exists.

#### 8.12.5 Event types

Every name ends in `Event`, is registered in `model.AllAuditEventTypes()` and is never renamed or reused.

**Published now:** `SignOnEvent`, `FederatedSignOnEvent`, `FederatedSignOnFailedEvent`, `SignUpEvent`, `SignUpFailedEvent`, `SignOffEvent`, `SessionRevokedEvent`, `SessionExpiredEvent`, `SignOnFailedEvent` (reasons `unknown_account`, `bad_password`,
`account_locked`, `account_blocked`, `account_not_activated`, `session_not_created`), `AccountLockedEvent`, `RateLimitExceededEvent`,
`ClientAuthenticationFailedEvent` (reasons `unknown_client`, `method_mismatch`, `missing_secret`, `bad_secret`; the
client is told only one thing), `PublicClientWithoutPKCEEvent`, `PKCEValidationFailedEvent`, `DPoPProofRejectedEvent`,
`SigningKeyStagedEvent`, `SigningKeyActivatedEvent`, `SigningKeyRetiredEvent`, `AuditRetentionPurgedEvent`, `RefreshTokenReuseDetectedEvent` (critical; reasons `token_already_used` and `concurrent_use`), and `RekeyStartedEvent`, `RekeyCompletedEvent`, `RekeyFailedEvent` (reasons `dek_not_opened_by_any_master_key`, `dek_contended`, `stage_signing_keys_failed`, `retire_demoted_failed`), and the four refusals `RedirectURIRejectedEvent`, `UnknownHostRefusedEvent`, `CrossSiteRequestRefusedEvent` and `OversizedRequestRefusedEvent`, and `RequestAuthorizationCodeEvent`, `PushedAuthorizationRequestEvent`, `AuthorizationDeniedEvent`, `IssueTokenEvent`, `IssueTokenFailedEvent`, `RevokeTokenEvent`, `RevokeTokenFailedEvent`, `IntrospectTokenFailedEvent`, `UserInfoRequestFailedEvent` and `DynamicClientRegisteredEvent`.

**The four refusals** are noisy (an attacker makes them at will), so they are stored in the noisy partitions, kept for
`audit.retention_noisy` (90 days by default), and throttled. What each records, and what it does not:

- `RedirectURIRejectedEvent`: a redirect target that is not registered, in three places told apart by `details.kind`:
  `authorize`, `par` and `post_logout` (a post-logout redirect is a different kind of redirect, but the same kind of
  refusal, so it is not a type of its own). The reason is a code: `malformed`, `not_registered_for_client`,
  `not_allowed_for_tenant` or `post_logout_not_registered`. The target is kept as scheme, host and path only
  (`model.SanitizeAuditURL`): its query and fragment are where a code or a state goes. The actor is the client; for a
  post-logout redirect it is the client of the verified hint, or anonymous without one. The redirect URIs of the logout
  channels (back-channel and front-channel) come from stored settings and not from the request, so a bad one is a log
  line and not an event.
- `UnknownHostRefusedEvent`: the host (cut short) and the path, with the reason `no_such_tenant` or `not_a_host_name`.
- `CrossSiteRequestRefusedEvent`: the method, the path, `Sec-Fetch-Site` (only if it is one of the four values that Fetch
  Metadata defines: a made-up value is not recorded as sent) and the **host** of the `Origin`, never its path or query. The
  reason says what the browser told (`sec_fetch_site_cross_site`, `origin_mismatch`, `no_fetch_metadata`, ...). It is
  published by both guards: the public pages and the console.
- `OversizedRequestRefusedEvent`: the path, the method, the declared length, the limit and the status, with the reason
  `too_large` or `unsupported_media_type`. Never a body.

**Events with no tenant** (an unknown host, and a request the body gate refused, which runs ahead of the tenant lookup)
are written to the trail of the **administrative tenant**: they are about the server, and whoever guesses tenant names is
attacking it. The HTTP adapter finds that tenant once and keeps it; when it cannot be found the lookup is not tried again
for a minute, so that a refused request never becomes a database lookup, and the event goes to the log without a tenant
(the table needs one).

**A sign-in is published when its session exists.** The credentials being right is not a sign-in: the session is. So
`SignOnEvent` is published by `SSOSessionService.PromoteSession`, after the session is stored, and not by the service that
checks the password. Without this a success could be published for a sign-in that then failed to produce a session and was
reported to the user as failed. `PromoteSessionCommand.Method` says how the user proved who they are (`password`,
`signup` or `federated`; empty is `password`): a federated sign-in is a `FederatedSignOnEvent`, the other two a
`SignOnEvent`, and the method is in the detail of both. A sign-in whose session could not be made is a `SignOnFailedEvent`
with the reason `session_not_created`, naming the account, because the user was told it failed. The session ID is in the
detail and ties the event to the tokens and the sign-off that follow; the secret of the cookie never is.

**Sign-off and revoked sessions.** `SignOffEvent` is published when a person ends their session, by the end-session endpoint
(`ProcessLogoutRequest`, `via` = `end_session`) and by the console (`AdminLogonService.EndAdminSession`, `via` = `console` or
`front_channel`). It names the person, the tenant and the session ID, which ties it to the sign-on and the tokens of the same
session. The client is named only when a verified `id_token_hint` says which it is: a `client_id` that the request sent is not
recorded as the client that signed the person off. A sign-off that could not end the session is a failure with a warning and
the reason `session_not_ended`: the person believes they are signed out. The answer to the browser does not change. A request
that still has to be answered by the person ended nothing and is no sign-off, and neither is a logout without a session.
Never the hint, the state or the cookie. `SessionRevokedEvent` is a session that the **server** ended, with a warning, the
system as actor and the reason: today `token_reuse` (a refresh token of its family was used twice, published next to
`RefreshTokenReuseDetectedEvent` and only when the session was really ended). `SessionExpiredEvent` is a session that **ended by
time**, published as a count and not one by one (see below). The revocation of every
session of a user comes with the administration events, because it is done by an administrator and belongs in the same
transaction as the change that causes it.

**Administration events come from the use case, with an actor.** The use cases of the administration are the contract of the
console and of any other adapter that will manage a tenant (a scripted API for the administrators of a tenant is planned), so
the event of a change is published **by the use case**, once, whatever adapter asked. Every command that changes something
carries a `port.AdminActor` (`Kind` user or client, `ID`, the `TenantID` it belongs to and, for a person, `Via`, the alias of
the provider the session was made through). The adapter fills it in from what it verified: the console from its session
(`AdminSession.Actor`), an API from its token. The domain never makes one, and **a use case refuses an actor that does not say
who acts** (`ErrActorRequired`), so that a new adapter or a script that forgets it fails and is not recorded as anonymous.

A platform operator is not a foreign actor in the console of a tenant: they sign in on the domain of the tenant through
`admin-sso` and are provisioned there as a profile of the tenant's `sprezz_admin` partition (3.2.3). So the event is in the
trail of the tenant whose console it is, the actor is that profile, and `details.via` is `admin-sso` for an operator and the
alias of a local provider for an administrator of the tenant, which tells a tenant its own administrators from the platform. Only
the management of tenants from the console of the system tenant acts on a tenant other than its own; that event carries
`details.actor_tenant`.

The event is published after the change and a failure to keep it is counted and reported, except for the changes that an attacker
with access would want to make without a record, which are published **in the transaction of the change** so that a change whose
event could not be kept is undone (the audit table is then a dependency of that action, on purpose). The events carry the
attributes that changed with their old and new values, and never a secret: the values of a sensitive attribute are redacted when
the event is sanitized.

**Tenant events.** `TenantCreatedEvent`, `TenantUpdatedEvent`, `TenantDomainChangedEvent`, `TenantActivatedEvent`,
`TenantDeactivatedEvent` and `TenantDeletedEvent` are published by `AdminTenantService` and `TenantService`. An event says which
attributes changed with their old and new value (`name`, `domain`, `redirect_whitelist`, `default_redirect_uri`, the scopes and
audiences, `allow_signup`, `active`) and leaves out what stayed the same; a save that changes nothing is no event. The system tenant
manages the others, so a change of another tenant is **in two trails**: the one of the tenant that was changed, which must be able
to see what the platform did to it, with `details.actor_tenant`, and the one of the system tenant, which keeps its own record. A
tenant that changes itself has one event.

**In the transaction of the change** (so that it is not made without its record, and the record is not left behind for a change that
failed): the delete of a tenant, switching a tenant on or off (together with ending its sessions, so a tenant that is recorded as off
has none left), a new domain, and any change of the redirect whitelist. These are what an attacker with access would do to take over
where people sign in or to lock them out. The event is written with the storage that `InTransaction` hands over
(`appendAdminChange`), never with the publisher of the process, which holds the storage outside the transaction and would write on
another connection, where it survives a rollback. It is then given to the publisher once the transaction has committed, marked as
already stored (`AuditEvent.Persisted`), so that the log has it and the store does not write it twice. If the audit store is down,
these changes are **refused**: an administrator gets an error and can retry, and the audit table is a dependency of those actions on
purpose. **After the change**: a new name, the scopes and audiences, registration, and the creation of a tenant, which has its own
transaction; a failure to keep those is counted and reported (`AuditPublisherStatsEvent`) and does not undo them.

**Ending a user's access.** `Storage.RevokeUserAccess` ends everything a user holds that lets them act as themselves: every
browser session, every refresh token (the whole family of each) and every authorization code that was not exchanged yet, whatever
provider they came through. It is called in the transaction of the change when a user is **blocked, deactivated or made unable to
sign in, deleted, or has a password reset**. Access tokens that were already issued are not stored and are not revoked, but introspection and userinfo look at the
user too (see 6.2), so for a resource server that introspects they stop at once; one that validates the JWT itself honours them until
they expire. **Every grant that issues tokens to a person reads and gates the user once, when it issues them** (`userOfGrant`, on top of
`gatedUser`, the rule that introspection and userinfo use as well): the authorization code (whether or not `openid` was asked for, because
the code is redeemed after the sign-in and the user can be blocked or deleted in between), the refresh token and the token exchange. A
blocked, deactivated, not yet activated or deleted user gets `invalid_grant` and nothing is signed or stored. The user that was read is
handed to the minting (`mintTokensCommand.User`), which does not read it again and makes the claims of the ID token from it; a command for a
person without one is refused, so a new grant cannot skip the gate. A refused refresh does not use the token, so it works again when the
account is given back. A refused or failed code redemption uses up the code, as any failed redemption does (an authorization code is
single use), and the client starts the flow again; keeping the code for a retry after a fault of the storage would need the consumption
and the check in one transaction that commits on a refusal and rolls back on a fault, which was left out. A failure to read the user is a
failure of the server (a 500 `server_error` at the token endpoint) and is never taken for a refusal. An ID token is never made without
the name and the address of a user that could not be read.

**User events.** `AdminUserCreatedEvent`, `AdminUserUpdatedEvent`, `AdminUserBlockedEvent`, `AdminUserUnblockedEvent` (a user who
could not sign in and now can: unblocked, approved or activated), `AdminUserDeletedEvent`, `AdminPasswordResetEvent`,
`AccountUnlockedEvent` and `UnlinkIdentityEvent` (when an administrator removes a sign-in method) are published by
`AdminUserService`. A user is named in the event by their username, because they may be gone when it is read. **In the transaction:**
block, unblock, any change of status, a change of the email address (a verified email is how accounts are found and linked), delete,
a password reset and unlinking a sign-in method. A block, a delete and a reset are warnings and end the access of the user in the same
transaction, so a user who is recorded as blocked has nothing left that works. **After the change:** a new user, the other changes of
the profile, and an unlock. The "not your own account" rule compares the actor with the user (`AdminActor.IsUser`). The event says that
a password was reset and by whom and never the password or its hash; a detail named after a secret is dropped by the sanitizer, so the
events say `can_sign_in` and `confidential` and not `has_password` and `has_secret`.

**Application, profile and group events.** `Application{Created,Updated,Deleted,SecretRotated}Event`,
`ApplicationProfile{Created,Updated,Deleted}Event` and `ApplicationGroup{Created,Updated,Deleted}Event` are published by
`ApplicationService`, with the attributes that changed and their old and new value. **In the transaction:** the creation of an
application and the rotation of its secret (the record comes before the secret is shown, so an application or a secret that cannot be
recorded is not handed out), the deletion of an application, a profile or a group, switching an application on or off, giving it
another profile or group, what a profile decides for every application that uses it (how the client proves itself, the grant and
response types, PKCE, refresh token rotation, the signing algorithm, switching it on or off), and what a group decides about where a
user is sent and who may sign in: **the redirect and logout addresses, the sign-in methods and switching it on or off**. **After the
change:** the other changes (names, scopes and audiences, lifetimes) and the creation of a profile or a group. Deleting is refused
as before for a system object and for one that is in use, and a refusal is no event.

**Identity provider events.** `IdentityProvider{Created,Updated,Deleted}Event` are published by `IdentityProviderService`, with
the attributes that changed and their old and new value. **In the transaction:** creating a provider (a new way in), deleting one, and
any change of what decides who can sign in and what a sign-in is worth: switching it on or off, the discovery endpoint, the issuer,
the authentication method, PKCE, the client and its credentials, the email domains it is chosen for, whether an account is made for a
claim of it or its email is taken as verified, and the levels it vouches for (`idpStrictAttributes`). **After the change:** the other
changes (the name, the scopes, the claim used as the identifier, the lockout policy of a local provider). The secret of the client is in
no field of any event: a change of it is one attribute, `client_credentials`, redacted, so the trail says that the credentials changed
and by whom and cannot say to what. The providers of the system (the admin console's `admin-sso`) are made by the bootstrap and not by
a use case of the console, so they have no event from here, and the console cannot change or delete them.

**Removing a provider ends what was granted through it.** `Storage.RevokeIdentityProviderGrants` deletes the refresh tokens (the whole
family of each) and the unexchanged authorization codes that were issued through the provider, whoever holds them. They name the
provider but nothing ties them to its row, so without this a token of a provider that was removed would go on refreshing. It runs in
the transaction of the delete, with the event, so a delete that cannot be recorded leaves the provider and its grants as they were.

**The rules are held by a test.** `TestAdminGuard_*` (`admin_guard_test.go`) reads the ports of the administration and the source of
the services and fails when a method that changes something (every method of an administration port that is not a read: `Get`, `List`,
`Describe`, `Discover`) takes no command with an `Actor`, never checks the actor (`authorizeTenantActor`, `authorize` or `Validate`), or
never reaches a place that publishes an event (`publishAdminChange`, `appendAdminChange`, or the helpers built on them). It follows
the calls of the method by name, inside its own service and the functions of the package, so a method that reaches its event through
a helper passes and one that only delegates to another service has to be named in `eventDelegates`. A method may be exempt, by name, in
`adminAllowList`, with the reason, and the list is empty. A port that is new must be classified (`adminPorts`, which is guarded, or
`notAdminPorts`, with the reason), so a use case is not added without someone deciding which it is, and `TenantUseCase`, which
changes a tenant with no actor of its own, is kept safe by a test that no adapter calls it around `AdminTenantUseCase`. The guard
checks that a method has a way to publish, not that every path does: the tests of each change look at the paths. It was checked by
breaking the rules on purpose (a delete without the actor check, a delete without the event), and a test gives it a use case that
breaks each rule in turn.

**Sessions that ended by time.** Nobody ends such a session, so there is no actor and no single moment: the event is a count.
`service.SessionJanitor` runs on the tick of the pruning worker. It asks the storage to remove the sessions past their
absolute or idle deadline (`SweepExpiredSSOSessions`, one `DELETE ... RETURNING` grouped by tenant and kind) and publishes one
`SessionExpiredEvent` per tenant and reason, `absolute` (the hard limit from sign-in; a session past both deadlines is counted
here) or `idle`, with `details.count`. The system is the actor. **It is dated at the sweep** (`details.swept_at`), not at the
expiry of each session: the trail says that the sessions had ended by then, and does not claim to know when. A sign-in that was
never finished (a pending session) is removed and not counted, because it is not a session that ended. The statement is
atomic, so when several pods sweep at the same moment each session is removed and counted by exactly one of them; a tenant may
get more than one event for a sweep and a reader adds them up. The event is standard class (a few a day for a tenant). The
sweep is the only thing that removes sessions by time, so none goes uncounted; `PruneExpiredTokens` no longer touches them and
removes the links of the swept sessions after it.

**Federated sign-in and sign-up.** `FederatedSignOnFailedEvent` is published by the callback
(`FederationService.ExecuteFederatedCallback`) for a sign-in that ended before any session: the success is the
`FederatedSignOnEvent` that `PromoteSession` publishes. The reason is the text of a sentinel in `port/errors.go`
(`state_invalid`, `state_expired`, `provider_unavailable`, `token_exchange_failed`, `assertion_invalid`, `email_unverified`,
`no_matching_account`) or the account's own: `account_blocked`, `account_not_activated`, `account_approval_pending`,
`account_deactivated`, and `tenant_inactive`. It names the provider once one is known and the account once one is found. It is
noisy, because a forged or replayed `state` is what an attacker repeats. **Never the state, the code, the tokens, or a claim
of the provider** (the email and the subject are the provider's data about a person). A fault of the storage or the network is
not a refusal and is not published. `SignUpEvent` is published when the account exists, named by its id (and the lifecycle
state, activated or waiting for approval), and `SignUpFailedEvent` when the form is refused, with the reasons
`validation_failed` (and the names of the fields, sorted, never their content: one is the password), `registration_disabled`,
`provider_unavailable`, `username_taken`, `email_taken` and `tenant_inactive`. It is noisy too: `username_taken` is what somebody
looking for accounts repeats. Nobody is named on a refusal, since nobody was created.

**Rollups: a count, for what is done at a rate.** `IntrospectTokenRollupEvent` and `UserInfoRequestRollupEvent` say how many
calls a client made in a minute. The domain says that a call was answered with `IntrospectTokenCalledEvent` or
`UserInfoRequestCalledEvent`, a hand-off that **no sink stores or logs** (`AuditEventType.HandOff`; a sink that is given one
refuses it, so a wiring mistake cannot write an access log). `audit.Tally`, the outermost wrapper of the publisher, counts them
per tenant, client and kind, and publishes one rollup per key when the minute is over: `details.count` and `window_seconds`
and `window_start`, and for an introspection `active` and `inactive`, the two answers. Counting is an output concern, as
throttling is, so the domain holds no timer and no counter. The rollup is written like the events that are made at will (noisy
class, 90 days, through the queue). It holds the tenant, the client and the numbers, and **never a token, a subject or an
address**: an address would make a key of every client machine and turn the rollup back into an access log. A call that was
refused is its own event and is not counted again.

The counts are per node, in memory, like the throttle. **With several pods** each writes its own row for a window, so a reader
sums the rows of a window to get the total; `details.node` names the pod (the host name) and the windows are aligned to the
minute of the clock, so the rows of the pods cover the same minute. A stop flushes the open window, and a crash loses at most
the open window of that pod. The number of clients is bounded (10 000): a client that finds no slot is counted under one
`(other)` key of its tenant, so a flood of client names cannot grow the memory and the total of the tenant stays right.

**A success and its refusal are two names.** The retention class, the throttle and the background queue are decided by
the name of an event, so a refusal that an attacker can repeat has a name of its own and lands in the noisy class (90
days, throttled), while the success is a legitimate action and is kept 400 days: `SignOnEvent` and `SignOnFailedEvent`,
`IssueTokenEvent` and `IssueTokenFailedEvent`, and so on. The name, not a field, decides the class, so a publisher cannot
put an attacker-made event in the long-lived class by mistake. Both carry `outcome` and a `reason` code.

**The OAuth flows.** These events are published after the action succeeded, not inside a transaction (the admin events
are, because they prove a change; these describe what the protocol did). A crash between the action and the event leaves
the action without its event, and the log line is then the only record.

- `RequestAuthorizationCodeEvent`: a code was issued: the client, the user (as target), the scopes, whether it is bound to
  a PKCE challenge, the session, the provider, the ACR and the redirect URI as scheme, host and path. **Never the code**,
  the state or the nonce.
- `PushedAuthorizationRequestEvent`: a pushed request was accepted: the client, the scopes, PKCE, the redirect. **Never the
  `request_uri`**, which is a one-time handle to the request, like a code.
- `IssueTokenEvent`: tokens were issued, **for every grant** (`details.grant_type`: `authorization_code`,
  `refresh_token`, `client_credentials` or the token exchange). It is published by the one function all grants end in, so
  there is one event per issuance and "every token ever issued" is one query. It records the jti of the access token, the
  token family of the refresh token, the scopes, the audiences, whether the tokens are bound to a key, whether an ID token
  and a refresh token were issued, the expiry, and for an exchange the type of the subject token and its external issuer.
  The actor is the client and the target is the user; a machine token has no target. **Never a token, or a hash of one.**
  A refresh that continues a family has the family of the token before it, so a lineage is one query too.
- `IssueTokenFailedEvent`: a token request was refused, with the grant and a code (`invalid_client`, `invalid_grant`,
  `invalid_request`, `unsupported_grant_type`, `client_disabled`, `pkce_verifier_refused`). A refusal that is an event of
  its own is not published again: a DPoP proof (`DPoPProofRejectedEvent`) and the replay of a refresh token
  (`RefreshTokenReuseDetectedEvent`). A failure of the server is not a refusal and is not published.
- `AuthorizationDeniedEvent`: a request at `/authorize` or `/par` was refused and has no event of its own: a client that
  is unknown or switched off, scopes outside the group, a `request_uri` that is not valid or was used, a pushed request
  without client authentication. `details.kind` is `authorize` or `par`. The refusals of the redirect target and of PKCE
  are `RedirectURIRejectedEvent` and `PKCEValidationFailedEvent`, and are not repeated.
- `RevokeTokenEvent`: a token was revoked. `details.token_type` is `access_token` (then `jti` names it) or
  `refresh_token_family` (then `token_family` does). Never the token.
- `RevokeTokenFailedEvent`: a request to revoke did not revoke anything, with a reason: `token_not_known` (not valid, not
  ours, or gone already: severity `info`, because a client that revokes what is gone is no incident), `already_revoked`, or
  `token_of_another_client` / `token_of_another_tenant`. The last two are `denied` with severity `warning`: a client asking to
  end the tokens of somebody else is not a mistake. A fault of the server is neither: it is an error, and nothing is published.
- `IntrospectTokenFailedEvent`, `UserInfoRequestFailedEvent`: the refusals, one event each. A resource server introspects a
  token on every request it gets, and a client calls userinfo on every read of a profile, so one event per answered call would
  be an access log that dwarfs every other event and says nothing. The answered calls are counted instead (see "Rollups"
  below). What is published one by one is the call that should not have been made:
  - introspection: `client_not_authenticated`, `missing_token`, and `cross_tenant` (this tenant was asked about a token of
    another; the client is answered `active: false` like for any inactive token, so it learns nothing, and the trail says
    what it was);
  - userinfo: `missing_credentials`, `unsupported_scheme`, `token_inactive` (with `details.cause`: `invalid_or_expired`,
    `cross_tenant`, `tenant_inactive` or `revoked`), `subject_invalid`, `user_not_found`. A refused DPoP proof is
    `DPoPProofRejectedEvent` and is not published again. The answer to the client does not change: the causes are for the
    trail.

  The token is never in the event, and an inactive token is not an event: it is the normal answer to a token that expired.
- `DynamicClientRegisteredEvent`: a client was registered (RFC 7591), through the public endpoint or by the console when it
  signs in to a tenant. It records the client that now exists, the profile and group it was put under, the mode of the
  tenant that allowed it, whether it is confidential and how many redirect URIs it has. **Never its secret** (shown once, to
  the client) **or the software statement** that vouched for it, which is a signed credential. The refusals of a
  registration are `DynamicClientRegistrationFailedEvent`.

- `DynamicClientRegistrationFailedEvent`: a registration was refused. Noisy (anyone can post to a public endpoint, so an
  attacker repeats it), throttled, anonymous. The reason is the text of a sentinel in `port/errors.go`
  (`registration_disabled`, `software_statement_required`, `software_statement_invalid`, `client_name_required`,
  `payload_invalid`, `anchor_not_configured`, `profile_or_group_unknown`, `profile_or_group_disabled`,
  `public_client_on_confidential_profile`, `redirect_not_registered`), and the detail is the mode of the tenant. **Never the
  name of the client, its redirect URIs or the software statement**: whoever asks chooses them. A failure of the storage is
  not a refusal and is not published. The endpoint answers with the code of RFC 7591 section 3.2.2 and a fixed description
  (`invalid_redirect_uri`, `invalid_software_statement`, `invalid_client_metadata`, `access_denied`, and a 503
  `temporarily_unavailable` for a fault of the server). What the domain says is not sent: it named profiles, groups and
  redirect URIs of the tenant, so a stranger could have learned which exist.

  The reasons of `AuthorizationDeniedEvent`, `IssueTokenFailedEvent` and the rest (`client_disabled`, `invalid_scope`,
  `request_uri_invalid`, `client_mismatch`, `client_not_authenticated`) are read from sentinels too (`errors.Is`), not from
  the words of an error, so rewording a message does not change a reason.
- `RefreshTokenRotatedEvent`, `ClientCredentialsGrantEvent` and `TokenExchangeEvent` do not exist: they would have said
  what `IssueTokenEvent` says with a `grant_type`.

**Reuse of a refresh token.** Revoking the family deletes its tokens, so the first replay is the one that is detected and is one event per theft; later attempts with the same token find nothing and are refused as an unknown token. The event names the family and the session, never the token or a part of it, and its outcome is `failure` (not `denied`) when the family could not be revoked.

**The `rekey` command** publishes only a run that writes (`-apply`): a dry run changes nothing and must not leave a record that says it did. A run is started once, in the trail of the administrative tenant; each tenant that changed, or failed, is told in its own trail, with counts and a failure code and never a key, a nonce or the text of an error. The command writes to the table itself (not through the queue, which is for events an attacker can repeat), so its events are stored before it exits. The actor is `system` / `rekey-command`: nothing in the process knows which operator ran it.

**Defined, to be published:**

- Sessions and profile: `StepUpAuthenticationEvent`,
  `BackChannelLogoutSentEvent`, `FrontChannelLogoutEvent`, `PasswordResetRequestedEvent`, `ChangePasswordEvent`,
  `ChangeProfileAttributeEvent`, `ChangeEmailEvent`, `VerifyEmailEvent`, `LinkIdentityEvent`, and the ones of the user's own
  side: `UserBlockedEvent`, `UserUnblockedEvent`, `UserDeletedEvent` (the administrator's side is published, as `AdminUser...`).
- OAuth: `ConsentGrantedEvent` and `ConsentRevokedEvent` (nothing asks a user for consent yet, so there is nothing to
  publish; they come with a consent screen), the answered calls of introspection and userinfo are rollups (see "Rollups").
- Administration console, for what the core events do not cover (signing on to the console is a `SignOnEvent`: the
  console signs in through this server): `Tenant{Created,Updated,Deleted,DomainChanged,Activated,Deactivated}Event`,
  `TenantAssuranceMappingChangedEvent`, `Application{Created,Updated,Deleted,SecretRotated}Event`,
  `ApplicationGroup{Created,Updated,Deleted}Event`, `ApplicationProfile{Created,Updated,Deleted}Event`,
  `IdentityProvider{Created,Updated,Deleted}Event`,
  `AdminUser{Created,Updated,Blocked,Unblocked,Deleted}Event`, `AdminPasswordResetEvent`, `AuditLogViewedEvent`,
  `AuditLogExportedEvent`. The admin events are published by the use cases (tenants, users, applications, profiles, groups and
  identity providers), in the transaction of the change for the ones that must not go unrecorded.

#### 8.12.6 Requirements for the events of an identity provider

Actor and target are separate (an administrator blocking a user is administrator to user). Every event carries a request
id, so a sign-on, a code and a token can be tied together. Time is from the server clock, in UTC. The address of a client
is believed from `X-Forwarded-For` only from a trusted proxy. A token is traced by its `jti`, token family and `kid`,
never by itself. Events that should raise an alarm: refresh token reuse, many lockouts, a burst of client authentication
failures, a key rotation outside the schedule, an administrator created. Noisy events are throttled and may be dropped;
the others never. A failure to store an event is counted (`StorePublisher.Failed()`) and does not undo the action. The
`schema_version` tells a collector what to expect.
