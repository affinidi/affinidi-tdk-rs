# Changelog — `affinidi-tdk-common`

## [0.11.2] - 2026-12-30

A login that runs into its timeout still receives the answer to a request it already sent

No public API change.

- **Fixed: the timeout of `AuthenticationCache::authenticate` and `refresh` no longer cuts off a
  request in flight.** A refresh cut off could leave a refresh token in the cache that the service
  had already taken, so that the next refresh showed a used token, and a login cut off could leave a
  session nobody holds. The call still returns `DIDAuthError::Timeout` on time. The authentication
  behind it sends nothing new, unless a refresh was sent or another call waits for it, and the tokens
  it still receives are cached for the next call.
- 30 seconds after the timeout of the call that started it, an authentication is cancelled. Tokens it
  was to refresh are then dropped from the cache, and the next call logs in.
- A call that joins an authentication another call started now has its own whole timeout. It used to
  get `Timeout` when the first call's ran out.
- **Behaviour change:** a handler of `CustomAuthHandlers` may go on for those 30 seconds. It used to
  be cancelled at the timeout.

## [0.11.1] - 2026-12-30

A login that nobody waits for any more is ended, and a refused refresh is followed by a login.

No public API change. Needs affinidi-did-authentication 0.7.1.

- **Changed: an authentication ends when every caller has gone.** When the futures of all calls
  waiting for it were dropped (a websocket stopped while it connects, for example), it ran on for up
  to its timeout, 10 seconds by default, and could open a session nobody uses. It now ends before its
  next step. What was sent is waited for, and once a refresh was sent the authentication runs to its
  end, so a used refresh token does not stay in the cache.
  - If you give `authenticate` up yourself sooner than a login takes, a challenge that arrives after
    that is no longer answered in the background. Pass the time you allow as `timeout`, and keep
    waiting for the call.
  - A login by `CustomAuthHandlers` is not ended once a handler runs.
- **Fixed: `AuthenticationCache::refresh` no longer answers with the old token when the service
  refuses the refresh.** It returned the token it was asked to replace, as if it had been refreshed.
  It now logs in and returns the new tokens, or the error if that fails too.

## [0.11.0] - 2026-12-16

**Breaking: moves to affinidi-did-authentication 0.7**, whose `DIDAuthentication` gained a `sign_by` field (this crate builds it).

- **New `AuthenticationCache::set_login_signer(profile_did, Option<&str>)`**
  makes a profile sign its login (sign, then encrypt) with the DID's, or the
  DID URL's, signing key for every service it authenticates to. `None`, the
  default for every profile, logs in unsigned as before. Not signing a
  login that was asked to be signed is an error, never a silent fallback.
- An unsigned login and a login signed by each signer are cached under
  different keys, so changing the choice — including moving to another
  signing key, an ML-DSA key in place of an Ed25519 one, say — never returns
  a token won the other way; the next `authenticate` runs a new handshake.
  `invalidate` drops the unsigned record and the current signer's.
- A login handled by `CustomAuthHandlers` cannot be signed: with a signer set
  it fails with `DIDAuthError::DIDComm` rather than go unsigned. Only
  `authentication` keys sign a login.
- Signing with an ML-DSA key needs affinidi-did-authentication's
  `post-quantum` feature, which affinidi-messaging-sdk enables by default.

## [0.10.1] - 2026-12-14

`install_cnsa2_tls_provider()`: opt-in ML-KEM-1024 key exchange for TLS

- New `install_cnsa2_tls_provider()`. Called once at program start, it makes
  every TLS client in the process (this crate's HTTP clients, `reqwest` and
  the websocket connector) offer the `MLKEM1024` group first, so a server
  with a CNSA 2.0 policy negotiates ML-KEM-1024 instead of falling back to
  classical P-384. The default groups stay as fallback. The provider is
  process-wide, so a rustls server in the same process gets the same order.
- Nothing changes for a program that does not call it.
- It returns an error when a rustls crypto provider is already installed,
  which building any client of this crate does: call it first.
- The first handshake with a server that lacks ML-KEM-1024 (hybrid or
  classical) takes one extra round trip, because a key share is sent for the
  first group only; rustls then remembers the group for that server.
- Requires rustls 0.23.37 or later, the first release with the ML-KEM-1024
  key-exchange group.

## [0.10.0] - 2026-12-13

**Breaking (R3.6): moves to affinidi-data-integrity 0.11, affinidi-did-resolver-cache-sdk 0.11 and affinidi-did-authentication 0.6**, whose `DataIntegrityError`, `DIDCacheClient` / `DIDCacheConfig` and DID-auth types appear in this crate's public API, so it moves a minor although its own code is unchanged. Part of the coordinated removal of `chrono` from the Affinidi public APIs (#1176): affinidi-data-integrity 0.11, affinidi-vc 0.4, affinidi-trust-lists 0.3, affinidi-task-utils 0.2, affinidi-did-resolver-cache-sdk 0.11, affinidi-did-authentication 0.6, affinidi-tsp 0.7, did-scid 0.7, affinidi-tdk-common 0.10, affinidi-messaging-sdk 0.55, affinidi-messaging-didcomm-service 0.43, affinidi-meeting-place 0.8, affinidi-did-resolver-cache-server 0.15 and affinidi-tdk 0.55 move together.

## [0.9.0] - 2026-12-02

**Breaking (R3.6): moves to the new generation of its affinidi dependencies.** affinidi-did-resolver-cache-sdk's `DIDCacheClient` / `DIDCacheConfig`, affinidi-secrets-resolver's `ThreadedSecretsResolver`, affinidi-data-integrity's types and affinidi-did-authentication's types appear in this crate's public API, so it moves a minor even where its own code is unchanged. Part of the coordinated breaking release that removes deprecated and dead API (#1200, #1201, #1202, #1203): affinidi-crypto 0.5, affinidi-secrets-resolver 0.7, affinidi-did-common 0.6, affinidi-data-integrity 0.10, affinidi-messaging-didcomm 0.17, affinidi-oid4vc-core 0.2, affinidi-did-resolver-cache-sdk 0.10, affinidi-messaging-sdk 0.54 and affinidi-tdk 0.53 move together (with their cascades); a crate that mixes two generations does not compile.

## [0.8.0] - 2026-11-17

**Breaking (R3.6): moves to the new generation of its affinidi dependencies.** affinidi-did-resolver-cache-sdk's `DIDCacheClient` / `DIDCacheConfig`, affinidi-secrets-resolver's `ThreadedSecretsResolver` and affinidi-did-authentication's types appear in this crate's public API, so it moves a minor even where its own code is unchanged. Part of the coordinated breaking release of #1143 and #1166: affinidi-crypto 0.4, affinidi-encoding 0.2, affinidi-secrets-resolver 0.6, affinidi-did-common 0.5, affinidi-did-resolver-traits 0.2, affinidi-did-web 0.2, affinidi-did-resolver-cache-sdk 0.9 and affinidi-data-integrity 0.9 move together; a crate that mixes two generations does not compile.

## [0.7.3] - 2026-11-15

Workspace lint and dependency housekeeping. No API or behaviour change.

- Dependency versions now come from the root `[workspace.dependencies]`
  for the external crates shared by five or more workspace members
  (#1070). The published manifest still names concrete requirements; the
  resolved dependency graph and every feature selection are unchanged.
- Now inherits the workspace lints (`[lints] workspace = true`, #1064):
  `unsafe_code` is denied and the workspace clippy lints apply.
- Minimum dependency requirements raised to versions already in use across the
  workspace (no new major/minor, Cargo.lock unchanged):
  `affinidi-data-integrity` 0.8 -> 0.8.9, `affinidi-did-common` 0.4 -> 0.4.8,
  `affinidi-did-resolver-cache-sdk` 0.8 -> 0.8.55, `affinidi-net-guard` 0.1.0
  -> 0.1.1, `affinidi-secrets-resolver` 0.5 -> 0.5.19.

## [0.7.2] - 2026-11-15

`AuthenticationCache` authenticates concurrently

Requires `affinidi-did-authentication` 0.3.17.

### Changed — BEHAVIOUR (R3.6)

- **Authentications run concurrently** (#1049). The background task used to
  run one handshake at a time, inline, so one slow service stalled every
  other profile's `authenticate`, every `authenticated()` probe (which then
  answered `None` after 2 s) and every `invalidate`. Each authentication now
  runs in its own task; the cheap commands are answered by the loop at once.
- **Concurrent requests for the same pair share one handshake** (per pair,
  and separately for forced refreshes); every waiter gets its result.
- **A handshake that outlives its timeout is cancelled.** It used to be
  detached and kept retrying in the background, its tokens thrown away. The
  handshake is bounded by the timeout of the request that started it.
- **The caller's timeout covers the whole request**, enqueueing included:
  callers wait for room on the command channel instead of failing at once with
  "Authentication Task channel full".
- **Distinct errors:** a timeout is `DIDAuthError::Timeout` (was
  `AuthenticationAbort("Timeout reached")`), and a task that is not running is
  `DIDAuthError::TaskUnavailable` (was `AuthenticationAbort("… channel
  closed …")`). Code that matched those `AuthenticationAbort` strings must
  match the new variants. `terminate()` cancels authentications in progress;
  their callers get `TaskUnavailable`.

## [0.7.1] - 2026-11-13

environment file written safely; HTTP timeouts; DID-document endpoints checked before credentials are sent

### Environment file

- `TDKEnvironments::save` no longer truncates and rewrites the file in place.
  It writes a new file in the same directory, flushes it to disk and renames
  it over the old one, so a crash or full disk part-way leaves the previous
  file intact. On Unix the new file is created `0600`; before, `0600` applied
  only when the file did not exist yet, so an existing `0644` file stayed
  readable by others. A symbolic link is followed and the file it points to is
  replaced.
- `TDKSharedState::new` returns the load error when the environment file
  exists but cannot be read or parsed. It used to log a warning and continue
  with an empty environment, dropping its profiles and its `ssl_certificates`
  trust roots. A missing file, or a file without the named environment, still
  falls back to the default as before.

### HTTP

- `create_http_client` (and so `TDKSharedState::client`) now has a 10 s
  connect timeout (`HTTP_CONNECT_TIMEOUT`) and a 30 s request timeout
  (`HTTP_REQUEST_TIMEOUT`). A request that sets `RequestBuilder::timeout`
  uses its own value, as the messaging SDK's REST calls do.
- The authentication task uses its own client with the same settings, except
  that it does not follow redirects: challenge responses and refresh tokens go
  only to the endpoint the target DID names.
- New `check_service_endpoint(endpoint, allow_insecure_http)` and
  `TDKSharedState::check_service_endpoint`: an endpoint read from a DID
  document may be sent credentials if it is `https://`, or `http://` to a
  loopback host (`localhost`, `*.localhost`, `127.0.0.0/8`, `[::1]`). Other
  `http://` hosts need `TDKConfigBuilder::with_allow_insecure_http_endpoints(true)`
  (new; `TDKConfig::allow_insecure_http_endpoints()` reads it). Other schemes
  are refused.
- The authentication task applies that check to the target DID's `#auth`
  service endpoint before a handshake or refresh, and fails with
  `DIDAuthError::AuthenticationAbort` when it is refused.
  `AuthenticationCache::with_endpoint_policy` is new; `AuthenticationCache::new`
  keeps its signature and applies the strict policy.
- The doc comment on the legacy keyring reader now says which crate's 0.8
  removes it (this one).

### Behaviour change (R3.6)

- A corrupt or unreadable environment file now fails `TDKSharedState::new`.
- Requests on the shared client without their own timeout fail after 30 s.
- Authentication to a DID whose `#auth` endpoint is `http://` on a
  non-loopback host, or answers with a redirect, now fails. Deployments that
  serve plain HTTP on a container or LAN host name set
  `with_allow_insecure_http_endpoints(true)`.
- An existing environment file becomes `0600` on the next save.

Additive API only, so a patch release. No new dependencies.

## [0.7.0] - 2026-10-01

`affinidi-data-integrity` 0.8

Moves to `affinidi-data-integrity` 0.8 (the correctly versioned re-release of 0.7.14, on `affinidi-bbs` 0.4). It is a public dependency here (`TDKError::DataIntegrity` wraps its `DataIntegrityError`), so this crate moves a minor. No source change.

## [0.6.11] - 2026-09-11

guarded HTTP client

- Adds `create_guarded_http_client(extra_roots, &EgressPolicy)` next to
  `create_http_client`. It returns an `affinidi_net_guard::GuardedClient` built
  on the same platform TLS verifier, extra roots, pool idle timeout and user
  agent, and enforces the egress policy for URLs an attacker can influence.
- Re-exports `affinidi-net-guard` as `affinidi_tdk_common::net_guard`, so a
  consumer can build an `EgressPolicy` without a direct dependency.
- `create_http_client` is unchanged; its TLS setup moved into a private helper
  that both constructors share. Additive, hence a patch.

## [0.6.10] - 2026-08-23

dependency refresh

- Bumps `base64` 0.22 → 0.23.
- No source or API change; the bumps are declaration-only and the crate
  compiles unmodified against them. Bumped workspace-wide in the same
  change so no two versions of these crates are compiled side by side.

## [0.6.9] - 2026-08-23

drop the unmaintained `rustls-pemfile`

- `TDKProfile::load_ssl_certificates` now parses PEM with
  `CertificateDer::pem_reader_iter` from `rustls-pki-types`, which `rustls`
  already re-exports as `rustls::pki_types`. The `rustls-pemfile` dependency is
  removed; it is archived and unmaintained (RUSTSEC-2025-0134), and its final
  release is a thin wrapper over exactly this code.
- No new dependency and no behaviour change: the same certificates parse into
  the same `CertificateDer` values.

## [0.6.8] - 2026-08-18

### Fixed

- **`force_refresh` now reaches the code that acts on it.** The authentication
  task honoured the flag when deciding *that* a refresh was needed, then asked
  for it through `authenticate` — which re-derives the decision from the token's
  expiry and concluded the token was still valid, so nothing was refreshed and
  the caller got its old token back. A forced refresh now goes through
  `DIDAuthentication::refresh_tokens`, falling back to the full handshake if
  that fails (which is what an expired refresh token needs anyway). See
  `affinidi-did-authentication` for the reconnect storm this caused
  downstream.


All notable changes to this crate are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this crate
follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

For the full code history see `git log` on `crates/tdk/affinidi-tdk-common`.

## [0.6.7] - 2026-07-23

### Fixed

- **Idle pooled connections are dropped after 15s instead of reqwest's 90s
  default.** The client's idle window was *wider* than the keep-alive of the
  servers in front of our endpoints (nginx defaults to 75s, an AWS ALB to 60s),
  which loses a race: the peer closes a connection the pool still believes is
  good, the next request is written into it, and the caller sees the EOF as
  `hyper::Error(IncompleteMessage)` on send.

  Periodic traffic sat squarely in the danger zone — a 60s health-check leaves a
  connection idle for about as long as a proxy will hold it, so a percentage of
  cycles failed with no retry to cover them. It surfaced downstream as recurring
  `Failed to send TSP reply … IncompleteMessage` warnings against the mediator's
  `/inbound` endpoint, one dropped reply per affected cycle.

  Erring short costs one extra TLS handshake; erring long costs a dropped
  request.

## [0.6.6] - 2026-07-19

### Changed

- Bumped the `affinidi-did-common` requirement from `"0.3"` to `"0.4"`.
  No functional change to this crate: `Document` gained a typed
  `also_known_as` field, which is additive.

## [0.6.5] - 2026-06-16

### Fixed

- **`create_http_client` no longer fails to compile for Android targets.** The
  extra-roots branch called `Verifier::new_with_extra_roots`, which
  `rustls-platform-verifier` 0.7 does not implement on its Android backend, so
  any downstream crate cross-compiling to a `*-linux-android` target failed to
  build (host builds were unaffected, hiding the breakage). That branch — and
  its `Verifier`/`Arc` imports — is now `cfg`-gated out on
  `target_os = "android"`. Passing an empty `extra_roots` slice (platform trust
  store only) works on all platforms; passing non-empty `extra_roots`
  (`ssl_certificate_paths`) on Android now returns a clear `TDKError::Config`
  error at runtime rather than silently dropping the requested roots. No change
  in behaviour on non-Android platforms. (#483)

## [0.6.4] - 2026-06-13

### Added

- `AuthenticationCache::refresh(profile_did, service_endpoint_did)` — forces a
  token refresh regardless of whether the cached access token is still within
  its validity window (driving the refresh-token flow, with the mediator
  re-checking the DID is still allowed to connect), falling back to a full
  handshake only if the refresh token has itself expired. Enables *proactive*
  refresh ahead of expiry — e.g. a long-lived WebSocket reconnecting with a
  fresh token before the mediator force-closes the socket at token expiry
  (affinidi-messaging-sdk W16). Existing `authenticate()` behaviour is
  unchanged.

## [0.6.3] - 2026-06-07

### Fixed

- Republish to pick up the `affinidi-data-integrity` `0.6 → 0.7` bump. The
  dependency requirement was updated to `0.7` in #358 but this crate's
  version was not bumped, so the published `0.6.2` still required
  `data-integrity ^0.6`. That left two `data-integrity` versions (0.6.x +
  0.7.0) in any downstream graph that also used 0.7 — notably blocking
  `affinidi-tdk` from publishing with `expected DataIntegrityError, found a
  different DataIntegrityError`. No code or API change in this crate.

## [0.6.2] - 2026-05-28

### Security

- **`TDKEnvironments::save()` now opens the environments file with `0600`
  permissions on Unix** (medium severity). The file serialises every
  `TDKProfile` — including its `secrets: Vec<Secret>` (DID private keys) —
  and previously used `File::create()`, which honours the process umask
  and typically yields a world-readable (0644) file. On a multi-user host
  any local account could read every profile's signing keys. Windows
  paths fall back to `File::create()` as before; ACL behaviour there is
  governed by the parent directory.

## [0.6.1] - 2026-05-02

Ergonomic additions to soften the 0.6 migration. No breaking changes.

### Added

- **`TDKConfig::headless()`** — one-line shorthand for the recurring
  `TDKConfig::builder().with_load_environment(false).with_use_atm(false).build()`
  pattern that 0.6 surfaced across tests, examples, and embedded contexts.
  Equivalent in every respect; just shorter.
- **`TDKSharedState::add_profile_drained(&self, profile: &mut TDKProfile)`**
  — the security-preferred variant of
  [`add_profile`](crate::TDKSharedState::add_profile). Drains the profile's
  secrets (via `take_secrets`) into the shared `SecretsResolver` in one
  call so the resolver holds the only live plaintext copies and
  `Zeroize`-on-drop fires promptly when those copies are dropped.
- Doc cross-link from `add_profile` pointing to `add_profile_drained`.

## [0.6.0] - 2026-05-02

Major hardening + API tightening release. Multiple breaking changes; see
**Migration** below.

### Breaking

- **`secrets` API replaced.** The free functions `save_secrets_locally`,
  `delete_did_secret`, and `TDKSharedState::load_secrets` are gone. Use the new
  [`KeyringStore`](secrets::KeyringStore) handle, which binds `service_id`
  once and exposes `save` / `read` / `delete` / `load_into`.
- **Keyring on-disk format changed** — entries now store raw JSON bytes instead
  of `BASE64_STANDARD_NO_PAD(json)`. A read-shim auto-detects and migrates
  legacy 0.5.x entries on first read; the legacy reader will be removed in
  **0.8**.
- **`TDKSharedState` fields are now `pub(crate)`.** Use the accessor methods:
  `config()`, `did_resolver()`, `secrets_resolver()`, `client()`,
  `environment()`, `authentication()`. The internal layout can now evolve
  without breaking consumers.
- **`TDKConfig` fields are now `pub(crate)`.** Read via accessor methods on
  `TDKConfig` (`environment_path()`, `load_environment()`, `use_atm()`, etc.).
  The builder is the only sanctioned construction path.
- **`TDKProfile.secrets` is now `pub(crate)`.** Use `secrets()` (borrow) or
  `take_secrets()` (drain) to access. `take_secrets()` is the recommended
  pattern when handing secrets to a `SecretsResolver` — clearing the in-memory
  copy shortens the plaintext lifetime.
- **`TDKEnvironment` fields are now `pub(crate)`.** Read via `profiles()`,
  `profile(alias)`, `default_mediator()`, `admin_did()`,
  `ssl_certificate_paths()`. Mutate via `add_profile`,
  `set_default_mediator`, `set_admin_did`, `set_ssl_certificate_paths`.
- **`create_http_client` signature changed** to
  `fn(extra_roots: &[CertificateDer<'static>]) -> Result<Client, TDKError>`.
  Pass `&[]` for the default platform-only behaviour; non-empty slices are
  layered on top via `Verifier::new_with_extra_roots`. Now returns `Result`
  rather than panicking on TLS init failure. The crypto-provider install
  is also `OnceLock`-guarded, so repeated calls are no-ops.
- **`TDKSharedState::default()` removed.** It was a `pub async fn` that
  panicked on real init failures (DID resolver, network). Replace with
  `TDKSharedState::new(TDKConfig::builder().build()?).await?`.
- **`AuthenticationCache::new` now returns `Self`** (no longer a `(Self, Sender)`
  tuple). The internal MPSC sender was never useful externally.
- **`AuthenticationCache::start` is now synchronous** (`pub fn` rather than
  `pub async fn`). Drop the `.await` at call sites.
- **`AuthenticationCommand` is now `pub(crate)`.** It was a leaked internal
  channel-message format; the supported way to drive the cache is via the
  public methods on `AuthenticationCache`.
- **`KeyringStore::load_into` is now generic** over `R: SecretsResolver`
  rather than locked to `ThreadedSecretsResolver`. Existing calls compile
  unchanged (type inference covers it); custom resolver impls now work too.
- **`tokio` features narrowed** from `["full"]` to
  `["macros", "rt", "rt-multi-thread", "sync", "time"]`. Downstream binaries
  that were implicitly relying on tdk-common to enable other tokio features
  for them must enable those features explicitly.
- **`TDKError` is now `#[non_exhaustive]`.** Match arms must include a
  wildcard.
- **`TDKConfigBuilder::new()` removed.** Use `TDKConfigBuilder::default()` or
  `TDKConfig::builder()`.

### Added

- **`TDKConfigBuilder::with_environment(env)`** — supply a pre-built
  [`TDKEnvironment`] instead of loading one from disk. Wins over the
  file-load path at `TDKSharedState::new` time. Useful for embedded
  contexts (Tauri sidecars, integration tests).
- **`TDKError::Io(#[from] std::io::Error)` and
  `TDKError::Json(#[from] serde_json::Error)`** — auto-converting variants
  for the two most common foreign error sources. Non-breaking thanks to
  `#[non_exhaustive]`. Lets downstream consumers use `?` for these
  conversions without manual wrapping.
- **`#![forbid(unsafe_code)]`** at the crate root — security signal,
  zero-cost.
- **`[package.metadata.docs.rs]`** with cross-platform target list so
  docs.rs renders all four platform-store modules in `secrets`
  (apple-keychain / apple-protected / windows / dbus-secret-service).
- **`examples/`** directory:
  - `keyring_roundtrip.rs` — `KeyringStore` save/read/delete demo
    (uses `keyring_core::mock::Store` for safety; comment shows the
    production swap).
  - `shared_state.rs` — full `TDKConfig::builder` →
    `TDKSharedState::new` → `add_profile` → `resolve_mediator` →
    `shutdown` flow.
- **`KeyringStore<'a>`** — namespace-scoped handle into the platform native
  credential store. `save` / `read` / `delete` / `load_into`.
- **`secrets::init_keyring()`** — eager, optional keyring initialisation for
  apps that want to surface platform-store failures at startup.
- **`AuthenticationCache::authenticate_default(profile_did, target_did)`** —
  drop-in helper using `DEFAULT_AUTH_RETRIES` and the default timeout.
- **`TDKSharedState::authenticate_profile(&profile, target_did)`** — convenience
  wrapper over `AuthenticationCache::authenticate_default` taking a
  [`TDKProfile`].
- **`TDKSharedState::resolve_mediator(&profile)`** — picks
  `profile.mediator` if set, otherwise the active environment's
  `default_mediator`. Returns `None` if neither is configured.
- **`TDKSharedState::activate_admin_profile()`** — loads the environment's
  `admin_did` profile's secrets into the shared resolver and returns the
  admin profile. Admin secrets are **not** loaded automatically; this call
  is the explicit opt-in.
- **Custom TLS roots from `TDKEnvironment::ssl_certificate_paths()`** —
  `TDKSharedState::new` now parses each PEM file and feeds the
  certificates to `rustls-platform-verifier::Verifier::new_with_extra_roots`
  on top of the platform trust store. Useful for environments with private
  CAs.
- **`TDKEnvironment::load_ssl_certificates()`** — public helper that
  parses the configured paths into `Vec<CertificateDer<'static>>`. Failures
  surface loudly as `TDKError::Config`.
- **`TDKEnvironment::resolve_mediator(&profile)`** — picks `profile.mediator`
  if set, otherwise this environment's `default_mediator`. The same logic
  is exposed via `TDKSharedState::resolve_mediator` for the common case.
- **`TDKEnvironment::remove_profile(alias)`** — symmetric counterpart to
  `add_profile`; returns the removed profile or `None`.
- **`TDKSharedState::shutdown()`** — graceful drain. Sends `Terminate` to the
  authentication task and awaits its `JoinHandle`.
- **`tasks::authentication`** public consts: `DEFAULT_AUTH_RETRIES`,
  `DEFAULT_AUTH_TIMEOUT`, `AUTHENTICATED_QUERY_TIMEOUT`,
  `COMMAND_CHANNEL_CAPACITY`.
- **Per-crate `CHANGELOG.md`** (this file).

### Changed

- **`TDKSharedState::new`** now actually loads the environment file when
  `config.load_environment` is `true` (previously the builder's
  `with_environment_path` / `with_environment_name` / `with_load_environment`
  were stored but never consumed). Missing files fall back to the default
  empty environment with a `warn!` log.
- **`AuthenticationCacheInner`**: removed the always-held `tokio::sync::Mutex`.
  Inner state is now moved into the spawned task by value at `start()` time;
  the `Mutex<Option<...>>` retained on the `AuthenticationCache` is for the
  start/terminate handshake only.
- **`Expiry::expire_after_create`** for auth records: saturating-subtract
  against `UNIX_EPOCH`, returning `Duration::ZERO` for already-expired tokens
  instead of panicking on subtraction overflow.
- **Hash key for the auth cache** now writes both DIDs through `AHasher` with a
  length-prefix delimiter — eliminates the `concat()` allocation and removes
  the `("ab","c") == ("a","bc")` collision class.
- **`TDKEnvironments::load_file`** error messages: distinguish "file does not
  exist" (returns empty) from "stat failed" (propagates as `TDKError::Profile`)
  and from "deserialise failed".
- **`KeyringStore::delete`** treats the `NoEntry` keyring error as success
  (idempotent delete) and propagates real errors.
- **`ensure_default_store`** now uses double-checked locking to avoid the
  rare double-init race where two threads both build a platform store; only
  successful init is cached, so a transient platform-store failure (e.g. D-Bus
  not yet up) can be retried on the next call.
- **`KeyringStore::read`** error wording for legacy-format failures clarified
  to distinguish "neither JSON nor base64" from "decoded base64 but JSON
  parse failed".
- **`TDKEnvironment::add_profile`** docstring corrected: returns `true` if
  no previous profile with this alias existed, `false` if an existing one
  was replaced. The library still always inserts; the bool is informational.
- **`TDKConfig`** has a manual `Debug` impl that masks non-`Debug` upstream
  fields with `<…>` placeholders.
- **`TDKSharedState::activate_admin_profile`** now drains secrets via
  `take_secrets()` before returning the profile — eliminates a redundant
  plaintext copy that was previously held by the returned `TDKProfile`.
  The only live plaintext after the call is the one held by the resolver.
- **`TDKEnvironment` deserialisation** is now permissive about missing
  fields: missing `profiles` / `default_mediator` / `admin_did` /
  `ssl_certificates` keys default to empty rather than failing the parse.
  Old configs without these fields now load cleanly.
- **`TDKSharedState::add_profile`** uses `profile.secrets()` rather than the
  internal field — consistent with the public-API pattern we ask consumers
  to follow.

### Documentation

- Crate-level rustdoc rewritten with a four-section overview.
- `secrets` module documents the threat model, default-store registration
  semantics, and the legacy-format migration policy.
- `TDKConfig::custom_auth_handlers` documented.
- `README.md` updated for 0.6 (drops the retired `messaging` feature row,
  fixes the MSRV badge to 1.94, adds a feature overview and migration guide).
- `SECURITY.md` extended with a brief threat-model summary.

### Tests

- Unit tests added for `KeyringStore` (save/read/delete + legacy-base64
  migration shim, using `keyring_core::mock::Store`),
  `TDKEnvironments::{load_file, save, fetch_from_file}` (using `tempfile`),
  `TDKConfig` builder defaults and overrides, error `From` conversions,
  authentication-cache hash determinism and collision avoidance, the
  `expire_after_create` already-expired path, `TDKProfile` constructor /
  `take_secrets()` drain semantics / serde roundtrip,
  `TDKEnvironment` accessors (`default_mediator`, `remove_profile`,
  `resolve_mediator` priority).
- **SSL-certificate test uses `rcgen`** (pure-Rust, `aws_lc_rs` + `pem`
  features) to generate a fresh self-signed cert at test time, and round-
  trips it through `Verifier::new_with_extra_roots` — confirms the bytes
  are valid X.509, not just valid PEM framing.
- **Integration tests in `tests/`** — keyring tests moved to
  `tests/keyring_store.rs` (separate process, isolated from the lib
  unit-test `OnceLock` state on platform-store registration). New
  `tests/end_to_end.rs` exercises the full public API as a downstream
  consumer would: builder → `TDKSharedState` → `add_profile` →
  `KeyringStore` → `shutdown`. Plus a smoke test for
  `create_http_client(&[])`.
- Added `Io` / `Json` `From` round-trip tests + `init_keyring()` smoke
  coverage.
- Doctests: the `KeyringStore` example is `no_run` (compile-checked,
  doesn't touch a real keyring); a fresh `no_run`-free executable
  doctest on `TDKConfig::builder` demonstrates the entry-point flow.
- **Total: 34 tests, all green** — 26 unit, 4 keyring integration,
  2 end-to-end, 2 doctests.

### Migration

```rust
// 0.5.x:
use affinidi_tdk_common::secrets::{save_secrets_locally, delete_did_secret};

save_secrets_locally("my-app", "did:example:1", &secrets)?;
state.load_secrets("my-app", "did:example:1").await?;
delete_did_secret("my-app", "did:example:1")?;

// 0.6:
use affinidi_tdk_common::secrets::KeyringStore;

let store = KeyringStore::new("my-app");
store.save("did:example:1", &secrets)?;
store.load_into("did:example:1", state.secrets_resolver()).await?;
store.delete("did:example:1")?;
```

```rust
// 0.5.x:
let client = state.client.clone();
let resolver = state.did_resolver.clone();

// 0.6:
let client = state.client().clone();
let resolver = state.did_resolver().clone();
```

```rust
// 0.5.x:
let state = TDKSharedState::default().await;

// 0.6:
let state = TDKSharedState::new(TDKConfig::builder().build()?).await?;
```

```rust
// 0.5.x:
let mediator = profile.mediator.clone();
let secrets = profile.secrets.clone();

// 0.6:
let mediator = profile.mediator.clone();          // unchanged
let secrets = profile.secrets().to_vec();         // borrow
// or, if you're done with the profile's plaintext:
let secrets = profile.take_secrets();             // drain
```

```rust
// 0.5.x:
let path = config.environment_path.clone();
let limit = config.authentication_cache_limit;

// 0.6:
let path = config.environment_path().to_string();
let limit = config.authentication_cache_limit();
```

## [0.5.3] - 2026-05-02

### Changed

- Replaced the bundled `keyring 3.x` dependency with the new split-out
  [`keyring-core 1.0`](https://crates.io/crates/keyring-core) plus per-target
  platform store crates: `apple-native-keyring-store` (macOS `keychain`, iOS
  `protected`), `windows-native-keyring-store`, and
  `dbus-secret-service-keyring-store` (`crypto-rust`). The public
  `secrets::{save_secrets_locally, delete_did_secret, TDKSharedState::load_secrets}`
  surface was unchanged — a `OnceLock`-guarded
  `keyring_core::set_default_store(...)` runs lazily on the first secret op
  and is a no-op if the host application has already registered its own
  default store.
- Bumped `rustls-platform-verifier` 0.6 → 0.7 for the upstream patch line.
- Retired the empty `messaging` Cargo feature. It only gated the
  `use_atm: bool` field on `TDKConfig` / `TDKConfigBuilder` while the actually
  meaningful gate lives on `affinidi-tdk` (which carries the
  `dep:affinidi-messaging-sdk` linkage). `use_atm` is now unconditionally
  present, matching `affinidi-tdk`'s already-unconditional read of it.

## [0.5.2] - 2026-04-18

and earlier

See workspace `git log` (versions before per-crate changelog).
