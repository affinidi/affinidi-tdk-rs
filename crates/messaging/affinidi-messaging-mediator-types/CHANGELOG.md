# Affinidi Messaging Mediator Types

## [0.2.0] - 2026-12-02

the deprecated admin-change ACL getter is gone (#1202)

**Breaking (R3.6).** Part of the coordinated breaking release that removes deprecated and dead API (#1200, #1201, #1202, #1203): affinidi-crypto 0.5, affinidi-secrets-resolver 0.7, affinidi-did-common 0.6, affinidi-data-integrity 0.10, affinidi-messaging-didcomm 0.17, affinidi-oid4vc-core 0.2, affinidi-did-resolver-cache-sdk 0.10, affinidi-messaging-sdk 0.54 and affinidi-tdk 0.53 move together (with their cascades); a crate that mixes two generations does not compile.

- **Removed: `Acls::get_access_list_mode_admin_change`.** Use `get_access_list_mode_self_change`.

## [0.1.4] - 2026-11-15

`MediatorACLSet`: `acl` is the single source of truth, on the wire too (#1141)

- The struct now holds only the packed `acl: u64`. The nineteen named flags it
  used to store (private fields, written only by the setters) are gone.
- **Serialize is unchanged on the wire:** the same JSON object, the same field
  names and order, each named flag now computed from `acl`, so a reader that
  takes the named flags (an older mediator, a UI) keeps working and always
  sees what `acl` enforces.
- **Deserialize reads `acl` alone** and clears unassigned bits 19-63, as
  `from_u64` does. The named flags are optional on input and ignored; a value
  whose flags disagree with its `acl` is read as `acl` says, and logged with
  the `tracing` feature. Before, such a value was accepted with both, and the
  flags a reader saw could contradict the ACL enforced. A value that has only
  `acl` is now accepted; one without `acl` is refused, as before.
- `Debug` shows `acl` only.
- `clock::Clock` documents why it is not `affinidi-tsp`'s `keystate::Clock`.

## [0.1.3] - 2026-11-15

Workspace lint and dependency housekeeping. No API or behaviour change.

- Dependency versions now come from the root `[workspace.dependencies]`
  for the external crates shared by five or more workspace members
  (#1070). The published manifest still names concrete requirements; the
  resolved dependency graph and every feature selection are unchanged.
- Workspace lints now include `unsafe_code = "deny"` (#1064).

## [0.1.2] - 2026-11-15

`MediatorACLSet::from_u64` clears unassigned bits

Bits 19-63 of an ACL value are unassigned and documented as "must stay zero",
but `from_u64` (and so `from_hex_string`) kept them, so two values enforcing
the same ACL compared unequal and the stray bits round-tripped. They are now
cleared (#1027). A value with only assigned bits is unaffected. `Deserialize`
still accepts whatever `acl` the JSON holds; that is tracked with the
`MediatorACLSet` wire-format follow-up (#1141).


## [0.1.1] - 2026-11-10

audit actions for DID multiplexing

Three new `AuditAction` values, so the mediator can audit what the
`messaging/mux/*` specs require it to:

- `mux_grant_revoke`: a grant was revoked (`messaging/mux/revoke`).
- `mux_revoke_all`: a member DID voided an epoch (`messaging/mux/revoke-all`).
- `mux_grant_suspend`: the unknown-key rule suspended a grant.

`AuditAction` is `#[non_exhaustive]`, so this is additive.

## [0.1.0] - 2026-10-13

the mediator protocol types, as a crate of their own

The `types` module of `affinidi-messaging-mediator-common` 0.17.6 (ACLs,
accounts, audit, message pickup, problem reports, `Clock`), as its own crate.
The mediator is moving to its own repository; this crate stays with the SDK as
the contract between the two, so neither repository depends on the other.

This release only publishes the crate. Nothing depends on it yet: the next
releases of `affinidi-messaging-mediator-common` (which re-exports it as
`types`) and `affinidi-messaging-sdk` switch to it, which a new crate has to be
on crates.io before they can.

`SystemClock` does not depend on mediator-common's `server`-gated `time`
helpers. It reads the system clock directly and falls back to 0 before the
UNIX epoch, as before; the error log for that fallback is behind the new
`tracing` feature.
