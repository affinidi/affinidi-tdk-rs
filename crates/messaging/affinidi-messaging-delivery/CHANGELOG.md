# Changelog

## [0.4.1] - 2026-12-31

The names in received messages, and what the default inbox keeps of them, are bounded

No public API change.

- **Changed: a message whose id or thread id is longer than 1,024 bytes, or whose sender or recipient
  is longer than 8,192, is acked and dropped.** It is not handed to subscribers, not recorded in the
  inbox, and gets no receipt. One log line a minute at most says so, without the text. This holds for
  every transport and every `InboxStore`. A Trust Task document id has at most 256 bytes and a
  delivery id 256 characters. The specifications set no limit for a thread id, so 1,024 bytes is
  this crate's own: keep the thread ids you choose within it. The reply to a `request` with a longer
  one is dropped too, so the request times out.
- **Changed: `InMemoryInboxStore` bounds what its records hold beside their payloads**, at 256 MiB, and
  an eighth of that for one sender. The oldest consumed records make room, as for `max_records`. With
  DIDs of 100 bytes and UUIDs as ids, `max_records` is still reached first. With DIDs of 6,000 bytes,
  as post-quantum `did:peer` ones can have, about 5,400 records fit in place of 100,000, and about 680
  from one sender in place of 10,000. Copies are then recognised for a shorter time, and a sender with
  that many messages waiting for a subscriber is refused earlier; what is refused stays at the
  mediator.
- **Changed: unknown senders together hold at most half of an `InMemoryInboxStore`** (or
  `unknown_max_pending` records, where that is more), so what known senders sent is still recognised as
  a copy however many others write. A service without a `SenderClassifier` counts every sender as
  known.

## [0.4.0] - 2026-12-22

Receipts go only to senders with standing, charged to their resource bound (VTI-TRN-061, VTI-TRN-029)

Breaking (behaviour, R3.6): **a service built `with_receipts` sends no receipts until a
`ReceiptPolicy` is installed.** Before this release it sent a receipt to any sender the
transport authenticated. VTI-TRN-061 limits receipts to a sender that holds an access
control entry at the receiver, or is a party with which the receiver or its principal holds
a relationship VTI-NTF-030 or VTI-NTF-034 counts. A receipt tells its sender when this node
is online, so a sender with no standing does not get one.

- **Added: `ReceiptPolicy`** (`has_standing(sender)`, and `charge(sender)`, which accepts by
  default), **`MessagingService::with_receipt_policy(policy)`** and
  **`RECEIPT_POLICY_TIMEOUT`** (500 ms).
  - The dispatcher asks the policy on the receipt's own task, after the message is held and
    deduplicated and before anything is packed. It asks about the transport-authenticated
    sender only.
  - `has_standing` is asked first. For a sender with standing, `charge` then charges the
    receipt to the VTI-TRN-029 bound on that sender, and a `false` declines it.
  - No policy, a refusal, or no answer within the timeout means no receipt. The message is
    still delivered and acked exactly as before.
- **Added: `AllowList` implements `ReceiptPolicy`**: the senders on the list have standing,
  compared exactly.
- **Migrating.** Install a policy backed by the node's access control entries and
  relationships:
  `MessagingService::with_receipts(t, outbox, packer).with_receipt_policy(policy)`.
  An allow-all policy restores the old behaviour, which VTI-TRN-061 no longer permits:

  ```rust
  struct AnySender;
  #[async_trait::async_trait]
  impl ReceiptPolicy for AnySender {
      async fn has_standing(&self, _sender: &str) -> bool { true }
  }
  ```
- A sender's outbox entries are not affected by this change. A peer that does not get a
  receipt settles its entry by its own window (`Unconfirmed`, or whatever its escalator
  decides).
- Docs: receipt doc comments cite TSP binding 0.3 §2.1 (TSP Release 1.0) in place of 0.2.

## [0.3.5] - 2026-12-02

moves to affinidi-did-common 0.6

Patch: affinidi-did-common is used privately (`scid::same_reference`,
`strip_scid_src`), no type of it is in this crate's API. Part of the coordinated breaking release that removes deprecated and dead API (#1200, #1201, #1202, #1203): affinidi-crypto 0.5, affinidi-secrets-resolver 0.7, affinidi-did-common 0.6, affinidi-data-integrity 0.10, affinidi-messaging-didcomm 0.17, affinidi-oid4vc-core 0.2, affinidi-did-resolver-cache-sdk 0.10, affinidi-messaging-sdk 0.54 and affinidi-tdk 0.53 move together (with their cascades); a crate that mixes two generations does not compile.

## [0.3.4] - 2026-11-17

moves to affinidi-did-common 0.5

Patch: affinidi-did-common is used privately (`scid::same_reference`,
`strip_scid_src`), no type of it is in this crate's API. Part of the coordinated breaking release of #1143 and #1166: affinidi-crypto 0.4, affinidi-encoding 0.2, affinidi-secrets-resolver 0.6, affinidi-did-common 0.5, affinidi-did-resolver-traits 0.2, affinidi-did-web 0.2, affinidi-did-resolver-cache-sdk 0.9 and affinidi-data-integrity 0.9 move together; a crate that mixes two generations does not compile.

## [0.3.3] - 2026-11-16

A stalled subscriber no longer holds the dispatcher; a partial handoff is
re-offered only to the subscribers that missed it; an admission policy for
unknown senders (#1168)

- **Per-subscriber waiting, off the dispatcher.** Each `subscribe()` stream
  now has, in front of its queue, a bounded wait queue (64 offers) served by
  a task of its own, which waits up to `SUBSCRIBER_SEND_TIMEOUT` (10 s) for
  room. The dispatcher puts a message straight into a queue with room and
  never waits: a subscriber that stops reading no longer delays request
  replies, receipts or the other subscribers. A message is still acked and
  receipted only once every live subscriber it was offered to has taken it,
  so a message whose handoff waits on a subscriber is acked from that
  subscriber's task, after the dispatcher has moved on (acks can complete out
  of arrival order). A subscriber whose wait queue is full misses the message
  at once, as one whose wait ran out does. `subscribe()` must now be called
  inside a Tokio runtime to get the wait (outside one, a full queue misses at
  once; nothing is lost).
- **Partial handoff is tracked per subscriber.** A message some subscribers
  took and some missed is still left unacked, but the subscribers that took
  it are recorded — in process, and on the record (new
  `InboxRecord::handed_to`, at most `MAX_HANDED_TO` ids) through the new
  `InboxStore::mark_handed_off` — and the mediator's copy, or
  `redeliver_pending`, is offered only to the live subscribers that missed
  it. `mark_handed_off` has a default that tracks nothing (`Ok(false)`), in
  which case a re-offer may still reach a subscriber that took the message;
  `InMemoryInboxStore` implements it, and
  `inbox::conformance::check_handoff_tracking` checks a store that does.
- **Admission policy for unknown senders.** New `SenderClassifier` (with
  `AllowList`), `SenderClass`, `InboxAdmission`,
  `InMemoryInboxStore::with_admission`,
  `MessagingService::with_sender_classifier`, `CLASSIFY_TIMEOUT`,
  `InboxRecord::sender_class`/`with_sender_class`,
  `InboxRefusal::UnknownSenders` and
  `inbox::conformance::check_unknown_sender_admission`. With a classifier
  installed, a sender it calls `Unknown` (no established relationship, not on
  an allow-list) is held to a lower per-sender quota (default 100 records /
  1 MiB pending) and all unknown senders share a sub-cap (default 10 000
  records / 16 MiB pending), so cheap identities cannot fill the store's
  total bound and starve known senders. A refusal leaves the message unacked
  at the mediator. The classifier runs on the dispatcher bounded by
  `CLASSIFY_TIMEOUT` (500 ms; one that does not answer counts the sender as
  unknown). Without a classifier every sender is `Known` and nothing changes.
  Records persisted before this release deserialize as `Known` with an empty
  `handed_to`.

## [0.3.2] - 2026-11-15

Inbox: a receipt means the message is recorded, and re-sends are not delivered twice (#1140)

- **New `inbox` module: `InboxStore`, `InMemoryInboxStore` (with
  `InboxLimits`), `InboxRecord`, `InboxKey`, `InboxState`, `Recorded`,
  `InboxRefusal`, `InboxRetention`, `InboxReapReport`, `InboxError`,
  `payload_digest`, `INBOX_REAP_INTERVAL`, and `inbox::conformance` checks
  for a store implementation** (under the `conformance` feature). The
  dispatcher records an unsolicited application message from a
  transport-authenticated sender **before** it acks the message (a delete at
  the mediator) and before it sends any receipt the message asked for. Keyed
  by the sender, its idempotency key (the delivery id it stamped) or, with
  none, the message id, **and the SHA-256 of the payload**.
- `MessagingService::with_inbox(store)` replaces the default
  `InMemoryInboxStore` (call it before the first `subscribe()`);
  `MessagingService::inbox()` returns it; `with_inbox_retention` sets how long
  records are kept; `MessagingService::redeliver_pending()` hands records that
  were recorded but never taken — a process that stopped with them buffered —
  to the current subscribers. Call it after subscribing at startup.

**Behaviour (R3.6):**

- **Receiver-side dedup.** A copy of a recorded message — a sender's re-send
  or rebind under the same idempotency key with the same content, a mediator
  redelivery — is acked and receipted again (the sender evidently missed the
  first receipt) but **not** handed to subscribers when the record is consumed
  or the message is still queued to a subscriber in this process. **An id
  reused for different content is not a copy**: it is recorded and delivered
  (and receipted) as a message of its own, and the reuse is logged at warn.
  Not covered: messages without an authenticated sender, relationship-control
  messages, replies handed to a `request` waiter, and a message that reached
  some subscribers' queues but not all (left unacked and offered to every
  subscriber again, as before).
- **The dedup decision is atomic in a process.** The key is claimed in flight
  before the inbox is asked, so two copies handled at once (or a copy and
  `redeliver_pending`) cannot both be queued; a copy whose twin is still being
  recorded is left unacked rather than receipted unrecorded. A record leaves
  the in-flight set only after the store has marked it consumed, so a consumed
  message is never queued again.
- **Receipt ⇒ recorded.** An inbox that cannot record leaves the message
  unacked, unreceipted and undelivered, for the mediator to offer again. With
  the default in-memory inbox, "recorded" lasts for the life of the process;
  supply a durable `InboxStore` for a receipt to survive a restart.
- **The inbox is bounded** (a remote sender must not be able to grow it).
  `InMemoryInboxStore` limits pending records and pending payload bytes per
  sender (defaults 1 000 and 16 MiB) — so one sender cannot starve the others
  — and records and pending bytes in total (100 000 and 128 MiB), evicting
  the oldest consumed records first. A message the store refuses
  (`Recorded::Refused`) is left unacked and unreceipted at the mediator
  (backpressure), logged at warn at most once a minute. `mark_consumed` drops
  the stored payload; the record keeps the key and digest for dedup. Durable
  stores must meet the same contract (`InboxStore` docs, `conformance`).
- **Retention is applied by the service**, every `INBOX_REAP_INTERVAL` (60 s),
  per `InboxRetention`: consumed records after 7 days (the dedup window — a
  copy arriving later is delivered again); pending records never acked after
  1 day (the mediator still holds them); pending records that **were** acked
  — they exist nowhere else — are logged at error once overdue and kept until
  consumed, or until `acked_pending_max_age` if set.
- A record is consumed once a subscriber it was queued to has taken it from
  its `subscribe()` stream and every other one has taken it or been dropped: a
  subscriber that goes away no longer pins it. `redeliver_pending` hands one
  record over at most 3 times per process, then logs at error and leaves it.
- Corrected the docs that said the layer does not deduplicate inbound
  messages (`lib.rs`, `README.md`, `OutboxEntry::idempotency_key`,
  `drain::SEND_TIMEOUT`, `subscribe`, `with_receipts`, the receipt module).
- Unchanged and tracked in #1168: a subscriber whose queue is full holds the
  single dispatcher for up to `SUBSCRIBER_SEND_TIMEOUT` (10 s) per message.

## [0.3.1] - 2026-11-15

Workspace lint and dependency housekeeping. No API or behaviour change.

- Dependency versions now come from the root `[workspace.dependencies]`
  for the external crates shared by five or more workspace members
  (#1070). The published manifest still names concrete requirements; the
  resolved dependency graph and every feature selection are unchanged.
- Workspace lints now include `unsafe_code = "deny"` (#1064).
- Minimum dependency requirements raised to versions already in use across the
  workspace (no new major/minor, Cargo.lock unchanged): `affinidi-did-common`
  0.4.5 -> 0.4.8, `affinidi-messaging-core` 0.1.12 -> 0.1.13.

## [0.3.0] - 2026-11-15

guarded outbox transitions, idempotent sends, backpressure instead of loss, settle-time retention

Breaking: see **API** and the behaviour notes. Requires the host to re-check
its handling of `Sent` and of `subscribe()` (R3.6).

**Outbox state changes are guarded (#1022).** `OutboxStore::transition(key,
expected, change)` applies a change only if the entry is in one of the
`expected` states, atomically in `InMemoryOutboxStore` (default: `get`, check,
`put`). Every state change the layer makes goes through it — the drain, the
confirmation sweep, the status/listing poll and `confirm_delivered` — so a
task holding a stale snapshot across a slow escalation or poll can no longer
overwrite a `Delivered` with `Failed` or `Unconfirmed`. Terminal states are
absorbing. `ConfirmReport::superseded` counts entries the sweep found changed.

- **Behaviour:** `confirm_delivered` / `confirm_delivered_by` now settle a
  `Queued` entry as well as a `Sent` one. Evidence that arrived while the
  drain's send was in flight was dropped before; the drain's own `Queued →
  Sent` step now leaves such an entry `Delivered`.

**Sends are idempotent (#1021).** `MessagingService::send` / `send_via` with
`Guaranteed` enqueue with `OutboxStore::insert_if_absent`: a send under a key
that already has an entry neither replaces it nor transmits it again, and
reports its state. Before, it reset a `Sent` or `Delivered` entry to `Queued`
and sent it again. `MessagingService::retry(key, deliver_by)` is the explicit
way to re-send a settled `Unconfirmed` or `Failed` entry.

**Subscribers get backpressure, not loss (#1020).** `subscribe()` streams are
now bounded per-subscriber queues instead of a shared 256-slot `broadcast`
ring. A message is acked (deleted at the mediator) and receipted only once
every live subscriber's queue has taken it; when one is full the dispatcher
waits up to 10 s, then leaves the message unacked for redelivery (counted in
`AckStats::no_consumer`). Before, a slow subscriber lost the oldest messages
*after* they had been acked. While it waits, the dispatcher handles nothing
else. A subscriber that took a message left unacked sees it again on
redelivery. Receipts were already sent only after handoff (0.2.0).

**Expiry is enforced for every queued entry (#1023).** The confirmation sweep
now fails `Queued` entries past `deliver_by_ms` that the drain never reaches —
pinned to a transport that is gone, deferred past their deadline, or waiting
behind an ordered head — via the new `OutboxStore::expired_queued`
(`ConfirmReport::expired_queued`). A queue-full `Retry-After` is capped at
`QUEUE_FULL_MAX_WAIT` (10 min) and never defers an entry past its own
deadline.

- **Behaviour:** an ordering key is now a FIFO of **hop-acceptance**: the next
  entry is released once the previous one is `Sent`, not once it is confirmed.
  Before, each ordered message waited out its predecessor's whole delivery
  window, and followers could fail without one attempt.
- Same-millisecond entries now drain in enqueue order
  (`OutboxEntry::enqueue_seq`, `#[serde(default)]`), not idempotency-key order.

**Retention runs from settlement (#1025).** `OutboxEntry::settled_at_ms`
(`#[serde(default)]`) is set on every terminal transition, and the reap
measures `TERMINAL_RETENTION` from `OutboxEntry::settled_basis_ms()` — the
settle time, or `max(created_at_ms, deliver_by_ms)` for entries settled
before this field existed. A long-window entry is no longer reaped the moment
it settles, so `delivery_state` keeps reporting its outcome.

**API.**
- `Sent` variants carry the idempotency key: `Accepted { idempotency_key:
  Option<Key> }` (`None` for `BestEffort`), `Delivered { .. }`, `Unconfirmed {
  .. }`, and new `Failed { .. }`; `Sent::idempotency_key()`. A `Guaranteed`
  send with no key now returns the generated one, so `delivery_state` and
  `confirm` can be used for it. `Sent::Accepted` patterns must become
  `Sent::Accepted { .. }`.
- `OutboxStore`: new defaulted `insert_if_absent`, `transition` and
  `expired_queued`; `terminal_before` is now keyed on settle time. A durable
  store SHOULD override all three new methods; the trait docs say how.
- `OutboxEntry`: new `enqueue_seq` and `settled_at_ms`; `settled_basis_ms()`.
- `ConfirmReport`: new `expired_queued` and `superseded`.
- New re-exports: `Transition`, `ReapReport`, `TERMINAL_RETENTION`,
  `reap_loop`, `reap_terminal`. New `drain::QUEUE_FULL_MAX_WAIT`.
- The loops share one clock helper; a clock before the Unix epoch skips the
  pass (and refuses a `Guaranteed` send) instead of acting on time `0`.

**Docs (#1026, #1020).** The crate docs and README describe the current
module set and carry a compiled wiring example: `MessagingService::new` starts
only the dispatcher, and a `Guaranteed` send transmits nothing until the host
spawns `drain_loop`, with the confirmation, outbox-drain and reap loops for
settling. Corrected claims: the layer does not deduplicate inbound messages; a
lost receipt is not "self-healing" without an escalator that re-sends;
`subscribe()` is not "at-least-once after the ack"; an ordering key does not
mean parallel draining for unordered entries.

**Not done here** (follow-up #1140): durable inbound handoff — an inbox store or an
application-driven ack — so that a receipt means "persisted", and receiver-side
deduplication on the idempotency key.


## [0.2.0] - 2026-11-14

receipts on request, as `messaging/receipt/0.1`; relayed sends are not polled and settle unconfirmable

Implements the delivery-receipt and evidence-path requirements of the VTI
specification (VTI-TRN-042 as amended, VTI-TRN-060 – VTI-TRN-064) and the
`messaging/receipt/0.1` Trust Task. Breaking: see below.

**A relayed send is not polled.** A message the sender's mediator relays to
the recipient's own mediator leaves it at once, so `messaging/message/status`
could only ever answer `unknown` for it, every ten seconds for the whole
window.

- `OutboxEntry::scope` (`DeliveryScope`): `Local`, `Relayed` or `Unknown`.
  The drain sets it when an entry is first sent, from
  `MessageTransport::delivery_scope`, unless the caller set it with
  `OutboxEntry::with_scope`. Bounded by `SCOPE_TIMEOUT` (10 s); a scope not
  established stays `Unknown`.
- The status poll and the outbox-listing fallback skip `Relayed` entries
  (VTI-TRN-064: a sender must not poll for evidence it has established is
  unavailable). `Local` and `Unknown` entries are polled exactly as before, so
  a recipient on the same mediator that sends no receipts still confirms by
  status.
- `OutboxEntry::hop_id` is still recorded for a relayed DIDComm entry: it is
  the id the recipient's mediator stores the message under, which a
  `messaging/wake/request` names. `MessagingService::outbox_entry` reads it.

**An unconfirmable delivery is recorded as one, not escalated.**

- `OutboxEntry::unconfirmed_reason` (`UnconfirmedReason`): `WindowPassed` (a
  path that could have produced evidence stayed silent) or `NoEvidencePath`.
- When a `Relayed` entry's window closes with no receipt, and its recipient is
  not known to send receipts, it settles `Unconfirmed` with `NoEvidencePath`,
  logged at `info`, and the `ExpiryEscalator` is not asked (VTI-TRN-042, as
  amended). `ConfirmReport::unconfirmable` counts these; they are also counted
  in `unconfirmed`.
- `ReceiptReach` remembers recipients whose receipts settled one of this
  service's deliveries, for a stated period (30 days by default). For those,
  a missing receipt is silence and escalation applies as before.
  `MessagingService::receipt_reach` returns the one its dispatcher fills;
  pass it to `confirmation_loop_with_reach` / `sweep_confirmations_with_reach`.
  `confirmation_loop_with` / `sweep_confirmations_with` use an empty one.

**Receipts are requested, and sent as `messaging/receipt/0.1`.**

- A service built `with_receipts` now sends a receipt only for a message that
  asks for one with a delivery id (`Inbound::delivery_id`), only to the sender
  the transport authenticated, only after the message was handed off, and over
  the transport it arrived on (VTI-TRN-061). It used to send one for every
  unsolicited message with a thread id; a thread id is no longer a request.
- The receipt is the `messaging/receipt/0.1` Trust Task, `confirms` the
  delivery id. `ReceiptPacker::pack_receipt` now takes a `ReceiptRequest`
  (`to`, `from`, `confirms`, `protocol`) and returns a `PackedReceipt`:
  `Packed(bytes)` for the delivery layer to send, or `Sent` when the packer
  sent it itself. `affinidi-messaging-sdk` provides `AtmReceiptPacker`.
- On receive, both forms settle an entry, under the same rules (VTI-TRN-062,
  VTI-TRN-063): the Trust Task form (`RECEIPT_TASK_TYPE`, read from a DIDComm
  envelope `body`, a TSP envelope `document`, or bare) and the earlier
  `RECEIPT_TYPE` body. A receipt is never answered.
- A sender asks for a receipt by stamping the entry's idempotency key as the
  delivery id, so a receipt settles that entry.

**Breaking changes.**

- `OutboxEntry` is `#[non_exhaustive]` and has two new fields (both
  `#[serde(default)]`, so stored entries load unchanged). Build one with
  `OutboxEntry::new` and the `with_*` builders.
- `Escalation::Rebound` has a new `scope` field.
- `ReceiptPacker::pack_receipt` has a new signature (above).
- A service built `with_receipts` no longer receipts messages that did not
  ask. No released packer existed, so no deployment sent receipts before.
- Requires `affinidi-messaging-core` 0.1.12.

## [0.1.23] - 2026-11-12

a listing drain is not a delivery; bounded inbound queue and drain sends

**The outbox listing no longer settles `Delivered`.** Without the mediator's
receipts, `poll_outbox_drain` settled a `Sent` entry `Delivered` when its hop
id, once seen in the sender's outbox listing, was no longer there. The
mediator removes a message from that listing when the recipient collects it
and also when it expires, so an expiry was recorded as a delivery. The same
fallback also ran whenever the status call failed for any reason. Now:

- An entry that leaves the listing after being observed stays `Sent` and is
  counted in the new `DrainPollReport::drained`. It settles by its window
  (`Unconfirmed`, or whatever an `ExpiryEscalator` decides). `Delivered` comes
  only from a layer receipt, an in-thread reply, or the mediator's
  `Collected` status.
- If the status call answers the first batch and then gives no signal or
  fails, the batches already settled are kept and reported, and the rest wait
  for the next poll. Before, the whole pass fell back to the listing (or
  returned the error) and the settled batches went unreported.
- The conformance suite's outbox-drain check now expects `Sent`, then
  `Unconfirmed` at the window.

**Inbound queue and drain bounds.**

- The queue between the transports and the dispatcher holds at most 1024
  messages. When it is full, each transport's forwarder waits for room before
  reading the next message, so the rest stay unacknowledged at the transport's
  source. The forwarder drops nothing. (The `subscribe` buffer after the ack
  is unchanged and can still lag a slow consumer.) The first wait of each stall is logged at
  `warn`. Before, the queue grew without limit while the dispatcher was slow.
- A `request` / `request_via` whose caller stops awaiting it (a `select!`, an
  outer timeout, an aborted task) now removes its waiter. Before, the waiter
  stayed registered for the life of the service.
- Each drain send is bounded by `SEND_TIMEOUT` (30 s). A send that runs out of
  time is a failed attempt, retried with backoff (the receiver dedups on the
  idempotency key if it did arrive), and the destination's other entries are
  deferred to that retry (`DrainReport::deferred`) instead of each costing
  another timeout. Other destinations are still sent in the same pass. A
  timed-out entry waits at least `SEND_TIMEOUT` before its retry. If the same
  head entry times out again, the destination's next entry is tried once in
  that pass so one stuck message does not hold back the rest.
- Retry times (backoff, and a queue-full refusal's wait) count from when the
  attempt ended, not from the start of the pass.
- Send failures are no longer discarded. An entry's first failure is logged at
  `warn` with its cause, later ones at `debug`, and every failure in a pass is
  listed in `DrainReport::errors` (`SendFailure`: key, recipient, error,
  whether it is permanent). An entry `Failed` because its window closed while
  still queued is logged at `warn` with its attempt count.
- A send refused as too large (HTTP 413) settles `Failed` at once; resending
  the same bytes cannot succeed. Other failures are retried as before.
- The drain, confirmation and outbox-drain loops delay a missed tick instead
  of firing the missed ticks back to back.
- `receipt_key` reads an inbound payload in one pass, keeping only the
  fields a receipt can use, instead of parsing it up to three times.

**Behaviour change (R3.6).** On a mediator without `messaging/message/status`,
or when the status call fails, messages that were recorded `Delivered` from
the listing now settle `Unconfirmed` at their window; an `ExpiryEscalator`
sees them. A service that escalates by re-sending (such as a VTI push) will
send those messages again, so receivers must deduplicate on the idempotency
key, as at-least-once delivery already requires. A drain send that takes longer than 30 s is retried. A 413 fails
the entry at once instead of after its window. `DrainReport` and
`DrainPollReport` gain fields (both are `#[non_exhaustive]`); `SendFailure`
and `SEND_TIMEOUT` are new in `drain`. No signatures change.

## [0.1.22] - 2026-11-12

delivery evidence and replies count only from the addressed peer

A layer receipt or an in-thread reply settled an outbox entry `Delivered` by
idempotency key alone. Neither the sender of the evidence nor whether the
transport had authenticated it was looked at, so a message from any party that
carried an entry's key — as a receipt `confirms`, or as its thread id — settled
that entry, and the sweep stopped watching a message its recipient may never
have had. The dispatcher now settles an entry only on evidence whose
authenticated sender (`ReceivedMessage::sender` with `verified` set) is the
entry's `dest_did`, compared by DID with a `did:scid` `src` locator ignored.
Evidence from anyone else is consumed (receipts) or routed (replies) as before
but settles nothing.

The same applies to `request` and `request_via`: a waiter now takes only a
reply whose authenticated sender is the `to` the request was sent to. A message
in the thread from any other sender, or with no authenticated sender, goes to
`subscribe` and the waiter stays in place for the real reply.

A layer receipt is emitted only to an authenticated sender; a sender a message
merely names (a plaintext DIDComm `from`) no longer gets one.

`confirm_delivered_by(store, key, peer)` is new; `confirm_delivered` and
`MessagingService::confirm` are unchanged, for evidence the caller has already
tied to the recipient. The conformance suite's layer-receipt check now also
asserts that a receipt from another sender settles nothing.

**Behaviour change (R3.6).** A peer that answers from a DID other than the one
it was addressed by — a different identifier for the same party, or a relay
answering on its behalf — no longer settles the entry or completes the
request: the entry settles `Unconfirmed` at its deadline and the request times
out, with the reply delivered to `subscribe`. Consumers in this stack address
peers by the DID those peers answer from, so no change is expected for them.
No wire format changes.
## [0.1.21] - 2026-11-10

the receipt poll asks about long-waiting messages less often

`outbox_drain_loop` asked the mediator for `messaging/message/status` about
every `Sent` entry on every tick, `ceil(sent / 100)` requests per tick for as
long as the longest window ran. Entries whose recipient never collects — a
thirty-day removal notice to an identity that was reset — kept that up for the
whole window: one VTC with ~180 such entries sent a pair of status requests
every ten seconds, ~17,000 a day, which made up almost all of its mediator's
traffic (OpenVTC/verifiable-trust-infrastructure#2550).

The loop now paces each entry by how long it has waited (`StatusPacer`): every
tick for its first five minutes, then every minute to an hour, every ten minutes
to a day, and hourly after. An entry whose window closes within its period is
asked about every tick again, so a collection just before the deadline still
settles `Delivered` rather than `Unconfirmed`. With entries waiting and none
due, the loop asks nothing — not the outbox listing either.

**Behaviour change.** A long-waiting message's collection can settle up to its
period later than before (at most an hour, for one that has waited a day).
Pacing is in memory, so a restart asks about every entry once.
`poll_outbox_drain` is unchanged; `poll_outbox_drain_paced` and `StatusPacer`
are new.

## [0.1.20] - 2026-10-06

a slow ack no longer stalls inbound dispatch

**Behaviour change.** `ack_via_source` and the parked-ack retry pass now bound
each `MessageTransport::ack` to 10 s (`ACK_TIMEOUT`); a timed-out ack is parked
for the retry pass like any other failed ack. It used to be awaited without
limit on the single inbound dispatcher. An ack is a delete at the mediator,
queued behind whatever the transport's deletion path is doing — retrying a
rate-limited batch, say — so one slow delete stopped all dispatch behind it.
The socket stayed up and kept reading, but nothing more was handed off or
deleted: from the mediator's side the DID had stopped collecting, its inbox
filled, and every peer writing to it was refused `limits.queue.peer` once its
per-recipient quota ran out. A parked ack loses nothing; the retry pass settles
it.

Once an ack has run the full 10 s, the dispatcher parks acks without awaiting
them for 30 s (`ACK_SLOW_COOLDOWN`), so acks that keep resolving just under the
bound cannot throttle dispatch to one message per `ACK_TIMEOUT`; the retry pass
settles them off the dispatcher.

## [0.1.19] - 2026-09-26

delivery is settled on the mediator's receipt, not on the outbox draining

`poll_outbox_drain` inferred pickup from the sender's outbox: a hop-id seen
queued and later gone settled `Delivered`. That was wrong both ways.

**Collected messages produced no evidence.** A live recipient takes a message
within milliseconds, before the first poll has seen it queued. It was never
observed, so it never settled, ran out its window `Unconfirmed` — and an
escalator bound to another transport sent it again.

**Lost messages read as delivered.** The mediator removes a message the same
way when it expires or its account is removed. An entry observed queued and
then expired settled `Delivered`.

When the transport reports the mediator's receipts
(`MessageTransport::outbox_status`), they now settle each entry instead:
`Collected` → `Delivered`; `Discarded` or `Withdrawn` → `Failed`, so an
escalator can send it another way; `Queued` or `Delivered` → observed;
`Unknown` → left to its window. Receipts replace the inference rather than
supplement it — an entry the mediator answered for is never settled by the
outbox draining. A transport or mediator without receipts answers `None`, and
the outbox listing is used exactly as before. `DrainPollReport` gains `lost`.
See affinidi-tdk-rs#896.

## [0.1.18] - 2026-09-20

the drain backs off per destination, not per message

The drain discarded the send error entirely (`Err(_e)`), so a queue-full
refusal was handled as an ordinary failure: bump `attempts`, back off
exponentially, try again. Two things wrong with that.

**It punished the message for the relationship's condition.** `attempts` drives
exponential backoff to a 60s cap, so a peer whose queue clears in a minute left
its sender waiting far longer than it needed to, for a refusal the message did
not cause and could not fix.

**It re-learned the same refusal once per queued message.** Fifty entries for a
blocked peer meant fifty sends, fifty refusals and fifty store writes on every
tick — aimed at a mediator that is refusing precisely because it is already
holding too much. One refusal is enough to know the answer for the rest.

A queue-full refusal now defers its **destination** for the remainder of the
pass, scheduled by the server's `Retry-After` (30s when it sends none, matching
the mediator's own hint), with `attempts` left alone and `deliver_by_ms` still
the bound that stops it going on for ever.

`DrainReport::backpressured` counts these separately from `retried`, because the
remedy differs: a climbing `backpressured` beside a flat `retried` means a peer
has stopped collecting, not that the network is unhealthy.

The blast radius is respected — a destination refused with `limits.queue.peer`
does not hold up any other destination in the same pass. Deferring everything
because one peer stopped collecting is the failure the per-relationship gate
exists to prevent, and it would have been reintroduced here, client-side.

An ordinary transport failure keeps its previous behaviour exactly, and a
closed delivery window still outranks a full queue: an entry that can never be
delivered is `Failed`, not deferred.

## [0.1.17] - 2026-09-20

an ack that cannot be delivered is no longer dropped

An ack is a delete at the mediator, and the dispatcher issues it over the
transport the message arrived on. Two paths ended with no ack and no durable
trace of that: the source transport was **gone** (logged at `debug`, dropped),
or the ack call **failed** (logged at `warn`, dropped, no retry).

Neither loses the message — the mediator still holds it and offers it again on
the next pickup. But until that happens the message stays queued **against its
sender**, counting toward the sender's queue-depth limits. With those limits now
enforced on every path, a sender can be refused over messages its recipient
processed days ago. That is the shape reported upstream as an outbound queue
that never drained.

An undeliverable ack is now parked and retried on its own clock — not on
inbound traffic, since the transport that owes an ack is by definition the one
that has gone quiet. Retries are **same-transport-only**: a transport id names a
wire to a particular mediator, and an ack is a delete of a message id *at that
mediator*, so replaying it elsewhere would at best do nothing and at worst
delete an unrelated message sharing an id. A transport reinstalled under the
same id — the ordinary reconnect — is the same wire and settles the parked ack.

Bounded, and neither bound loses data: at most 4096 parked acks (past that the
**oldest** goes, being the one most likely already settled by a redelivery), and
an entry is abandoned after 5 minutes. Abandoning is safe for the same reason
the original bug was survivable — the mediator still holds the message. What is
not safe is doing it silently, so every abandonment is counted and logged.

New `MessagingService::ack_stats() -> AckStats`: `acked`, `deferred`, `settled`,
`abandoned`, `overflowed`, `no_consumer`, `pending`. Counters rather than
metrics because this crate keeps a deliberately small dependency set; a host
that scrapes Prometheus reads these and publishes them under its own names.

`abandoned` is the number that matters — each one is a message the recipient
handled that is still queued against its sender. `no_consumer` counts the
deliberate no-ack arm, which is the contract working rather than a failure, and
is counted for exactly that reason: a consumer that never subscribes otherwise
produces a steady climb and no other symptom until the recipient's queue fills.

Additive: no API removed, no behaviour change for a transport whose acks land.

## [0.1.16] - 2026-09-18

the outbox can be emptied

`OutboxStore` had no way to remove anything. `put` upserted, state moved
`Queued → Sent → Delivered | Unconfirmed | Failed`, and there it stopped — so an
outbox keyspace grew for the life of the deployment, and `due()` re-read and
re-decoded every entry ever written on every tick. The cost of draining rose
with everything that had already drained successfully.

Two additions, both defaulted so that a store which implements neither keeps its
previous behaviour exactly — this is **not** a breaking change:

- `OutboxStore::remove_if_terminal(key) -> bool` — deletes **only if** the entry
  is still terminal, atomically, and says whether it did. Conditional rather
  than a plain `remove` because the reaper works from a snapshot, and an entry
  can be re-queued between the read and the delete (CWE-367); a general delete
  would remove live work on a stale read. Re-reading first narrows that window
  without closing it, so the condition is evaluated where the delete happens,
  under whatever the store uses to make `put` atomic. Default: removes nothing.
- `OutboxStore::terminal_before(cutoff_ms)` — terminal entries created at or
  before the cutoff. Default: none.

A store opts into reaping by implementing both. Implementing `terminal_before`
without `remove_if_terminal` is the one incoherent pair, and it is visible
rather than silent: `ReapReport::skipped` counts entries the store offered and
then declined to remove.

Also `reap::{reap_terminal, reap_loop, TERMINAL_RETENTION, ReapReport}`. Terminal
entries are kept for the retention window (7 days, matching the mediator's own
`message_expiry_seconds` — a duplicate cannot arrive from a message the mediator
has already expired) rather than dropped on settle, because `idempotency_key` is
what makes at-least-once retry safe: delete it as soon as an entry settles and a
retry arriving afterwards reads as new work.

Only terminal entries are ever eligible. A `Queued` entry is unfinished work and
a `Sent` one is still awaiting evidence, and age does not make either
disposable.

`reap_loop` skips a pass and logs when the system clock cannot be read, rather
than defaulting the cutoff to 0: the cutoff decides which records are destroyed,
and a silent fallback means that decision gets made on a bad reading with
nothing to show for it.
## [0.1.15] - 2026-09-16

build `Inbound` through its constructor

`Inbound` is `#[non_exhaustive]` as of `affinidi-messaging-core` 0.1.8, so the
conformance harness and the service tests construct it with `Inbound::new`
rather than a struct literal. No behavioural change.

## [0.1.14] - 2026-08-16

**A message no consumer received is no longer acked.** An ack is a delete at the
mediator, so acking an undelivered message destroys it — and the dispatcher was
acking unconditionally, including when `subscribers.send` had just reported that
nobody was listening. This is the contract `Inbound` documents ("only **after**
the message is durably handed off … never ack-before-handoff") and the one the
SDK's transport adapter sets `auto_delete = false` to honour; the layer was the
piece not keeping it.

The window is small and its consequences are not: no subscriber is installed for
a moment at startup and again on the way down, and what arrives in that window is
whatever the peer happened to send — a membership credential, a join verdict.
Downstream this surfaced as OpenVTC joins stuck `Pending` forever with clean logs
on both sides (OpenVTC/openvtc#221), because the only record was that nothing
happened.

- **Ack is now conditional on handoff.** `broadcast::send` returns `Err` when
  there are no subscribers; that is the signal. An unacked message stays at the
  mediator and is offered again on the next pickup, which is exactly what the
  contract is for.
- **A reply whose waiter died falls through to subscribers.** A caller that timed
  out leaves a dead `oneshot`; the reply used to be swallowed by it and acked
  anyway. It is still application traffic, so it now goes to `subscribe()` and is
  acked only if someone takes it.
- **A lagging subscriber is reported at `error!` instead of skipped in silence.**
  Overwritten messages are unrecoverable — the dispatcher acked them on the way
  in — so this is the one lossy step left in the inbound path, and it was also
  the only one with no trace. The count of lost messages is now named.
- `SUBSCRIBE_BUFFER`'s note claimed "at-least-once, dedup on the key". That holds
  for redelivery *before* an ack; this buffer sits after one. Corrected.

3 new tests (61 total).

## [0.1.13] - 2026-08-08

Dependency-pin bump only; no API or behaviour change.

- Track `affinidi-messaging-core` 0.1.6, which adds `Protocol::DIDCommV1` for
  the new `affinidi-messaging-didcomm-v1` crate and makes `Protocol`
  `#[non_exhaustive]`. This crate's exact-patch pin has to move in lockstep.
  Nothing here matches on `Protocol`, so no code changed.

## [0.1.12] - 2026-07-26

- **`MessagingService` is now usable multi-identity**, where each transport *is* a
  sender identity (one per persona / agent DID) rather than an alternative wire to
  the same peer. The multi-transport core from 0.1.10 already supported holding N
  of them; what was missing was outbound selection, drain routing, and a truthful
  per-transport status. Additive; 11 new tests (58 total).
  - **`send_via(transport_id, to, packed, delivery)`** — the outbound counterpart
    of 0.1.11's `request_via`. `send` routes to the primary, which is correct when
    transports are interchangeable wires and wrong when the transport determines
    the proven sender. `BestEffort` sends over the named transport; `Guaranteed`
    pins the outbox entry to it.
  - **`OutboxEntry::via: Option<String>`** (+ `with_via`) — the transport an entry
    **must** drain over. `None` keeps today's behaviour and is what makes mediator
    migration work: an unbound entry follows `promote` to the new primary rather
    than being pinned to the mediator current when it was enqueued. `Some(id)` is
    for the identity case, where draining entry A over identity B's socket would
    send it from the wrong sender — which the recipient authenticates and the
    mediator ACL judges.
  - **`drain_once_via` / `drain_loop_via`** — the per-identity drain. Over one
    shared store, every entry is claimed by **exactly one** drain: an unbound entry
    by `drain_once`, a pinned entry by the `_via` drain naming it. Nothing
    double-sends and nothing is orphaned.
  - **`transport_states()` / `transport_state(id)`** — per-transport live
    `ConnState`. `status()`'s aggregate assumes transports are alternative wires to
    one peer, so its `Degraded` means "a standby is down"; under multi-identity the
    same value would mean "one identity is offline", which is a different operator
    action. Rather than redefine `status()`, the per-identity view is its own
    accessor, and `status()` now documents the assumption it makes.
- **Behavioural change to `drain_once`, called out per R3.6:** it now **skips**
  entries with `via` set, leaving them to `drain_once_via`. No consumer is affected
  today — `via` is new and defaults to `None`, so every existing entry is still
  claimed by `drain_once` exactly as before — but a consumer that starts setting
  `via` must run a `_via` drain for those entries or they will sit queued until
  their delivery window settles them.
- `OutboxEntry` gains a field. `#[serde(default)]` keeps entries persisted by
  earlier versions loading (as unbound), and every known consumer constructs via
  `OutboxEntry::new`, so no `OutboxStore` implementation needs changing.

## [0.1.11] - 2026-07-18

- Add **`MessagingService::request_via(transport_id, …)`** — a correlated
  request/reply over a **specific** installed transport instead of the primary.
  The reply is awaited on the same merged inbound dispatcher (matched by thread
  id), so a service can round-trip-prove a **secondary** transport — e.g.
  trust-ping the VTA via a newly-added-but-not-yet-promoted mediator and await
  the pong — **before** `promote`ing it. `request` is refactored to share the
  same `request_over` core; behaviour unchanged. Additive; 1 new test (45 total).

## [0.1.10] - 2026-07-18

- **`MessagingService` is now multi-transport.** It holds N transports with
  runtime `add_transport` / `remove_transport` / `promote`, so a service (the
  VTA) can run its mediator lifecycle — migrate / rollback / drain — over the
  delivery layer instead of the framework's dynamic multi-listener model.
  - Every transport's `inbound()` is merged into the one dispatcher (each item
    tagged with its source transport); the dispatcher acks via the **source**
    transport, so a drained/removed mediator's in-flight messages still settle.
  - Outbound (`send` / `request` / the drain / receipt emit) routes to the
    **primary** transport; `primary_handle()` returns a `MessageTransport` that
    always follows the current primary, so `drain_loop(store, svc.primary_handle(),
    …)` survives a `promote`.
  - `status()` aggregates: `Connected` (primary + all up), `Degraded` (primary up,
    a secondary down — new `MessagingStatus::Degraded` unit variant), or
    `Disconnected` (no primary, or primary down).
  - **Fully backward-compatible**: `new` / `with_receipts` are unchanged (they
    install a single `"default"` primary) and stay non-async; all existing
    behaviour and tests are preserved. Additive; 6 new tests (44 total).

## [0.1.9] - 2026-07-18

- Add the **`MessageTransport` conformance suite** (`conformance` module, behind
  the `conformance` feature; design §11). Parameterized over the wire via a
  `ConformanceWire` factory + a `WireControl` surface: `run_all` drives the
  delivery layer over a fresh transport per case and asserts the seven
  guarantees — truthful send, connection-truth, demux, dedup, accept-then-die
  (→ `Unconfirmed`, never a false `Delivered`), outbox-drain (→ `Delivered`), and
  layer-receipt (→ `Delivered`). Ships an in-crate reference `MockWire` (the
  always-run baseline, e.g. the "REST-fallback"); a real wire (DIDComm now, TSP
  at phase 4) implements `ConformanceWire` to run the same suite. Additive,
  feature-gated (panicking assertions, off in a normal build).

## [0.1.8] - 2026-07-18

- **Fix: layer receipts carried over DIDComm are now recognised.** `receipt_key`
  parsed the transport `payload` directly as a `Receipt`, but the DIDComm
  transport sets `ReceivedMessage.payload` to the FULL plaintext message JSON
  (`Message::to_json()`), where the receipt lives under `body` — so the whole
  message never parsed as a `Receipt` and a layer receipt was silently ignored
  (§5a confirmation via `with_receipts` never fired). `receipt_key` now tries the
  payload as a receipt directly (a transport that surfaces the body, e.g. TSP)
  and falls back to extracting the DIDComm message `body`. Additive; 2 new tests.

## [0.1.7] - 2026-07-17

- Derive `Serialize`/`Deserialize` on `OutboxEntry` and `OutboxState` so a
  **durable** `OutboxStore` can persist entries (a service backing the outbox
  with an on-disk keyspace — the production path; the in-memory store is
  dev-only). Format-agnostic: JSON encodes `packed` as a byte array, CBOR/bincode
  compactly. Additive; no field or API change. 1 new roundtrip test.

## [0.1.6] - 2026-07-16

- Add **escalate-on-expiry** (§5a): when a `Sent` entry's delivery window passes
  with no evidence, the window passing is never a silent success — the sweep
  escalates it, visibly.
  - `ExpiryEscalator` trait + `Escalation` outcome: `Rebound { deliver_by_ms,
    hop_id }` (the escalator re-sent over an **alternate binding** — a dead
    mediator ≠ a dead peer — so re-arm the window and keep watching, `Sent`),
    `Failed` (no alternate — the delivery-critical send failed; **surface it**),
    or `Unconfirmed` (no evidence was ever possible — a truthful "we can't know").
  - `sweep_confirmations_with` / `confirmation_loop_with` apply the policy;
    `confirmation_loop_with` logs a **warning** tick whenever entries `Failed`
    (the operator-alert surface). `sweep_confirmations` / `confirmation_loop`
    are unchanged — the default policy settles `Unconfirmed`.
  - `ConfirmReport` gains `failed` and `rebound` counts (additive;
    `#[non_exhaustive]`).
  The concrete escalator — re-resolving the peer's DID document and re-sending
  over another transport/mediator — is wired by the service that owns the
  transports (lands with multi-transport / Phase 4); the layer applies the
  outcome. Additive. 4 new offline tests (34 total).

## [0.1.5] - 2026-07-16

- Add the §5a **protocol-reply** evidence source (the third §5a source, after
  layer-receipt and outbox-drain). An inbound message arriving *in the thread of*
  a `Sent` outbox entry — thread id matches its idempotency key — is proof the
  peer received the original `Guaranteed` send (you cannot reply in-thread to a
  message you never got), so the dispatcher settles that entry `Delivered` with
  no application ack of our own. Where the peer already replies (registry
  response, RPC, approver approve/deny), that reply *is* the receipt.
  - Consume-only, event-driven in the inbound dispatcher; needs no packer.
    Idempotent — a no-op when no `Sent` entry matches, and harmless when a layer
    receipt already confirmed the same entry. The reply is still delivered to the
    application as ordinary traffic.
  - A reply that confirms one of our own sends is **not** itself receipted (it is
    a reply, not a fresh `Guaranteed` push; its thread id is the original thread,
    not the reply's own key).
  Additive (dispatcher behaviour; no API change). 2 new offline tests (30 total).

## [0.1.4] - 2026-07-16

- Add the §5a **layer receipt** — the strongest delivery-confirmation evidence
  (`receipt` module). When the *receiving* layer durably persists an inbound
  message it emits a fire-and-forget receipt back to the sender; the *sending*
  layer recognises it and settles the matching outbox entry `Sent → Delivered`.
  Real end-to-end evidence for **every** `Guaranteed` message, one-way traffic
  included, with no application-protocol reply — and the only evidence that
  closes the mediator's power-loss window.
  - `Receipt` (a typed JSON body marked by `RECEIPT_TYPE`) + `receipt_key` /
    `receipt_of` recognisers; `ReceiptPacker` trait abstracts the crypto (like
    `OutboxStore` abstracts storage — a service/SDK wires in a DID-encrypting
    packer; the consume half needs none).
  - `MessagingService`: the dispatcher **consumes** an inbound receipt
    (`confirm_delivered`, never surfaced to the app; unknown key = no-op) —
    always active. `MessagingService::with_receipts(.., packer)` additionally
    **emits** a receipt for every unsolicited message it receives, echoing the
    thread-id correlation. A request reply is *not* receipted (it is its own
    protocol-reply evidence); a receipt is never receipted.
  Additive (new module + constructor; `new` unchanged); pulls `serde`/`serde_json`.
  8 new offline tests (28 total).

## [0.1.3] - 2026-07-16

- Add the §5a **outbox-drain** delivery-evidence source: `poll_outbox_drain` /
  `outbox_drain_loop` confirm a `Sent` entry `Delivered` when its `hop_id`
  **drains** from the transport's outbox (`MessageTransport::outbox_message_ids`,
  the "recipient took pickup" signal).
  - `OutboxEntry` gains `hop_id` (recorded on `Sent` from `SendReceipt::hop_id`)
    and `outbox_observed` — the latter guards against the mediator's eventual
    consistency: a hop-id absent right after send may simply not be indexed yet,
    so "absent" only counts as pickup **after** the id was observed present.
  - The drain now records `hop_id` on a hop-accepted entry.
  Additive; verified against a real mediator via the DIDComm adapter.

## [0.1.2] - 2026-07-16

- Add the end-to-end delivery **confirmation** state machine (§5a): the
  `Sent → Delivered | Unconfirmed` transitions a hop-accepted entry awaits.
  - `confirm_delivered(store, key)` — record evidence: `Sent → Delivered`
    (idempotent; a re-delivered receipt for an already-`Delivered` entry is a
    no-op).
  - `sweep_confirmations(store, now)` / `confirmation_loop` — settle any `Sent`
    entry whose delivery window expired without evidence to `Unconfirmed` (a
    truthful "we can't know", distinct from the drain's `Failed` for a `Queued`
    entry that never even hop-accepted).
  - `OutboxStore::awaiting_confirmation()` — the `Sent` entries the sweep checks
    (default returns none; `InMemoryOutboxStore` overrides it).
  - `MessagingService::confirm(key)` — the evidence entry point (called by a
    layer-receipt recognizer or a protocol-reply handler) — and
    `delivery_state(key)` to poll the outcome after a `Guaranteed` `send`.
  The *evidence sources* — the receiver auto-emitting a layer receipt, polling
  the mediator's own outbox for drain, and re-sending over an alternate binding
  on expiry — layer on top of this state machine (they need live-mediator
  interaction). Additive; fully offline-tested.

## [0.1.1] - 2026-07-16

- Add the `MessagingService` front-end and its single inbound dispatcher — the
  API services call, over one transport + outbox:
  - `send(to, packed, Delivery)` — `BestEffort` sends once (truthful `Err` if not
    transmitted); `Guaranteed` enqueues a durable outbox entry. Returns `Sent`
    (`Accepted` for now; `Delivered`/`Unconfirmed` land with §5a confirmation).
  - `request(to, packed, correlation_thid, timeout)` — send + await the reply
    correlated by thread id; concurrent requests never steal each other's replies.
  - `subscribe()` — a per-subscriber stream of inbound messages not claimed by a
    request waiter (at-least-once; dedup on the idempotency key).
  - `status()` — `MessagingStatus` read off the transport's live
    `connection_state()`, never a boot-time latch.
  - One dispatcher reads `inbound()` exactly once, demuxes by thread id, and
    **acks each message once after handoff** (never per-caller, never before
    handoff).
  Fully unit-tested over a mock transport (no mediator). Additive.

## [0.1.0] - 2026-07-16

Initial release — the durable outbox and its drain, the first increment of the
reliable messaging delivery layer (D1 Phase 2) over the `MessageTransport`
contract in `affinidi-messaging-core`.

- `OutboxEntry` + `OutboxState` (`Queued → Sent → Delivered | Unconfirmed |
  Failed`; `Sent` is hop-accept, **not** delivered).
- `OutboxStore` trait + `InMemoryOutboxStore`, with per-`ordering_key` FIFO
  gating in `due`.
- `drain_once` / `drain_loop`: send due entries over a `MessageTransport`, mark
  `Sent` on a truthful hop-accept (and stop re-sending — the mediator owns
  redelivery), retry with exponential backoff on failure, and settle `Failed`
  when the delivery window expires while still queued.

End-to-end confirmation (`Sent → Delivered`) and the `MessagingService`
front-end build on this in later increments.
