# affinidi-messaging-delivery

The reliable **messaging delivery layer** for the Affinidi messaging stack. It
sits just above the transports (`MessageTransport` in `affinidi-messaging-core`)
and turns "truthful send" into effectively-once delivery for delivery-critical
traffic, independent of the wire (DIDComm, TSP, REST).

It provides:

- `OutboxEntry` — a transport-independent unit of delivery-critical work, keyed
  by an idempotency key, with a lifecycle `Queued → Sent → Delivered |
  Unconfirmed | Failed`.
- `OutboxStore` — the storage abstraction (an in-memory store ships here;
  services back it with a durable store, e.g. fjall). State changes are
  guarded transitions, so concurrent loops never undo a settled outcome.
- `drain_once` / `drain_loop` — pick due entries, send them over a
  `MessageTransport`, mark `Sent` on hop-acceptance (and **stop re-sending** —
  the mediator owns redelivery), or retry with exponential backoff on failure.
- `MessagingService` — `send` / `request` / `subscribe` over one or more
  transports, with a single inbound dispatcher that acks each message once,
  after handoff.
- `confirmation_loop*`, `outbox_drain_loop` and `reap_loop` — settle and
  finally remove entries.

**Wiring matters.** `MessagingService::new` starts only the inbound dispatcher.
A `Guaranteed` send transmits nothing until the host spawns `drain_loop` over
`svc.primary_handle()`, and entries settle only with the confirmation,
outbox-drain and reap loops running too. The crate docs (`lib.rs`) carry a
complete, compiled wiring example.

A `Guaranteed` send under an idempotency key that already has an entry
transmits nothing and reports that entry's state; `MessagingService::retry`
re-queues a settled `Unconfirmed` or `Failed` entry.

On the receiving side an unsolicited application message from an
authenticated sender is recorded in an `InboxStore` before it is acked or
receipted, keyed by the sender, its idempotency key (delivery id) or message
id, and the payload digest. A re-sent copy of a recorded message is acked and
receipted again but not handed to subscribers a second time; an id reused for
different content is delivered as a message of its own. The inbox is bounded
per sender and in total (a message it refuses stays unacked at the mediator;
one whose id, thread id, sender or recipient is too long is acked and dropped),
and the service applies its retention itself. The default `InMemoryInboxStore`
lasts as long as the process; supply a durable store with
`MessagingService::with_inbox` and call `redeliver_pending` after subscribing
at startup so a receipt means the message survives a restart.

End-to-end delivery **confirmation** (`Sent → Delivered`) comes from three
sources:

- **Delivery receipts** (`messaging/receipt/0.1`). A sender asks for one by
  stamping the entry's idempotency key as the binding's delivery id (DIDComm
  `delivery_id` header, TSP envelope `deliveryId`). A `MessagingService` built
  `with_receipts` sends one for each message that asks, but only to a sender
  its `ReceiptPolicy` (`with_receipt_policy`) gives standing: an access control
  entry, or a relationship the node counts (VTI-TRN-061). Without a policy it
  sends none. Every service settles an entry on a receipt from that entry's
  recipient. The earlier
  `https://affinidi.com/delivery/1.0/receipt` body is still read.
- **Protocol replies** in the thread of a sent message.
- **Mediator status** (`messaging/message/status`), only for an entry whose
  recipient shares the sender's mediator (`DeliveryScope::Local`). A
  `Relayed` entry is never polled: the sender's mediator relayed it away and
  cannot answer for it.

When the window closes with no evidence, a relayed entry whose recipient is
not known to send receipts (`ReceiptReach`) settles `Unconfirmed` with
`UnconfirmedReason::NoEvidencePath` and is not escalated; every other entry
goes through the `ExpiryEscalator`.
