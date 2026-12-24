# Event Hubs

Status: **lab**

## Authz / authn

- ARM namespace, hub, and consumer group routes use Bearer plus RBAC (`Microsoft.EventHub/...`)
- HTTP `/eventhubs/{ns}/hubs/{hub}/messages` send requires Event Hubs or ARM `aud`, then root or Event Hubs Data Sender / Data Owner (`send/action`). Receive requires root or Event Hubs Data Receiver / Data Owner (`receive/action`). Owner/Contributor alone are denied. Missing Bearer is 401. Authz missing for non-root is 403.
- Message send/read and captured-event authorization is evaluated at namespace scope, `/subscriptions/{sub}/resourceGroups/{rg}/providers/Microsoft.EventHub/namespaces/{name}`. Assignments on the namespace work directly; resource-group and higher assignments inherit through the scope chain. Owner and Contributor stay denied data actions. Namespace names shared across resource groups are evaluated per row.
- `GET /eventhubs/{ns}/hubs/{hub}/capturedEvents` (and `.../capturedEvents/{id}`) requires Event Hubs or ARM `aud`, then root or Event Hubs Data Receiver / Data Owner (`receive/action`) at namespace scope. Captured payloads are keyed by the ARM namespace id, so receive on one namespace does not list events from a same-named namespace in another resource group. Graph `aud` and Subscription Reader are denied. Unauthorized directory tokens stay 403.

## Detailed actions

- ARM CRUD for namespaces, event hubs, and consumer groups
- `PUT` and `GET` namespace accept and persist a `properties` object, including `disableLocalAuth`, `retentionInDays`, and `sku` (a top-level `sku` is folded into `properties.sku`). `GET` returns the stored properties plus `provisioningState: "Succeeded"`.
- `POST /eventhubs/{ns}/hubs/{hub}/messages` enqueues a message (root or dedicated Event Hubs data roles); optional `?partition=` selects the partition.
- `GET /eventhubs/{ns}/hubs/{hub}/messages` is a non-destructive retained stream listing. It returns `{"value":[{"id":<int>,"partitionId":"...","enqueuedTime":"...","body":"<raw payload string>"}, ...]}` for all retained events on the hub, with optional `?partition=` filtering. Repeated reads never dequeue or remove events.
- `GET /eventhubs/{ns}/hubs/{hub}/capturedEvents` is a compatible non-destructive stream listing alias with the same receive authorization and optional partition filter. `.../capturedEvents/{id}` loads one stored event by id.
- Enqueue also copies the payload into the capture table.

## Not implemented

- Kafka capture to Blob; Schema Registry; full AMQP SDK parity (HTTP lab is primary)

## CLI smoke

```bash
curl -H "Authorization: Bearer $ROOT_TOKEN" -H "Content-Type: application/json" \
  -X PUT -d '{"location":"eastus","properties":{"disableLocalAuth":true,"retentionInDays":3}}' \
  "http://127.0.0.1:4599/subscriptions/$SUB/resourceGroups/rg/providers/Microsoft.EventHub/namespaces/ns1"
```

## Deferred depth

Richer AMQP entity mapping and Kafka remain deferred. Live `az eventhubs` smokes skip when `az` is missing.
