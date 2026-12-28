# Event Hubs

ARM namespaces, event hubs, consumer groups, authorization rules, and an AMQP 1.0 broker over TLS for official `azure-eventhub` SDKs and Azure CLI.

## Status

**lab.** Namespace, hub, consumer-group, and authorization-rule CRUD; shared AMQPS listener on `127.0.0.1:5671` (SASL `ANONYMOUS` + CBS `put-token`) and plaintext AMQP compatibility listener on `127.0.0.1:5672`; official `azure-eventhub` producer and consumer flows, retained per-partition event storage, `$management` properties, and strict Event Hubs auth. Stock Compose publishes `4599`, `5671`, and `5672`.

## Wire protocol

| Method | Path / endpoint |
|--------|-----------------|
| ARM namespaces | `/subscriptions/{sub}/resourceGroups/{rg}/providers/Microsoft.EventHub/namespaces/{name}` (plus subscription and RG lists) |
| Event hubs | `.../namespaces/{name}/eventhubs/{hub}` |
| Consumer groups | `.../eventhubs/{hub}/consumerGroups/{group}` |
| Namespace rules | `.../namespaces/{name}/authorizationRules/{rule}` and `.../listKeys`, `.../regenerateKeys` |
| Hub rules | `.../eventhubs/{hub}/authorizationRules/{rule}` and `.../listKeys`, `.../regenerateKeys` |
| Connection string | `GET .../namespaces/{name}/connectionString` |
| AMQPS | `amqps://127.0.0.1:5671` (SASL ANONYMOUS, CBS `$cbs`, `$management`, partitions/consumer groups) |
| AMQP plaintext | `amqp://127.0.0.1:5672` (compatibility; not used by SDK TLS path) |

Service Bus and Event Hubs share the same AMQP/AMQPS listeners and are multiplexed by target address and CBS token.

## AMQP 1.0 and authentication

- **TLS and ports:** the AMQPS listener reuses the lab CA and `listen.crt`. Trust `/_noctaxris-az/ca.pem` (or `/_lab/ca.pem` in strip mode) with `connection_verify=` on the client. Official `azure-eventhub` with TLS dials port `5671`; publish/map `5671:5671`. For a non-5671 AMQPS port pass `custom_endpoint_address="sb://127.0.0.1:<port>"` and `transport_type=TransportType.Amqp`. Plaintext fallback: connection strings carrying `UseDevelopmentEmulator=true` dial port `5672` without TLS.
- **Connection strings:** `Endpoint=sb://<host>/;SharedAccessKeyName=<rule>;SharedAccessKey=<key>` from namespace or hub rules (`EntityPath=<hub>` is appended for hub rules). `GET .../connectionString` requires `Microsoft.EventHub/namespaces/authorizationRules/listKeys/action` on the namespace; Reader is denied. Returned endpoints adapt to the listener: `sb://<host>/` for default AMQPS `5671`, an explicit port for a custom AMQPS port, and `UseDevelopmentEmulator=true` when only plaintext AMQP is enabled.
- **SAS rules and rights:** namespace rules apply to every hub in the namespace; hub rules apply only to their hub. Rights are `Manage`, `Send`, and `Listen`; `Send` allows producer attach/send, `Listen` allows consumer attach/pull, and `Manage` grants both. An optional `sp` claim further narrows the rule's rights. The CBS `put-token` `audience` must match the token's hub (and consumer group, when scoped) and an attached entity outside that scope is rejected.
- **CBS SAS validation:** prefers `TokenType=servicebus.windows.net:sastoken` and verifies the HMAC-SHA256 signature over URL-encoded and raw `sr`, the `skn` rule name, expiry, and entity scope against stored namespace/hub keys. Bare keys or malformed, expired, unknown-rule, wrong-key, and missing-scope tokens return 401. `disableLocalAuth=true` on the namespace rejects SAS/local authentication for that namespace with 401 even for valid keys.
- **AAD tokens:** clients using a `TokenCredential` request the Event Hubs scope (`https://eventhubs.azure.net//.default`; the token endpoint accepts `https://eventhubs.azure.net/.default`) and put the JWT through CBS (`TokenType=jwt`). The token `aud` must be strictly `https://eventhubs.azure.net`; ARM, Graph, missing, and mixed audiences are rejected on the data plane. Data authorization evaluates Event Hubs RBAC at the assigned scope and inherits it to child resources: **Event Hubs Data Sender** (`Microsoft.EventHub/namespaces/eventhubs/send/action`), **Event Hubs Data Receiver** (`Microsoft.EventHub/namespaces/eventhubs/receive/action`), and **Event Hubs Data Owner** (both), assignable at the namespace or hub scope. Owner and Contributor alone do not grant data actions. Namespace `disableLocalAuth` blocks SAS only; AAD continues to work.
- **Management and properties:** `$management` supports `READ` for `com.microsoft:eventhub` (name, creation time, `partition_ids`) and `com.microsoft:partition` (begin/last sequence number, last-enqueued offset/time, empty flag). Requests need an Event Hubs send or receive right on the hub; `security_token` is also validated when supplied without a cached CBS grant. Management connection without Open properties uses the `eventhubs` container id.
- **Container id:** the AMQP Open banner uses a realistic service id selected from the client family (`eventhubs` or `servicebus`), never the emulator product name. Set `NOCTAXRIS_AZ_AMQP_CONTAINER_ID` to override (see [configuration.md](../configuration.md)).

## Event Hubs operations

- **Namespaces:** PUT/PATCH/GET/DELETE plus RG and subscription lists; persist `properties` including `disableLocalAuth`, `retentionInDays`, and `sku`; GET returns `provisioningState: "Succeeded"`. Namespace names shared across resource groups stay isolated by ARM row.
- **Hubs:** PUT/PATCH/GET/DELETE and list with `partitionCount` (default 4, valid 1-32) and `messageRetentionInDays` (from hub or namespace `retentionInDays`).
- **Consumer groups:** list/PUT/GET/DELETE. `$Default` is always present on every hub and cannot be deleted (409); named groups are addressable as `/ConsumerGroups/<name>`.
- **Authorization rules:** list/PUT/GET/DELETE for namespace and hub scopes, plus `POST .../listKeys` and `.../regenerateKeys` (`PrimaryKey`, `SecondaryKey`, `Key`). Keys are generated and sealed at rest; list/get responses omit key material until `listKeys`. `RootManageSharedAccessKey` is seeded with full rights.
- **Producer flow:** sends single events and batches (`EventDataBatch`, AMQP batch message format `0x80013700`) with raw bytes, JSON, `content_type`, application properties, and optional partition key. Explicit partition targets pin the partition; a partition key hashes deterministically; otherwise writes distribute across partitions by count.
- **Consumer flow:** `$Default` and named consumer groups, partition discovery, and non-destructive retained reads for every consumer group. Events stay stored after delivery. Each consumer link advances its own in-memory cursor; a fresh link re-reads from its requested starting position. `receive` supports all-partitions or a specific partition.
- **Starting positions:** offset/sequence/enqueued-time selectors and `@latest` map to stored sequence cursors; `-1` / earliest includes retained history, `@latest` skips current history and receives only new events. Live polling delivers new events to receiver links with credit.
- **Delivery metadata:** deliveries are pre-settled (non-destructive) and include sequence number, offset, and enqueued-time annotations plus last-enqueued offset/sequence/time delivery annotations, preserved content type, and application properties. Partition and hub management reflect sequence progress and emptiness.
- **Retention:** `retentionInDays` is stored and reflected in hub properties; the lab keeps retained events in the data root without a background expiry purge.

## Management CLI examples

```bash
az eventhubs namespace show -g rg1 -n ns1 -o json
az eventhubs namespace list -g rg1 -o json
az eventhubs namespace list -o json
az eventhubs eventhub show -g rg1 --namespace-name ns1 -n events -o json
az eventhubs eventhub list -g rg1 --namespace-name ns1 -o json
az eventhubs eventhub create -g rg1 --namespace-name ns1 -n orders --partition-count 3 --retention-time-in-hours 24 -o json
az eventhubs eventhub consumer-group show -g rg1 --namespace-name ns1 --eventhub-name events -n '$Default' -o json
az eventhubs eventhub consumer-group list -g rg1 --namespace-name ns1 --eventhub-name events -o json
az eventhubs eventhub consumer-group create -g rg1 --namespace-name ns1 --eventhub-name events -n workers -o json
az eventhubs namespace authorization-rule list -g rg1 --namespace-name ns1 -o json
az eventhubs namespace authorization-rule keys list -g rg1 --namespace-name ns1 --authorization-rule-name RootManageSharedAccessKey -o json
az eventhubs eventhub authorization-rule create -g rg1 --namespace-name ns1 --eventhub-name events -n events-listen --rights Listen -o json
az eventhubs eventhub authorization-rule keys list -g rg1 --namespace-name ns1 --eventhub-name events --authorization-rule-name events-listen -o json
```

## Python SDK example

```python
from azure.eventhub import EventData, EventHubConsumerClient, EventHubProducerClient

conn = "Endpoint=sb://127.0.0.1/;SharedAccessKeyName=RootManageSharedAccessKey;SharedAccessKey=<key>;EntityPath=events"
with EventHubProducerClient.from_connection_string(conn, connection_verify="lab-ca.pem") as producer:
    producer.send_batch([EventData(b'{"temperature":21}', content_type="application/json")])

with EventHubConsumerClient.from_connection_string(
    conn, "$Default", eventhub_name="events", connection_verify="lab-ca.pem"
) as consumer:
    for partition_id in consumer.get_partition_ids():
        print(consumer.get_partition_properties(partition_id)["last_enqueued_sequence_number"])
```

For AAD, construct clients with `fully_qualified_namespace="127.0.0.1"`, `eventhub_name="events"`, and a `TokenCredential` that requests the `https://eventhubs.azure.net/.default` scope, then assign the Event Hubs Data Sender/Receiver/Owner role at the namespace. For a non-5671 AMQPS port add `custom_endpoint_address="sb://127.0.0.1:<port>"` and `transport_type=TransportType.Amqp`.

## Not implemented

- Kafka capture to Blob and Schema Registry
- Persistent consumer-group offsets/checkpoints/ownership and consumer-group rebalancing
- AMQP filters beyond the event starting-position selector
- Time-based expiry purge for retained events (`retentionInDays` is metadata)
- Premium/Standard throughput units, geo-disaster recovery, and dedicated clusters

## Emulator limits

- Loopback listeners by default
- Retained events and cursors are lab-process state backed by SQLite; per-link cursors reset on reconnect
- Legacy `/eventhubs/{ns}/hubs/{hub}/messages` and `/capturedEvents` HTTP routes remain only as internal root-only seed compatibility shims; they are not the player data-plane surface

## Verification / CLI smoke

```bash
# Create a namespace and hub through ARM (Bearer root or an app with Event Hubs ARM rights)
curl -s -H "Authorization: Bearer $NOCTAXRIS_AZ_ROOT_ACCESS_TOKEN" -X PUT \
  -H "Content-Type: application/json" \
  -d '{"location":"eastus","sku":{"name":"Standard","tier":"Standard","capacity":1},"properties":{"disableLocalAuth":false,"retentionInDays":1}}' \
  "https://127.0.0.1:4599/subscriptions/$NOCTAXRIS_AZ_SUBSCRIPTION_ID/resourcegroups/rg1/providers/Microsoft.EventHub/namespaces/ns1?api-version=2021-11-01"
# Point azure-eventhub at AMQPS :5671 with lab CA trust (or plaintext :5672 with UseDevelopmentEmulator=true)
```
