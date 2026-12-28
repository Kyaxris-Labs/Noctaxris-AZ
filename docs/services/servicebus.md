# Service Bus

ARM namespaces, queues, authorization rules, and a standard AMQP 1.0 broker over TLS for official `azure-servicebus` SDKs and Azure CLI.

## Status

**lab.** Namespace, queue, and authorization-rule CRUD; AMQPS on `127.0.0.1:5671` (SASL `ANONYMOUS` + CBS `put-token`); plaintext AMQP compatibility listener on `127.0.0.1:5672`. Stock Compose publishes `4599`, `5671`, and `5672`.

## Wire protocol

| Method | Path / endpoint |
|--------|-----------------|
| ARM | `/subscriptions/{sub}/resourceGroups/{rg}/providers/Microsoft.ServiceBus/namespaces/{name}` |
| Queues | `.../namespaces/{name}/queues/{queue}` |
| Namespace rules | `.../namespaces/{name}/authorizationRules/{rule}` and `.../listKeys`, `.../regenerateKeys` |
| Queue rules | `.../queues/{queue}/authorizationRules/{rule}` and `.../listKeys`, `.../regenerateKeys` |
| HTTP messages | `/servicebus/{ns}/queues/{q}/messages` (`?peek=1`, `?deadLetter=1`, `?sessionId=`) |
| AMQPS | `amqps://127.0.0.1:5671` (SASL ANONYMOUS, CBS `$cbs`, `$management`) |
| AMQP plaintext | `amqp://127.0.0.1:5672` (compatibility; not used by SDK TLS path) |

## AMQP 1.0 and authentication

- **Frames and encodings:** Open, Begin, Attach (standard source/target fields), Flow (standard handle/delivery-count/link-credit), Transfer with message sections (header, annotations, properties, application-properties, data/value), Disposition, Detach, End, Close, SASL mechanisms/init/outcome.
- **SASL/CBS:** `azure-servicebus` negotiates SASL `ANONYMOUS` over AMQPS, opens `$cbs` request/response links, and sends `put-token`. The emulator validates the token's HMAC over both URL-encoded (official SDK) and raw (legacy) `sr` resource URIs, checks `se`, resolves `skn` against namespace or queue authorization rules, and stores the per-connection grant. Invalid, tampered, expired, or cross-entity tokens never record a grant and surface as `amqp:unauthorized-access` (map the failed CBS completion to the entity link attach rejection so official SDKs report an authorization/auth error instead of generic `amqp:client-error`).
- **TLS:** the AMQPS listener reuses the lab CA and `listen.crt` (loopback, public URL host, and `*.servicebus.windows.net` SANs). Trust `/_noctaxris-az/ca.pem` (or `/_lab/ca.pem` in strip mode) with `connection_verify=` on the client.
- **Port model:** official `azure-servicebus` with TLS always connects to port `5671` (`Endpoint=sb://host/...` strips any port or defaults to 5671). Publish/map `5671:5671`; use `custom_endpoint_address` plus `transport_type=TransportType.Amqp` when dialing a non-5671 host port. Plaintext fallback: `Endpoint=sb://host:port/;...;UseDevelopmentEmulator=true` dials the given port without TLS.
- **Connection strings:** `Endpoint=sb://<host>/;SharedAccessKeyName=<rule>;SharedAccessKey=<key>` for namespace rules; queue rules append `;EntityPath=<queue>`. `GET .../connectionString` requires `Microsoft.ServiceBus/namespaces/authorizationRules/listKeys/action` on that namespace resource id, not the resource group. Reader is denied; Owner / Contributor / root succeed for a namespace in their scope.
- **SAS scope and rights:** entity-scoped `sr` tokens only authorize that queue; namespace-scoped `sr` tokens use the named rule's rights. `Listen` cannot send, `Send` cannot receive, and `Manage` grants both. A queue rule only authorizes its queue; a namespace rule authorizes entities in the namespace. An optional `sp` claim further restricts the rule's rights. Token scope must match the CBS audience and the attached entity.
- **Missing entities:** an authorized attach for a queue that does not exist is refused without creating it (`amqp:not-found`, description `MessagingEntityNotFound`). Unauthenticated/unauthorized attaches still fail with `amqp:unauthorized-access` before entity existence is revealed. HTTP `POST`/`GET /servicebus/{ns}/queues/{queue}/messages` for a missing queue returns HTTP 404 `MessagingEntityNotFound`.
- **HTTP messages:** `/servicebus/.../messages` still requires Service Bus `aud` (`https://servicebus.azure.net`) plus Service Bus data roles (Data Owner / Sender / Receiver) or root. Graph or any-Bearer alone is denied; SAS is not accepted on the HTTP message routes. `GET` supports non-destructive `?peek=1` and dead-letter filtering (`?deadLetter=1`).
- **Container id:** the AMQP Open banner uses a generic container id (`servicebus` by default), never the emulator product name.

## Queue operations

- Send and receive via AMQP with peek-lock and receive-and-delete modes.
- Sequence numbers are per queue/entity, start at 1, and remain monotonic across receives/deletes for that queue; separate queues in a namespace have independent sequences. Deleting and recreating a queue resets its sequence counter. `$management` peek/receive-by-sequence-number, settlement, and delivery annotations use these per-entity sequence numbers.
- Peek (`peek_messages`) without locking or consuming; peek by sequence number.
- Complete, abandon (redelivery increments delivery count), defer, receive deferred by sequence number, renew message lock, dead-letter.
- Dead-letter subqueue (`<queue>/$DeadLetterQueue`) and `maxDeliveryCount` auto-dead-letter with reason `MaxDeliveryCountExceeded`.
- Message properties, application properties, content type, subject, message id, and `sessionId` (group-id) persist across AMQP and HTTP enqueue paths.

## Management CLI examples

```bash
az servicebus namespace show -g rg1 -n sb1 -o json
az servicebus namespace list -g rg1 -o json
az servicebus queue show -g rg1 --namespace-name sb1 -n orders -o json
az servicebus queue list -g rg1 --namespace-name sb1 -o json
az servicebus namespace authorization-rule keys list -g rg1 --namespace-name sb1 -n RootManageSharedAccessKey -o json
az servicebus queue authorization-rule create -g rg1 --namespace-name sb1 --queue-name orders -n orders-listener --rights Listen -o json
az servicebus queue authorization-rule keys list -g rg1 --namespace-name sb1 --queue-name orders -n orders-listener -o json
```

## Python SDK example

```python
from azure.servicebus import ServiceBusClient, ServiceBusMessage

conn = "Endpoint=sb://127.0.0.1/;SharedAccessKeyName=orders-listener;SharedAccessKey=<key>;EntityPath=orders"
with ServiceBusClient.from_connection_string(conn, connection_verify="lab-ca.pem") as client:
    with client.get_queue_receiver("orders") as receiver:
        for msg in receiver.receive_messages(max_wait_time=5):
            print(str(msg))
            receiver.complete_message(msg)
```

For a non-5671 AMQPS port add `custom_endpoint_address="sb://127.0.0.1:<port>"` and `transport_type=TransportType.Amqp`.

## Not implemented

- Topics/subscriptions data plane over AMQP (HTTP lab routes remain)
- Session-aware receivers (session filter/routing depth)
- Scheduled delayed delivery (schedule is accepted immediately)
- Premium messaging units, geo-disaster recovery
- CBS `jwt` (AAD token) validation over AMQP; SAS and legacy Open-property SAS are supported
- Full AMQP management node surface beyond peek, receive-by-sequence-number, update-disposition, renew-lock, schedule/cancel, get-message-sessions

## Emulator limits

- Loopback listeners by default
- Queue-centric AMQP backend

## Deferred depth

- JMS / Spring binders

## Verification / CLI smoke

```bash
# Create namespace and queue through ARM (Bearer root)
curl -s -H "Authorization: Bearer $NOCTAXRIS_AZ_ROOT_ACCESS_TOKEN" -X PUT \
  -H "Content-Type: application/json" \
  -d '{"location":"eastus"}' \
  "https://127.0.0.1:4599/subscriptions/$NOCTAXRIS_AZ_SUBSCRIPTION_ID/resourcegroups/rg1/providers/Microsoft.ServiceBus/namespaces/sb1?api-version=2021-11-01"
# Point azure-servicebus at AMQPS :5671 with lab CA trust (or plaintext :5672 with UseDevelopmentEmulator=true)
```
