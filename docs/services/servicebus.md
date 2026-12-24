# Service Bus

ARM namespace / queue lite plus AMQP 1.0 send/receive for `azservicebus` clients.

## Status

**lab.** Namespace and queue CRUD; AMQP lite on `127.0.0.1:5672` with signed SAS. Stock Compose always publishes `127.0.0.1:5672:5672` alongside HTTP `:4599`.

## Wire protocol

| Method | Path / endpoint |
|--------|-----------------|
| ARM | `/subscriptions/{sub}/resourceGroups/{rg}/providers/Microsoft.ServiceBus/namespaces/{name}` |
| Queues | `.../namespaces/{name}/queues/{queue}` |
| HTTP messages | `/servicebus/{ns}/queues/{q}/messages` |
| AMQP | `amqp://127.0.0.1:5672` |

## Authz / authn

- ARM Bearer + RBAC
- `GET .../namespaces/{name}/connectionString` requires `Microsoft.ServiceBus/namespaces/authorizationRules/listKeys/action` on that namespace resource id, not the resource group. The key is the row for the subscription, resource group, and name in the URL. A name already used by a different subscription or resource group is HTTP 409 on create. Putting the same subscription, resource group, and name again updates that namespace. Reader is denied; Owner / Contributor / root succeed for a namespace in their scope.
- AMQP (`:5672`) and HTTP message paths use different authn mechanisms by design:
  - AMQP attach requires a signed `SharedAccessSignature` token (HMAC over `sr`/`se` with the namespace key). Bare `SharedAccessKey` property equality is rejected. A connection string may supply key material that the lite client uses to mint a short-lived SAS for attach; verification always uses the sealed namespace key from the store. Namespace-root and entity-scoped `sr` tokens are accepted, and attaching to an entity that does not exist in the store is refused without creating it.
  - Missing entities return not-found errors: an AMQP attach targeted at a queue that does not exist receives a `detach` performative with `closed=true` and an `error` carrying condition `amqp:not-found` and description `MessagingEntityNotFound`, while the link is not registered; the queue is never created implicitly. HTTP `POST`/`GET /servicebus/{ns}/queues/{queue}/messages` for a missing queue returns HTTP 404 with error code `MessagingEntityNotFound`.
  - HTTP `/servicebus/.../messages` requires Service Bus `aud` (`https://servicebus.azure.net`) plus Service Bus data roles (Data Owner / Sender / Receiver) or root. Graph or any-Bearer alone is denied. Owner/Contributor do not grant HTTP send/receive.
- Entra Bearer is not accepted on AMQP lite; SAS is not accepted on the HTTP message routes.

## Detailed actions

- Create namespace (sealed SAS key)
- Create queue
- AMQP send and receive with lock theatre (SAS required on attach)

## Not implemented

- Topics / subscriptions / sessions depth
- Premium messaging units
- Geo-disaster recovery
- Full AMQP management node surface

## Emulator limits

- Loopback AMQP only by default
- Queue-centric lite (not full broker parity)

## Deferred depth

- Event Hubs compatible AMQP
- JMS / Spring binders

## Verification / CLI smoke

```bash
TOKEN=$NOCTAXRIS_AZ_ROOT_ACCESS_TOKEN
SUB=$NOCTAXRIS_AZ_SUBSCRIPTION_ID
curl -s -H "Authorization: Bearer $TOKEN" -X PUT \
  -H "Content-Type: application/json" \
  -d '{"location":"eastus"}' \
  "http://127.0.0.1:4599/subscriptions/$SUB/resourcegroups/rg1/providers/Microsoft.ServiceBus/namespaces/sb1?api-version=2021-11-01"
# Point azservicebus at amqp://127.0.0.1:5672 with the lab connection string
```
