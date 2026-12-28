# Event Grid

Status: **lab**

## Authz / authn

- ARM topics and subscriptions: ARM `aud` plus RBAC
- Topic and event-subscription management require the matching Event Grid actions at the resource or ancestor scope (`topics/read|write|delete`, `listKeys/action`, `eventSubscriptions/read|write|delete`). Event subscription list/get are child reads: `Microsoft.EventGrid/eventSubscriptions/read` is required on the topic, resource-group, or subscription scope. A generic Reader wildcard or a topic-only read grant does not substitute for the explicit child action; a custom role with `Microsoft.EventGrid/eventSubscriptions/read`, or Owner/Contributor, can read subscriptions. Write-only subscription roles can create/update but cannot list or get subscriptions.
- `POST /subscriptions/{sub}/resourceGroups/{rg}/providers/Microsoft.EventGrid/topics/{name}/listKeys`: requires `Microsoft.EventGrid/topics/listKeys/action` on the topic scope. Owner, Contributor, and root are allowed; Reader and Event Grid Data Sender are denied. Returns `{"key1":"...","key2":"..."}` with stable per-topic keys.
- Publish `POST /eventgrid/{topic}/api/events`: Event Grid `aud` (`https://eventgrid.azure.net`) plus Event Grid Data Sender (`Microsoft.EventGrid/topics/send/action`), or root. Graph or any-Bearer alone is denied. A topic access key from `listKeys` also publishes with the `aeg-sas-key` header unless the topic sets `properties.disableLocalAuth=true`; an invalid key is HTTP 401. This is the Event Grid data-plane route; ARM does not expose a `/publish` action.

## Detailed actions

- ARM topics and event subscriptions. Topic-scoped event subscriptions are ARM extension resources: the returned `id` carries the second `/providers/Microsoft.EventGrid/eventSubscriptions/{name}` segment beneath the topic resource (for example `/subscriptions/{sub}/resourceGroups/{rg}/providers/Microsoft.EventGrid/topics/{topic}/providers/Microsoft.EventGrid/eventSubscriptions/{name}`). Resource-group and subscription-scoped subscriptions use the standard single-provider shape (`.../resourceGroups/{rg}/providers/Microsoft.EventGrid/eventSubscriptions/{name}` and `.../subscriptions/{sub}/providers/Microsoft.EventGrid/eventSubscriptions/{name}`). `properties.topic` carries the source resource id.
- Subscription, resource-group, and topic lookups are case-insensitive for the stored subscription id, resource group, topic, and subscription name, so an uppercase ARM path resolves the same stored resource and returns its stored casing. RBAC scope matching is case-insensitive as well.
- `POST /eventgrid/{topic}/api/events` publish, with Event Grid Bearer or topic access key
- Validation and delivery errors are generic player-facing messages (`webhook destination is not allowed`, validation status/mismatch) and never echo internal environment variable names. The webhook validation handshake is still required on create and destination changes.
- `properties.filter` is stored and applied before delivery. `includedEventTypes` omitted, empty, or a list containing `All` accepts every event type. When `includedEventTypes` is set it must be a JSON array of strings. A string, a null element, or another JSON type is HTTP 400 and is not stored. Any other list posts only events whose `eventType` is an exact case-sensitive match, as a JSON array. `subjectBeginsWith` and `subjectEndsWith` match the event `subject` as a prefix and a suffix. Empty or omitted subject filters match every subject. Subject comparison is case-insensitive unless `isSubjectCaseSensitive` is true. A missing `subject` does not match a prefix or suffix. A subscription with no match is not called. Publish still returns 200, and `delivered` is true only when at least one webhook POST succeeds. A body that is not a JSON array is posted unchanged only when every event type is accepted and no subject prefix or suffix is set.
- When `properties.filter` is present it must be a JSON object. Otherwise subscription create or update returns HTTP 400 and does not store that filter. A non-empty `advancedFilters` array is rejected with HTTP 400 and is not stored. An empty `advancedFilters` array or an omitted key is accepted. Advanced filters are rejected on create or update and are not evaluated.
- Delivery only when `NOCTAXRIS_AZ_HTTP_EGRESS=1` and destination is allowlisted. Redirects are denied. DNS hostnames that resolve to private, loopback, link-local, or metadata addresses are denied (literal IPs and dial-time pin). When `NOCTAXRIS_AZ_HTTP_ALLOWLIST` is configured, loopback destinations such as a local receiver also require an exact allowlisted URL; the unconfigured loopback fallback is only for local development and tests. `NOCTAXRIS_AZ_HTTP_LOOPBACK_ALIASES` (`host=127.0.0.1:port,...`) lets an exact allowlisted receiver hostname dial a loopback listener without exposing loopback hosts or internal ports to players; alias targets must be loopback. `NOCTAXRIS_AZ_HTTP_TLS_ROOTS` adds a PEM CA bundle for HTTPS webhook validation and delivery so an allowlisted HTTPS receiver can use a private lab certificate. ARM path normalization is case-insensitive for `resourceGroups`, `Microsoft.EventGrid`, `eventSubscriptions`, `topicTypes`, `listKeys`, and other provider segments used by Event Grid management routes.
- `POST /_noctaxris-az/lab/eventgrid/heldEvents` (`NOCTAXRIS_AZ_LAB_STANDALONE`, root bearer, not a public path) stores a JSON event array for one topic name. Creating or updating a subscription delivers the events that match that subscription's filter, including a later filter change. A miss is silent. The webhook uses the same egress check as publish.
- Create returns HTTP 201 and update/upsert returns HTTP 200 or the Event Grid LRO 201 for PATCH updates. Deleting a topic removes its subscriptions.

## Not implemented

- Dead-letter storage destinations. Advanced filters are rejected on create or update.
- ARM-level topic publish. Publish uses the Event Grid data-plane path (or topic access key), matching Event Grid.

## CLI smoke

```bash
curl -H "Authorization: Bearer $ROOT_TOKEN" -H "Content-Type: application/json" \
  -X PUT -d '{"location":"eastus"}' \
  "http://127.0.0.1:4599/subscriptions/$SUB/resourceGroups/rg/providers/Microsoft.EventGrid/topics/t1"

# Access keys and data-plane publish
curl -X POST -H "Authorization: Bearer $ROOT_TOKEN" \
  "http://127.0.0.1:4599/subscriptions/$SUB/resourceGroups/rg/providers/Microsoft.EventGrid/topics/t1/listKeys?api-version=2022-06-15"

curl -X POST -H "aeg-sas-key: $KEY1" -H "Content-Type: application/json" \
  -d '[{"id":"1","eventType":"Contoso.Status","subject":"probe","data":{}}]' \
  "http://127.0.0.1:4599/eventgrid/t1/api/events"
```

## Deferred depth

Partner topics and domain delivery stay deferred.
