# Event Grid

Status: **lab**

## Authz / authn

- ARM topics and subscriptions: ARM `aud` plus RBAC
- Publish `POST /eventgrid/{topic}/api/events`: Event Grid `aud` (`https://eventgrid.azure.net`) plus Event Grid Data Sender (`topics/send/action`), or root. Graph or any-Bearer alone is denied.

## Detailed actions

- ARM topics and event subscriptions
- `POST /eventgrid/{topic}/api/events` publish
- `properties.filter` is stored and applied before delivery. `includedEventTypes` omitted, empty, or a list containing `All` accepts every event type. When `includedEventTypes` is set it must be a JSON array of strings. A string, a null element, or another JSON type is HTTP 400 and is not stored. Any other list posts only events whose `eventType` is an exact case-sensitive match, as a JSON array. `subjectBeginsWith` and `subjectEndsWith` match the event `subject` as a prefix and a suffix. Empty or omitted subject filters match every subject. Subject comparison is case-insensitive unless `isSubjectCaseSensitive` is true. A missing `subject` does not match a prefix or suffix. A subscription with no match is not called. Publish still returns 200, and `delivered` is true only when at least one webhook POST succeeds. A body that is not a JSON array is posted unchanged only when every event type is accepted and no subject prefix or suffix is set.
- When `properties.filter` is present it must be a JSON object. Otherwise subscription create or update returns HTTP 400 and does not store that filter. A non-empty `advancedFilters` array is rejected with HTTP 400 and is not stored. An empty `advancedFilters` array or an omitted key is accepted. Advanced filters are rejected on create or update and are not evaluated.
- Delivery only when `NOCTAXRIS_AZ_HTTP_EGRESS=1` and destination is allowlisted. Redirects are denied. DNS hostnames that resolve to private, loopback, link-local, or metadata addresses are denied (literal IPs and dial-time pin).
- `POST /_noctaxris-az/lab/eventgrid/heldEvents` (`NOCTAXRIS_AZ_LAB_STANDALONE`, root bearer, not a public path) stores a JSON event array for one topic name. Creating or updating a subscription delivers the events that match that subscription's filter, including a later filter change. A miss is silent. The webhook uses the same egress check as publish.

## Not implemented

- Dead-letter storage destinations. Advanced filters are rejected on create or update.

## CLI smoke

```bash
curl -H "Authorization: Bearer $ROOT_TOKEN" -H "Content-Type: application/json" \
  -X PUT -d '{"location":"eastus"}' \
  "http://127.0.0.1:4599/subscriptions/$SUB/resourceGroups/rg/providers/Microsoft.EventGrid/topics/t1"
```

## Deferred depth

Partner topics and domain delivery stay deferred.
