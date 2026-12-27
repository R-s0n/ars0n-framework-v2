---
title: clairvoyance
type: tool
summary: GraphQL schema, even when introspection is off.
---

## At a glance

<!-- generated:glance -->
| Property | Details |
| --- | --- |
| Used in | [URL: GraphQL](../workflows/url/graphql.md) |
| Touches the target | Yes, sends traffic to the target |
| Needs | No API key required |
| Gives you | findings |
| Container | `ars0n-framework-v2-clairvoyance-1` |
| Upstream | https://github.com/nikitastupin/clairvoyance |
<!-- /generated -->

## Run it

1. Open your target in the workspace and navigate to [URL: GraphQL](../workflows/url/graphql.md).
2. On the **clairvoyance** card, press **Configure** if this tool exposes per-target options.
3. Press **Scan** to start the run and monitor progress on the card or in **Activity**.

## Settings

This table is generated directly from the application registries so names, defaults, and ranges stay aligned with the UI.

<!-- generated:settings -->
| Setting | Default or example | Range | What it does |
| --- | --- | --- | --- |
| Longer pause after each error (`-b`) | Tool default | int | The pause is multiplied by this number. |
| Requests at the same time (`-c`) | Tool default | int | Passed to tool runner. |
| First query (`-d`) | query { FUZZ } | string | FUZZ marks the place for the words. |
| GraphQL URLs | https://example.com/graphql | csv | One per line. Only these URLs are tested. |
| Headers (`-H`) | Name: value | string | Sent with every request. |
| Schema to add to (`-i`) | /app/wordlists/... | path | Put the file in the framework's wordlists folder and write its path as /app/wordlists/name. |
| Retries (`-m`) | Tool default | int | Passed to tool runner. |
| Accept invalid certificates (`-k`) | off | On or off | off |
| Speed (`-p`) | Tool default | slow, fast | Slow is safer for a server that limits requests. |
| Proxy (`-x`) | http://127.0.0.1:8080 | string | Use an address the clairvoyance container can reach. |
| Detailed output (`-v`) | Tool default | On or off | Passed to tool runner. |
| Word list (`-w`) | the built-in list | path | Only fields with a name on this list can be found. Put the file in the framework's wordlists folder and write its path as /app/wordlists/name. |
<!-- /generated -->

## Read the results

Press **Results** or the count on the **clairvoyance** card when the run finishes. You can filter rows, copy selected items, export results, or move directly to the downstream consolidation step.

## Speed and safety

> [!WARNING]
> clairvoyance sends active requests to the target. Set conservative rate limits in [Rate limits](../reference/rate-limits.md) or the tool's **Configure** dialog before running against production systems.

> [!NOTE]
> clairvoyance rebuilds a schema from the field suggestions in error messages, which is worth doing only when introspection is DISABLED: with introspection on you can simply download the schema, and this run would spend thousands of requests rediscovering it. It also depends entirely on the server returning suggestions at all. A server with suggestions turned off yields an empty schema rather than an error, so an empty result here means "nothing was recoverable", not "nothing is there".

## Problems

- [A scan fails or finds nothing](../fix/a-scan-fails-or-finds-nothing.md)
- [Find your error message](../fix/find-your-error-message.md)
- [Slow down or speed up](../guides/slow-down-or-speed-up.md)

## API and assistant

<!-- generated:api -->
| Method | Endpoint | Access |
| --- | --- | --- |
| `POST` | `/api/graphql/detect-endpoints` | Target editor, owner, or admin (api:write) |
| `POST` | `/api/graphql/finding/{id}/triage` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/graphql/tools` | Signed-in user (api:read) |
| `GET` | `/api/graphql/trace/{id}` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/graphql/{scope_target_id}/candidate-endpoints` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/graphql/{scope_target_id}/known-endpoints` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/graphql/{scope_target_id}/section-settings` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/graphql/{scope_target_id}/section-settings` | Target editor, owner, or admin (api:write) |

**AI assistant:** Call `manage_graphql` (see [Assistant tool reference](../assistants/assistant-tool-reference.md)).
<!-- /generated -->
