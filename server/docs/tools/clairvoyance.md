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
| Setting | Default | Range | What it does |
| --- | --- | --- | --- |
| Backoff factor (`-b`) | Tool default | int | Passed to tool runner. |
| Concurrent requests (`-c`) | Tool default | int | Passed to tool runner. |
| Starting document (`-d`) | query { FUZZ } | string | query { FUZZ } |
| GraphQL endpoints (one per line) | https://target/graphql | csv | https://target/graphql |
| Header (`-H`) | Tool default | string | Passed to tool runner. |
| Existing schema to extend (`-i`) | Tool default | path | Passed to tool runner. |
| Max retries (`-m`) | Tool default | int | Passed to tool runner. |
| Skip TLS verification (`-k`) | Tool default | On or off | Passed to tool runner. |
| Speed profile (`-p`) | Tool default | slow, fast | Passed to tool runner. |
| Proxy (`-x`) | Tool default | string | Passed to tool runner. |
| Verbose (`-v`) | Tool default | On or off | Passed to tool runner. |
| Wordlist (`-w`) | the shipped list | path | the shipped list |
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
