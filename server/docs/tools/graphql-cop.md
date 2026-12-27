---
title: graphql-cop
type: tool
summary: GraphQL misconfigurations such as introspection and batching.
---

## At a glance

<!-- generated:glance -->
| Property | Details |
| --- | --- |
| Used in | [URL: GraphQL](../workflows/url/graphql.md) |
| Touches the target | Yes, sends traffic to the target |
| Needs | No API key required |
| Gives you | findings |
| Container | `ars0n-framework-v2-graphql-cop-1` |
| Upstream | https://github.com/dolevf/graphql-cop |
<!-- /generated -->

## Run it

1. Open your target in the workspace and navigate to [URL: GraphQL](../workflows/url/graphql.md).
2. On the **graphql-cop** card, press **Configure** if this tool exposes per-target options.
3. Press **Scan** to start the run and monitor progress on the card or in **Activity**.

## Settings

This table is generated directly from the application registries so names, defaults, and ranges stay aligned with the UI.

<!-- generated:settings -->
| Setting | Default or example | Range | What it does |
| --- | --- | --- | --- |
| Many aliases in one query | Tool default | On or off | Puts load on the server: one query with 101 aliases. |
| Many queries in one request | Tool default | On or off | Puts load on the server. |
| Nested introspection query | Tool default | On or off | Puts load on the server. |
| Open GraphiQL console | Tool default | On or off | Passed to tool runner. |
| Many directives in one query | Tool default | On or off | Puts load on the server. |
| GraphQL URLs | https://example.com/graphql | csv | One per line. Only these URLs are tested. |
| Errors suggest field names | Tool default | On or off | Passed to tool runner. |
| Scan even if GraphQL is not found (`-f`) | off | On or off | off |
| Mutations with GET | Tool default | On or off | Passed to tool runner. |
| Queries with GET | Tool default | On or off | Passed to tool runner. |
| Headers (`-H`) | {"Authorization": "Bearer token"} | string | As JSON. Sent with every request. |
| Introspection is on | Tool default | On or off | Passed to tool runner. |
| Form requests are accepted | Tool default | On or off | These can make CSRF possible. |
| Proxy (`-x`) | http://127.0.0.1:8080 | string | Use an address the graphql-cop container can reach. |
| Trace or debug mode is on | Tool default | On or off | Passed to tool runner. |
| Detailed error messages | Tool default | On or off | Passed to tool runner. |
| List of GraphQL paths (`-w`) | /app/wordlists/... | path | Used if a URL has no path. Put the file in the framework's wordlists folder and write its path as /app/wordlists/name. |
<!-- /generated -->

## Read the results

Press **Results** or the count on the **graphql-cop** card when the run finishes. You can filter rows, copy selected items, export results, or move directly to the downstream consolidation step.

## Speed and safety

> [!WARNING]
> graphql-cop sends active requests to the target. Set conservative rate limits in [Rate limits](../reference/rate-limits.md) or the tool's **Configure** dialog before running against production systems.

> [!NOTE]
> graphql-cop runs a battery of checks against one endpoint. Four of them are load generating rather than informational, and they are OFF unless you turn them on: alias overloading sends 101 aliases in a single query and the others batch, nest and overload directives. Its exclusion flag ignores a name it does not recognise and runs the check anyway, so the framework only ever emits names it has verified exist.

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
