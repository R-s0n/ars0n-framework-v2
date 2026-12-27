---
title: graphw00f
type: tool
summary: Which GraphQL engine runs behind an endpoint.
---

## At a glance

<!-- generated:glance -->
| Property | Details |
| --- | --- |
| Used in | [URL: GraphQL](../workflows/url/graphql.md) |
| Touches the target | Yes, sends traffic to the target |
| Needs | No API key required |
| Gives you | findings |
| Container | `ars0n-framework-v2-graphw00f-1` |
| Upstream | https://github.com/dolevf/graphw00f |
<!-- /generated -->

## Run it

1. Open your target in the workspace and navigate to [URL: GraphQL](../workflows/url/graphql.md).
2. On the **graphw00f** card, press **Configure** if this tool exposes per-target options.
3. Press **Scan** to start the run and monitor progress on the card or in **Activity**.

## Settings

This table is generated directly from the application registries so names, defaults, and ranges stay aligned with the UI.

<!-- generated:settings -->
| Setting | Default or example | Range | What it does |
| --- | --- | --- | --- |
| Also look for other GraphQL URLs | off | On or off | Tries well-known GraphQL paths on the same host. |
| GraphQL URLs | https://example.com/graphql | csv | One per line. Only these URLs are tested. |
| Headers (`-H`) | Name: value | string | Sent with every request. |
| Do not follow redirects (`-r`) | Tool default | On or off | Passed to tool runner. |
| Proxy (`-p`) | http://127.0.0.1:8080 | string | Use an address the graphw00f container can reach. |
| Request timeout (`-T`) | Tool default | int | In seconds. |
| User agent (`-u`) | Tool default | string | Passed to tool runner. |
| List of GraphQL paths (`-w`) | /app/wordlists/... | path | Used if "Also look for other GraphQL URLs" is on. Put the file in the framework's wordlists folder and write its path as /app/wordlists/name. |
<!-- /generated -->

## Read the results

Press **Results** or the count on the **graphw00f** card when the run finishes. You can filter rows, copy selected items, export results, or move directly to the downstream consolidation step.

## Speed and safety

> [!WARNING]
> graphw00f sends active requests to the target. Set conservative rate limits in [Rate limits](../reference/rate-limits.md) or the tool's **Configure** dialog before running against production systems.

> [!NOTE]
> graphw00f identifies which GraphQL engine is behind an endpoint and links it to that engine's entry in the GraphQL Threat Matrix, where its known weaknesses are documented. It does NOT output CVEs: the repository contains no CVE data at all, so the reference is a starting point for research rather than a vulnerability list. Knowing the engine is what makes the rest of this section actionable, because the defaults that matter differ sharply between implementations.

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
