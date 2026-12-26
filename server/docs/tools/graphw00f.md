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
| Setting | Default | Range | What it does |
| --- | --- | --- | --- |
| Also run detect mode against the endpoint's host | Tool default | On or off | Passed to tool runner. |
| GraphQL endpoints (one per line) | https://target/graphql | csv | https://target/graphql |
| Header (`-H`) | Tool default | string | Passed to tool runner. |
| Do not follow redirects (`-r`) | Tool default | On or off | Passed to tool runner. |
| Proxy (`-p`) | Tool default | string | Passed to tool runner. |
| Timeout (s) (`-T`) | Tool default | int | Passed to tool runner. |
| User-Agent (`-u`) | Tool default | string | Passed to tool runner. |
| Custom endpoint wordlist for detect mode (`-w`) | Tool default | path | Passed to tool runner. |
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
