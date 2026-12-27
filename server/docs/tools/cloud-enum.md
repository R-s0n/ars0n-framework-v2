---
title: Cloud Enum
type: tool
summary: Public buckets and apps on AWS, Azure and Google Cloud.
---

## At a glance

<!-- generated:glance -->
| Property | Details |
| --- | --- |
| Used in | [Company: Cloud assets (brute force and crawl)](../workflows/company/cloud-assets-brute-force.md) |
| Touches the target | Yes, sends traffic to the target |
| Needs | No API key required |
| Gives you | cloud assets |
| Container | `ars0n-framework-v2-cloud_enum-1` |
| Upstream | https://github.com/initstring/cloud_enum |
<!-- /generated -->

## Run it

1. Open your target in the workspace and navigate to [Company: Cloud assets (brute force and crawl)](../workflows/company/cloud-assets-brute-force.md).
2. On the **Cloud Enum** card, press **Configure** if this tool exposes per-target options.
3. Press **Scan** to start the run and monitor progress on the card or in **Activity**.

## Settings

This table is generated directly from the application registries so names, defaults, and ranges stay aligned with the UI.

<!-- generated:settings -->
| Setting | Default or example | Range | What it does |
| --- | --- | --- | --- |
| AWS access key ID (`--aws-access-key`) | No key. S3 is checked without signing in. | string | Add a key and its secret when S3 limits requests from your address and bucket names are skipped. Warning: Stored with this target's settings and visible to anyone who can open them. Use a key without any permissions. |
| AWS account ID (`--aws-account-id`) | None. SQS queues are not checked. | string | The 12 digit account number that is needed to look for SQS queues. |
| AWS secret access key (`--aws-secret-key`) | No key. | string | Belongs to the access key ID. Both are needed. Warning: Stored with this target's settings and visible to anyone who can open them. |
| Azure container names to try | fuzz_small (141). | fuzz_small (141), fuzz (1095), fuzz_large (1790), rs0nfuzz (1013) | The number shows how many container names are tried in every Azure storage account the scan finds. A longer list finds more and takes longer. An uploaded file wins over this setting. |
| How keywords are combined (`--keyword-logic`) | conc. | seq, conc | conc also joins your keywords to each other, such as example and cloud to example-cloud. seq uses each keyword on its own. With a single keyword both are the same. Warning: conc tries many more names when you have several keywords. |
| Words to add to each keyword | fuzz_small (141). | fuzz_small (141), fuzz (1095), fuzz_large (1790), rs0nfuzz (1013) | Each keyword is combined with every word on the list. The number shows how many words it has. An uploaded file wins over this setting. Warning: The longest list tries about twelve times as many names as the shortest, and takes that much longer. |
| Quick scan (`-qs`) | Off. | On or off | Checks your keywords as they are, without added words. Good for a first look at many keywords. Warning: Finds much less than a full scan. |
| Detailed scan log (`-v`) | Off. | On or off | Adds more detail to the log of the scan. The results are the same. |
<!-- /generated -->

## Use your own lists

You can upload a mutations list, a brute-force list and a file with resolvers in **Configure**. The dialog shows the file in use and how many lines it has. Press **Remove** and then **Save** to go back to the default list. A scan whose uploaded file is gone stops and says so.

## Read the results

Press **Results** or the count on the **Cloud Enum** card when the run finishes. You can filter rows, copy selected items, export results, or move directly to the downstream consolidation step.

## Speed and safety

> [!WARNING]
> Cloud Enum sends active requests to the target. Set conservative rate limits in [Rate limits](../reference/rate-limits.md) or the tool's **Configure** dialog before running against production systems.

## Problems

- [A scan fails or finds nothing](../fix/a-scan-fails-or-finds-nothing.md)
- [Find your error message](../fix/find-your-error-message.md)
- [Slow down or speed up](../guides/slow-down-or-speed-up.md)

## API and assistant

<!-- generated:api -->
| Method | Endpoint | Access |
| --- | --- | --- |
| `GET` | `/api/cloud-enum-config/{scope_target_id}` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/cloud-enum-config/{scope_target_id}` | Target editor, owner, or admin (api:write) |
| `POST` | `/api/cloud-enum/run` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/cloud-enum/{scan_id}` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/scopetarget/{id}/scans/cloud-enum` | Target viewer, editor, owner, or admin (api:read) |

**AI assistant:** Call `run_scan` (see [Assistant tool reference](../assistants/assistant-tool-reference.md)).
<!-- /generated -->
