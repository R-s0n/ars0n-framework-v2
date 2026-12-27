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
| Setting | Default | Range | What it does |
| --- | --- | --- | --- |
| AWS access key ID (`--aws-access-key`) | Not sent. Every AWS check is anonymous HTTP today. | string | THIS IS THE TOOL'S OWN DOCUMENTED FIX FOR THE FAILURE IT IS HITTING ON THIS HOST RIGHT NOW. cloud_enum probes a known public bucket before enumerating; when that probe comes back wrong it prints an AWS RATE LIMITING DETECTED block and SKIPS S3 HTTP enumeration entirely, and its own solution 3 is to use credentials. Authenticated requests are also the only way to see buckets that reject anonymous access. Measured on this machine: a live run printed the rate-limit block and 'Skipping S3 HTTP enumeration to avoid false negatives', then exited 0 having written a 43-byte log file containing only its header, which the runner stored as a successful scan. Warning: A CREDENTIAL, and it is written verbatim onto the scan row: UpdateCloudEnumScanStatus stores the joined command into cloud_enum_scans.command, so every stored command line would contain the key. Either redact the command column first or do not use this. Note also that the flag ITSELF was not run, because no AWS credentials were available; only the failure it remedies was measured. |
| AWS account ID (12 digits) (`--aws-account-id`) | Not sent, so the SQS queue enumeration cannot run at all. | string | The help says it plainly: 'AWS account ID for SQS queue enumeration (12-digit number)'. Without it the 'sqs' entry in the AWS services list is a service that is selected and does nothing, and sqs IS selectable in CloudEnumConfigModal today while nothing anywhere supplies the account id it needs. Warning: Selecting the sqs service without this is a silent no-op: the service appears in the run, produces nothing, and the scan reports success. A value that is not exactly 12 digits is refused on save for the same reason. |
| AWS secret access key (`--aws-secret-key`) | Not sent. | string | The other half of awsAccessKey. Neither does anything alone, and the save endpoint reports it when only one of the pair is set. Warning: A SECRET. Same command-column exposure as awsAccessKey and worse: it must be a password field, it must be redacted out of cloud_enum_scans.command, and it is visible in the container's process table for the duration of the scan because it is passed as an argv element. Passing it by environment variable would be the correct fix and that is a runner change, not a settings change. Not run: no AWS credentials were available, so its effect is unproven. |
| Azure container brute-force wordlist | The tool's own default, /app/enum_tools/fuzz_small.txt, 141 entries, confirmed by the banner line 'Brute-list: /app/enum_tools/fuzz_small.txt' on every run. | fuzz_small (141), fuzz (1095), fuzz_large (1790), rs0nfuzz (1013) | A separate axis from mutations: -b is the list of Azure blob CONTAINER names tried inside a storage account that has already been found. A found storage account probed with 141 container names is usually a miss. Warning: Same no-flag rule as mutationsPreset: -b is owned by cloud_enum_configs.brute_file_path, so this key carries no flag and the runner resolves it. It is also inert unless Azure is enabled and a storage account is actually found. |
| Keyword processing logic (`--keyword-logic`) | Not sent, so the fork's default 'conc' applies: mutations are applied between keywords rather than each keyword being exhausted in turn. The banner echoes the active mode. | seq, conc | It changes WHICH candidate names are generated from a multi-keyword company list, so the two modes do not test the same set. With one keyword it makes no difference; with the five or ten a real company scan uses, it does. Warning: None measured, and this is one of the few flags on this tool that fails VISIBLY: `--keyword-logic bogus` is rejected by argparse with 'invalid choice' and exit 2, which the runner surfaces as a scan error. |
| Mutation wordlist | The tool's own default, /app/enum_tools/fuzz_small.txt, 141 entries. Nothing in the framework can currently select anything else without uploading a file from the host. | fuzz_small (141), fuzz (1095), fuzz_large (1790), rs0nfuzz (1013) | THREE LARGER LISTS ARE ALREADY SITTING IN THE CONTAINER AND NO CONFIG CAN REACH THEM. Measured with wc -l in the running image: fuzz.txt is 1095 lines, fuzz_large.txt is 1790, and the fork's own rs0nfuzz.txt is 1013. Going from 141 to 1790 is a twelve-fold change in the candidate namespace for the same keywords, which is a bigger coverage swing than any other setting on this tool. Warning: IT DELIBERATELY CARRIES NO FLAG. -m is already owned by cloud_enum_configs.mutations_file_path, and a flag that appears in both Options and OwnedFlags makes the save endpoint refuse the setting with no visible symptom. This is a framework-level switch: the RUNNER resolves the chosen preset to a container path. It must be mutually exclusive with the modal's uploaded mutations file and the UI has to say which one won. Note also the runtime cost: 1790 mutations across several keywords and several services is not the same scan length at all. |
| Quick scan (no mutations, no second-level scans) (`-qs`) | Off. The runner never sends it, so every scan today loads the mutation list and runs the second-level checks. | On or off | THE SINGLE BIGGEST COVERAGE-VERSUS-TIME LEVER THIS TOOL HAS. Off, cloud_enum takes each keyword and multiplies it by every mutation, then runs second-level scans on what it finds. On, it tests the bare keywords only. An operator sweeping fifty company keywords for a first look wants it on; an operator doing the real pass wants it off. Measured: with -qs the banner prints 'Mutations: NONE! (Using quickscan)'; without it, 'Mutations: /app/enum_tools/fuzz_small.txt' followed by '141 items'. Warning: A quickscan that finds nothing is NOT the same claim as a full scan that finds nothing, and the stored scan row records neither, so the two results are indistinguishable afterwards. If this is used, the mode has to be visible next to the result. |
| Verbose enumeration output (`-v`) | Off. | On or off | cloud_enum's stdout is where it announces the things that never reach the log file at all: the rate-limit skip, the mutation count, the active wordlist paths, the region and service selection it actually used. The runner already captures stdout via CombinedOutput, so turning this on is the difference between diagnosing a zero-result scan and guessing at it. Warning: IT CANNOT CHANGE RESULTS. It changes stdout, and the runner parses the LOG FILE, never stdout. Present it as a diagnostic, not as coverage. Note also that the runner currently DISCARDS stdout apart from one log line and never writes it onto the scan row, so this option is only half useful until stdout is stored the way storeDiscoveryScanOutput already does it for the URL crawlers. What -v adds beyond the default banner was NOT observed. |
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
