---
title: LFImap
type: tool
summary: File inclusion discovery and exploitation.
---

## At a glance

<!-- generated:glance -->
| Property | Details |
| --- | --- |
| Used in | [URL: Local file inclusion](../workflows/url/lfi.md) |
| Touches the target | Yes, sends traffic to the target |
| Needs | No API key required |
| Gives you | findings |
| Container | `ars0n-framework-v2-lfimap-1` |
| Upstream | https://github.com/hansmach1ne/LFImap |
<!-- /generated -->

## Run it

1. Open your target in the workspace and navigate to [URL: Local file inclusion](../workflows/url/lfi.md).
2. On the **LFImap** card, press **Configure** if this tool exposes per-target options.
3. Press **Scan** to start the run and monitor progress on the card or in **Activity**.

## Settings

This table is generated directly from the application registries so names, defaults, and ranges stay aligned with the UI.

<!-- generated:settings -->
| Setting | Default | Range | What it does |
| --- | --- | --- | --- |
| Every technique (`-a`) | the framework sends filter and traversal when nothing is chosen | On or off | the framework sends filter and traversal when nothing is chosen |
| Out-of-band callback host (`--callback`) | needed by the remote file inclusion technique | string | needed by the remote file inclusion technique |
| Command injection (`-c`) | Tool default | On or off | Passed to tool runner. |
| Cookies (`-C`) | name=value. A cookie vector's own cookie is added and marked alongside these | string | name=value. A cookie vector's own cookie is added and marked alongside these |
| CSRF token data (`--csrf-data`) | Tool default | string | Passed to tool runner. |
| CSRF token method (`--csrf-method`) | Tool default | string | Passed to tool runner. |
| CSRF token parameter (`--csrf-param`) | Tool default | string | Passed to tool runner. |
| CSRF token URL (`--csrf-url`) | Tool default | string | Passed to tool runner. |
| Data wrapper (`-d`) | data://, which needs allow_url_include | On or off | data://, which needs allow_url_include |
| Delay between requests (`--delay`) | milliseconds | int | milliseconds |
| Payload encoding (`-n`) | U for URL, B for base64, or both | string | U for URL, B for base64, or both |
| Expect wrapper (`-e`) | expect://, which reaches command execution where the extension is loaded | On or off | expect://, which reaches command execution where the extension is loaded |
| File wrapper (`-file`) | Tool default | On or off | Passed to tool runner. |
| Filter wrapper (`-f`) | php://filter, which reads a file back as base64 and is the highest-signal PHP check | On or off | php://filter, which reads a file back as base64 and is the highest-signal PHP check |
| Force HTTPS (`--force-ssl`) | Tool default | On or off | Passed to tool runner. |
| Headers (`-H`) | Name: value. A header vector's own header is added and marked alongside these | string | Name: value. A header vector's own header is added and marked alongside these |
| Heuristics (`-heur`) | cheap checks for miscellaneous issues | On or off | cheap checks for miscellaneous issues |
| Status codes to treat as valid (`--http-ok`) | Tool default | string | Passed to tool runner. |
| Input wrapper (`-i`) | php://input, which needs the body to be controllable | On or off | php://input, which needs the body to be controllable |
| Log requests and responses (`--log`) | Tool default | path | Passed to tool runner. |
| Timeout (`--max-timeout`) | 5 seconds | int | 5 seconds |
| Keep going after a finding (`--no-stop`) | off, so each technique stops at its first hit | On or off | off, so each technique stops at its first hit |
| Proxy (`-P`) | Tool default | string | Passed to tool runner. |
| Quick mode (`-q`) | off. Quick sends far fewer payloads and is the difference between a sweep and a spot check | On or off | off. Quick sends far fewer payloads and is the difference between a sweep and a spot check |
| Referer (`--referer`) | Tool default | string | Passed to tool runner. |
| Remote file inclusion (`-r`) | off. Needs a callback host, and pulls a file from it into the target | On or off | off. Needs a callback host, and pulls a file from it into the target |
| Second-order data (`--second-data`) | Tool default | string | Passed to tool runner. |
| Second-order method (`--second-method`) | Tool default | string | Passed to tool runner. |
| Second-order URL (`--second-url`) | where the result of the inclusion shows up | string | where the result of the inclusion shows up |
| Path traversal (`-t`) | the wordlist walk, and the only technique here that is not PHP specific | On or off | the wordlist walk, and the only technique here that is not PHP specific |
| Use the long wordlist (`--use-long`) | Tool default | On or off | Passed to tool runner. |
| User agent (`--useragent`) | Tool default | string | Passed to tool runner. |
| Verbose (`-v`) | Tool default | On or off | Passed to tool runner. |
| Traversal wordlist (`-wT`) | LFImap's own short.txt | path | LFImap's own short.txt |
<!-- /generated -->

## Read the results

Press **Results** or the count on the **LFImap** card when the run finishes. You can filter rows, copy selected items, export results, or move directly to the downstream consolidation step.

## Speed and safety

> [!WARNING]
> LFImap sends active requests to the target. Set conservative rate limits in [Rate limits](../reference/rate-limits.md) or the tool's **Configure** dialog before running against production systems.

> [!NOTE]
> LFImap marks where the payload goes with a placeholder, so it tests the exact input a vector names, at any of the five. It is sent the credentials the framework holds, so it tests the authenticated surface. WHAT IT CANNOT FIND, counted in the shipped tool: every payload names a FIXED OPERATING SYSTEM FILE and success is decided by looking for one of 30 fixed strings from those files (root:x:0:0, daemon:x:1:, www-data:x, their base64 and ROT13 forms, the Windows hosts file's comments). The filter technique is 11 php:// payloads, inapplicable to anything that is not PHP; the traversal technique is one request per wordlist line, 20 in short.txt and 1055 in long.txt, every one of which contains a path separator and asks for /etc/passwd or Windows\System32\drivers\etc\hosts, and neither list contains %2500 anywhere. So a bug that returns an APPLICATION file, a backup or a config or a source file, is neither requested nor recognised at any setting, and that cannot be fixed from the command line because the 30 strings are hard-coded inside the tool. Read a zero here as a zero for operating system file reads. A path-segment result also depends on the server as much as the application: Apache rejects an encoded slash with 404 and a literal ../ with 400 before either reaches the code, so a path finding on Apache is unlikely however injectable the parameter is.

## Problems

- [A scan fails or finds nothing](../fix/a-scan-fails-or-finds-nothing.md)
- [Find your error message](../fix/find-your-error-message.md)
- [Slow down or speed up](../guides/slow-down-or-speed-up.md)

## API and assistant

<!-- generated:api -->
| Method | Endpoint | Access |
| --- | --- | --- |
| `POST` | `/api/lfi/finding/{id}/triage` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/lfi/tools` | Signed-in user (api:read) |
| `GET` | `/api/lfi/trace/{id}` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/lfi/{scope_target_id}/section-settings` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/lfi/{scope_target_id}/section-settings` | Target editor, owner, or admin (api:write) |
| `POST` | `/api/lfi/{scope_target_id}/{tool}/cancel` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/lfi/{scope_target_id}/{tool}/results` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/lfi/{scope_target_id}/{tool}/runs` | Target viewer, editor, owner, or admin (api:read) |

**AI assistant:** Call `manage_lfi` (see [Assistant tool reference](../assistants/assistant-tool-reference.md)).
<!-- /generated -->
