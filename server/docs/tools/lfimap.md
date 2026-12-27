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
| Setting | Default or example | Range | What it does |
| --- | --- | --- | --- |
| Use every technique (`-a`) | off | On or off | Includes the ones that can run code on the target. Without a choice, the scan uses the PHP filter and path traversal. |
| Callback host (`--callback`) | needed by the remote file inclusion technique | string | A host you control that the target can reach. Remote file inclusion needs it. |
| Command injection (`-c`) | Tool default | On or off | Runs harmless commands on the target to prove command injection. |
| Cookies (`-C`) | name=value | string | Sent with every request, together with the session of this target. |
| Body for the CSRF token page (`--csrf-data`) | Tool default | string | Passed to tool runner. |
| Method for the CSRF token page (`--csrf-method`) | Tool default | string | Passed to tool runner. |
| Name of the CSRF token parameter (`--csrf-param`) | Tool default | string | Passed to tool runner. |
| Page with the CSRF token (`--csrf-url`) | Tool default | string | Passed to tool runner. |
| Data wrapper (`-d`) | data://, which needs allow_url_include | On or off | Sends code through data://. It runs on the target if PHP allows remote includes. |
| Pause between requests (`--delay`) | 0 milliseconds | int | 0 milliseconds |
| Encoding of the payloads (`-n`) | U | string | U for URL encoding, B for Base64, or both. Can get past a filter. |
| Expect wrapper (`-e`) | expect://, which reaches command execution where the extension is loaded | On or off | Runs a command on the target through expect://, if PHP has that extension. |
| File wrapper (`-file`) | Tool default | On or off | Reads files through file://. |
| PHP filter (`-f`) | php://filter, which reads a file back as base64 and is the highest-signal PHP check | On or off | Reads files through php://filter. The best check for PHP applications. |
| Always use HTTPS (`--force-ssl`) | Tool default | On or off | Passed to tool runner. |
| Headers (`-H`) | Name: value | string | Sent with every request, together with the session of this target. |
| Other quick checks (`-heur`) | cheap checks for miscellaneous issues | On or off | cheap checks for miscellaneous issues |
| More status codes that count as success (`--http-ok`) | 400, 500 | string | 200, 204, 301, 302, 303 and 404 always count. |
| PHP input (`-i`) | php://input, which needs the body to be controllable | On or off | Sends code in the request body through php://input. It runs on the target if the input is vulnerable. |
| Log file (`--log`) | Tool default | path | The path of a file inside the LFImap container for all requests and responses. |
| Request timeout (`--max-timeout`) | 5 seconds | int | 5 seconds |
| Continue after a finding (`--no-stop`) | off | On or off | Otherwise each technique stops at its first finding. |
| Proxy (`-P`) | http://127.0.0.1:8080 | string | Use an address the LFImap container can reach. |
| Quick mode (`-q`) | off | On or off | Sends fewer payloads and can miss findings. |
| Referer (`--referer`) | Tool default | string | Passed to tool runner. |
| Remote file inclusion (`-r`) | off | On or off | Makes the target load a file from your callback host. Set the callback host first. |
| Body for that page (`--second-data`) | Tool default | string | Passed to tool runner. |
| Method for that page (`--second-method`) | Tool default | string | Passed to tool runner. |
| Page that shows the result (`--second-url`) | where the result of the inclusion shows up | string | Use it if the file shows up on another page. |
| Path traversal (`-t`) | the wordlist walk, and the only technique here that is not PHP specific | On or off | Tries one path from the word list with each request. Works for every language, not only PHP. |
| Use the long word list (`--use-long`) | off | On or off | 1055 paths instead of 20, so many more requests. |
| User agent (`--useragent`) | Tool default | string | Passed to tool runner. |
| Detailed output (`-v`) | Tool default | On or off | Passed to tool runner. |
| Path traversal word list (`-wT`) | the short list | path | Put the file in the framework's wordlists folder and write its path as /app/wordlists/name. |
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
