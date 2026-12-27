---
title: jwt_tool
type: tool
summary: JWT attacks: alg none, key confusion and secret cracking.
---

## At a glance

<!-- generated:glance -->
| Property | Details |
| --- | --- |
| Used in | [URL: Miscellaneous](../workflows/url/misc.md) |
| Touches the target | Yes, sends traffic to the target |
| Needs | No API key required |
| Gives you | findings |
| Container | `ars0n-framework-v2-jwt-tool-1` |
| Upstream | https://github.com/ticarpi/jwt_tool |
<!-- /generated -->

## Run it

1. Open your target in the workspace and navigate to [URL: Miscellaneous](../workflows/url/misc.md).
2. On the **jwt_tool** card, press **Configure** if this tool exposes per-target options.
3. Press **Scan** to start the run and monitor progress on the card or in **Activity**.

## Settings

This table is generated directly from the application registries so names, defaults, and ranges stay aligned with the UI.

<!-- generated:settings -->
| Setting | Default or example | Range | What it does |
| --- | --- | --- | --- |
| No signature (alg: none) | Tool default | On or off | Passed to tool runner. |
| All checks | Tool default | On or off | Runs every check, which sends many requests. Needs "URL that accepts the token". |
| Empty password | Tool default | On or off | Passed to tool runner. |
| Text that shows the token was accepted (`-cv`) | Tool default | string | Text that is on the page only for a logged-in user. Without it, a result only means that the page answered. |
| Try common claims | Tool default | On or off | Adds claims that other applications use, such as admin. Needs "URL that accepts the token". |
| Cookies (`-rc`) | name=value | string | name=value |
| Guess the secret (`-C`) | Tool default | On or off | Works for HMAC tokens. Set a word list, a password or a key file too. Nothing is sent to the target. |
| Word list (`-d`) | /app/wordlists/... | path | Put the file in the framework's wordlists folder and write its path as /app/wordlists/name. |
| Look for errors | Tool default | On or off | Puts unusual values in the claims of the token. Needs "URL that accepts the token". |
| Headers (`-rh`) | Name: value | string | Name: value |
| Own key inside the token | Tool default | On or off | Passed to tool runner. |
| Key set file (`-jw`) | /app/wordlists/... | path | A JWKS file. Put the file in the framework's wordlists folder and write its path as /app/wordlists/name. |
| URL of your key set (`-ju`) | Tool default | string | A JWKS file on a server you control. |
| Key confusion | Tool default | On or off | Signs the token with the public key of the server. Set "Public key" too. |
| Key file (`-kf`) | /app/wordlists/... | path | Put the file in the framework's wordlists folder and write its path as /app/wordlists/name. |
| Do not follow redirects (`-nr`) | off | On or off | off |
| Empty signature | Tool default | On or off | Passed to tool runner. |
| Password to try (`-p`) | Tool default | string | Passed to tool runner. |
| Standard checks | Tool default | On or off | Tries the known attacks on the token. Needs "URL that accepts the token". |
| Body of the request (`-pd`) | Tool default | string | If you set it, the token is sent with POST. |
| Private key (`-pr`) | /app/wordlists/... | path | Put the file in the framework's wordlists folder and write its path as /app/wordlists/name. |
| Zero signature for ECDSA | Tool default | On or off | Works against some old Java versions. |
| Public key (`-pk`) | /app/wordlists/... | path | Put the file in the framework's wordlists folder and write its path as /app/wordlists/name. |
| Requests per minute (`-rt`) | no limit | int | no limit |
| Own key from a URL | Tool default | On or off | Set "URL of your key set" too. |
| URL that accepts the token (`-t`) | https://example.com/account | string | Changed tokens are sent here. Without it, the scan only shows what the token contains. |
| Check the RSA signature (`-V`) | Tool default | On or off | Uses the public key. |
<!-- /generated -->

## Read the results

Press **Results** or the count on the **jwt_tool** card when the run finishes. You can filter rows, copy selected items, export results, or move directly to the downstream consolidation step.

## Speed and safety

> [!WARNING]
> jwt_tool sends active requests to the target. Set conservative rate limits in [Rate limits](../reference/rate-limits.md) or the tool's **Configure** dialog before running against production systems.

> [!NOTE]
> The tokens are found automatically wherever this target's captured traffic carries one, and deduplicated by token: the same token on forty endpoints is one thing to attack. Reading a token proves nothing on its own, so the checks that MATTER need somewhere to send the forged token: set a target URL and a canary value, or jwt_tool can only tell you what the token says rather than whether the server accepts a forgery. Its tamper and claim-injection modes are interactive and are not available here.

## Problems

- [A scan fails or finds nothing](../fix/a-scan-fails-or-finds-nothing.md)
- [Find your error message](../fix/find-your-error-message.md)
- [Slow down or speed up](../guides/slow-down-or-speed-up.md)

## API and assistant

<!-- generated:api -->
| Method | Endpoint | Access |
| --- | --- | --- |
| `POST` | `/api/misc/finding/{id}/triage` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/misc/tools` | Signed-in user (api:read) |
| `GET` | `/api/misc/trace/{id}` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/misc/{scope_target_id}/found-jwts` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/misc/{scope_target_id}/section-settings` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/misc/{scope_target_id}/section-settings` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/misc/{scope_target_id}/upload-candidates` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/misc/{scope_target_id}/{tool}/cancel` | Target editor, owner, or admin (api:write) |

**AI assistant:** Call `manage_misc` (see [Assistant tool reference](../assistants/assistant-tool-reference.md)).
<!-- /generated -->
