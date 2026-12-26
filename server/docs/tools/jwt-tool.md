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
| Setting | Default | Range | What it does |
| --- | --- | --- | --- |
| alg:none | Tool default | On or off | Passed to tool runner. |
| All tests (-M at, needs a target URL) | Tool default | On or off | Passed to tool runner. |
| Blank password accepted | Tool default | On or off | Passed to tool runner. |
| Text that appears ONLY when a token is accepted (`-cv`) | Tool default | string | Passed to tool runner. |
| Fuzz common claims (-M cc, needs a target URL) | Tool default | On or off | Passed to tool runner. |
| Cookies (`-rc`) | Tool default | string | Passed to tool runner. |
| Crack the HMAC secret (needs a wordlist, password or key file) (`-C`) | Tool default | On or off | Passed to tool runner. |
| Wordlist (`-d`) | Tool default | path | Passed to tool runner. |
| Fuzz existing claims for errors (-M er, needs a target URL) | Tool default | On or off | Passed to tool runner. |
| Header (`-rh`) | Tool default | string | Passed to tool runner. |
| Inject inline JWKS | Tool default | On or off | Passed to tool runner. |
| JWKS file for asymmetric crypto (`-jw`) | Tool default | path | Passed to tool runner. |
| JWKS URL you control (`-ju`) | Tool default | string | Passed to tool runner. |
| Key confusion (needs a public key) | Tool default | On or off | Passed to tool runner. |
| Key file (for kid attacks) (`-kf`) | Tool default | path | Passed to tool runner. |
| Do not follow redirects (`-nr`) | Tool default | On or off | Passed to tool runner. |
| Null signature | Tool default | On or off | Passed to tool runner. |
| Single password to try (`-p`) | Tool default | string | Passed to tool runner. |
| Playbook audit (-M pb, needs a target URL) | Tool default | On or off | Passed to tool runner. |
| POST data to send with the forged request (`-pd`) | Tool default | string | Passed to tool runner. |
| Private key for asymmetric signing (`-pr`) | Tool default | path | Passed to tool runner. |
| Psychic signature (ECDSA) | Tool default | On or off | Passed to tool runner. |
| Public key for key confusion (`-pk`) | Tool default | path | Passed to tool runner. |
| Max requests per minute (`-rt`) | Tool default | int | Passed to tool runner. |
| Spoof JWKS (needs a JWKS URL) | Tool default | On or off | Passed to tool runner. |
| Send forged tokens here (`-t`) | Tool default | string | Passed to tool runner. |
| Verify the RSA signature against the public key (`-V`) | Tool default | On or off | Passed to tool runner. |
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
