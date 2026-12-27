---
title: API keys
type: reference
summary: Every provider, what it unlocks and which tools use it.
---

## The list

<!-- generated:api-keys -->
| Provider | Category | Store | Fields | Tools using it |
| --- | --- | --- | --- | --- |
| SecurityTrails | Recon data | `api-keys` | API key | AI / Integrations |
| Censys | Recon data | `api-keys` | Personal access token, Organization ID | AI / Integrations |
| Shodan | Recon data | `api-keys` | API key | AI / Integrations |
| GitHub | Recon data | `api-keys` | Personal access token | AI / Integrations |
| OpenAI | AI | `ai-api-keys` | API key, Organization ID | AI / Integrations |
| Anthropic | AI | `ai-api-keys` | API key | AI / Integrations |
| Google | AI | `ai-api-keys` | API key, Project ID | AI / Integrations |
| Azure OpenAI | AI | `ai-api-keys` | API key, Endpoint URL | AI / Integrations |
| Cohere | AI | `ai-api-keys` | API key | AI / Integrations |
| Hugging Face | AI | `ai-api-keys` | Access token | AI / Integrations |
| Replicate | AI | `ai-api-keys` | API token | AI / Integrations |
| Together AI | AI | `ai-api-keys` | API key | AI / Integrations |
| Perplexity | AI | `ai-api-keys` | API key | AI / Integrations |
| Mistral AI | AI | `ai-api-keys` | API key | AI / Integrations |
<!-- /generated -->

## Notes

All saved keys are encrypted at rest with AES-256-GCM using `ARS0N_MASTER_KEY`. After saving, only the key name is shown in the UI.

- **Censys** needs a personal access token and an organization ID. You find both on `accounts.censys.io` under **Personal access tokens**. Censys only lets paid plans search, from Starter up. A free account has no organization ID, so the **Censys** card cannot use it. An App ID and secret from before 2026 no longer work: add a token, then delete the old key.
- **Shodan** only lets a membership or a paid API plan search by organization.
- A scan never counts as successful if the service refused it from the start. The card then says whether the key is wrong, the plan does not include the search, or your allowance is used up.

## Related pages

- [How secrets are stored](../security/how-secrets-are-stored.md)
- [Root domains (API key)](../workflows/company/root-domains-api-key.md)
