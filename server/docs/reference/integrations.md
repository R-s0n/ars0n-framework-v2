---
title: Integrations
type: reference
summary: Burp Suite and HackerOne.
---

## The list

<!-- generated:integrations -->
| Setting | Key | Default | What it does |
| --- | --- | --- | --- |
| Burp proxy IP | `burp_proxy_ip` | `127.0.0.1` | Host or IP where Burp Suite proxy listens. |
| Burp proxy port | `burp_proxy_port` | `8080` | Port for Burp Suite proxy listener. |
| Burp REST API IP | `burp_api_ip` | `127.0.0.1` | Host or IP for Burp Suite REST API. |
| Burp REST API port | `burp_api_port` | `1337` | Port for Burp Suite REST API. |
| Burp API key | `burp_api_key` | `Empty` | Encrypted API key authenticating requests sent to Burp. |
<!-- /generated -->

## Notes

Use the **Tools** page (`#/tools`) to populate Burp Suite with URL lists or OpenAPI specs, and use **Import scope** to import HackerOne programs.

## Related pages

- [Send URLs or an API file to Burp](../guides/send-urls-or-an-api-file-to-burp.md)
- [Import a scope from HackerOne or a CSV file](../guides/import-a-scope-from-hackerone-or-a-csv-file.md)
