---
title: Nuclei
type: tool
summary: Template-based vulnerability scanning on live web servers.
---

## At a glance

<!-- generated:glance -->
| Property | Details |
| --- | --- |
| Used in | [Company: Nuclei scanning](../workflows/company/nuclei.md); [Wildcard: Nuclei scanning](../workflows/wildcard/nuclei.md) |
| Touches the target | Yes, sends traffic to the target |
| Needs | No API key required |
| Gives you | findings |
| Container | `ars0n-framework-v2-nuclei-1` |
| Upstream | https://github.com/projectdiscovery/nuclei |
<!-- /generated -->

## Run it

1. Open your target in the workspace and navigate to [Company: Nuclei scanning](../workflows/company/nuclei.md).
2. On the **Nuclei** card, press **Configure** if this tool exposes per-target options.
3. Press **Scan** to start the run and monitor progress on the card or in **Activity**.

## Settings

This table is generated directly from the application registries so names, defaults, and ranges stay aligned with the UI.

<!-- generated:settings -->
| Setting | Default or example | Range | What it does |
| --- | --- | --- | --- |
| Hosts per template (`-bs`) | 25. | 1 to 1000 | How many hosts one template checks at the same time. Lower it to put less load on your own connection. |
| Templates at the same time (`-c`) | 25. | 1 to 1000 | Raise it for a faster scan, lower it if the computer runs out of memory. |
| Extra headers (`-H`) | None. | list | Sends these headers with every request, written as Name: value. Use it for a session cookie, or for a header the program asks for. Warning: Findings store the full request, so a cookie or token here ends up in them. List its name under the header names to hide. |
| Template variables (`-V`) | None. | list | Values that your own templates ask for, written as name=value. Warning: A template whose variable is missing finds nothing and gives no error. The values are visible to anyone who can open these settings. |
| Send every request separately (`-dc`) | Off. Templates that need the same request share one. | On or off | Turn it on when a template that should match does not. Warning: Sends many more requests. |
| Never follow redirects (`-dr`) | Off. | On or off | Keeps the scan on exactly the URLs you selected, also when a template asks to follow a redirect. |
| Follow redirects on the same host (`-fhr`) | Always on. | On or off | A redirect that stays on the same host is always followed, unless you turn off redirects below. |
| Follow redirects (`-fr`) | Redirects on the same host are followed. | On or off | Has no effect. A redirect to another host is never followed, because it can be out of scope. |
| Use HTTP/2 only (`-fh2`) | Off. The server decides. | On or off | Some problems only show up over HTTP/2. |
| Run browser templates (`-headless`) | Off. | On or off | Also runs the templates that need a browser, such as those for DOM XSS. Warning: Takes much more time and memory. |
| Browser hosts at the same time (`-hbs`) | 10. | 1 to 100 | Lower it if the scan runs out of memory. Together with the templates in the browser, at most 20 pages are open at once. |
| Browser templates at the same time (`-headc`) | 10. | 1 to 100 | Every template opens a browser tab. Lower it if the scan runs out of memory. |
| Browser start options (`-ho`) | None. | list | Extra options for the browser, such as --disable-dev-shm-usage. |
| Your own callback server (`-iserver`) | The public Interactsh servers. | string | The address of your own Interactsh server. It keeps callback data private and works when the target blocks the public servers. Warning: If the address is wrong, blind vulnerabilities are not found and the scan gives no error. |
| Callback server token (`-itoken`) | None. | string | The token for your own Interactsh server, if it needs one. Warning: Stored with this target's settings and visible to anyone who can open them. |
| IP version (`-iv`) | IPv4. | 4, 6, 4,6 | Choose 6 or 4,6 to reach servers that only answer on IPv6. Warning: With 6 alone, a computer without IPv6 finds nothing. |
| JavaScript templates at the same time (`-jsc`) | 120. | 1 to 1000 | Lower it if the scan runs out of memory. These templates use the most. |
| Keep :80 and :443 in URLs (`-ldp`) | Off. Default ports are removed from the URL. | On or off | Turn it on for the rare server that answers differently when the port is part of the address. |
| Errors before a host is skipped (`-mhe`) | 30. | 1 to 1000 | Stops the scan from wasting time on a host that does not answer. Warning: A skipped host is not reported. With a value below 10, a firewall or a short time limit can cause most of the scan to be skipped. |
| Most redirects to follow (`-mr`) | 10. | 1 to 100 | Stops a target that redirects in circles. |
| No callback server (`-ni`) | Off. Templates use a public server to notice blind vulnerabilities. | On or off | Turn it on when the program does not allow callbacks to outside servers. Warning: Blind SSRF, blind command injection and similar problems are then not tested. |
| Never skip a host (`-nmhe`) | Off. Hosts with too many errors are skipped. | On or off | Makes sure every host is tested completely. Warning: The scan can take much longer when some hosts do not answer. |
| Browser page time limit (`-page-timeout`) | 20 seconds. | 1 to 300 seconds | How long a page may load. Raise it for large web apps. Warning: With a short limit, templates look at a page that is not finished and find nothing. |
| Payloads at the same time per template (`-pc`) | 25. | 1 to 1000 | Lower it for a fragile target. It matters for templates that try many values. |
| Proxy (`-proxy`) | No proxy. | string | Sends the scan through an HTTP or SOCKS5 proxy, such as Burp or Caido. Warning: The address is used inside the container, where 127.0.0.1 is the container itself. If the proxy does not answer, the scan stops with an error. |
| Send internal requests through the proxy too (`-pi`) | Off. Only template requests use the proxy. | On or off | Turn it on to see every request Nuclei makes in your proxy. |
| Rate limit (`-rl`) | The rate of the target, then the one from Settings, 150 by default. | 1 to 10000 requests/sec | The most requests per second for the whole scan. Lower it for a fragile target, or when a firewall starts to block you. Warning: With a very low value a large scan takes many hours. |
| Rate limit period (`-rld`) | 1s, so the rate limit counts per second. | string | Enter 60s to make the rate limit count per minute. Warning: Needs a unit, such as 1s or 1m. A plain number stops the scan with an error. |
| Header names to hide in findings (`-rd`) | Nothing is hidden. | list | Replaces the value of these headers, parameters or fields in stored findings. Add Authorization and Cookie when you send your own headers. Warning: The values are still sent to the target. |
| Most of a response to read, in bytes (`-rsr`) | Nuclei's own limit. | 65536 to 1.048576e+08 | Lower it if the target sends very large responses and memory runs out. Warning: Anything after the limit is not checked, so problems there are missed. |
| Most of a response to store, in bytes (`-rss`) | 1048576, which is 1 MB. | 1024 to 1.048576e+08 | Lower it to keep findings small. It does not change what is found. |
| Block private network addresses (`-lna`) | Off. | On or off | Stops the scan from reaching addresses on your own network when a target's DNS name points there. Warning: Do not use it when your targets are on a private network. The scan then finds nothing. |
| Retries (`-retries`) | 1. | 0 to 10 | How often a failed request is sent again. Raise it for an unreliable target. Warning: Sends more requests to a target that may already be struggling. |
| Scan every address of a host (`-sa`) | Off. One address per host is scanned. | On or off | Finds a problem on a single server behind a shared name. Warning: Multiplies the number of requests and can reach addresses that are out of scope. |
| Scan order (`-ss`) | auto. | auto, host-spray, template-spray | host-spray finishes one host before the next. template-spray runs one template on all hosts, which spreads the load. |
| TLS server name (`-sni`) | The host name of the target. | string | Set the host name here when you scan an IP address whose server expects one. |
| Stop after the first finding (`-spm`) | Off. | On or off | Stops testing a host as soon as one template matches. Use it for a quick look. Warning: Other problems on the same host are not reported. |
| Start before all targets are read (`-stream`) | Off. | On or off | Shows the first findings sooner on a very long target list. Warning: Sends more requests in total. |
| Use the installed browser (`-sc`) | On when you turn on browser templates here. | On or off | Uses the browser that is part of the container. If you turn it off, Nuclei may download one during the scan. |
| Request time limit (`-timeout`) | 10 seconds. | 1 to 600 seconds | How long to wait for an answer. Raise it for slow servers, lower it to finish a large scan sooner. Warning: Slow hosts count as errors and can be skipped when the value is too low. |
| Do not repeat identical requests (`-project`) | Off. | On or off | Remembers answers, so the same request is sent only once. Warning: Answers are kept between scans. Leave it off when you scan again to see whether something changed. |
| Hosts per template (`-bs`) | 25. | 1 to 1000 | How many hosts one template checks at the same time. Lower it to put less load on your own connection. |
| Templates at the same time (`-c`) | 25. | 1 to 1000 | Raise it for a faster scan, lower it if the computer runs out of memory. |
| Extra headers (`-H`) | None. | list | Sends these headers with every request, written as Name: value. Use it for a session cookie, or for a header the program asks for. Warning: Findings store the full request, so a cookie or token here ends up in them. List its name under the header names to hide. |
| Template variables (`-V`) | None. | list | Values that your own templates ask for, written as name=value. Warning: A template whose variable is missing finds nothing and gives no error. The values are visible to anyone who can open these settings. |
| Send every request separately (`-dc`) | Off. Templates that need the same request share one. | On or off | Turn it on when a template that should match does not. Warning: Sends many more requests. |
| Never follow redirects (`-dr`) | Off. | On or off | Keeps the scan on exactly the URLs you selected, also when a template asks to follow a redirect. |
| Follow redirects on the same host (`-fhr`) | Always on. | On or off | A redirect that stays on the same host is always followed, unless you turn off redirects below. |
| Follow redirects (`-fr`) | Redirects on the same host are followed. | On or off | Has no effect. A redirect to another host is never followed, because it can be out of scope. |
| Use HTTP/2 only (`-fh2`) | Off. The server decides. | On or off | Some problems only show up over HTTP/2. |
| Run browser templates (`-headless`) | Off. | On or off | Also runs the templates that need a browser, such as those for DOM XSS. Warning: Takes much more time and memory. |
| Browser hosts at the same time (`-hbs`) | 10. | 1 to 100 | Lower it if the scan runs out of memory. Together with the templates in the browser, at most 20 pages are open at once. |
| Browser templates at the same time (`-headc`) | 10. | 1 to 100 | Every template opens a browser tab. Lower it if the scan runs out of memory. |
| Browser start options (`-ho`) | None. | list | Extra options for the browser, such as --disable-dev-shm-usage. |
| Your own callback server (`-iserver`) | The public Interactsh servers. | string | The address of your own Interactsh server. It keeps callback data private and works when the target blocks the public servers. Warning: If the address is wrong, blind vulnerabilities are not found and the scan gives no error. |
| Callback server token (`-itoken`) | None. | string | The token for your own Interactsh server, if it needs one. Warning: Stored with this target's settings and visible to anyone who can open them. |
| IP version (`-iv`) | IPv4. | 4, 6, 4,6 | Choose 6 or 4,6 to reach servers that only answer on IPv6. Warning: With 6 alone, a computer without IPv6 finds nothing. |
| JavaScript templates at the same time (`-jsc`) | 120. | 1 to 1000 | Lower it if the scan runs out of memory. These templates use the most. |
| Keep :80 and :443 in URLs (`-ldp`) | Off. Default ports are removed from the URL. | On or off | Turn it on for the rare server that answers differently when the port is part of the address. |
| Errors before a host is skipped (`-mhe`) | 30. | 1 to 1000 | Stops the scan from wasting time on a host that does not answer. Warning: A skipped host is not reported. With a value below 10, a firewall or a short time limit can cause most of the scan to be skipped. |
| Most redirects to follow (`-mr`) | 10. | 1 to 100 | Stops a target that redirects in circles. |
| No callback server (`-ni`) | Off. Templates use a public server to notice blind vulnerabilities. | On or off | Turn it on when the program does not allow callbacks to outside servers. Warning: Blind SSRF, blind command injection and similar problems are then not tested. |
| Never skip a host (`-nmhe`) | Off. Hosts with too many errors are skipped. | On or off | Makes sure every host is tested completely. Warning: The scan can take much longer when some hosts do not answer. |
| Browser page time limit (`-page-timeout`) | 20 seconds. | 1 to 300 seconds | How long a page may load. Raise it for large web apps. Warning: With a short limit, templates look at a page that is not finished and find nothing. |
| Payloads at the same time per template (`-pc`) | 25. | 1 to 1000 | Lower it for a fragile target. It matters for templates that try many values. |
| Proxy (`-proxy`) | No proxy. | string | Sends the scan through an HTTP or SOCKS5 proxy, such as Burp or Caido. Warning: The address is used inside the container, where 127.0.0.1 is the container itself. If the proxy does not answer, the scan stops with an error. |
| Send internal requests through the proxy too (`-pi`) | Off. Only template requests use the proxy. | On or off | Turn it on to see every request Nuclei makes in your proxy. |
| Rate limit (`-rl`) | The rate of the target, then the one from Settings, 150 by default. | 1 to 10000 requests/sec | The most requests per second for the whole scan. Lower it for a fragile target, or when a firewall starts to block you. Warning: With a very low value a large scan takes many hours. |
| Rate limit period (`-rld`) | 1s, so the rate limit counts per second. | string | Enter 60s to make the rate limit count per minute. Warning: Needs a unit, such as 1s or 1m. A plain number stops the scan with an error. |
| Header names to hide in findings (`-rd`) | Nothing is hidden. | list | Replaces the value of these headers, parameters or fields in stored findings. Add Authorization and Cookie when you send your own headers. Warning: The values are still sent to the target. |
| Most of a response to read, in bytes (`-rsr`) | Nuclei's own limit. | 65536 to 1.048576e+08 | Lower it if the target sends very large responses and memory runs out. Warning: Anything after the limit is not checked, so problems there are missed. |
| Most of a response to store, in bytes (`-rss`) | 1048576, which is 1 MB. | 1024 to 1.048576e+08 | Lower it to keep findings small. It does not change what is found. |
| Block private network addresses (`-lna`) | Off. | On or off | Stops the scan from reaching addresses on your own network when a target's DNS name points there. Warning: Do not use it when your targets are on a private network. The scan then finds nothing. |
| Retries (`-retries`) | 1. | 0 to 10 | How often a failed request is sent again. Raise it for an unreliable target. Warning: Sends more requests to a target that may already be struggling. |
| Scan every address of a host (`-sa`) | Off. One address per host is scanned. | On or off | Finds a problem on a single server behind a shared name. Warning: Multiplies the number of requests and can reach addresses that are out of scope. |
| Scan order (`-ss`) | auto. | auto, host-spray, template-spray | host-spray finishes one host before the next. template-spray runs one template on all hosts, which spreads the load. |
| TLS server name (`-sni`) | The host name of the target. | string | Set the host name here when you scan an IP address whose server expects one. |
| Stop after the first finding (`-spm`) | Off. | On or off | Stops testing a host as soon as one template matches. Use it for a quick look. Warning: Other problems on the same host are not reported. |
| Start before all targets are read (`-stream`) | Off. | On or off | Shows the first findings sooner on a very long target list. Warning: Sends more requests in total. |
| Use the installed browser (`-sc`) | On when you turn on browser templates here. | On or off | Uses the browser that is part of the container. If you turn it off, Nuclei may download one during the scan. |
| Request time limit (`-timeout`) | 10 seconds. | 1 to 600 seconds | How long to wait for an answer. Raise it for slow servers, lower it to finish a large scan sooner. Warning: Slow hosts count as errors and can be skipped when the value is too low. |
| Do not repeat identical requests (`-project`) | Off. | On or off | Remembers answers, so the same request is sent only once. Warning: Answers are kept between scans. Leave it off when you scan again to see whether something changed. |
| Global rate limit (Settings, Rate limits) | `150` | 1 to 500 | Requests per second. |
<!-- /generated -->

## Choose the templates

Everything you choose runs. The three choices do not limit each other:

- **Categories:** the severities, the exclusions and the filters under **Options** choose within them.
- **Uploaded templates:** they run when **Custom templates** is ticked.
- **Individual templates:** every template you pick runs, also when its severity is not chosen.

The line at the top of the **Templates** tab says how many templates a scan runs. Choose the category **Headless** to run the browser templates. It turns the browser on by itself.

A scan that could not run all of your templates names them on the scan. The command of the scan lists how many templates each choice ran.

## Read the results

Press **Results** or the count on the **Nuclei** card when the run finishes. You can filter rows, copy selected items, export results, or move directly to the downstream consolidation step.

## Speed and safety

> [!WARNING]
> Nuclei sends active requests to the target. Set conservative rate limits in [Rate limits](../reference/rate-limits.md) or the tool's **Configure** dialog before running against production systems.

## Problems

- [A scan fails or finds nothing](../fix/a-scan-fails-or-finds-nothing.md)
- [Find your error message](../fix/find-your-error-message.md)
- [Slow down or speed up](../guides/slow-down-or-speed-up.md)

## API and assistant

<!-- generated:api -->
| Method | Endpoint | Access |
| --- | --- | --- |
| `GET` | `/api/nuclei-config/{scope_target_id}` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/nuclei-config/{scope_target_id}` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/nuclei-scan/{scan_id}/status` | Target viewer, editor, owner, or admin (api:read) |
| `POST` | `/api/nuclei-screenshot/run` | Target editor, owner, or admin (api:write) |
| `GET` | `/api/nuclei-screenshot/{scan_id}` | Target viewer, editor, owner, or admin (api:read) |
| `GET` | `/api/nuclei-templates` | Signed-in user (api:read) |
| `GET` | `/api/nuclei-templates/count` | Signed-in user (api:read) |
| `POST` | `/api/scopetarget/{id}/nuclei-screenshot/run` | Target editor, owner, or admin (api:write) |

**AI assistant:** Call `run_scan` (see [Assistant tool reference](../assistants/assistant-tool-reference.md)).
<!-- /generated -->
