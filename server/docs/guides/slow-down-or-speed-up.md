---
title: Slow down or speed up
type: how-to
summary: Rate limits for one tool or for all of them.
---

## Before you start

- Check the target program's policy for any maximum requests-per-second cap or concurrency rule.
- On a URL target, consider running [Routing and WAF probe](../tools/routing-and-waf-probe.md) first so you know what request rate triggers HTTP `429` or WAF blocks on that specific server.

## Steps

### 1. Set global default rate limits

1. Click **Settings** in the top bar and open the **Rate limits** tab.
2. Move the slider of the tools you use: **Amass**, **Subfinder**, **ShuffleDNS**, **httpx**, **Katana**, **Nuclei**, **Nuclei screenshot** and **FFUF**.
   See [Rate limits](../reference/rate-limits.md) for what each value means.
3. Click **Save rate limits**. Every new scan uses the values.

GAU, CTL, CeWL, GoSpider and Subdomainizer have no option for a rate. For GoSpider, raise the pause between requests in its own settings.

### 2. Override speed for a single tool or target

1. Navigate to the tool's step in your target workspace and click **Configure** on that tool card (for example **Katana**, **FFUF**, **httpx**, or **Nuclei**).
2. Lower the **Rate limit**, **Threads**, or **Concurrency** setting (or increase request delay) for that specific target.
   - For **FFUF**, you can save per-target defaults once under **Tool settings** in the **More actions** menu of its card, so every FFUF step on that target inherits the slower speed automatically.
3. Save the configuration and start the tool.

To slow down every tool on one target at once, set **Rate limit** under **Engagement rules** of that target. A rate typed in a tool's own settings wins over it, and both win over the sliders. See [The rate limit of a target](../reference/custom-http.md#the-rate-limit-of-a-target) for the tools that cannot keep it.

### 3. Reduce total load on your computer

- Run one heavy crawler or scanner at a time instead of starting five active tools simultaneously.
- Use `docker-compose.profiles.yml` if your computer has 8 GB of RAM or less so idle scanner containers do not consume memory. See [Use less memory](../run/use-less-memory.md).

## Check that it worked

- Re-run the scan and confirm HTTP `429 Too Many Requests` or timeout errors disappear in the scan details.
- Check the scan's run configuration summary to verify your updated rate limit was passed to the container.

## If something goes wrong

- **Still getting `429` from a target WAF:** Drop the rate limit to `1` to `5` requests per second, lower concurrency/threads to `1` to `2`, and confirm you added any required program header under [Send your own headers](./send-your-own-headers.md).
- **`crt.sh` returns `429` or `503` during CTL scans:** Wait a few minutes and retry. A CTL scan sends only a few requests, so it has no rate limit.

## Related pages

- [Rate limits](../reference/rate-limits.md)
- [Routing and WAF probe](../tools/routing-and-waf-probe.md)
- [Send your own headers](./send-your-own-headers.md)
- [Use less memory](../run/use-less-memory.md)
