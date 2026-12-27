---
title: Using an Intercepting Proxy (Caido / Burp Suite)
type: lesson
summary: An intercepting proxy is the single most important tool in web bug bounty hunting.
---

An intercepting proxy is the single most important tool in web bug bounty hunting. It sits between your browser and the target, recording and letting you modify every request and response. Learning to drive it well is a prerequisite for everything that follows.

## What a Proxy Is and How to Set It Up

A proxy is software (Caido and Burp Suite are the two most popular) that your browser sends its traffic through. Instead of the browser talking directly to the website, it talks to the proxy on your own machine - typically 127.0.0.1 on a port like 8080 - and the proxy forwards it on while logging everything.

To capture HTTPS traffic, the proxy generates its own Certificate Authority (CA). You install that CA certificate in your browser once, which tells the browser to trust the proxy so it can decrypt, display, and log the otherwise-encrypted traffic. This is a one-time setup step.

The cleanest setup is a dedicated browser profile (or a switcher like FoxyProxy) pointed at the proxy, so your normal browsing isn't captured and only your testing traffic flows through the tool.

### Key points

- The proxy records every request/response between your browser and the target
- Point your browser at the proxy's address (e.g., 127.0.0.1:8080)
- Install the proxy's CA certificate once to capture HTTPS
- Use a separate browser profile so only testing traffic is captured

### Examples

Route your testing browser through the proxy

```text
Browser proxy -> 127.0.0.1:8080   (Caido/Burp default)
```

One-time step so HTTPS traffic is readable

```text
Install CA cert -> http://127.0.0.1:8080 (Burp) or Caido's cert download
```

## Driving the Proxy: History, Sitemap, and Replay

As you browse, every request appears in the proxy's HTTP history and is organized into a sitemap/tree by host and path. This becomes your searchable record of the entire application - you can filter it, sort it, and return to any request later.

The most-used feature is Replay (Caido) / Repeater (Burp): select any captured request, send it there, and you can edit any part of it - parameters, headers, cookies, method, body - then resend it instantly and watch how the response changes. This is where most manual testing actually happens.

Intercept mode lets you pause a request in-flight and modify it before it reaches the server, which is useful for changing values the UI won't let you change. Match-and-replace rules and automatic session handling help keep long testing sessions efficient.

### Key points

- HTTP history plus sitemap equals a complete, searchable record of the app
- Replay/Repeater is where you modify and resend requests to test ideas
- Intercept lets you change requests the UI won't let you change
- Save and annotate interesting requests so you can return to them

## Practical tips

- Learn Replay/Repeater first - it is where most manual testing happens
- Filter proxy history to the target host so you are not distracted by third-party noise
- Grab your session cookie / Bearer token from a request - you will reuse it for authenticated scans
- Turn intercept OFF while just browsing (it is easy to forget and think the app is broken)
- Caido is lightweight and modern; Burp Suite has a larger extension ecosystem - either is fine to start

## Further reading

- [Caido Documentation](https://docs.caido.io/): Modern, lightweight intercepting proxy
- [PortSwigger Web Security Academy](https://portswigger.net/web-security): Free, hands-on labs - the best way to learn proxy-driven testing
- [Burp Suite Documentation](https://portswigger.net/burp/documentation): Reference for the industry-standard proxy
