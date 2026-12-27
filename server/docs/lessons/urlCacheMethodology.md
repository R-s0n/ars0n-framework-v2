---
title: Web Cache Poisoning and Deception
type: lesson
summary: Caches sit in front of most applications and decide which stored response to serve using only part of the request.
---

Caches sit in front of most applications and decide which stored response to serve using only part of the request. Everything they ignore is unkeyed input, and unkeyed input that still changes the response is the entire basis of cache poisoning.

## The Cache Key Is the Whole Story

A cache decides whether two requests are the same by hashing part of them, typically the method, the host, and the path, and often not much else. Everything outside that key is unkeyed: most headers, sometimes some query parameters, sometimes the whole query string.

Poisoning happens when unkeyed input still influences the response. You send a request whose unkeyed part contains your payload, the cache stores the poisoned response under the ordinary key, and every subsequent visitor to that normal URL is served your content. That is why cache poisoning is a stored attack even though nothing was written to the application's database.

Cache deception is the mirror image. You persuade the cache to store a response that contains someone else's private data under a URL you can then request, usually by appending something that makes the cache treat a dynamic page as a static asset while the application still serves the personalised version.

### Key points

- The cache key is usually method, host, and path, and little else
- Unkeyed input that changes the response is the vulnerability
- Poisoning serves your content to other users from a normal URL
- Deception stores another user's private response where you can fetch it

## Testing Without Poisoning Real Users

This is the class where careless testing does visible damage. A poisoned response can be served to real visitors for as long as the cache retains it, which can be hours. That is not a theoretical concern, it is the ordinary consequence of a successful test.

The discipline is to work on a URL nobody else uses. Adding a unique, meaningless query parameter usually produces a distinct cache entry that only you will request, which lets you demonstrate the same behaviour without affecting the site's real traffic. Prove the mechanism there, then describe in the report what it would mean on a real path.

Keep payloads harmless, keep the affected entry identifiable, and tell the program what you did so they can purge it. A cache poisoning report that includes the cache key you affected is much easier for a defender to clean up.

### Key points

- A successful poison affects real visitors until the entry expires
- Use a unique query parameter to get a private cache entry to test on
- Keep payloads harmless and identifiable
- Tell the program which entry to purge

## Practical tips

- Read the cache response headers first; they tell you whether a cache is present and whether you hit it
- Add a unique query parameter so your tests land on their own cache entry
- Test headers that plausibly influence the response, especially forwarding and host headers
- For deception, look for URL forms that make a dynamic page look like a static asset
- Confirm a hit is genuinely cached by requesting it again from a clean session
- Report the affected cache key so the target can purge it

## Further reading

- [PortSwigger - Web Cache Poisoning](https://portswigger.net/web-security/web-cache-poisoning): The definitive material on unkeyed input and cache keys
- [PortSwigger - Web Cache Deception](https://portswigger.net/web-security/web-cache-deception): The mirror-image attack against personalised responses
