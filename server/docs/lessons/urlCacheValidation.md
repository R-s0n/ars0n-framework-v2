---
title: Proving a Cache Was Actually Poisoned
type: lesson
summary: The claim in a cache poisoning report is that another person will receive your content.
---

The claim in a cache poisoning report is that another person will receive your content. Proving that means showing the poisoned response came out of the cache for a request that did not contain your payload.

## The Three-Request Proof

First, request the URL normally and record the clean response. Second, send the poisoning request with your unkeyed payload. Third, request the URL normally again, from a fresh session and ideally a different network, and show that the response now contains your payload even though this request never carried it.

That third request is the entire finding. Without it you have only shown that a header changes the response, which is interesting but is not a cache vulnerability. With it you have shown that the change persists for other people.

Cache status headers strengthen the evidence considerably. A response marked as a cache hit on the third request is direct confirmation the content came from the cache rather than being regenerated.

### Key points

- Clean request, poisoning request, then a clean request that shows the payload
- The third request is the finding; the first two are setup
- Use a fresh session and a different network for the third request
- Cache status headers confirm the response came from the cache

## Cleaning Up

Once proved, the poisoned entry is still live. Tell the program exactly which URL and which cache key you affected so they can purge it, and say when you did it. This is not just courtesy; it is the difference between a report that reads as responsible research and one that reads as an incident.

Where the cache respects a purge or a short time-to-live, note that too. A poison that expires in sixty seconds is a different severity from one that persists for a day, and the duration is part of the impact assessment.

Keep your payload boring. Something that visibly proves control without doing anything harmful is all that is needed, and it makes the cleanup conversation much simpler.

### Key points

- The poisoned entry stays live until it expires or is purged
- Report the exact URL and key so it can be cleaned up
- Persistence duration is part of the severity
- A harmless payload makes the whole report easier to handle

## Practical tips

- Always include the third, clean request in your evidence
- Capture cache status headers on every request in the sequence
- Verify from a different session and network so nothing is attributable to your own state
- Note how long the poison persisted
- Tell the program which entry to purge, and when you poisoned it
- Keep the payload obviously harmless and clearly yours

## Further reading

- [PortSwigger - Exploiting Cache Poisoning](https://portswigger.net/web-security/web-cache-poisoning/exploiting): Turning unkeyed input into a demonstrated impact
