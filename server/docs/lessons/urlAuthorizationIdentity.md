---
title: Client Identity Patterns and Attacker-Controlled IDs
type: lesson
summary: Before testing access control you need to know how the server works out who is asking, and crucially how much of that the caller supplies.
---

Before testing access control you need to know how the server works out who is asking, and crucially how much of that the caller supplies. An identifier the caller controls is where IDOR testing starts, and the Attacker-Controlled IDs count on this card is a direct measure of that surface.

## Where the Server Gets Your Identity

There are broadly three sources. The session is the safe one: the server looks up who you are from a token it issued and you cannot forge. A claim inside a token is riskier: a JWT carrying a role or a user id is fine if the signature is verified and disastrous if it is not. A parameter is the dangerous one: the request itself names the user, account, or object being acted on.

Parameter-based identity is not automatically a bug. Applications legitimately pass object ids around all the time. It becomes a bug when the server uses that id to fetch the object and never checks that the object belongs to the caller. Since the id is right there in the URL or body, testing it is trivial.

This is why the Attacker-Controlled IDs count is called out separately on the card. It is the number of places where the caller supplies the identifier the server acts on, which is a direct measure of your insecure direct object reference surface.

### Key points

- Session lookup, token claim, and request parameter are the three sources
- Parameter-supplied identity is where IDOR lives
- An unverified JWT claim is a parameter wearing a disguise
- Count the places the caller names the object; that is your worklist

## Identifiers That Invite Enumeration

The shape of an identifier tells you how to attack it. Sequential integers are the easiest: if your order is 1043 then 1042 belongs to somebody else, and the whole dataset is a for loop away. Short numeric ids, incrementing database keys, and predictable reference numbers all behave this way.

Random UUIDs are much harder to guess, but guessing is only one route. Ids leak constantly through search results, exported files, notification emails, autocomplete endpoints, error messages, shared links, and API responses that return more fields than the interface displays. An unguessable id that the application hands you is just as usable as a guessable one.

During this project an unauthenticated request to an order-details endpoint with a plausible order number returned a real customer's personal data. The id was not secret, the endpoint simply never asked whether the caller was entitled to that order.

### Key points

- Sequential ids can be enumerated directly
- Random ids still leak through search, exports, emails, and verbose API responses
- Unguessable is not the same as authorized
- Try removing authentication entirely; some object endpoints never check at all

## Practical tips

- Collect real object ids from a second account rather than guessing, so your test is unambiguous
- Test the API directly, not the interface; the button may be hidden while the endpoint stays open
- Try the same object id with no session at all, which is the strongest version of the finding
- Decode any JWT you are given and check whether a role or id claim is being trusted
- Watch for ids in responses the interface never displays; those are leaks in their own right
- Keep evidence from both accounts, since a report has to show whose data you reached

## Further reading

- [PortSwigger - Insecure Direct Object References](https://portswigger.net/web-security/access-control/idor): The canonical explanation with labs
- [OWASP API Security Top 10 - Broken Object Level Authorization](https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/): The same bug as it appears in APIs, where it is most common
