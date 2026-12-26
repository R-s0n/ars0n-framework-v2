---
title: Replay Requests - What a Repeater Is For
type: lesson
summary: A repeater takes one request the target already answered, lets you change any byte of it, and sends it again so you can compare the two responses.
---

A repeater takes one request the target already answered, lets you change any byte of it, and sends it again so you can compare the two responses. It is the most used tool in web testing and the whole idea fits in one sentence: change one thing, resend, see what moved.

## Change One Thing, Send It Again, Compare

If you have never used one: a repeater is not a scanner and it knows nothing about vulnerabilities. It is a text editor for an HTTP request with a send button next to it. On the left is the corpus of requests the crawl recorded, filtered by a small query language. Pick one and its exact bytes appear in the editor: request line, headers, blank line, body. Change something, press replay, and the raw response comes back beside it, status line and headers included.

The discipline is to change one thing at a time. Change the user identifier in the path and nothing else, and the difference between the two responses was caused by the identifier. Change the identifier and a header together and you have learned something you cannot defend in a report. This is why the repeater outranks any scanner for real work: it produces evidence with a single stateable cause.

Byte exactness is the other half of it. Nothing here reformats the request, re-orders headers, pretty-prints the body, or trims whitespace, because a tool that tidies your payload changes what the target receives. The one thing normalised is the line terminator, and only because a browser text box forces it; the editor puts the carriage returns back to match the style the request was loaded with, and there is a control to change that deliberately rather than by accident.

### Key points

- A repeater is an editor for one request plus a send button, and nothing more
- Change one thing per send, or the comparison proves nothing
- The response is shown raw, because sometimes the exact bytes are the finding
- Nothing is reformatted behind your back: what is in the editor is what goes out

## Versions: Keeping Several Variants of One Request

In most repeaters an edit destroys the previous text, so testing four variants of one request means four tabs or a scratch file. Here every edit is written down as a version. The request the target originally answered is kept as the immutable original, and each save records the version it was edited from, so the column beside the editor is a small history you can click back through.

That changes how you work. You can hold the clean baseline, the one with the identifier swapped, the one with the header removed, and the one carrying the payload, all against the same request, and come back to any of them tomorrow. When you write the finding, the version that demonstrated it is still there byte for byte instead of being reconstructed from memory.

Versions are created when the bytes actually differ, and at the moments where an edit would otherwise be lost: when you press replay, when you click another version or another request, after a few seconds of not typing, and when the modal closes. Not per keystroke, and not when the bytes are unchanged. Closing is safe rather than destructive, which is why there is no prompt on the way out.

### Key points

- The observed request is never overwritten by an edit
- Each version records which version it was edited from
- Edits are saved on replay, on switching away, after an idle pause, and on close
- Identical bytes create no version, so the column stays readable

## Practical tips

- Send the request unmodified first; a baseline you did not capture is a comparison you cannot make
- Change one field per version, so the version itself records what you changed
- Watch the response size and time as well as the status; a 200 that is forty bytes shorter is a signal
- Use the query on the sitemap to find the request rather than scrolling a few thousand rows
- Keep the version that proves the bug: it is most of your reproduction steps already written
- If a response looks impossible, re-read your request bytes before blaming the target

## Further reading

- [MDN - HTTP messages](https://developer.mozilla.org/en-US/docs/Web/HTTP/Messages): What the bytes in the editor actually are, line by line
- [PortSwigger - Burp Repeater](https://portswigger.net/burp/documentation/desktop/tools/repeater): The same tool in another product, documented at length
