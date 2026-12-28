---
title: Manual Crawling - Where It Fits in the Methodology
type: lesson
summary: Manual crawling is the first step of testing a single application.
---

Manual crawling is the first step of testing a single application. Before you point any automated tool at a target, you use the app by hand - through an intercepting proxy - to understand what it does and to capture the real traffic that everything else will build on.

## From Recon to a Single Application

Bug bounty hunting moves from broad to narrow. The Company and Wildcard workflows discover an organization's domains, subdomains, and live web servers - potentially thousands of them. The URL workflow zooms all the way in to one application you've decided is worth deep testing.

At this zoom level, breadth-first automation is no longer enough. A scanner can tell you a page exists; it cannot tell you that this page transfers money, that this parameter controls which user's data you see, or that this three-step checkout can be short-circuited. Understanding those things requires a human using the app.

Manual crawling is therefore the on-ramp to the entire URL phase. Everything after it - endpoint discovery, brute forcing, parameter enumeration, threat modeling - is far more effective when it's seeded by, and interpreted against, the understanding you build while crawling by hand.

### Key points

- Recon finds targets; manual crawling is where you start understanding one deeply
- Automated tools find what exists; humans understand what matters
- Time invested here compounds across every later step of the URL workflow
- The output is understanding plus captured traffic, not just a list of URLs

## Why Humans Find the Best Bugs

The highest-paying vulnerabilities - broken access control, IDOR, business-logic flaws, authentication bypasses - are about meaning, not syntax. They depend on understanding who is allowed to do what, and what the application assumes about its users. Automated tools have no concept of 'allowed' or 'assumes'.

When you crawl manually, you naturally start to build a threat model in your head: 'this ID probably maps to my account... what if I use a different one?' That instinct, applied deliberately, is the core of manual hunting. The crawl is where you gather the raw facts that instinct works on.

This is also why experienced hunters resist the urge to immediately run every tool. The tools are most valuable once you know what you're looking at - otherwise you drown in low-value output and miss the one request that actually matters.

### Key points

- Access-control and logic bugs require human understanding of intent
- Manual crawling builds the mental model those bugs are found in
- Running tools blindly produces noise; running them informed produces findings
- The 'what if I change this?' instinct starts during the crawl

## Practical tips

- Always crawl through an intercepting proxy so nothing you touch is lost
- Exercise every role you can obtain (anonymous, user, admin) and compare what each can reach
- Use the app like a real, curious user: sign up, change settings, upload, search, buy in test mode
- Keep a running notes file of interesting endpoints, IDs, and 'that felt weird' moments
- Stay in scope - only crawl the exact targets the program authorizes. A page you open while recording puts its host in scope for the tools
- Capture your authenticated session so later automated scans run as a logged-in user

## Further reading

- [OWASP Web Security Testing Guide - Information Gathering](https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/01-Information_Gathering/): How to systematically map an application before testing it
- [OWASP WSTG - Map Application Architecture](https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/01-Information_Gathering/10-Map_Application_Architecture/): Understanding an application's structure and trust boundaries
