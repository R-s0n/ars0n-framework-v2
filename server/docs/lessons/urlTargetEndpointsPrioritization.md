---
title: Prioritizing Endpoints - Impact x Likelihood
type: lesson
summary: You can't deeply test every endpoint on a large app, so prioritization is a core skill.
---

You can't deeply test every endpoint on a large app, so prioritization is a core skill. This lesson covers ranking endpoints by potential impact and likelihood of a bug, and using your notes and threat model to focus your limited time.

## Rank by Impact, Then by Likelihood

Two questions rank any endpoint. First, impact: if something went wrong here, how bad would it be? An endpoint that moves money, exposes personal data, controls authentication, or performs admin actions is high-impact. A static marketing page is not. Start where a bug would matter most.

Second, likelihood: how probable is a bug here? Endpoints with parameters, write methods, object IDs, file handling, complex business logic, or clear trust boundaries are more likely to be vulnerable than a parameterless static route. The best targets score high on both - high impact and high likelihood.

This impact-times-likelihood ranking is how professionals allocate limited time. It's better to deeply test the ten endpoints most likely to yield serious bugs than to shallowly poke all three hundred. Depth on the right targets beats breadth on everything.

### Key points

- Impact: how bad would a bug here be? (money, data, auth, admin)
- Likelihood: how probable is a bug? (params, write methods, IDs, logic)
- The best targets are high-impact AND high-likelihood
- Depth on the right endpoints beats shallow coverage of all of them

## Let Your Notes and Threat Model Drive the Order

You already gathered the intelligence to prioritize well. Your manual-crawl notes flagged interesting features and 'that felt weird' moments. You wrote down object IDs and mechanisms. Those observations, matched against the full inventory, point straight at the endpoints worth testing first.

The Threat Modeling step (next in this workflow) formalizes this: it connects mechanisms, objects, and controls to specific endpoints and STRIDE threat categories, producing a concrete list of 'test this endpoint for this class of bug.' The inventory supplies the endpoints; the threat model supplies the hypotheses.

Use the inventory to track coverage as you execute that plan. Mark endpoints tested, note what you tried and what you found, and revisit lower-priority endpoints only after the high-value ones are exhausted. A deliberate, prioritized pass is how you get the most findings out of finite time.

### Key points

- Your crawl notes and object IDs already point to the priority endpoints
- Threat modeling turns the inventory into concrete 'test X for Y' hypotheses
- Track coverage in the inventory as you work the plan
- Exhaust high-value targets before spending time on low-value ones

## Practical tips

- Rank endpoints by impact x likelihood and test the top of the list first
- Money, PII, auth, and admin endpoints are high-impact - start there
- Parameterized, state-changing, ID-bearing endpoints are high-likelihood
- Pull priorities straight from your manual-crawl notes and threat model
- Depth beats breadth - deeply test the right 10 before poking all 300

## Further reading

- [PortSwigger Web Security Academy](https://portswigger.net/web-security): Structuring your testing so time goes to the right targets
- [OWASP Risk Rating Methodology](https://owasp.org/www-community/OWASP_Risk_Rating_Methodology): How impact and likelihood combine into risk
