---
title: Turning the Model Into a Test Plan and a Report
type: lesson
summary: The model is finished when it stops being a document and becomes an ordered list of things to do.
---

The model is finished when it stops being a document and becomes an ordered list of things to do. This is how to order it, and how the threats that turned out to be real become a report someone will act on.

## Ordering by Impact and Reachability

Order threats by two things: how bad it would be if true, and how likely you are to be able to demonstrate it. A critical threat you cannot reach from your position is worth less of your time than a high one you can test in five minutes, even though it scores higher on paper.

Reachability is the factor people forget. A threat against an administrative function you have no account for may be untestable directly, but the same threat is often reachable indirectly, through an access-control bypass or an endpoint that was never protected in the first place. That indirect route is usually where the interesting work is.

Anything touching money, personal data, authentication, or permissions goes near the top by default. Everything else has to earn its place above them.

### Key points

- Order by impact if true, then by whether you can demonstrate it
- A quick high-severity test beats a slow critical one you cannot reach
- Untestable directly often means testable indirectly
- Money, personal data, authentication, and permissions come first

## From Confirmed Threat to Report

A confirmed threat already contains most of a good report: the endpoint, the mechanism, the object at risk, the steps, and the impact assessment. What has to be added is the evidence, which means the actual requests and responses that show the thing happening.

The impact wording is where the model pays off most. Because you assessed impact when you wrote the threat, you can describe consequences in terms of the application's own data and users rather than in generic language, and that is what makes a triager treat a report as serious.

Threats that turned out not to be present are worth keeping rather than deleting. They record what you checked, which stops you re-testing the same thing next month and makes it obvious what a follow-up engagement should cover.

### Key points

- A confirmed threat is most of a report already
- Evidence is the part that has to be added
- Impact described in the application's own terms lands better than generic wording
- Keep closed threats; they record your coverage

## Practical tips

- Order the list before you start testing rather than working through it as written
- Re-order after each session, since findings change what looks promising
- Attach evidence to a threat as soon as you confirm it, while the detail is fresh
- Describe impact using the application's own data and users
- Keep threats you disproved, with a note on how you checked
- Feed anything you learn back into the model rather than only into the report

## Further reading

- [OWASP Risk Rating Methodology](https://owasp.org/www-community/OWASP_Risk_Rating_Methodology): A defensible way to order threats by likelihood and impact
- [OWASP Threat Modeling Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Threat_Modeling_Cheat_Sheet.html): Keeping a model useful rather than letting it become a document
