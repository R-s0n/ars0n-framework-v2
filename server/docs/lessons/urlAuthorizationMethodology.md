---
title: Authorization - Writing Down What Should Be Refused
type: lesson
summary: Authentication asks who you are; authorization asks what you may do.
---

Authentication asks who you are; authorization asks what you may do. This section is where you model the application's own rules, because a broken access control is only detectable if you know what the correct answer was supposed to be.

## You Cannot Detect a Violation Without a Rule

Every other bug class has an observable signature. Injection produces an error, a delay, or a callback. Cross-site scripting produces script execution. Broken access control produces a perfectly normal HTTP 200 with someone else's data in it, and there is nothing about that response that looks wrong to a scanner.

That is why access control is consistently at the top of the OWASP Top Ten and consistently missing from automated scan output. The tool has no idea that order 0254791 belongs to another customer. You do, but only if you wrote it down first.

Modelling the rules turns an invisible bug class into a checklist. Once you have recorded that a standard user must not read another user's order, testing it is mechanical: log in as one user, request the other user's order, and compare the answer with the rule you recorded.

### Key points

- A successful access-control attack looks like a completely normal response
- Scanners cannot infer intent, so they cannot find this class on their own
- Recording the intended rule is what converts a 200 into a finding
- This is the highest-value bug class you can only find by preparing first

## The Three Questions to Answer Per Action

For each meaningful action in the application, answer three things. Who is allowed to do it? Who is explicitly forbidden from doing it? And how does the server work out which of those you are?

The third question is the one people skip, and it is where the bugs are. If the server decides you are an administrator by reading a role field from a JWT that it never verifies, or from a hidden form field, or from a cookie you can edit, then the first two answers do not matter because the caller controls the input to the decision.

Work through the roles you can actually obtain, then the roles you cannot. Anonymous, standard user, and a second standard user are usually available to you and cover most of the interesting boundaries. Administrator normally is not, but you should still record what it may do, because proving a standard user can reach an administrator-only action is exactly the finding you want.

### Key points

- Allowed, forbidden, and how the server tells the difference
- How the server decides is where the vulnerability usually is
- Two accounts at the same level test the horizontal boundary
- Record administrator rules even without an administrator account; that is the target

## Practical tips

- Model the rules before you scan; afterwards you will rationalise whatever the tool reported
- Focus on actions with real consequences: money, personal data, permissions, deletion
- Record the forbidden cells especially, since violating one is automatically a finding
- Test every boundary in both directions, including whether an admin action leaks to a normal user
- Do not stop at read access; check create, update, and delete separately, as they are often guarded differently
- Note which endpoints only hide the control in the interface, since the API behind it is often unguarded

## Further reading

- [OWASP Top 10 - Broken Access Control](https://owasp.org/Top10/A01_2021-Broken_Access_Control/): Why this class sits at number one
- [OWASP Authorization Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html): How authorization is supposed to be built, which tells you how it breaks
