---
title: Policy, Role, and Discretionary Access Controls
type: lesson
summary: Applications enforce access in three broadly different ways, and each fails differently.
---

Applications enforce access in three broadly different ways, and each fails differently. Recording which model an action uses tells you which attack to try, and the Forbidden Actions count tells you which cells produce a finding the moment they are violated.

## Three Models, Three Failure Modes

Role-based access control assigns permissions to named roles and users to roles: administrators may delete, editors may publish, viewers may read. It fails when the role is decided from something the caller controls, when a route is forgotten in the role table, or when the interface hides an action while the endpoint behind it stays open.

Policy-based access control evaluates rules against attributes at request time: this user may approve a refund under five hundred dollars during business hours from a corporate network. It fails at the edges of those attributes, so you attack the boundary values, the missing attribute, and the case the policy author did not consider.

Discretionary access control lets the owner of an object grant access to others, which is how sharing features work. It fails when a share link never expires, when revoking access leaves an old grant behind, when the share can be escalated from read to write, or when a share can be created for an object you do not own.

### Key points

- Role-based fails at forgotten routes and caller-controlled role values
- Policy-based fails at boundary conditions and missing attributes
- Discretionary fails at revocation, expiry, and escalation of a grant
- Most real applications mix all three, so identify the model per action

## Forbidden Cells Are the Finding

When you fill in the access-control grids, some cells say allowed and some say forbidden. The forbidden cells are worth more than the rest put together, because there is no ambiguity about what a successful request means. If the model says a standard user must not delete another user's account and a standard user deletes another user's account, that is a finding and there is nothing to argue about.

Allowed cells still matter, but as a control arm rather than as a target. They tell you what a normal successful response looks like, which is what you compare against when you are deciding whether a suspicious 200 really contained privileged content.

Be specific when recording a forbidden action. Naming the action, the role, and the object gives you a test you can run and a sentence you can put in a report. A vague rule like users should not access admin things produces neither.

### Key points

- A violated forbidden cell needs no further interpretation
- Allowed cells give you the baseline a real bypass must beat
- Record role, action, and object together so the rule is testable
- Vague rules cannot be tested and cannot be reported

## Practical tips

- Start from the most destructive actions: delete, transfer, change email, change permissions
- Check whether the server enforces the rule or only the interface hides the button
- For role-based systems, look for routes that exist but were left out of the permission table
- For policy-based systems, test the boundary exactly: the limit, one over, and one under
- For sharing features, revoke a share and immediately re-use the old link
- Re-test after any change of state; permissions often fail to re-evaluate on an existing session

## Further reading

- [PortSwigger - Access Control Vulnerabilities](https://portswigger.net/web-security/access-control): Vertical, horizontal, and context-dependent access control with labs
- [OWASP API Security Top 10 - Broken Function Level Authorization](https://owasp.org/API-Security/editions/2023/en/0xa5-broken-function-level-authorization/): Role-based failures at the endpoint level
