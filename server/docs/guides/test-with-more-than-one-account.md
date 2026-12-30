---
title: Test with more than one account
type: how-to
summary: Identities, roles, and who may do what.
---

## Before you start

- Have an active **URL** target (for example `https://app.northwind.example`) and the Chrome extension paired.
- Own at least **two test accounts** on the target application (for example two standard accounts in separate tenants, or one admin and one member account). Never test using another customer's account.

## Steps

### 1. Record a login flow for each test account

1. Open the **Authentication** step on your URL target.
2. In the Chrome extension (**Record Auth Flow**), label the first recording clearly (for example `Northwind Admin`) and sign in with Account A. Stop recording, open the flow in **Record auth flows**, click **Replay**, then **Save as session**.
3. Sign out in Chrome, label the second recording (for example `Northwind Member`), and sign in with Account B. Stop recording, then replay it and save its session the same way.
4. If either session expires quickly, add a session keeper for each account to keep its token fresh. See [Keep a session alive](./keep-a-session-alive.md).

### 2. Document identities and expected access rules

1. Open the **Authorization** step on your URL target.
2. Open **Client identity patterns** to catalog the cookies, `Authorization` headers, API keys, and tenant or object IDs that distinguish Account A from Account B.
3. Use the three access modeling cards to map what each account should and should not reach:
   - **Role-based access controls:** Endpoints restricted by role (such as admin vs. member).
   - **Discretionary access controls:** User-owned or team-owned objects (such as invoices, projects, or files identified by ID).
   - **Policy-based access controls:** Attribute-based or state-based rules (such as subscription tiers, approval states, or workspace boundaries).

### 3. Replay requests across accounts

1. Open **Starting point**, click **Open requests** on the **Replay requests** card, and select an authenticated request captured from Account A.
2. Swap the session cookie or `Authorization: Bearer` header to Account B's token while keeping Account A's object IDs intact, and click **Replay**.
3. Compare the response status, headers, and JSON fields with the response Account A got. Each version keeps its last response, so you can switch between the two.

## Check that it worked

- Both accounts appear as distinct recorded auth flows under **Authentication** with active, verifiable tokens.
- Your **Authorization** step lists clear role, object, and policy boundaries, and every cross-account replay is saved in **Replay requests** version history.

## If something goes wrong

- **Second recording overwrote cookies in your browser tab:** Sign out completely or use a separate Chrome profile/incognito window when recording the second account.
- **Session expires mid-testing:** Enable [Keep a session alive](./keep-a-session-alive.md) for each account (up to 6 concurrent keepers are supported).

## Related pages

- [Find an access control bug with two accounts](../tutorials/find-an-access-control-bug-with-two-accounts.md)
- [Record a login](./record-a-login.md)
- [Authorization](../workflows/url/authorization.md)
- [Replay and change a request](./replay-and-change-a-request.md)
