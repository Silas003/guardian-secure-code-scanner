---
name: business-logic
applies_to:
  - "**/services/**"
  - "**/handlers/**"
  - "**/workflows/**"
  - "**/views/**"
  - "**/controllers/**"
  - "**/*.py"
  - "**/*.js"
  - "**/*.ts"
  - "**/*.go"
  - "**/*.java"
---

# Business Logic

## What to inspect

Multi-step workflows with state transitions — checkout/payment flows,
approval workflows, quota/rate limits, coupon/discount application,
multi-tenant resource access — especially where client-supplied data
influences what should be a server-enforced invariant.

## What constitutes a vulnerability

- A workflow step trusts a client-supplied value for something that should
  be server-computed (price, quantity, discount, role, account balance)
  instead of recomputing/validating it server-side (CWE-602).
- State-machine transitions that can be skipped or replayed (CWE-841, e.g.
  completing a payment step twice, skipping an approval step) because the
  server doesn't verify the current persisted state before acting.
- Race conditions in financial or quota-affecting operations — check-then-act
  without locking or transactional guarantees (CWE-362), enabling
  double-spend or over-redemption.
- Negative-value or boundary-value inputs (negative quantity, zero price) not
  rejected (CWE-20), producing an unintended effect.

## Evidence required

Quote the specific step, show which value is trusted from the client versus
recomputed server-side, and describe the sequence of actions that would
exploit the gap.

## Acceptable remediation patterns

- Recompute authoritative values (price, totals, eligibility) server-side
  from trusted data; never trust client-supplied values for them.
- Database transactions / row locking for check-then-act sequences.
- Validate state transitions against the current persisted state before
  acting on them.
- Explicitly reject out-of-range or negative values at the boundary.

## Examples

Vulnerable (trusting a client-supplied price):
```js
function checkout(req) {
  const total = req.body.total; // client can send any number
  chargeCard(req.body.cardToken, total);
}
```
Fixed:
```js
function checkout(req) {
  const total = computeTotalFromCart(req.body.cartId); // recomputed server-side
  chargeCard(req.body.cardToken, total);
}
```

Vulnerable (fails open when a required config value is unset):
```ts
const secret = process.env.CRON_SECRET;
if (secret && req.headers.get("authorization") !== `Bearer ${secret}`) {
  return unauthorized();
}
await expireAllDueOrders(); // runs unauthenticated if CRON_SECRET is unset
```
Fixed:
```ts
const secret = process.env.CRON_SECRET;
if (!secret || req.headers.get("authorization") !== `Bearer ${secret}`) {
  return unauthorized(); // missing config now fails closed, not open
}
await expireAllDueOrders();
```

## False-positive conditions

- The client-supplied value is used only for display/UX and is re-derived
  and verified server-side before any side effect.
- The workflow is internal/admin-only and already gated by a verified
  privileged-role check.
- Don't assume a required secret/config value is always set in production
  just because it's referenced — if the code's own conditional logic treats
  its absence as "skip the check" rather than "fail closed", that is itself
  the finding, regardless of whether the value happens to be set today.
