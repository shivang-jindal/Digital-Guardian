# Licensing

## Free tier and paid tier

Digital Guardian has two tiers:

- **Free tier** — every original feature (Detect, Verify, Protect, Moderate,
  activity log, password check, media inspection, authenticator, network
  exposure) is available in full, with no countdown, no lockout, no time limit
  and no limit on how many analyses you run. The free tier is unchanged from
  the original free product.
- **Paid tier** — an optional tier that adds premium features: leaked password
  check, photo metadata scrubber, password & passphrase generator, QR code
  safety checker, encrypted vault, and automation (scheduled scans, batch
  processing, priority support).

There is **no trial period**. No clock counts down on the free tier, and nothing
expires. Paid features are optional; the free tier never loses functionality
when they are unavailable.

The current build activates the paid tier either by redeeming a coupon code in
the app (the simulation) or, in development and CI, by setting the `DG_PAID_TIER`
environment variable to `true`. A redeemed code is stored encrypted in the OS
credential store and survives a restart, so the paid tier is **on in production
too** once a code has been redeemed. `licenseStatus().active` is always true —
the paid tier never locks anybody out of the free features.

The coupon is a local simulation, not real entitlement enforcement: there is no
server, no payment provider and no signature. It is a UX gate for optional tools,
not a security boundary. If real billing is introduced, entitlement must be
verified server-side with signed tokens.

This is stated plainly on the **Licence** page in the app, rather than shown as
a countdown or a paywall for the free tier.

## What was removed

Digital Guardian was previously built as paid software with a licence server.
That design was sound, and worth recording so it is not rebuilt badly:

- A **licence server** (`licence-server/`) held a Stripe secret key and an
  Ed25519 signing key. The desktop app never contacted Stripe and never held a
  Stripe credential.
- Checkout used Stripe's hosted page in the system browser, so card details
  never touched any code we wrote.
- Stripe's webhook was verified against the raw request body, claimed
  idempotently, and the purchased plan was re-derived from the **price actually
  charged** rather than from client-supplied metadata.
- The server issued an Ed25519-signed entitlement. The app verified the
  signature with the server's **public** key — safe to ship, because a public key
  can verify but never forge — and stored it via the OS keystore.
- There was a 14-day trial and a 7-day grace period, both with a clock that did
  not reset on relaunch.

All of that has been deleted: the server workspace, the signing and verification
code, the checkout and entitlement IPC channels, the payment configuration, and
the tests for all of it. The new paid tier deliberately has **no trial** and no
countdown.

## What was kept, and why

Three things remain, deliberately:

**The `Licence` page and its navigation entry.** It now explains both tiers and
lists what the paid tier adds. Keeping the interface means restoring billing
later is a matter of restoring behaviour rather than rebuilding a page.

**`licenseStatus()` and `tierAllowsPaidFeatures()` in
`electron/src/main/security/license.ts`.** These are the single points where
access rules belong. `tierAllowsPaidFeatures()` controls the paid features;
`licenseStatus().active` is always true and cannot lock a user out.

**A test suite that pins the invariant.** `electron/tests/license.test.ts`
asserts that `active` is always true, that paid features are off by default,
that `DG_PAID_TIER=true` enables them, and that ten consecutive calls return
identical answers.

## The invariant

> Digital Guardian cannot lock anybody out of the free tier. There is no code
> path that returns `active: false`, no clock that can run out, and no network
> call that can fail into a lockout.

This is not only a licensing decision. A digital safety tool that stops working
when a server is unreachable, or when a payment fails, is worse than no tool at
all — and the people who most need it are frequently the ones least able to pay
and least able to wait. A teenager being harassed, or a school counsellor helping
a student, should not be met with a payment screen.

The paid tier adds optional functionality; it never removes or restricts what
was free.

## Why enforcement would be server-side if billing returns

Worth keeping on record, because the constraint still applies to any real paid
tier:

A desktop binary is distributed to the person who wants to defeat it. Anything
enforced only inside the application can be patched out:

- a flag in local storage is a one-line edit
- an `if (licensed)` branch is a deleted branch
- an "encrypted" key shipped in the installer is a key that will eventually be
  public, because installers are extractable and are routinely unpacked

So the only enforcement that would have meant anything was server-side, with the
app holding a public key it could use only to verify. The current
`DG_PAID_TIER` flag is a development/CI seam, not real billing enforcement.

## If you bring billing back

The pieces that were deleted and the reasoning behind each:

| Piece | Why it mattered |
|---|---|
| Entitlement signing (Ed25519) | Server holds the private key; the app cannot forge |
| Raw-body webhook verification | Stripe signs exact bytes; re-serialising breaks it |
| Event claiming before processing | Stripe retries on any non-2xx, without once-only guarantee |
| Plan derived from the charged price | Metadata is a label; the price is the money |
| `payment_status` over `status` | A session can be complete while a transfer settles |
| Per-install secret, stored as a digest | Tokens are bearer capabilities; install id alone leaks them |
| Server refuses to start without a webhook secret | Otherwise it issues free licences to anyone who POSTs |

Keep the invariant: no trial, no countdown, and the free tier never loses a
feature. The cheapest way to add a free or discounted route for schools and
nonprofits is a third plan on the server — never a patch to the client, which
could not be enforced anyway.

## What is not claimed

- No payment is taken anywhere in the application as shipped.
- Stripe was never called, even in test mode.
- Nothing was ever revoked from anyone, because nothing was ever granted.
