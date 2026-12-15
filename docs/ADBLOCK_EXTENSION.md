# Companion ad-blocker extension

The Chrome ad blocker is a **separate project** kept outside this repository so
it can be loaded and published independently:

```
E:\Downloads\Digital Guardian AdBlock\
```

It is included in this project as an additional path through two root scripts:

```powershell
npm run adblock:build     # generate rules, selectors and icons
npm run adblock:verify    # validate manifest, rules, icons and paths
npm run adblock:package   # create dg-adblock-store.zip for the Web Store
```

From this project's root:

- `npm run adblock:build` runs `../Digital Guardian AdBlock/scripts/build-rules.mjs`
  and `generate-icons.mjs`.
- `npm run adblock:package` produces the store upload ZIP.

## What it is
A first-party Manifest V3 extension (declarativeNetRequest) with its own curated
ad/tracker domains (869 generated rules), cosmetic filtering, 42 tracking
parameters stripped from navigation URLs, custom filters, per-site allowlist,
local block counter, settings backup, and an optional Pro supporter simulation
(code `shivang`). No third-party filter lists, no telemetry, no network calls.

## Relationship to the desktop app
It shares the product name and the coupon simulation, but shares no code at
runtime. The desktop app does not depend on it, and it does not depend on the
desktop app. The free tier is fully functional in both.

## Store and policy documents
Inside the extension folder:

- `docs/STORE_LISTING.md` — Web Store listing draft and permission justification
- `docs/PRIVACY_POLICY.md` — no-data-collection policy
- `docs/MONETIZATION.md` — how to add real paid licensing later

## Honest limits
No ad blocker catches every ad. The extension's rules are ours plus user custom
filters; it is not a copy of a maintained commercial list, and the monetization
is a simulation until a payment provider and licence server are added.
