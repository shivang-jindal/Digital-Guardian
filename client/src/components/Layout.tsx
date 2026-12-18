/**
 * Application shell: sidebar navigation plus a status footer.
 *
 * Navigation is a real `<nav>` with real links so keyboard and screen-reader
 * navigation work without any custom key handling.
 *
 * The list is grouped. Fifteen items of identical weight is a list you have to
 * read every time; five short headings cost a few pixels and let the eye stop
 * at a boundary. The groups are purely presentational - they are `<div>`s of
 * headings around the same `<ul>` of links, so the navigation outline exposed
 * to assistive technology is unchanged.
 *
 * The sidebar takes a tone one step away from the page rather than white.
 * Content panels are white, so making the chrome slightly darker means the
 * thing you are working on is always the brightest surface on screen.
 *
 * The active item uses a tinted fill and an accent left rule rather than a
 * filled pill in the accent itself - it has to be findable at a glance without
 * competing with the result being read.
 */

import { NavLink } from "react-router-dom";
import type { ReactNode } from "react";
import type { AppStatus } from "../lib/api";
import { BrandLogo } from "./BrandLogo";

interface NavItem {
  to: string;
  label: string;
  hint: string;
  end?: boolean;
}

/**
 * Order within each group is the order the items have always appeared in;
 * `Account` moved down to sit with the other application-level entries, which is
 * where it was always heading.
 */
const NAV: { heading: string; items: NavItem[] }[] = [
  { heading: "Overview", items: [{ to: "/", label: "Dashboard", hint: "Overview", end: true }] },
  {
    heading: "Analyse",
    items: [
      { to: "/detect", label: "Detect", hint: "Links & messages" },
      { to: "/verify", label: "Verify", hint: "Claims" },
      { to: "/protect", label: "Protect", hint: "Privacy" },
      { to: "/moderate", label: "Moderate", hint: "Harassment" },
    ],
  },
  {
    heading: "Library",
    items: [
      { to: "/history", label: "History", hint: "Everything" },
      { to: "/reports", label: "Reports", hint: "Saved" },
      { to: "/activity", label: "Activity", hint: "What happened" },
    ],
  },
  {
    heading: "Tools",
    items: [
      { to: "/email", label: "Email", hint: "Real or fake" },
      { to: "/vpn", label: "VPN", hint: "Your configs" },
      { to: "/scan", label: "Scan", hint: "Files & schedule" },
      { to: "/antivirus", label: "Antivirus", hint: "Full protection" },
      { to: "/security-centre", label: "Security Centre", hint: "Everything" },
      { to: "/hardening", label: "Hardening", hint: "Harden & quiet" },
      { to: "/system-protection", label: "System Protect", hint: "Firewall" },
      { to: "/our-shield", label: "Our Shield", hint: "Own AV engine" },
      { to: "/protection", label: "Protection", hint: "Ad & tracker" },
    ],
  },
  {
    // Kept apart from "Tools" because these four answer a different question:
    // they check something of yours - a password, a file, a key, this machine -
    // rather than analysing something that arrived from outside.
    heading: "Checks",
    items: [
      { to: "/passwords", label: "Passwords", hint: "Strength check" },
      { to: "/media", label: "Media", hint: "File inspection" },
      { to: "/authenticator", label: "Authenticator", hint: "Sign-in codes" },
      { to: "/network", label: "Exposure", hint: "Open ports" },
    ],
  },
  {
    // Paid features. Listed after the free checks so the free tier's shape is
    // unchanged; these pages explain the paid tier when it is unavailable.
    heading: "Premium",
    items: [
      { to: "/leaked-password", label: "Leaked check", hint: "Breach lookup" },
      { to: "/photo-scrubber", label: "Photo scrub", hint: "Metadata" },
      { to: "/password-generator", label: "Generator", hint: "Passwords" },
      { to: "/qr-checker", label: "QR check", hint: "Safety" },
      { to: "/vault", label: "Vault", hint: "Encrypted" },
    ],
  },
  {
    heading: "Application",
    items: [
      { to: "/account", label: "Account", hint: "Sign-in" },
      { to: "/licence", label: "Licence", hint: "Free to use" },
      { to: "/settings", label: "Settings", hint: "Preferences" },
      { to: "/about", label: "About", hint: "Limits" },
    ],
  },
];

export function Layout({ status, children }: { status: AppStatus | null; children: ReactNode }) {
  return (
    <div className="flex h-full">
      {/*
        Skip link: the first tab stop, so keyboard users can bypass the nav.

        The click is intercepted because this application uses HashRouter - the
        URL fragment *is* the route. A plain `href="#main"` would be read as a
        navigation to a route called "main" and replace the page with the
        not-found screen, which is the opposite of skipping. Moving focus
        directly does what the link claims.
      */}
      <a
        href="#main"
        onClick={(event) => {
          event.preventDefault();
          const main = document.getElementById("main");
          main?.focus();
          main?.scrollIntoView();
        }}
        className="sr-only focus:not-sr-only focus:absolute focus:left-4 focus:top-4 focus:z-50 focus:border focus:border-brand focus:bg-surface focus:px-4 focus:py-2 focus:text-sm"
      >
        Skip to main content
      </a>

      <nav
        aria-label="Main"
        className="flex w-64 shrink-0 flex-col border-r border-line bg-chrome [--ring-offset:rgb(var(--chrome))]"
      >
        <div className="border-b border-line px-5 py-4">
          <div className="flex items-center gap-3">
            <span className="grid h-9 w-9 shrink-0 place-items-center">
              <BrandLogo size={36} />
            </span>
            <div className="min-w-0">
              <div className="truncate text-[15px] font-semibold leading-tight tracking-tight">
                Digital Guardian
              </div>
              <div className="text-[10px] uppercase tracking-[0.1em] text-ink-4">
                Digital safety
              </div>
            </div>
          </div>
        </div>

        {/*
           * Padding lives on the group container, not the heading, so that
           * `first:pt-0` means "the first group" rather than "every heading",
           * which is what it would mean if the heading were the element being
           * first-child-tested.
           */}
        <div className="flex-1 overflow-y-auto overscroll-contain px-3 py-3">
          {NAV.map((group) => (
            <div key={group.heading} className="pt-3.5 first:pt-0">
              {/*
               * Sticky group headings: the sidebar is long enough to scroll,
               * and a heading that stays at the edge tells you which run of
               * items you are in without adding a second navigation surface.
               */}
              <div className="sticky top-0 z-10 -mx-3 select-none bg-chrome px-6 pb-1 pt-1.5 text-[10px] font-semibold uppercase tracking-[0.13em] text-ink-4">
                {group.heading}
              </div>
              <ul className="space-y-px">
                {group.items.map((item) => (
                  <li key={item.to}>
                    <NavLink
                      to={item.to}
                      end={item.end}
                      className={({ isActive }) =>
                        `flex items-baseline justify-between gap-2 border-l-2 px-3 py-[7px] text-[13.5px] transition-colors ${
                          isActive
                            ? "border-brand bg-brand-tint font-medium text-brand-tint-ink"
                            : "border-transparent text-ink-3 hover:bg-surface hover:text-ink"
                        }`
                      }
                    >
                      {({ isActive }) => (
                        <>
                          <span className="shrink-0">{item.label}</span>
                          {/*
                            The hint is informational, so it must clear 4.5:1
                            wherever it sits - and it does not sit in one place.
                            On the chrome, ink-4 measures 4.60:1. On the active
                            row the ground changes to the tint, where ink-4 only
                            reaches 4.26:1, so the hint steps up to ink-3 (5.98:1
                            on the tint). Stepping up rather than down is
                            deliberate: this is the same text over a darker
                            ground, not a louder message.
                          */}
                          <span
                            className={`min-w-0 truncate text-right text-[11px] ${
                              isActive ? "text-ink-3" : "text-ink-4"
                            }`}
                          >
                            {item.hint}
                          </span>
                        </>
                      )}
                    </NavLink>
                  </li>
                ))}
              </ul>
            </div>
          ))}
        </div>

        <div className="border-t border-line px-5 py-3 text-[11px] text-ink-4">
          {status ? (
            <>
              <div className="flex items-center gap-2">
                <span
                  aria-hidden="true"
                  className={`inline-block h-1.5 w-1.5 ${
                    status.online ? "bg-brand" : "bg-ink-4"
                  }`}
                />
                {status.online ? "Online" : "Offline — local checks only"}
              </div>
              <div className="mt-2 grid grid-cols-2 gap-x-2 gap-y-1 border-t border-line pt-2 font-mono text-[10px] text-ink-4">
                <span>App</span><span className="truncate text-right">v{status.version}</span>
                <span>Platform</span><span className="truncate text-right">{status.platform}/{status.arch}</span>
                <span>Retention</span><span className="truncate text-right">{status.retentionDays}d</span>
              </div>
              <div className="mt-2 truncate font-mono text-[10px] text-ink-4" title={status.databasePath}>
                {status.databasePath}
              </div>
            </>
          ) : (
            <div>Connecting…</div>
          )}
        </div>
      </nav>

      {/*
       * Responsive gutter: at the width of a narrow window the fixed 40px margins
       * ate more than a third of the reading column, which is what made every
       * panel look squeezed. The generous spacing is kept where there is room
       * for it.
       */}
      <main
        id="main"
        tabIndex={-1}
        className="min-w-0 flex-1 overflow-y-auto bg-page outline-none [--ring-offset:rgb(var(--page))]"
      >
        <div className="mx-auto max-w-4xl px-5 py-7 sm:px-8 sm:py-9 lg:px-10 lg:py-10">
          {children}
        </div>
      </main>
    </div>
  );
}
