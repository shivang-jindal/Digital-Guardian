/**
 * Small presentational primitives.
 *
 * Deliberately unopinionated and dependency-free: no component library, because
 * a security product's interface should be auditable in one sitting and the
 * bundle should stay small.
 *
 * The visual language is rectangular and flat. Rounded corners plus a drop
 * shadow is the default look of a generated interface; square corners with a
 * single hairline read as considered, and they hold up next to dense monospace
 * output without competing with it.
 *
 * Colours come from the token layer in `index.css`, so most components here need
 * no `dark:` variants at all: `bg-surface` and `bg-sunk` already resolve to the
 * right value in each theme. `dark:` appears only where the two halves of a
 * pair are genuinely different colours rather than the same colour re-lit - the
 * accent acting on a neutral ground, and the danger banner's deep tint.
 */

import type { ButtonHTMLAttributes, ReactNode } from "react";

type Variant = "primary" | "secondary" | "ghost" | "danger";

const VARIANTS: Record<Variant, string> = {
  // The fill stays dark in both themes because white sits on it; only the
  // hover needs to lighten, which `brand-fill-hover` already does per theme.
  primary:
    "bg-brand-fill text-white hover:bg-brand-fill-hover " +
    "disabled:bg-brand-fill/45 disabled:text-white/80",
  secondary:
    "border border-rule bg-surface text-ink-2 hover:bg-sunk " +
    "disabled:text-ink-5",
  ghost: "text-ink-3 hover:bg-sunk hover:text-ink disabled:text-ink-5",
  danger:
    "bg-red-700 text-white hover:bg-red-800 " +
    "dark:bg-red-600 dark:hover:bg-red-500 " +
    "disabled:bg-red-300 disabled:text-red-700 dark:disabled:bg-red-900 dark:disabled:text-red-400",
};

export function Button({
  variant = "primary",
  loading = false,
  children,
  className = "",
  ...rest
}: ButtonHTMLAttributes<HTMLButtonElement> & { variant?: Variant; loading?: boolean }) {
  return (
    <button
      // `busy` tells assistive tech the control is working, which a spinner
      // alone does not convey.
      aria-busy={loading || undefined}
      {...rest}
      disabled={rest.disabled || loading}
      className={[
        "inline-flex items-center justify-center gap-2 border border-transparent px-4 py-2",
        "text-sm font-medium transition-colors duration-100 disabled:cursor-not-allowed",
        VARIANTS[variant],
        className,
      ].join(" ")}
    >
      {loading && (
        <span aria-hidden="true" className="h-3.5 w-3.5 animate-spin border-2 border-current border-t-transparent" />
      )}
      {children}
    </button>
  );
}

export function Card({ children, className = "" }: { children: ReactNode; className?: string }) {
  return <section className={`dg-card ${className}`}>{children}</section>;
}

/**
 * A dense, rectangular readout: one precise value with its label underneath.
 * Used wherever a page needs to communicate engine state as facts rather than
 * prose. The hard border and tabular numbers keep a row of these readable at a
 * glance.
 */
export function Metric({
  label,
  value,
  hint,
}: {
  label: string;
  value: string | number;
  hint?: string;
}) {
  return (
    <div className="min-w-0 border border-line bg-sunk px-3 py-2.5">
      <div className="truncate font-mono text-[17px] font-semibold leading-none tabular-nums text-ink">
        {value}
      </div>
      <div className="mt-1.5 truncate text-[10px] font-semibold uppercase tracking-[0.08em] text-ink-4">
        {label}
      </div>
      {hint && <div className="mt-1 truncate text-[10.5px] text-ink-4">{hint}</div>}
    </div>
  );
}

/**
 * The small uppercase heading that heads a run of related content.
 *
 * It carries a short accent rule, which is the cheapest way to introduce the
 * accent at a size where it reads as structure rather than decoration, and it
 * gives the page a vertical rhythm to hang off.
 */
export function SectionTitle({ children }: { children: ReactNode }) {
  return <h2 className="dg-eyebrow">{children}</h2>;
}

export function PageHeader({
  title,
  description,
  action,
}: {
  title: string;
  description?: string;
  action?: ReactNode;
}) {
  return (
    <header className="mb-8 flex flex-wrap items-end justify-between gap-4 border-b border-line pb-5">
      <div>
        <h1 className="text-[24px] font-semibold leading-tight tracking-[-0.02em] text-ink">
          {title}
        </h1>
        {description && (
          <p className="mt-1.5 max-w-2xl text-[13.5px] leading-relaxed text-ink-3">
            {description}
          </p>
        )}
      </div>
      {action}
    </header>
  );
}

export function EmptyState({
  title,
  body,
  action,
}: {
  title: string;
  body: string;
  action?: ReactNode;
}) {
  return (
    <div className="flex flex-col items-center justify-center border border-dashed border-rule px-8 py-14 text-center">
      <h3 className="text-[15px] font-semibold text-ink">{title}</h3>
      <p className="mt-2 max-w-md text-[13.5px] leading-relaxed text-ink-3">{body}</p>
      {action && <div className="mt-6">{action}</div>}
    </div>
  );
}

/**
 * Error banner.
 *
 * Always shows a written reason and, where there is one, a retry. It never shows
 * a stack trace or an internal path, because the main process is careful never
 * to send one.
 */
export function ErrorBanner({
  message,
  onRetry,
  retryLabel = "Try again",
}: {
  message: string;
  onRetry?: () => void;
  retryLabel?: string;
}) {
  return (
    <div
      role="alert"
      className="flex flex-wrap items-center justify-between gap-3 border-l-2 border-red-700 bg-red-50 px-4 py-3 text-[13.5px] text-red-800 dark:border-red-500 dark:bg-red-950/60 dark:text-red-300"
    >
      <span className="flex items-start gap-2.5">
        <span aria-hidden="true" className="mt-0.5 font-semibold">
          !
        </span>
        <span>{message}</span>
      </span>
      {onRetry && (
        <Button variant="secondary" onClick={onRetry}>
          {retryLabel}
        </Button>
      )}
    </div>
  );
}

export function Spinner({ label = "Working" }: { label?: string }) {
  return (
    <div
      role="status"
      aria-live="polite"
      className="flex items-center gap-3 py-12 text-[13.5px] text-ink-3"
    >
      <span aria-hidden="true" className="h-3.5 w-3.5 animate-spin border-2 border-brand border-t-transparent" />
      {label}…
    </div>
  );
}

/**
 * The honesty banner, shown wherever a claim could be mistaken for a guarantee.
 *
 * Repeated on purpose: the single most important property of this product is
 * that it never claims more certainty than it earned.
 */
export function ScopeNotice({ children }: { children: ReactNode }) {
  return (
    <p className="border-l-2 border-rule bg-sunk px-4 py-3 text-xs leading-relaxed text-ink-3">
      {children}
    </p>
  );
}

/** A quiet inline status line, for confirmations rather than errors. */
export function NoticeBanner({ children }: { children: ReactNode }) {
  return (
    <p
      role="status"
      className="mb-4 border-l-2 border-brand-fill bg-brand-tint px-4 py-2.5 text-[13.5px] text-brand-tint-ink"
    >
      {children}
    </p>
  );
}

/**
 * A clear notice shown when a premium feature is not available on the free tier.
 * The main process still refuses the IPC call - this is only the explanation.
 */
export function PaidFeatureGate({ feature }: { feature: string }) {
  return (
    <div
      role="status"
      className="border-l-2 border-amber-500 bg-amber-50 px-4 py-3.5 text-[13.5px] leading-relaxed text-amber-900 dark:bg-amber-950/50 dark:text-amber-200"
    >
      <strong className="font-semibold">{feature} is a paid feature.</strong> The free tier keeps every
      original tool fully functional; this premium tool is available on the paid tier. See{" "}
      <a href="#/licence" className="underline">
        Licence
      </a>{" "}
      for what the paid tier adds. No countdown is running and nothing has expired.
    </div>
  );
}

/** The modal shell used by the detail views on History and Reports. */
export function Modal({
  title,
  onClose,
  children,
}: {
  title: string;
  onClose: () => void;
  children: ReactNode;
}) {
  return (
    <div
      className="fixed inset-0 z-50 overflow-y-auto bg-black/45 px-4 py-8 sm:px-6 sm:py-10"
      role="dialog"
      aria-modal="true"
      aria-label={title}
    >
      <div className="mx-auto max-w-3xl border border-line bg-surface p-6 sm:p-7">
        <div className="mb-5 flex items-center justify-between gap-4 border-b border-line pb-4">
          <h2 className="text-[17px] font-semibold text-ink">{title}</h2>
          <Button variant="secondary" onClick={onClose}>
            Close
          </Button>
        </div>
        {children}
      </div>
    </div>
  );
}
