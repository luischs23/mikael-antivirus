import type { ReactNode } from "react";

/** Piezas visuales compartidas por las secciones del panel. */

export function Section({
  title,
  description,
  children,
}: {
  title: string;
  description?: ReactNode;
  children: ReactNode;
}) {
  return (
    <section className="mb-12">
      <h2 className="text-2xl font-semibold tracking-tight">{title}</h2>
      {description && <p className="mt-1 max-w-3xl text-ink-soft">{description}</p>}
      <div className="mt-5">{children}</div>
    </section>
  );
}

export function Panel({ children, className = "" }: { children: ReactNode; className?: string }) {
  return (
    <div className={`rounded-[14px] border border-line bg-surface p-5 sm:p-6 ${className}`}>
      {children}
    </div>
  );
}

export function Progress({ label, value }: { label: string; value: number }) {
  const percent = Math.round(value * 100);
  return (
    <div>
      <div className="flex justify-between text-sm">
        <span>{label}</span>
        <span className="font-mono">{percent} %</span>
      </div>
      <div
        className="mt-1 h-2 rounded-full bg-paper"
        role="progressbar"
        aria-label={label}
        aria-valuenow={percent}
        aria-valuemin={0}
        aria-valuemax={100}
      >
        <div className="h-2 rounded-full bg-brand" style={{ width: `${percent}%` }} />
      </div>
    </div>
  );
}

export function Alert({ kind, children }: { kind: "error" | "ok" | "warn"; children: ReactNode }) {
  const styles = {
    error: "bg-danger-soft text-danger",
    ok: "bg-brand-soft text-ink",
    warn: "bg-warn-soft text-warn",
  };
  return (
    <div role={kind === "error" ? "alert" : "status"} className={`rounded-md px-4 py-3 ${styles[kind]}`}>
      {children}
    </div>
  );
}

export function Field({ label, htmlFor, hint, children }: {
  label: string;
  htmlFor: string;
  hint?: ReactNode;
  children: ReactNode;
}) {
  return (
    <div>
      <label htmlFor={htmlFor} className="font-semibold">
        {label}
      </label>
      <div className="mt-1">{children}</div>
      {hint && <p className="mt-1 text-sm text-ink-soft">{hint}</p>}
    </div>
  );
}

export const inputClass = "w-full rounded-md border border-line bg-paper px-3 py-2";

export function formatDateTime(date: Date | null): string {
  if (!date) return "—";
  return date.toLocaleString("es", { dateStyle: "medium", timeStyle: "short" });
}
