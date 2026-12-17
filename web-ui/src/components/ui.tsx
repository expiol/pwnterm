import { cloneElement, useId, useRef, useState } from "react";
import type { BoardColumn } from "../types";
import { copyText, cx, SEV_SHORT, type Severity } from "../lib/format";
import { Icon, type IconName } from "./Icon";

/* ---------- Tabs (WAI-ARIA tablist with arrow-key navigation) ---------- */

export interface TabDef<K extends string> {
  key: K;
  label: string;
  count?: number;
}

export function Tabs<K extends string>({
  tabs,
  value,
  onChange,
  label,
  idBase,
}: {
  tabs: TabDef<K>[];
  value: K;
  onChange: (k: K) => void;
  label: string;
  idBase: string;
}) {
  const refs = useRef<Array<HTMLButtonElement | null>>([]);
  const onKey = (e: React.KeyboardEvent, i: number) => {
    let j = -1;
    if (e.key === "ArrowRight") j = (i + 1) % tabs.length;
    if (e.key === "ArrowLeft") j = (i - 1 + tabs.length) % tabs.length;
    if (e.key === "Home") j = 0;
    if (e.key === "End") j = tabs.length - 1;
    if (j >= 0) {
      e.preventDefault();
      onChange(tabs[j].key);
      refs.current[j]?.focus();
    }
  };
  return (
    <div className="tabs" role="tablist" aria-label={label}>
      {tabs.map((tb, i) => {
        const sel = tb.key === value;
        return (
          <button
            key={tb.key}
            ref={(el) => {
              refs.current[i] = el;
            }}
            role="tab"
            id={`${idBase}-tab-${tb.key}`}
            aria-selected={sel}
            aria-controls={`${idBase}-panel`}
            tabIndex={sel ? 0 : -1}
            className={cx("tab", sel && "active")}
            onClick={() => onChange(tb.key)}
            onKeyDown={(e) => onKey(e, i)}
          >
            {tb.label}
            {tb.count != null && <span className="tab-count">{tb.count}</span>}
          </button>
        );
      })}
    </div>
  );
}

export function TabPanel({ idBase, value, children }: { idBase: string; value: string; children: React.ReactNode }) {
  return (
    <div role="tabpanel" id={`${idBase}-panel`} aria-labelledby={`${idBase}-tab-${value}`} className="tab-panel">
      {children}
    </div>
  );
}

/* ---------- Segmented control (single choice, compact) ---------- */

export function Segmented<K extends string>({
  options,
  value,
  onChange,
  label,
}: {
  options: Array<{ key: K; label: React.ReactNode; title?: string }>;
  value: K;
  onChange: (k: K) => void;
  label: string;
}) {
  return (
    <div className="segmented" role="group" aria-label={label}>
      {options.map((o) => (
        <button
          key={o.key}
          type="button"
          className={cx("seg", o.key === value && "active")}
          aria-pressed={o.key === value}
          title={o.title}
          aria-label={o.title}
          onClick={() => onChange(o.key)}
        >
          {o.label}
        </button>
      ))}
    </div>
  );
}

/* ---------- Status icon (board column), drawn like a progress ring ---------- */

const STATUS_PROGRESS: Record<BoardColumn, number> = {
  backlog: 0,
  todo: 0,
  in_progress: 0.5,
  in_review: 0.75,
  blocked: 0,
  done: 1,
  cancelled: 1,
};

function pie(progress: number, r = 3.5) {
  const a = 2 * Math.PI * progress;
  const x = 7 + r * Math.sin(a);
  const y = 7 - r * Math.cos(a);
  return `M7,7 L7,${7 - r} A${r},${r} 0 ${progress > 0.5 ? 1 : 0},1 ${x},${y} Z`;
}

export function StatusIcon({ status, size = 14 }: { status: BoardColumn; size?: number }) {
  const p = STATUS_PROGRESS[status] ?? 0;
  return (
    <svg className={`status-icon st-${status}`} width={size} height={size} viewBox="0 0 14 14" aria-hidden="true">
      {status === "backlog" ? (
        <circle cx="7" cy="7" r="6" fill="none" stroke="currentColor" strokeWidth="1.5" strokeDasharray="1.4 1.75" />
      ) : (
        <circle cx="7" cy="7" r="6" fill={p === 1 ? "currentColor" : "none"} stroke="currentColor" strokeWidth="1.5" />
      )}
      {p > 0 && p < 1 && <path d={pie(p)} fill="currentColor" />}
      {status === "done" && (
        <path d="M4.4 7.2 6.2 9l3.4-3.6" fill="none" style={{ stroke: "var(--on-solid)" }} strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" />
      )}
      {status === "cancelled" && (
        <path d="M5 5l4 4M9 5l-4 4" style={{ stroke: "var(--on-solid)" }} strokeWidth="1.5" strokeLinecap="round" />
      )}
      {status === "blocked" && <path d="M4.5 9.5l5-5" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" />}
    </svg>
  );
}

/* ---------- Pills & badges ---------- */

export type Tone = "neutral" | "accent" | "ok" | "warn" | "bad" | "orange" | "info";

export function Pill({
  tone = "neutral",
  children,
  mono,
  title,
  className,
}: {
  tone?: Tone;
  children: React.ReactNode;
  mono?: boolean;
  title?: string;
  className?: string;
}) {
  return (
    <span className={cx("pill", `tone-${tone}`, mono && "mono", className)} title={title}>
      {children}
    </span>
  );
}

const SEV_TONE: Record<Severity, Tone> = {
  critical: "bad",
  high: "orange",
  medium: "warn",
  low: "info",
  info: "neutral",
};

export function SevBadge({ sev, count }: { sev: Severity; count?: number }) {
  return (
    <span className={cx("sev", `sev-${sev}`)} title={sev}>
      <span className="sev-dot" aria-hidden="true" />
      {count != null ? `${count} ` : ""}
      {SEV_SHORT[sev]}
    </span>
  );
}
export { SEV_TONE };

export function Dot({ tone }: { tone: "ok" | "warn" | "bad" | "muted" | "accent" }) {
  return <span className={cx("dot", `dot-${tone}`)} aria-hidden="true" />;
}

/* ---------- Buttons ---------- */

export function IconButton({
  icon,
  label,
  onClick,
  size = 16,
  className,
  disabled,
}: {
  icon: IconName;
  label: string;
  onClick?: () => void;
  size?: number;
  className?: string;
  disabled?: boolean;
}) {
  return (
    <button type="button" className={cx("icon-btn", className)} aria-label={label} title={label} onClick={onClick} disabled={disabled}>
      <Icon name={icon} size={size} />
    </button>
  );
}

export function CopyButton({ text, label = "Copy" }: { text: string; label?: string }) {
  const [done, setDone] = useState(false);
  return (
    <button
      type="button"
      className="icon-btn sm"
      aria-label={label}
      title={label}
      onClick={async (e) => {
        e.stopPropagation();
        if (await copyText(text)) {
          setDone(true);
          window.setTimeout(() => setDone(false), 1200);
        }
      }}
    >
      <Icon name={done ? "check" : "copy"} size={13} />
    </button>
  );
}

/* ---------- Code / terminal block ---------- */

export function Code({
  children,
  label,
  maxHeight,
  className,
}: {
  children: string;
  label?: string;
  maxHeight?: number;
  className?: string;
}) {
  return (
    <div className={cx("code", className)}>
      {(label || children) && (
        <div className="code-head">
          <span className="code-label">{label}</span>
          <CopyButton text={children} />
        </div>
      )}
      <pre style={maxHeight ? { maxHeight } : undefined} tabIndex={0}>
        {children}
      </pre>
    </div>
  );
}

/* ---------- Section label ---------- */

export function SectionLabel({ children, right }: { children: React.ReactNode; right?: React.ReactNode }) {
  return (
    <div className="section-label">
      <span>{children}</span>
      {right}
    </div>
  );
}

/* ---------- Empty / loading / error states ---------- */

export function EmptyState({
  icon,
  title,
  hint,
  action,
  compact,
}: {
  icon?: IconName;
  title: string;
  hint?: string;
  action?: React.ReactNode;
  compact?: boolean;
}) {
  return (
    <div className={cx("empty", compact && "compact")}>
      {icon && (
        <span className="empty-icon">
          <Icon name={icon} size={compact ? 18 : 22} />
        </span>
      )}
      <div className="empty-title">{title}</div>
      {hint && <div className="empty-hint">{hint}</div>}
      {action}
    </div>
  );
}

export function ErrorState({
  title,
  message,
  onRetry,
  retryLabel,
}: {
  title: string;
  message: string;
  onRetry?: () => void;
  retryLabel: string;
}) {
  return (
    <div className="empty error-state" role="alert">
      <span className="empty-icon">
        <Icon name="alert" size={22} />
      </span>
      <div className="empty-title">{title}</div>
      <div className="empty-hint mono">{message}</div>
      {onRetry && (
        <button className="btn" onClick={onRetry}>
          <Icon name="refresh" size={14} />
          {retryLabel}
        </button>
      )}
    </div>
  );
}

export function Skeleton({ rows = 6 }: { rows?: number }) {
  return (
    <div className="skeleton" aria-busy="true" aria-label="Loading">
      {Array.from({ length: rows }, (_, i) => (
        <div key={i} className="skeleton-row" style={{ width: `${92 - ((i * 17) % 35)}%` }} />
      ))}
    </div>
  );
}

/* ---------- Field ---------- */

export function Field({ label, children, hint }: { label: string; children: React.ReactElement; hint?: string }) {
  const id = useId();
  return (
    <label className="field" htmlFor={id}>
      <span className="field-label">{label}</span>
      {cloneElement(children as React.ReactElement<{ id?: string }>, { id })}
      {hint && <span className="field-hint">{hint}</span>}
    </label>
  );
}
