import type { Finding } from "../types";
import type { Lang } from "./i18n";

export type Severity = Finding["severity"];
export const SEVERITIES: Severity[] = ["critical", "high", "medium", "low", "info"];

export const SEV_SHORT: Record<Severity, string> = {
  critical: "Crit",
  high: "High",
  medium: "Med",
  low: "Low",
  info: "Info",
};

export function timeAgo(iso: string | undefined, lang: Lang): string {
  if (!iso) return "—";
  const ms = Date.now() - Date.parse(iso);
  if (Number.isNaN(ms)) return "—";
  const s = Math.max(0, Math.round(ms / 1000));
  const zh = lang === "zh";
  if (s < 45) return zh ? "刚刚" : "just now";
  const m = Math.round(s / 60);
  if (m < 60) return zh ? `${m} 分钟前` : `${m}m ago`;
  const h = Math.round(m / 60);
  if (h < 24) return zh ? `${h} 小时前` : `${h}h ago`;
  const d = Math.round(h / 24);
  if (d < 30) return zh ? `${d} 天前` : `${d}d ago`;
  return new Date(iso).toLocaleDateString();
}

export function fullTime(iso: string | undefined): string {
  if (!iso) return "";
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? iso : d.toLocaleString();
}

export function formatBytes(n: number | undefined): string {
  if (n == null) return "—";
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / 1024 / 1024).toFixed(1)} MB`;
}

export function shortSha(sha: string | undefined, len = 12): string {
  return sha ? sha.slice(0, len) : "";
}

export function compactNumber(n: number): string {
  if (n < 1000) return String(n);
  if (n < 1_000_000) return `${(n / 1000).toFixed(n < 10_000 ? 1 : 0)}k`;
  return `${(n / 1_000_000).toFixed(1)}M`;
}

/** HTTP status → pill tone. */
export function statusTone(code: number | undefined): "ok" | "warn" | "bad" | "neutral" {
  if (!code) return "neutral";
  if (code < 300) return "ok";
  if (code < 400) return "neutral";
  if (code < 500) return "warn";
  return "bad";
}

export async function copyText(text: string): Promise<boolean> {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    try {
      const ta = document.createElement("textarea");
      ta.value = text;
      ta.style.position = "fixed";
      ta.style.opacity = "0";
      document.body.appendChild(ta);
      ta.select();
      const ok = document.execCommand("copy");
      ta.remove();
      return ok;
    } catch {
      return false;
    }
  }
}

export function cx(...parts: Array<string | false | null | undefined>): string {
  return parts.filter(Boolean).join(" ");
}
