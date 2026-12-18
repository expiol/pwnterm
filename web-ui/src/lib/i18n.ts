import type { BoardColumn } from "../types";

export type Lang = "zh" | "en";
export type T = (zh: string, en: string) => string;

export const COLUMNS: BoardColumn[] = [
  "backlog",
  "todo",
  "in_progress",
  "in_review",
  "blocked",
  "done",
  "cancelled",
];

export const COL_LABELS: Record<Lang, Record<BoardColumn, string>> = {
  en: {
    backlog: "Backlog",
    todo: "Todo",
    in_progress: "In Progress",
    in_review: "In Review",
    blocked: "Blocked",
    done: "Done",
    cancelled: "Cancelled",
  },
  zh: {
    backlog: "待规划",
    todo: "待办",
    in_progress: "进行中",
    in_review: "待验收",
    blocked: "阻塞 / 待批",
    done: "已完成",
    cancelled: "已取消",
  },
};

export const LANG_LABELS: Record<Lang, string> = {
  zh: "简体中文",
  en: "English",
};

export const LANG_OPTIONS: Array<{ value: Lang; label: string }> = [
  { value: "zh", label: "简体中文" },
  { value: "en", label: "English" },
];

const LANG_STORAGE_KEY = "pwnterm_lang";

export function detectLang(): Lang {
  if (typeof navigator !== "undefined" && navigator.language) {
    return navigator.language.toLowerCase().startsWith("zh") ? "zh" : "en";
  }
  return "en";
}

export function loadLang(): Lang {
  try {
    const saved = localStorage.getItem(LANG_STORAGE_KEY);
    if (saved === "zh" || saved === "en") return saved;
  } catch {
    // ignore storage errors
  }
  return detectLang();
}

export function persistLang(lang: Lang): void {
  try {
    localStorage.setItem(LANG_STORAGE_KEY, lang);
  } catch {
    // ignore storage errors
  }
}
