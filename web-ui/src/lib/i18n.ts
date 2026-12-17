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

export function detectLang(): Lang {
  return navigator.language.toLowerCase().startsWith("zh") ? "zh" : "en";
}
