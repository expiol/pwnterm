import type { LiveTurnEntry } from "../types";
import { cx } from "../lib/format";
import { useWorkspace } from "../lib/workspace";
import { Icon } from "../components/Icon";
import { Markdown } from "../components/Markdown";
import { Code } from "../components/ui";

function summarizeToolInput(raw?: string): string {
  const trimmed = (raw || "").trim();
  if (!trimmed) return "";
  try {
    const obj = JSON.parse(trimmed) as Record<string, unknown>;
    if (obj && typeof obj === "object") {
      for (const key of ["command", "url", "file_path", "path", "pattern", "skill_name", "goal", "action", "query", "title"]) {
        const val = obj[key];
        if (typeof val === "string" && val.trim()) {
          return val.trim().replace(/\s+/g, " ").slice(0, 140);
        }
      }
    }
  } catch {
    // not JSON, fall back to collapsed plain line
  }
  return trimmed.replace(/\s+/g, " ").slice(0, 140);
}

export function LiveEntry({ entry }: { entry: LiveTurnEntry }) {
  const { t, openIssue } = useWorkspace();

  if (entry.kind === "thinking") {
    const chars = (entry.text || "").length;
    return (
      <details className={cx("entry entry-thinking", entry.streaming && "is-streaming")} open={entry.streaming}>
        <summary>
          <Icon name="sparkle" size={13} className={entry.streaming ? "spin" : undefined} />
          <span className="thinking-title">
            {entry.streaming
              ? t(`正在思考 (${chars} 字)…`, `Thinking (${chars} chars)…`)
              : t(`思考过程 (${chars} 字)`, `Reasoning (${chars} chars)`)}
          </span>
          <Icon name="chevronDown" size={12} className="tool-chevron" />
        </summary>
        <div className="thinking-body">
          {entry.text}
          {entry.streaming && <span className="caret" aria-hidden="true" />}
        </div>
      </details>
    );
  }

  if (entry.kind === "tool") {
    const summary = summarizeToolInput(entry.toolInput);
    return (
      <details className={cx("entry entry-tool", entry.isError && "is-error", entry.streaming && "is-running")}>
        <summary>
          {entry.streaming ? (
            <Icon name="refresh" size={12} className="spin tool-spin" />
          ) : (
            <span className={cx("dot", entry.isError ? "dot-bad" : "dot-ok")} aria-hidden="true" />
          )}
          <span className="tool-name">{entry.toolName}</span>
          <span className="tool-input">{summary}</span>
          <span className="tool-ms">
            {entry.streaming ? t("运行中…", "running…") : `${entry.durationMs ?? 0}ms`}
          </span>
          <Icon name="chevronDown" size={13} className="tool-chevron" />
        </summary>
        <div className="tool-body">
          {entry.toolInput && <Code label="input">{entry.toolInput}</Code>}
          {entry.toolOutput && (
            <Code label="output" maxHeight={360}>
              {entry.toolOutput}
            </Code>
          )}
        </div>
      </details>
    );
  }

  const isUser = entry.kind === "user";
  return (
    <div className={cx("entry", `entry-${entry.kind}`)}>
      <div className="entry-head">
        <span className="entry-who">
          {isUser ? <Icon name="user" size={12} /> : <Icon name="terminal" size={12} />}
          {isUser ? "operator" : entry.kind === "system" ? "system" : "pwnterm"}
        </span>
        {entry.issueKey && (
          <button type="button" className="key-link" onClick={() => openIssue(entry.issueKey!)}>
            {entry.issueKey}
          </button>
        )}
        {entry.streaming && <span className="streaming">{t("实时生成中", "streaming")}</span>}
      </div>
      {isUser ? (
        <div className="entry-text">{entry.text}</div>
      ) : (
        <Markdown text={entry.text} streaming={entry.streaming} onIssueClick={openIssue} />
      )}
    </div>
  );
}
