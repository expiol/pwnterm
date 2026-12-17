import type { LiveTurnEntry } from "../types";
import { cx } from "../lib/format";
import { Icon } from "../components/Icon";
import { Code } from "../components/ui";

export function LiveEntry({ entry }: { entry: LiveTurnEntry }) {
  if (entry.kind === "thinking") {
    return (
      <div className="entry entry-thinking">
        <Icon name="sparkle" size={13} />
        <div className="entry-text">
          {entry.text}
          {entry.streaming && <span className="caret" aria-hidden="true" />}
        </div>
      </div>
    );
  }

  if (entry.kind === "tool") {
    return (
      <details className={cx("entry entry-tool", entry.isError && "is-error")}>
        <summary>
          <span className={cx("dot", entry.isError ? "dot-bad" : "dot-ok")} aria-hidden="true" />
          <span className="tool-name">{entry.toolName}</span>
          <span className="tool-input">{entry.toolInput ? entry.toolInput.slice(0, 140) : ""}</span>
          <span className="tool-ms">{entry.durationMs ?? 0}ms</span>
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
        {entry.issueKey && <span className="issue-key">{entry.issueKey}</span>}
        {entry.streaming && <span className="streaming">streaming</span>}
      </div>
      <div className="entry-text">
        {entry.text}
        {entry.streaming && <span className="caret" aria-hidden="true" />}
      </div>
    </div>
  );
}
