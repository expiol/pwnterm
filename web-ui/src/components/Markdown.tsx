import { Fragment, type ReactNode } from "react";
import { cx } from "../lib/format";
import { Code } from "./ui";

export interface MarkdownProps {
  text?: string | null;
  streaming?: boolean;
  className?: string;
  onIssueClick?: (issueKey: string) => void;
}

type Block =
  | { kind: "heading"; level: 1 | 2 | 3 | 4; text: string }
  | { kind: "code"; lang: string; code: string; open: boolean }
  | { kind: "table"; headers: string[]; rows: string[][] }
  | { kind: "quote"; lines: string[] }
  | { kind: "ul"; items: Array<{ text: string; checked?: boolean }> }
  | { kind: "ol"; items: string[] }
  | { kind: "hr" }
  | { kind: "paragraph"; text: string };

const HEADING_RE = /^(#{1,6})\s+(.*)$/;
const UL_ITEM_RE = /^\s*[-*+]\s+(?:\[([ xX])\]\s+)?(.*)$/;
const OL_ITEM_RE = /^\s*\d+[.)]\s+(.*)$/;
const HR_RE = /^(?:---+|\*\*\*+|___+)$/;
const SAFE_HTTP_RE = /^https?:\/\/[^\s<>"'`]+$/i;

function isTableRow(trimmed: string): boolean {
  return trimmed.startsWith("|") && trimmed.endsWith("|") && trimmed.split("|").length >= 3;
}

function isTableSep(trimmed: string): boolean {
  if (!isTableRow(trimmed)) return false;
  const cells = splitCells(trimmed);
  return cells.length > 0 && cells.every((c) => /^:?-{2,}:?$/.test(c));
}

function splitCells(row: string): string[] {
  return row
    .trim()
    .replace(/^\|/, "")
    .replace(/\|$/, "")
    .split("|")
    .map((c) => c.trim());
}

/** Parses GFM-style blocks cleanly, tolerating unclosed code fences/tables while streaming. */
export function parseMarkdownBlocks(raw: string): Block[] {
  const normalized = (raw || "").replace(/\r\n/g, "\n");
  if (!normalized.trim()) return [];
  const lines = normalized.split("\n");
  const blocks: Block[] = [];
  let i = 0;

  while (i < lines.length) {
    const line = lines[i];
    const trimmed = line.trim();

    if (!trimmed) {
      i++;
      continue;
    }

    // 1. Fenced code block (```lang ... ```)
    if (trimmed.startsWith("```")) {
      const lang = trimmed.slice(3).trim();
      const codeLines: string[] = [];
      i++;
      let closed = false;
      while (i < lines.length) {
        if (lines[i].trim().startsWith("```")) {
          closed = true;
          i++;
          break;
        }
        codeLines.push(lines[i]);
        i++;
      }
      blocks.push({ kind: "code", lang, code: codeLines.join("\n"), open: !closed });
      continue;
    }

    // 2. Pipe table
    if (isTableRow(trimmed) && i + 1 < lines.length && isTableSep(lines[i + 1].trim())) {
      const headers = splitCells(trimmed);
      i += 2;
      const rows: string[][] = [];
      while (i < lines.length && isTableRow(lines[i].trim())) {
        rows.push(splitCells(lines[i].trim()));
        i++;
      }
      blocks.push({ kind: "table", headers, rows });
      continue;
    }

    // 3. Horizontal rule
    if (HR_RE.test(trimmed)) {
      blocks.push({ kind: "hr" });
      i++;
      continue;
    }

    // 4. Heading
    const hm = HEADING_RE.exec(trimmed);
    if (hm && hm[2].trim()) {
      const lvl = Math.min(4, hm[1].length) as 1 | 2 | 3 | 4;
      blocks.push({ kind: "heading", level: lvl, text: hm[2].trim() });
      i++;
      continue;
    }

    // 5. Blockquote
    if (trimmed.startsWith(">")) {
      const qLines: string[] = [];
      while (i < lines.length && lines[i].trim().startsWith(">")) {
        qLines.push(lines[i].trim().replace(/^>\s?/, ""));
        i++;
      }
      blocks.push({ kind: "quote", lines: qLines });
      continue;
    }

    // 6. Unordered / task list
    if (UL_ITEM_RE.test(line)) {
      const items: Array<{ text: string; checked?: boolean }> = [];
      while (i < lines.length) {
        const m = UL_ITEM_RE.exec(lines[i]);
        if (!m) break;
        const box = m[1];
        items.push({
          text: m[2],
          checked: box === undefined ? undefined : box.toLowerCase() === "x",
        });
        i++;
      }
      blocks.push({ kind: "ul", items });
      continue;
    }

    // 7. Ordered list
    if (OL_ITEM_RE.test(line)) {
      const items: string[] = [];
      while (i < lines.length) {
        const m = OL_ITEM_RE.exec(lines[i]);
        if (!m) break;
        items.push(m[1]);
        i++;
      }
      blocks.push({ kind: "ol", items });
      continue;
    }

    // 8. Paragraph (collect until blank line or structural block start)
    const pLines: string[] = [line];
    i++;
    while (i < lines.length) {
      const next = lines[i];
      const nt = next.trim();
      if (
        !nt ||
        nt.startsWith("```") ||
        HR_RE.test(nt) ||
        HEADING_RE.test(nt) ||
        nt.startsWith(">") ||
        UL_ITEM_RE.test(next) ||
        OL_ITEM_RE.test(next) ||
        (isTableRow(nt) && i + 1 < lines.length && isTableSep(lines[i + 1].trim()))
      ) {
        break;
      }
      pLines.push(next);
      i++;
    }
    blocks.push({ kind: "paragraph", text: pLines.join("\n") });
  }

  return blocks;
}

const INLINE_TOKEN_SOURCE =
  "(`[^`\\n]+`|\\*\\*[^*\\n]+\\*\\*|~~[^~\\n]+~~|\\[([^\\]]+)\\]\\((https?:\\/\\/[^\\s)]+)\\)|https?:\\/\\/[^\\s<>()\"'`\\]]+|\\bPWN-\\d+\\b|\\*(?!\\s)([^*\\n]+?)(?<!\\s)\\*)";

export function renderInline(text: string, onIssueClick?: (issueKey: string) => void, depth = 0): ReactNode[] {
  if (!text) return [];
  if (depth > 4) return [text];
  const re = new RegExp(INLINE_TOKEN_SOURCE, "g");
  const out: ReactNode[] = [];
  let lastIdx = 0;
  let k = 0;

  let m: RegExpExecArray | null;
  while ((m = re.exec(text)) !== null) {
    if (m[0].length === 0) {
      re.lastIndex++;
      continue;
    }
    if (m.index > lastIdx) {
      out.push(text.slice(lastIdx, m.index));
    }
    const tok = m[0];
    if (tok.startsWith("`") && tok.endsWith("`")) {
      out.push(
        <code key={k++} className="md-code">
          {tok.slice(1, -1)}
        </code>
      );
    } else if (tok.startsWith("**") && tok.endsWith("**")) {
      out.push(<strong key={k++}>{renderInline(tok.slice(2, -2), onIssueClick, depth + 1)}</strong>);
    } else if (tok.startsWith("~~") && tok.endsWith("~~")) {
      out.push(<del key={k++}>{renderInline(tok.slice(2, -2), onIssueClick, depth + 1)}</del>);
    } else if (m[2] !== undefined && m[3] !== undefined) {
      const url = m[3];
      if (SAFE_HTTP_RE.test(url)) {
        out.push(
          <a key={k++} href={url} target="_blank" rel="noopener noreferrer">
            {m[2]}
          </a>
        );
      } else {
        out.push(tok);
      }
    } else if (/^https?:\/\//i.test(tok)) {
      const clean = tok.replace(/[.,;:!?)]+$/, "");
      const suffix = tok.slice(clean.length);
      if (SAFE_HTTP_RE.test(clean)) {
        out.push(
          <Fragment key={k++}>
            <a href={clean} target="_blank" rel="noopener noreferrer">
              {clean}
            </a>
            {suffix}
          </Fragment>
        );
      } else {
        out.push(tok);
      }
    } else if (/^PWN-\d+$/.test(tok) && onIssueClick) {
      const issueKey = tok;
      out.push(
        <button key={k++} type="button" className="key-link" onClick={() => onIssueClick(issueKey)}>
          {issueKey}
        </button>
      );
    } else if (m[4] !== undefined) {
      out.push(<em key={k++}>{m[4]}</em>);
    } else {
      out.push(tok);
    }
    lastIdx = m.index + tok.length;
  }
  if (lastIdx < text.length) {
    out.push(text.slice(lastIdx));
  }
  return out;
}

/** Zero-XSS, pure-React rich Markdown renderer supporting live token-by-token streaming. */
export function Markdown({ text, streaming, className, onIssueClick }: MarkdownProps) {
  const blocks = parseMarkdownBlocks(text || "");
  if (blocks.length === 0) {
    return streaming ? (
      <div className={cx("md", className)}>
        <span className="caret" aria-hidden="true" />
      </div>
    ) : null;
  }

  return (
    <div className={cx("md", className)}>
      {blocks.map((b, idx) => {
        const isLast = idx === blocks.length - 1;
        const tailCaret = streaming && isLast ? <span className="caret" aria-hidden="true" /> : null;

        switch (b.kind) {
          case "heading": {
            const Tag = (`h${Math.min(4, b.level + 1)}` as unknown) as "h2" | "h3" | "h4";
            return (
              <Tag key={idx} className={`md-h md-h${b.level}`}>
                {renderInline(b.text, onIssueClick)}
                {tailCaret}
              </Tag>
            );
          }
          case "code":
            return (
              <div key={idx} className="md-block">
                <Code label={b.lang || (b.open ? "streaming" : "code")} maxHeight={380}>
                  {b.code}
                </Code>
              </div>
            );
          case "table":
            return (
              <div key={idx} className="md-table-wrap">
                <table className="md-table">
                  <thead>
                    <tr>
                      {b.headers.map((h, ci) => (
                        <th key={ci}>{renderInline(h, onIssueClick)}</th>
                      ))}
                    </tr>
                  </thead>
                  <tbody>
                    {b.rows.map((r, ri) => (
                      <tr key={ri}>
                        {b.headers.map((_, ci) => (
                          <td key={ci}>{renderInline(r[ci] ?? "", onIssueClick)}</td>
                        ))}
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            );
          case "quote":
            return (
              <blockquote key={idx} className="md-quote">
                {b.lines.map((ql, qi) => (
                  <p key={qi} className="md-p">
                    {renderInline(ql, onIssueClick)}
                    {qi === b.lines.length - 1 ? tailCaret : null}
                  </p>
                ))}
              </blockquote>
            );
          case "ul":
            return (
              <ul key={idx} className="md-ul">
                {b.items.map((it, li) => (
                  <li key={li} className={cx("md-li", it.checked !== undefined && "md-task")}>
                    {it.checked !== undefined && (
                      <span className={cx("md-checkbox", it.checked && "checked")} aria-hidden="true">
                        {it.checked ? "✓" : ""}
                      </span>
                    )}
                    <span>
                      {renderInline(it.text, onIssueClick)}
                      {li === b.items.length - 1 ? tailCaret : null}
                    </span>
                  </li>
                ))}
              </ul>
            );
          case "ol":
            return (
              <ol key={idx} className="md-ol">
                {b.items.map((it, li) => (
                  <li key={li} className="md-li">
                    {renderInline(it, onIssueClick)}
                    {li === b.items.length - 1 ? tailCaret : null}
                  </li>
                ))}
              </ol>
            );
          case "hr":
            return <hr key={idx} className="md-hr" />;
          case "paragraph":
            return (
              <p key={idx} className="md-p">
                {renderInline(b.text, onIssueClick)}
                {tailCaret}
              </p>
            );
        }
      })}
    </div>
  );
}
