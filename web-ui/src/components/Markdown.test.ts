import { describe, expect, it } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import { createElement } from "react";
import { Markdown, parseMarkdownBlocks } from "./Markdown";

describe("parseMarkdownBlocks", () => {
  it("renders nested bold with PWN-N issue keys and inline code without RegExp lastIndex recursion hang", () => {
    const html = renderToStaticMarkup(
      createElement(Markdown, {
        text: "Started **PWN-2** — 对 pat.bot 做被动侦察\n- **Scope**: `pat.bot`, `*.pat.bot`, `!/admin`\n- ~~old **nested** item~~ and https://pat.bot/",
        onIssueClick: () => {},
      })
    );
    expect(html).toContain("<strong><button");
    expect(html).toContain("PWN-2</button></strong>");
    expect(html).toContain("<code class=\"md-code\">pat.bot</code>");
    expect(html).toContain("href=\"https://pat.bot/\"");
  });

  it("parses headings, bold/code lists, tables, blockquotes, and closed/open code fences", () => {
    const sample = [
      "## 被动侦察与指纹识别（阶段完成）",
      "",
      "**DNS/基础设施**",
      "- `pat.bot` → Cloudflare",
      "- [x] Verified TLS",
      "- [ ] Check `/api/v1`",
      "",
      "| Host | Status |",
      "| --- | --- |",
      "| api.pat.bot | 200 |",
      "",
      "> Passive recon complete",
      "",
      "```bash",
      "curl -i https://api.pat.bot",
    ].join("\n");

    const blocks = parseMarkdownBlocks(sample);
    expect(blocks.map((b) => b.kind)).toEqual(["heading", "paragraph", "ul", "table", "quote", "code"]);
    const heading = blocks[0];
    expect(heading.kind === "heading" && heading.level === 2 && heading.text).toBe("被动侦察与指纹识别（阶段完成）");
    const ul = blocks[2];
    expect(ul.kind === "ul" && ul.items).toHaveLength(3);
    if (ul.kind === "ul") {
      expect(ul.items[1].checked).toBe(true);
      expect(ul.items[2].checked).toBe(false);
    }
    const table = blocks[3];
    if (table.kind === "table") {
      expect(table.headers).toEqual(["Host", "Status"]);
      expect(table.rows).toEqual([["api.pat.bot", "200"]]);
    }
    const code = blocks[5];
    expect(code.kind === "code" && code.open).toBe(true);
  });
});
