import { describe, expect, it } from "vitest";
import { formatCastClock, parseAsciicast, renderAnsiFrames } from "./asciinema";

describe("asciinema v2 parser and ANSI SGR renderer", () => {
  it("parses header, sorts output frames, and tolerates crash-truncated final line", () => {
    const raw = [
      JSON.stringify({ version: 2, width: 100, height: 30, title: "redis-pivot", command: "redis-cli" }),
      JSON.stringify([0.45, "o", "PONG\r\n"]),
      JSON.stringify([0.12, "o", "\x1b[32m10.24.0.8:6379>\x1b[0m PING\r\n"]),
      `[0.88, "o", "crash-truncated`,
    ].join("\n");

    const parsed = parseAsciicast(raw);
    expect(parsed.header.version).toBe(2);
    expect(parsed.header.width).toBe(100);
    expect(parsed.header.height).toBe(30);
    expect(parsed.header.title).toBe("redis-pivot");
    expect(parsed.frames).toHaveLength(2);
    expect(parsed.frames[0].time).toBe(0.12);
    expect(parsed.frames[1].time).toBe(0.45);
    expect(parsed.duration).toBe(0.45);
  });

  it("renders ANSI SGR colors, carriage-return progress overwrites, and line clears", () => {
    const parsed = parseAsciicast(
      [
        `{"version":2,"width":80,"height":24}`,
        JSON.stringify([0.1, "o", "\x1b[1;32mroot@jumpbox\x1b[0m:# scanning 10%"]),
        JSON.stringify([0.2, "o", "\r\x1b[1;32mroot@jumpbox\x1b[0m:# scanning 100%\r\n"]),
        JSON.stringify([0.3, "o", "\x1b[38;5;196m[CRITICAL]\x1b[0m redis unauthenticated\r\n"]),
      ].join("\n")
    );

    // At t=0.15 only first partial progress line is visible
    const early = renderAnsiFrames(parsed.frames, 0.15);
    expect(early[0].spans.map((s) => s.text).join("")).toBe("root@jumpbox:# scanning 10%");
    expect(early[0].spans[0].bold).toBe(true);
    expect(early[0].spans[0].fg).toBe("#34d399");

    // At full duration carriage-return overwrote 10% -> 100% and added critical line
    const full = renderAnsiFrames(parsed.frames, parsed.duration);
    expect(full[0].spans.map((s) => s.text).join("")).toBe("root@jumpbox:# scanning 100%");
    expect(full[1].spans.map((s) => s.text).join("")).toBe("[CRITICAL] redis unauthenticated");
    expect(full[1].spans[0].fg).toBeTruthy();
  });

  it("formats playback clock cleanly", () => {
    expect(formatCastClock(0)).toBe("00:00");
    expect(formatCastClock(65.9)).toBe("01:05");
  });

  it("bounds extreme CSI G cursor columns and non-finite timestamps against tab DoS", () => {
    const parsed = parseAsciicast(
      [
        `{"version":2,"width":80,"height":24}`,
        `[1e400, "o", "\\u001b[100000000GX"]`,
      ].join("\n")
    );
    expect(Number.isFinite(parsed.duration)).toBe(true);
    expect(parsed.duration).toBe(0);

    const lines = renderAnsiFrames(parsed.frames, 10);
    expect(lines).toHaveLength(1);
    const rendered = lines[0].spans.map((s) => s.text).join("");
    expect(rendered.length).toBeLessThanOrEqual(512);
    expect(rendered.endsWith("X")).toBe(true);
  });
});
