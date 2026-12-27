/**
 * Standard asciinema v2 (.cast) parser and safe ANSI SGR terminal frame
 * renderer (zero external dependencies, zero dangerouslySetInnerHTML).
 */

export interface AsciicastHeader {
  version: number;
  width: number;
  height: number;
  timestamp?: number;
  title?: string;
  command?: string;
}

export interface AsciicastFrame {
  time: number;
  kind: "o" | "i";
  data: string;
}

export interface ParsedAsciicast {
  header: AsciicastHeader;
  frames: AsciicastFrame[];
  duration: number;
}

export interface AnsiSpan {
  text: string;
  fg?: string;
  bg?: string;
  bold?: boolean;
  dim?: boolean;
}

export interface AnsiTerminalLine {
  index: number;
  spans: AnsiSpan[];
}

const ANSI_16_FG: Record<number, string> = {
  30: "#64748b",
  31: "#f87171",
  32: "#34d399",
  33: "#fbbf24",
  34: "#60a5fa",
  35: "#c084fc",
  36: "#22d3ee",
  37: "#e2e8f0",
  90: "#94a3b8",
  91: "#fca5a5",
  92: "#6ee7b7",
  93: "#fde047",
  94: "#93c5fd",
  95: "#d8b4fe",
  96: "#67e8f9",
  97: "#f8fafc",
};

const ANSI_16_BG: Record<number, string> = {
  40: "rgba(15, 23, 42, 0.75)",
  41: "rgba(239, 68, 68, 0.25)",
  42: "rgba(16, 185, 129, 0.25)",
  43: "rgba(245, 158, 11, 0.25)",
  44: "rgba(59, 130, 246, 0.25)",
  45: "rgba(168, 85, 247, 0.25)",
  46: "rgba(6, 182, 212, 0.25)",
  47: "rgba(226, 232, 240, 0.2)",
  100: "rgba(71, 85, 105, 0.35)",
  101: "rgba(248, 113, 113, 0.3)",
  102: "rgba(52, 211, 153, 0.3)",
  103: "rgba(251, 191, 36, 0.3)",
  104: "rgba(96, 165, 250, 0.3)",
  105: "rgba(192, 132, 252, 0.3)",
  106: "rgba(34, 211, 238, 0.3)",
  107: "rgba(248, 250, 252, 0.25)",
};

function ansi256ToCss(n: number): string | undefined {
  if (n < 0 || n > 255) return undefined;
  if (n < 8) return ANSI_16_FG[30 + n];
  if (n < 16) return ANSI_16_FG[90 + (n - 8)];
  if (n >= 232) {
    const v = 8 + (n - 232) * 10;
    return `rgb(${v}, ${v}, ${v})`;
  }
  const idx = n - 16;
  const r = Math.floor(idx / 36);
  const g = Math.floor((idx % 36) / 6);
  const b = idx % 6;
  const map = (c: number) => (c === 0 ? 0 : 55 + c * 40);
  return `rgb(${map(r)}, ${map(g)}, ${map(b)})`;
}

export function parseAsciicast(raw: string): ParsedAsciicast {
  const defaultHeader: AsciicastHeader = { version: 2, width: 120, height: 32 };
  const text = (raw || "").trim();
  if (!text) {
    return { header: defaultHeader, frames: [], duration: 0 };
  }

  const lines = text.split(/\r?\n/);
  let header = defaultHeader;
  let startIdx = 0;

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i].trim();
    if (!line) continue;
    try {
      const parsed = JSON.parse(line);
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
        header = {
          version: Number(parsed.version) || 2,
          width: Math.max(40, Math.min(240, Number(parsed.width) || 120)),
          height: Math.max(12, Math.min(80, Number(parsed.height) || 32)),
          timestamp: typeof parsed.timestamp === "number" ? parsed.timestamp : undefined,
          title: typeof parsed.title === "string" ? parsed.title : undefined,
          command: typeof parsed.command === "string" ? parsed.command : undefined,
        };
        startIdx = i + 1;
      }
    } catch {
      // Fall through and try parsing subsequent lines as event frames.
    }
    break;
  }

  const frames: AsciicastFrame[] = [];
  let maxTime = 0;

  for (let i = startIdx; i < lines.length; i++) {
    const line = lines[i].trim();
    if (!line) continue;
    try {
      const ev = JSON.parse(line);
      if (Array.isArray(ev) && ev.length >= 3) {
        const rawT = Number(ev[0]);
        const t = Number.isFinite(rawT) ? Math.max(0, rawT) : 0;
        const kind = ev[1] === "i" ? "i" : "o";
        const data = typeof ev[2] === "string" ? ev[2] : String(ev[2] ?? "");
        frames.push({ time: t, kind, data });
        if (t > maxTime) maxTime = t;
      }
    } catch {
      // Tolerate a crash-truncated trailing line cleanly.
    }
  }

  frames.sort((a, b) => a.time - b.time);
  return { header, frames, duration: maxTime };
}

interface CellStyle {
  fg?: string;
  bg?: string;
  bold?: boolean;
  dim?: boolean;
}

interface StyledChar {
  ch: string;
  fg?: string;
  bg?: string;
  bold?: boolean;
  dim?: boolean;
}

function sameStyle(a: StyledChar | AnsiSpan, b: StyledChar): boolean {
  return a.fg === b.fg && a.bg === b.bg && !!a.bold === !!b.bold && !!a.dim === !!b.dim;
}

function applySgrParams(params: number[], style: CellStyle): CellStyle {
  if (params.length === 0) return {};
  let next: CellStyle = { ...style };
  for (let i = 0; i < params.length; i++) {
    const code = params[i];
    if (code === 0) {
      next = {};
    } else if (code === 1) {
      next.bold = true;
    } else if (code === 2) {
      next.dim = true;
    } else if (code === 22) {
      next.bold = false;
      next.dim = false;
    } else if (code === 39) {
      next.fg = undefined;
    } else if (code === 49) {
      next.bg = undefined;
    } else if (ANSI_16_FG[code]) {
      next.fg = ANSI_16_FG[code];
    } else if (ANSI_16_BG[code]) {
      next.bg = ANSI_16_BG[code];
    } else if ((code === 38 || code === 48) && i + 1 < params.length) {
      const mode = params[i + 1];
      if (mode === 5 && i + 2 < params.length) {
        const css = ansi256ToCss(params[i + 2]);
        if (code === 38) next.fg = css;
        else next.bg = css;
        i += 2;
      } else if (mode === 2 && i + 4 < params.length) {
        const r = Math.max(0, Math.min(255, params[i + 2]));
        const g = Math.max(0, Math.min(255, params[i + 3]));
        const b = Math.max(0, Math.min(255, params[i + 4]));
        const css = `rgb(${r}, ${g}, ${b})`;
        if (code === 38) next.fg = css;
        else next.bg = css;
        i += 4;
      }
    }
  }
  return next;
}

/**
 * Renders output frames up to `upToTime` seconds into styled terminal lines,
 * handling SGR colors, `\r\n`, carriage-return overwrites (`\r`), backspace,
 * erase-in-line (`CSI K`), and screen clears (`CSI 2J`).
 */
const MAX_ANSI_COLS = 512;

export function renderAnsiFrames(
  frames: AsciicastFrame[],
  upToTime: number,
  maxLines = 400
): AnsiTerminalLine[] {
  let rows: StyledChar[][] = [[]];
  let rowIdx = 0;
  let colIdx = 0;
  let style: CellStyle = {};

  const ensureRow = (r: number) => {
    while (rows.length <= r) rows.push([]);
  };

  const advanceLine = () => {
    rowIdx++;
    colIdx = 0;
    ensureRow(rowIdx);
    if (rows.length > maxLines * 2) {
      const drop = rows.length - maxLines;
      rows = rows.slice(drop);
      rowIdx = Math.max(0, rowIdx - drop);
    }
  };

  for (const frame of frames) {
    if (frame.time > upToTime + 1e-6) break;
    if (frame.kind !== "o" || !frame.data) continue;
    const s = frame.data;
    let i = 0;
    while (i < s.length) {
      const code = s.charCodeAt(i);
      if (code === 0x1b) {
        // ESC sequence
        const next = s[i + 1];
        if (next === "[") {
          // CSI: ESC [ params intermediates final
          let j = i + 2;
          while (j < s.length && s.charCodeAt(j) >= 0x20 && s.charCodeAt(j) <= 0x3f) j++;
          if (j < s.length) {
            const paramStr = s.slice(i + 2, j);
            const finalCh = s[j];
            if (finalCh === "m") {
              const nums = paramStr
                ? paramStr.split(";").map((p) => (p === "" ? 0 : Number.parseInt(p, 10) || 0))
                : [0];
              style = applySgrParams(nums, style);
            } else if (finalCh === "K") {
              ensureRow(rowIdx);
              const mode = Number.parseInt(paramStr || "0", 10) || 0;
              if (mode === 0) rows[rowIdx] = rows[rowIdx].slice(0, colIdx);
              else if (mode === 2) rows[rowIdx] = [];
            } else if (finalCh === "J") {
              const mode = Number.parseInt(paramStr || "0", 10) || 0;
              if (mode === 2 || mode === 3) {
                rows = [[]];
                rowIdx = 0;
                colIdx = 0;
              }
            } else if (finalCh === "G") {
              const parsedCol = Number.parseInt(paramStr || "1", 10);
              const targetCol = Math.max(1, Math.min(MAX_ANSI_COLS, Number.isFinite(parsedCol) && parsedCol > 0 ? parsedCol : 1));
              colIdx = targetCol - 1;
            }
            i = j + 1;
            continue;
          }
        } else if (next === "]") {
          // OSC: ESC ] ... BEL or ESC \
          let j = i + 2;
          while (j < s.length) {
            if (s.charCodeAt(j) === 0x07) {
              j++;
              break;
            }
            if (s[j] === "\x1b" && s[j + 1] === "\\") {
              j += 2;
              break;
            }
            j++;
          }
          i = j;
          continue;
        }
        i += 2;
        continue;
      }

      if (code === 0x0d) {
        // \r
        colIdx = 0;
        i++;
        continue;
      }
      if (code === 0x0a) {
        // \n
        advanceLine();
        i++;
        continue;
      }
      if (code === 0x08) {
        // \b
        colIdx = Math.max(0, colIdx - 1);
        i++;
        continue;
      }
      if (code === 0x09) {
        // \t
        const spaces = 4 - (colIdx % 4);
        ensureRow(rowIdx);
        for (let k = 0; k < spaces; k++) {
          if (colIdx >= MAX_ANSI_COLS) advanceLine();
          rows[rowIdx][colIdx++] = { ch: " ", ...style };
        }
        i++;
        continue;
      }
      if (code < 0x20 && code !== 0x09) {
        i++;
        continue;
      }

      // Read full code point (surrogate-pair safe)
      const cp = s.codePointAt(i)!;
      const ch = String.fromCodePoint(cp);
      if (colIdx >= MAX_ANSI_COLS) {
        advanceLine();
      }
      ensureRow(rowIdx);
      const row = rows[rowIdx];
      while (row.length < colIdx) row.push({ ch: " " });
      row[colIdx] = { ch, ...style };
      colIdx++;
      i += ch.length;
    }
  }

  const tail = rows.length > maxLines ? rows.slice(rows.length - maxLines) : rows;
  return tail.map((chars, idx) => {
    const spans: AnsiSpan[] = [];
    for (const cell of chars) {
      if (!cell) continue;
      const last = spans[spans.length - 1];
      if (last && sameStyle(last, cell)) {
        last.text += cell.ch;
      } else {
        spans.push({
          text: cell.ch,
          fg: cell.fg,
          bg: cell.bg,
          bold: cell.bold,
          dim: cell.dim,
        });
      }
    }
    return { index: idx, spans };
  });
}

export function formatCastClock(sec: number): string {
  const s = Math.max(0, Math.floor(sec));
  const m = Math.floor(s / 60);
  const rem = s % 60;
  return `${String(m).padStart(2, "0")}:${String(rem).padStart(2, "0")}`;
}
