import type {
  Artifact,
  Evidence,
  EvidenceAnchor,
  EvidenceCategory,
  EvidenceCommandMeta,
  EvidenceHTTPMeta,
  EvidenceMatrixMeta,
} from "../types";

/** One browsable item in the Security Proof Vault (or separate Scanner Archives drawer). */
export interface VaultItem {
  id: string;
  origin: "evidence" | "artifact";
  kind: string;
  category: EvidenceCategory;
  title: string;
  claim?: string;
  reproCmd?: string;
  host?: string;
  sourceTool?: string;
  taskId: string;
  findingId?: string;
  createdAt: string;
  sha256?: string;
  blobRef?: string;
  artifactId?: string;
  size?: number;
  content?: string;
  path?: string;
  summary?: string;
  tool?: string;
  runtimeId?: string;
  viaRuntimeId?: string;
  http?: EvidenceHTTPMeta;
  matrix?: EvidenceMatrixMeta;
  command?: EvidenceCommandMeta;
  links: EvidenceAnchor[];
  image?: string;
  isImage: boolean;
}

const IMAGE_KINDS = new Set(["image", "screenshot", "screen", "png", "jpg", "jpeg", "gif", "webp", "photo"]);
const IMAGE_EXT = /\.(png|jpe?g|gif|webp|avif|bmp|svg)(\?.*)?$/i;

function imageSource(ev: Evidence): string | undefined {
  const c = ev.content?.trim();
  if (c && c.startsWith("data:image/")) return c;
  const p = ev.path?.trim();
  if (p && p.startsWith("data:image/")) return p;
  if (p && /^https?:\/\//i.test(p) && IMAGE_EXT.test(p)) return p;
  return undefined;
}

export function resolveProofCategory(ev: Evidence): EvidenceCategory {
  const raw = (ev.category || "").toLowerCase().trim();
  if (raw === "finding_proof") return "finding_proof";
  if (raw === "control_verified") return "control_verified";
  if (ev.findingId || ev.links?.some((l) => l.targetKind === "finding")) return "finding_proof";
  if (ev.links?.some((l) => l.relation === "contradicts" || l.status === "falsified")) return "control_verified";
  if (raw === "surface_proof") return "surface_proof";
  return "surface_proof";
}

export function parseLegacyHTTP(content?: string, fallbackHost?: string): EvidenceHTTPMeta | undefined {
  if (!content || !content.startsWith("HTTP ")) return undefined;
  const nl = content.indexOf("\n");
  if (nl <= 5) return undefined;
  const head = content.slice(5, nl).trim();
  const sp = head.indexOf(" ");
  if (sp <= 0) return undefined;
  const method = head.slice(0, sp).trim();
  const url = head.slice(sp + 1).trim();
  if (!url) return undefined;

  let rest = content.slice(nl + 1);
  let statusCode = 0;
  if (rest.startsWith("Status:")) {
    const snl = rest.indexOf("\n");
    const sline = snl >= 0 ? rest.slice(0, snl) : rest;
    statusCode = Number.parseInt(sline.replace("Status:", "").trim(), 10) || 0;
    rest = snl >= 0 ? rest.slice(snl + 1) : "";
  }

  const section = (marker: string, next?: string): string => {
    const idx = rest.indexOf(marker);
    if (idx < 0) return "";
    let sub = rest.slice(idx + marker.length);
    if (sub.startsWith("\n")) sub = sub.slice(1);
    if (next) {
      const end = sub.indexOf(next);
      if (end >= 0) sub = sub.slice(0, end);
    }
    return sub.replace(/[\r\n]+$/, "");
  };

  let reqH = section("--- request headers ---", "--- request body ---");
  const reqB = section("--- request body ---", "--- response headers ---");
  const respH = section("--- response headers ---", "--- response body ---");
  const respB = section("--- response body ---");

  let host = fallbackHost || "";
  if (!host) {
    try {
      host = new URL(url).host;
    } catch {
      host = "";
    }
  }
  if (host && !/(?:^|\n)host\s*:/i.test(reqH)) {
    reqH = reqH ? `Host: ${host}\n${reqH}` : `Host: ${host}`;
  }

  return {
    method,
    url,
    statusCode: statusCode || undefined,
    requestHeaders: reqH,
    requestBody: reqB,
    responseHeaders: respH,
    responseBody: respB,
  };
}

export function formatHTTPRequestWire(h: EvidenceHTTPMeta): string {
  const method = (h.method || "GET").toUpperCase();
  let pathAndQuery = h.url || "/";
  let host = "";
  if (h.url) {
    try {
      const u = new URL(h.url);
      pathAndQuery = (u.pathname || "/") + u.search;
      host = u.host;
    } catch {
      pathAndQuery = h.url;
    }
  }
  let hdrs = (h.requestHeaders || "").trim();
  if (host && !/(?:^|\n)host\s*:/i.test(hdrs)) {
    hdrs = hdrs ? `Host: ${host}\n${hdrs}` : `Host: ${host}`;
  }
  const lines = [`${method} ${pathAndQuery} HTTP/1.1`];
  if (hdrs) lines.push(hdrs);
  if (h.requestBody) {
    lines.push("", h.requestBody);
  }
  return lines.join("\n");
}

export function formatHTTPResponseWire(h: EvidenceHTTPMeta): string {
  const lines = [`HTTP/1.1 ${h.statusCode || 0}`];
  const hdrs = (h.responseHeaders || "").trim();
  if (hdrs) lines.push(hdrs);
  if (h.responseBody) {
    lines.push("", h.responseBody);
  }
  return lines.join("\n");
}

function posixQuote(s: string): string {
  return `'${s.replace(/'/g, `'\\''`)}'`;
}

export function buildFallbackCurl(h?: EvidenceHTTPMeta): string | undefined {
  if (!h?.url) return undefined;
  const method = (h.method || "GET").toUpperCase();
  const parts = ["curl -isk --path-as-is"];
  if (method !== "GET" || h.requestBody) parts.push(`-X ${posixQuote(method)}`);
  let hadRedacted = false;
  for (const rawLine of (h.requestHeaders || "").split("\n")) {
    const idx = rawLine.indexOf(":");
    if (idx <= 0) continue;
    const k = rawLine.slice(0, idx).trim();
    const v = rawLine.slice(idx + 1).trim();
    if (!k || /^host$/i.test(k) || /^content-length$/i.test(k)) continue;
    if (v.toLowerCase().includes("<redacted>") || v.includes("REDACTED")) {
      hadRedacted = true;
      continue;
    }
    parts.push(`-H ${posixQuote(`${k}: ${v}`)}`);
  }
  if (h.requestBody) parts.push(`--data-binary ${posixQuote(h.requestBody)}`);
  parts.push(posixQuote(h.url));
  const cmd = parts.join(" ");
  return hadRedacted ? `# NOTE: redacted auth/cookie headers omitted — supply live credentials\n${cmd}` : cmd;
}

export function evidenceToItem(ev: Evidence): VaultItem {
  const image = imageSource(ev);
  const kindLooksImage = IMAGE_KINDS.has(ev.kind.toLowerCase()) || (!!ev.path && IMAGE_EXT.test(ev.path));
  const http = ev.meta?.http || (ev.kind === "http" ? parseLegacyHTTP(ev.content, ev.host) : undefined);
  const matrix = ev.meta?.matrix;
  const command = ev.meta?.command;
  const reproCmd = ev.reproCmd || buildFallbackCurl(http) || command?.command;
  let host = ev.host;
  if (!host && (http?.url || matrix?.url)) {
    try {
      host = new URL((http?.url || matrix?.url)!).host;
    } catch {
      host = undefined;
    }
  }
  return {
    id: ev.id,
    origin: "evidence",
    kind: ev.kind,
    category: resolveProofCategory(ev),
    title: ev.title,
    claim: ev.claim,
    reproCmd,
    host,
    sourceTool: ev.sourceTool,
    taskId: ev.taskId,
    findingId: ev.findingId,
    createdAt: ev.createdAt,
    sha256: ev.sha256,
    blobRef: ev.blobRef,
    artifactId: ev.artifactId,
    size: ev.size,
    content: image && ev.content === image ? undefined : ev.content,
    path: ev.path,
    runtimeId: ev.runtimeId,
    viaRuntimeId: ev.viaRuntimeId,
    http,
    matrix,
    command,
    links: ev.links || [],
    image,
    isImage: !!image || kindLooksImage,
  };
}

export function isTerminalCastSessionId(sessionId?: string): boolean {
  const s = (sessionId || "").trim();
  return /^ses[_-][a-z0-9]/i.test(s);
}

export function artifactToItem(a: Artifact): VaultItem {
  return {
    id: a.id,
    origin: "artifact",
    kind: a.kind || "artifact",
    category: "surface_proof",
    title: a.toolName,
    taskId: a.taskId,
    createdAt: a.createdAt,
    sha256: a.sha256,
    size: a.byteSize,
    path: a.blobPath,
    summary: a.distilledSummary,
    tool: a.toolName,
    runtimeId: a.runtimeId,
    viaRuntimeId: a.viaRuntimeId,
    links: [],
    isImage: false,
  };
}
