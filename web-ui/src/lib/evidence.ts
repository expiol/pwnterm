import type { Artifact, Evidence } from "../types";

/** One browsable item in the Evidence Vault: a stored evidence record or a raw scanner artifact. */
export interface VaultItem {
  id: string;
  origin: "evidence" | "artifact";
  kind: string;
  title: string;
  taskId: string;
  findingId?: string;
  createdAt: string;
  sha256?: string;
  size?: number;
  content?: string;
  path?: string;
  summary?: string;
  tool?: string;
  runtimeId?: string;
  viaRuntimeId?: string;
  image?: string;
  isImage: boolean;
}

const IMAGE_KINDS = new Set(["image", "screenshot", "screen", "png", "jpg", "jpeg", "gif", "webp", "photo"]);
const IMAGE_EXT = /\.(png|jpe?g|gif|webp|avif|bmp|svg)(\?.*)?$/i;

/**
 * An image is only previewable when the record itself carries a loadable source:
 * a data:image URI in content/path, or an http(s) URL in path. A bare local file
 * path has no endpoint to fetch it from, so it is shown as a placeholder.
 */
function imageSource(ev: Evidence): string | undefined {
  const c = ev.content?.trim();
  if (c && c.startsWith("data:image/")) return c;
  const p = ev.path?.trim();
  if (p && p.startsWith("data:image/")) return p;
  if (p && /^https?:\/\//i.test(p) && IMAGE_EXT.test(p)) return p;
  return undefined;
}

export function evidenceToItem(ev: Evidence): VaultItem {
  const image = imageSource(ev);
  const kindLooksImage = IMAGE_KINDS.has(ev.kind.toLowerCase()) || (!!ev.path && IMAGE_EXT.test(ev.path));
  return {
    id: ev.id,
    origin: "evidence",
    kind: ev.kind,
    title: ev.title,
    taskId: ev.taskId,
    findingId: ev.findingId,
    createdAt: ev.createdAt,
    sha256: ev.sha256,
    size: ev.size,
    content: image && ev.content === image ? undefined : ev.content,
    path: ev.path,
    runtimeId: ev.runtimeId,
    viaRuntimeId: ev.viaRuntimeId,
    image,
    isImage: !!image || kindLooksImage,
  };
}

export function artifactToItem(a: Artifact): VaultItem {
  return {
    id: a.id,
    origin: "artifact",
    kind: a.kind || "artifact",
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
    isImage: false,
  };
}
