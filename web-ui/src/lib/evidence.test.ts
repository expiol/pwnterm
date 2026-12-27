import { describe, expect, it } from "vitest";
import type { Artifact, Evidence } from "../types";
import {
  artifactToItem,
  evidenceToItem,
  formatHTTPRequestWire,
  isTerminalCastSessionId,
  parseLegacyHTTP,
  resolveProofCategory,
} from "./evidence";

const evidence = (over: Partial<Evidence> = {}): Evidence => ({
  id: "ev-1",
  taskId: "PWN-1",
  kind: "note",
  title: "Proof",
  createdAt: "2026-01-01T00:00:00Z",
  ...over,
});

const artifact = (over: Partial<Artifact> = {}): Artifact => ({
  id: "art-1",
  taskId: "PWN-1",
  toolName: "nmap",
  kind: "scan",
  blobPath: "/blobs/art-1",
  sha256: "deadbeef",
  byteSize: 42,
  distilledSummary: "port 80 open",
  createdAt: "2026-01-01T00:00:00Z",
  ...over,
});

describe("evidenceToItem", () => {
  it("previews a data:image payload stored as content", () => {
    const uri = "data:image/png;base64,AAAA";
    const item = evidenceToItem(evidence({ kind: "screenshot", content: uri }));
    expect(item).toMatchObject({
      id: "ev-1",
      origin: "evidence",
      kind: "screenshot",
      title: "Proof",
      isImage: true,
      image: uri,
    });
    expect(item.content).toBeUndefined();
  });

  it("previews an http(s) image URL in path and keeps text content", () => {
    const url = "https://cdn.example.test/shot.PNG?token=1";
    const item = evidenceToItem(evidence({ content: "scan output", path: url }));
    expect(item.image).toBe(url);
    expect(item.isImage).toBe(true);
    expect(item.content).toBe("scan output");
    expect(item.path).toBe(url);
  });

  it("previews a data:image URI stored in path", () => {
    const uri = "data:image/jpeg;base64,BBBB";
    const item = evidenceToItem(evidence({ path: uri }));
    expect(item.image).toBe(uri);
    expect(item.isImage).toBe(true);
  });

  it("marks a bare local image path as an image but offers no preview source", () => {
    const item = evidenceToItem(evidence({ path: "/tmp/capture.png" }));
    expect(item.isImage).toBe(true);
    expect(item.image).toBeUndefined();
    expect(item.path).toBe("/tmp/capture.png");
  });

  it("marks an image-typed record with no loadable source as a placeholder", () => {
    const item = evidenceToItem(evidence({ kind: "Screenshot", path: "/tmp/capture" }));
    expect(item.isImage).toBe(true);
    expect(item.image).toBeUndefined();
  });

  it("parses legacy flat HTTP text into structured HTTP exchange and safe curl repro", () => {
    const raw = [
      "HTTP POST https://api.acme.test/api/auth/sign-up/email",
      "Status: 400",
      "--- request headers ---",
      "Authorization: Bearer <redacted>",
      "Content-Type: application/json",
      "--- request body ---",
      '{"email":"probe@acme.test"}',
      "--- response headers ---",
      "Content-Type: application/json",
      "--- response body ---",
      '{"code":"INVITE_CODE_REQUIRED"}',
    ].join("\n");
    const parsed = parseLegacyHTTP(raw);
    expect(parsed?.method).toBe("POST");
    expect(parsed?.statusCode).toBe(400);
    expect(parsed?.requestHeaders).toContain("Host: api.acme.test");

    const item = evidenceToItem(
      evidence({
        kind: "http",
        content: raw,
        links: [{ targetKind: "hypothesis", targetId: "hyp_1", relation: "contradicts", status: "falsified", title: "Invite gate bypass" }],
      })
    );
    expect(item.category).toBe("control_verified");
    expect(item.reproCmd).toContain("# NOTE: redacted auth/cookie headers omitted");
    expect(item.reproCmd).not.toContain("<redacted>");
    expect(formatHTTPRequestWire(item.http!)).toContain("POST /api/auth/sign-up/email HTTP/1.1");
  });

  it("resolves proof categories from explicit category, finding links, or falsified hypothesis links", () => {
    expect(resolveProofCategory(evidence({ findingId: "fnd_1" }))).toBe("finding_proof");
    expect(
      resolveProofCategory(
        evidence({ links: [{ targetKind: "hypothesis", targetId: "hyp_2", relation: "contradicts", status: "falsified" }] })
      )
    ).toBe("control_verified");
    expect(resolveProofCategory(evidence({}))).toBe("surface_proof");
  });
});

describe("artifactToItem", () => {
  it("maps artifact metadata into a vault item", () => {
    const item = artifactToItem(artifact());
    expect(item).toMatchObject({
      id: "art-1",
      origin: "artifact",
      kind: "scan",
      title: "nmap",
      taskId: "PWN-1",
      size: 42,
      path: "/blobs/art-1",
      summary: "port 80 open",
      tool: "nmap",
      isImage: false,
    });
  });

  it("falls back to a generic kind when the artifact kind is empty", () => {
    const item = artifactToItem(artifact({ kind: "" }));
    expect(item.kind).toBe("artifact");
    expect(item.isImage).toBe(false);
  });

  it("preserves CAS blobRef/artifactId on screenshot evidence and distinguishes PTY ses_* from chat session_*", () => {
    const shot = evidenceToItem(
      evidence({
        kind: "screenshot",
        sha256: "faacf0c3238a",
        blobRef: "faacf0c3238a",
        artifactId: "art_941695596a7e",
      })
    );
    expect(shot.isImage).toBe(true);
    expect(shot.blobRef).toBe("faacf0c3238a");
    expect(shot.artifactId).toBe("art_941695596a7e");

    expect(isTerminalCastSessionId("ses_pivot_redis")).toBe(true);
    expect(isTerminalCastSessionId("ses-1234abcd")).toBe(true);
    expect(isTerminalCastSessionId("session_8722128e3cf8e22e")).toBe(false);
    expect(isTerminalCastSessionId("")).toBe(false);
  });
});
