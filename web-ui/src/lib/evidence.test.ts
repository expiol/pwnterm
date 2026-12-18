import { describe, expect, it } from "vitest";
import type { Artifact, Evidence } from "../types";
import { artifactToItem, evidenceToItem } from "./evidence";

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
    // The data URI is rendered as an <img>, so the raw text view is dropped.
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

  it("leaves ordinary text evidence non-image", () => {
    const item = evidenceToItem(evidence({ content: "hello", path: "/tmp/notes.txt" }));
    expect(item.isImage).toBe(false);
    expect(item.image).toBeUndefined();
    expect(item.content).toBe("hello");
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
});
