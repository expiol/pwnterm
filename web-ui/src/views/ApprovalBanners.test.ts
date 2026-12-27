import { describe, expect, it } from "vitest";
import { seedApprovalEditorJSON, validateModifiedInputJSON } from "./ApprovalBanners";

describe("ApprovalBanners Edit & Allow helpers", () => {
  it("pretty-prints pending raw JSON toolInput when present", () => {
    const seeded = seedApprovalEditorJSON(
      "Bash",
      '{"command":"nmap -sV 10.0.0.5","timeout":15000}',
      "nmap -sV 10.0.0.5",
    );
    expect(seeded).toBe('{\n  "command": "nmap -sV 10.0.0.5",\n  "timeout": 15000\n}');
  });

  it("synthesizes a valid JSON object from Bash command detail when toolInput is absent", () => {
    const seeded = seedApprovalEditorJSON("Bash", undefined, "curl -I https://api.acme.test");
    expect(seeded).toBe('{\n  "command": "curl -I https://api.acme.test"\n}');
  });

  it("validates modifiedInput strictly as a JSON object and emits compact canonical JSON", () => {
    const ok = validateModifiedInputJSON('{\n  "command": "curl -s https://api.acme.test/health",\n  "timeout": 5000\n}');
    expect(ok).toEqual({
      ok: true,
      canonical: '{"command":"curl -s https://api.acme.test/health","timeout":5000}',
    });
  });

  it("rejects empty, malformed, and non-object JSON payloads", () => {
    expect(validateModifiedInputJSON("   ")).toEqual({ ok: false, error: "empty" });
    expect(validateModifiedInputJSON('["not", "an", "object"]')).toEqual({ ok: false, error: "not_object" });
    expect(validateModifiedInputJSON('"string"')).toEqual({ ok: false, error: "not_object" });
    const bad = validateModifiedInputJSON('{"command": }');
    expect(bad.ok).toBe(false);
    if (!bad.ok) {
      expect(bad.error).toBe("invalid_json");
    }
  });
});
