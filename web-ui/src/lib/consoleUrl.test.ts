import { describe, expect, it } from "vitest";
import { hasConsoleUrl, patchSearchParams, readConsoleUrl, readViewParam } from "./consoleUrl";

describe("Run Console deep-link query helpers", () => {
  it("reads runtime, task, session and run params", () => {
    expect(
      readConsoleUrl("?view=cli&runtime=local&task=tsk_1&session=ses_abc&run=run_9&utm=x"),
    ).toEqual({ runtime: "local", task: "tsk_1", session: "ses_abc", run: "run_9" });
  });

  it("returns empty state for a clean URL and detects deep links", () => {
    expect(readConsoleUrl("")).toEqual({ runtime: "", task: "", session: "", run: "" });
    expect(hasConsoleUrl(readConsoleUrl("?view=cli"))).toBe(false);
    expect(hasConsoleUrl(readConsoleUrl("?run=run_1"))).toBe(true);
  });

  it("patches params without dropping unrelated ones and removes empty values", () => {
    expect(
      patchSearchParams("?view=cli&runtime=old&utm=x", {
        runtime: "local",
        task: "PWN-1",
        session: "",
        run: "run_1",
      }),
    ).toBe("?view=cli&runtime=local&utm=x&task=PWN-1&run=run_1");
  });

  it("returns an empty query when the last param is removed", () => {
    expect(patchSearchParams("?view=cli", { view: "" })).toBe("");
    expect(patchSearchParams("", {})).toBe("");
  });

  it("reads the view param used for initial navigation", () => {
    expect(readViewParam("?view=cli&runtime=local")).toBe("cli");
    expect(readViewParam("")).toBe("");
  });
});
