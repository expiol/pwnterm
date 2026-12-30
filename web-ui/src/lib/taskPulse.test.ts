import { describe, expect, it } from "vitest";
import type { TaskDetailResponse } from "../types";
import { buildTaskPulse } from "./taskPulse";

function detail(overrides: Partial<TaskDetailResponse> = {}): TaskDetailResponse {
  return {
    task: { id: "tsk_1" } as TaskDetailResponse["task"],
    running: false,
    comments: [],
    subTasks: [],
    hypotheses: [],
    approvals: [],
    findings: [],
    evidence: [],
    artifacts: [],
    assets: [],
    traffic: [],
    identities: [],
    ...overrides,
  };
}

describe("buildTaskPulse", () => {
  it("prioritizes approvals, candidates, running hypotheses and coverage gaps", () => {
    const pulse = buildTaskPulse(
      detail({
        coverage: { total: 10, tested: 4, coveragePercent: 40 },
        hypotheses: [
          { status: "pending" },
          { status: "running" },
          { status: "waiting_approval" },
          { status: "verified" },
        ] as TaskDetailResponse["hypotheses"],
        findings: [{ status: "candidate" }, { status: "candidate" }, { status: "confirmed" }] as TaskDetailResponse["findings"],
        approvals: [{ status: "pending" }, { status: "approved" }] as TaskDetailResponse["approvals"],
      })
    );

    expect(pulse.coverage).toEqual({ total: 10, tested: 4, percent: 40, remaining: 6 });
    expect(pulse.findings).toEqual({ candidate: 2, other: 1, total: 3 });
    expect(pulse.approvalsPending).toBe(1);
    expect(pulse.hypotheses.pending).toBe(1);
    expect(pulse.hypotheses.running).toBe(1);
    expect(pulse.hypotheses.waitingApproval).toBe(1);
    expect(pulse.hypotheses.verified).toBe(1);

    expect(pulse.steps.map((s) => s.kind)).toEqual([
      "approvals",
      "candidates",
      "runningHypotheses",
      "pendingHypotheses",
      "waitingHypotheses",
      "coverageGap",
    ]);
    expect(pulse.steps.find((s) => s.kind === "candidates")?.tab).toBe("findings");
    expect(pulse.steps.find((s) => s.kind === "coverageGap")?.count).toBe(6);
  });

  it("reports readiness only when no actionable work remains", () => {
    const pulse = buildTaskPulse(
      detail({
        coverage: { total: 2, tested: 2, coveragePercent: 100 },
        hypotheses: [{ status: "verified" }, { status: "falsified" }] as TaskDetailResponse["hypotheses"],
        findings: [{ status: "confirmed" }] as TaskDetailResponse["findings"],
      })
    );
    expect(pulse.steps).toEqual([{ kind: "reportReady", count: 0, tone: "ok", tab: "activity" }]);
  });

  it("does not invent a coverage gap when coverage is absent", () => {
    const pulse = buildTaskPulse(detail());
    expect(pulse.coverage).toBeUndefined();
    expect(pulse.steps.map((s) => s.kind)).toEqual(["reportReady"]);
  });

  it("separates blocked hypotheses and surfaces a closed goal gate", () => {
    const pulse = buildTaskPulse(
      detail({
        hypotheses: [
          { status: "pending", ready: true },
          { status: "pending", ready: false, blockers: ["dependency hyp_1"] },
        ] as TaskDetailResponse["hypotheses"],
        goalGate: {
          allowed: false,
          recommendedStatus: "partial",
          totalRequired: 2,
          verifiedRequired: 1,
          remaining: [{ id: "c1", statement: "prove impact", required: true, status: "unmet" }] as NonNullable<
            TaskDetailResponse["goalGate"]
          >["remaining"],
          blockers: ["[c1] needs trusted proof"],
        },
      })
    );
    expect(pulse.hypotheses.pending).toBe(2);
    expect(pulse.hypotheses.blocked).toBe(1);
    expect(pulse.goalGate).toMatchObject({
      allowed: false,
      totalRequired: 2,
      verifiedRequired: 1,
      remaining: 1,
    });
    expect(pulse.steps.map((s) => s.kind)).toEqual([
      "goalGate",
      "blockedHypotheses",
      "pendingHypotheses",
    ]);
    expect(pulse.steps.find((s) => s.kind === "blockedHypotheses")?.count).toBe(1);
    expect(pulse.steps.find((s) => s.kind === "pendingHypotheses")?.count).toBe(1);
  });
});
