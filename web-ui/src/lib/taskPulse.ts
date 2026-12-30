import type { TaskDetailResponse } from "../types";

export type PulseTab = "activity" | "assets" | "findings" | "graph";
export type PulseTone = "bad" | "warn" | "info" | "ok";

export type PulseStepKind =
  | "approvals"
  | "goalGate"
  | "candidates"
  | "runningHypotheses"
  | "pendingHypotheses"
  | "blockedHypotheses"
  | "waitingHypotheses"
  | "coverageGap"
  | "reportReady";

export interface TaskPulseStep {
  kind: PulseStepKind;
  count: number;
  tone: PulseTone;
  tab?: PulseTab;
}

export interface TaskPulse {
  coverage?: {
    total: number;
    tested: number;
    percent: number;
    remaining: number;
  };
  hypotheses: {
    pending: number;
    running: number;
    blocked: number;
    waitingApproval: number;
    verified: number;
    falsified: number;
    stalled: number;
    other: number;
  };
  findings: {
    candidate: number;
    other: number;
    total: number;
  };
  approvalsPending: number;
  goalGate?: {
    allowed: boolean;
    totalRequired: number;
    verifiedRequired: number;
    remaining: number;
    blockers: string[];
  };
  steps: TaskPulseStep[];
}

function countStatus<T extends { status: string }>(items: T[], status: string): number {
  return items.filter((item) => (item.status || "").toLowerCase() === status).length;
}

/**
 * Builds the compact task pulse shown at the top of the Activity tab. It is a
 * read-only projection of the task detail payload: no invented state and no
 * hidden completion logic. The UI uses the step kinds to render localized
 * labels and jump links.
 */
export function buildTaskPulse(d: TaskDetailResponse): TaskPulse {
  const hypotheses = {
    pending: countStatus(d.hypotheses, "pending"),
    running: countStatus(d.hypotheses, "running"),
    blocked: d.hypotheses.filter(
      (h) => (h.status || "").toLowerCase() === "pending" && h.ready === false
    ).length,
    waitingApproval: countStatus(d.hypotheses, "waiting_approval"),
    verified: countStatus(d.hypotheses, "verified"),
    falsified: countStatus(d.hypotheses, "falsified"),
    stalled: countStatus(d.hypotheses, "stalled"),
    other: 0,
  };
  const knownHypotheses =
    hypotheses.pending +
    hypotheses.running +
    hypotheses.waitingApproval +
    hypotheses.verified +
    hypotheses.falsified +
    hypotheses.stalled;
  hypotheses.other = Math.max(0, d.hypotheses.length - knownHypotheses);

  const candidateFindings = countStatus(d.findings, "candidate");
  const findings = {
    candidate: candidateFindings,
    other: Math.max(0, d.findings.length - candidateFindings),
    total: d.findings.length,
  };

  const approvalsPending = d.approvals.filter((a) => (a.status || "").toLowerCase() === "pending").length;
  const goalGate = d.goalGate
    ? {
        allowed: d.goalGate.allowed,
        totalRequired: d.goalGate.totalRequired,
        verifiedRequired: d.goalGate.verifiedRequired,
        remaining: Math.max(
          0,
          d.goalGate.remaining?.length || d.goalGate.totalRequired - d.goalGate.verifiedRequired
        ),
        blockers: d.goalGate.blockers || [],
      }
    : undefined;

  const coverage = d.coverage
    ? {
        total: d.coverage.total,
        tested: d.coverage.tested,
        percent: Math.max(0, Math.min(100, Math.round(d.coverage.coveragePercent || 0))),
        remaining: Math.max(0, d.coverage.total - d.coverage.tested),
      }
    : undefined;

  const steps: TaskPulseStep[] = [];
  if (approvalsPending > 0) {
    steps.push({ kind: "approvals", count: approvalsPending, tone: "bad", tab: "activity" });
  }
  if (goalGate && !goalGate.allowed) {
    steps.push({
      kind: "goalGate",
      count: goalGate.remaining || Math.max(0, goalGate.totalRequired - goalGate.verifiedRequired),
      tone: "bad",
    });
  }
  if (findings.candidate > 0) {
    steps.push({ kind: "candidates", count: findings.candidate, tone: "warn", tab: "findings" });
  }
  if (hypotheses.running > 0) {
    steps.push({ kind: "runningHypotheses", count: hypotheses.running, tone: "info", tab: "graph" });
  }
  if (hypotheses.blocked > 0) {
    steps.push({ kind: "blockedHypotheses", count: hypotheses.blocked, tone: "warn", tab: "graph" });
  }
  if (hypotheses.pending - hypotheses.blocked > 0) {
    steps.push({
      kind: "pendingHypotheses",
      count: hypotheses.pending - hypotheses.blocked,
      tone: "info",
      tab: "graph",
    });
  }
  if (hypotheses.waitingApproval > 0) {
    steps.push({ kind: "waitingHypotheses", count: hypotheses.waitingApproval, tone: "warn", tab: "graph" });
  }
  if (coverage && coverage.remaining > 0) {
    steps.push({ kind: "coverageGap", count: coverage.remaining, tone: "info", tab: "assets" });
  }
  if (steps.length === 0) {
    steps.push({ kind: "reportReady", count: 0, tone: "ok", tab: "activity" });
  }

  return { coverage, hypotheses, findings, approvalsPending, goalGate, steps };
}
