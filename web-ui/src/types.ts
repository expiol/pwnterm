export type BoardColumn =
  | "backlog"
  | "todo"
  | "in_progress"
  | "in_review"
  | "blocked"
  | "done"
  | "cancelled";

export interface TaskStats {
  assets: number;
  findings: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  info: number;
  turns: number;
  tokens: number;
  comments: number;
  subTasks: number;
  subTasksDone: number;
}

export interface Task {
  id: string;
  issueNumber: number;
  issueKey: string;
  boardStatus: BoardColumn;
  parentId?: string;
  assigneeRuntime?: string;
  position: number;
  name: string;
  goal: string;
  description: string;
  scope: string[];
  status: string;
  category: string;
  priority: number;
  createdAt: string;
  updatedAt: string;
  stats: TaskStats;
}

export interface TaskComment {
  id: string;
  taskId: string;
  issueKey?: string;
  authorType: "agent" | "operator" | "system";
  authorName: string;
  kind: "comment" | "milestone" | "blocker" | "deliverable" | "steer";
  milestone?: string;
  body: string;
  metadata?: Record<string, unknown>;
  createdAt: string;
}

export interface Asset {
  id: string;
  taskId: string;
  type: string;
  value: string;
  rootDomain?: string;
  ip?: string;
  port?: number;
  url?: string;
  title?: string;
  statusCode?: number;
  tech?: string[];
  tags?: string[];
  source?: string;
  runtimeId?: string;
  viaRuntimeId?: string;
  firstSeenAt: string;
  lastSeenAt: string;
}

export interface Finding {
  id: string;
  taskId: string;
  assetId?: string;
  title: string;
  severity: "critical" | "high" | "medium" | "low" | "info";
  confidence: number;
  status: string;
  category?: string;
  target?: string;
  url?: string;
  description?: string;
  impact?: string;
  reproduction?: string;
  remediation?: string;
  counterevidence?: string;
  assumptions?: string;
  request?: string;
  response?: string;
  cve?: string;
  cvss?: number;
  source?: string;
  tool?: string;
  evidenceIds?: string[];
  runtimeId?: string;
  viaRuntimeId?: string;
  createdAt: string;
}

export type EvidenceCategory = "finding_proof" | "control_verified" | "surface_proof";

export interface EvidenceHTTPMeta {
  trafficId?: string;
  method?: string;
  url?: string;
  statusCode?: number;
  durationMs?: number;
  requestHeaders?: string;
  requestBody?: string;
  responseHeaders?: string;
  responseBody?: string;
  highlight?: string;
}

export interface EvidenceMatrixRow {
  role: string;
  statusCode?: number;
  bodyBytes?: number;
  jsonKeys?: string[];
  trafficId?: string;
  preview?: string;
  error?: string;
}

export interface EvidenceMatrixMeta {
  method?: string;
  url?: string;
  trafficIds?: string[];
  rows?: EvidenceMatrixRow[];
  summary?: string;
}

export interface EvidenceCommandMeta {
  command?: string;
  exitCode?: number;
  output?: string;
  highlight?: string;
}

export interface EvidenceMeta {
  http?: EvidenceHTTPMeta;
  matrix?: EvidenceMatrixMeta;
  command?: EvidenceCommandMeta;
}

export interface EvidenceAnchor {
  targetKind: "finding" | "hypothesis" | "criterion" | string;
  targetId: string;
  relation?: string;
  title?: string;
  status?: string;
  severity?: string;
}

export interface Evidence {
  id: string;
  taskId: string;
  findingId?: string;
  kind: string;
  category?: EvidenceCategory | string;
  title: string;
  claim?: string;
  reproCmd?: string;
  content?: string;
  meta?: EvidenceMeta;
  links?: EvidenceAnchor[];
  host?: string;
  sourceTool?: string;
  path?: string;
  sha256?: string;
  blobRef?: string;
  artifactId?: string;
  size?: number;
  runtimeId?: string;
  viaRuntimeId?: string;
  createdAt: string;
}

export interface Artifact {
  id: string;
  taskId: string;
  hypothesisId?: string;
  toolName: string;
  kind: string;
  blobPath: string;
  sha256: string;
  byteSize: number;
  distilledSummary?: string;
  runtimeId?: string;
  viaRuntimeId?: string;
  createdAt: string;
}

export interface Hypothesis {
  id: string;
  taskId: string;
  domain: string;
  targetValue?: string;
  title: string;
  rationale?: string;
  status: string;
  priority: number;
  riskLevel: string;
  conclusion?: string;
  findingId?: string;
  approvalId?: string;
  dependsOn?: string[];
  /** Derived readiness from the task's hypothesis view (not stored columns). */
  ready?: boolean;
  claimable?: boolean;
  blockers?: string[];
  unmetDependencies?: string[];
  evidenceGrade?: string;
  targetGateState?: string;
}

export interface Identity {
  id: string;
  taskId: string;
  roleName: string;
  kind: string;
  headers?: Record<string, string>;
  note?: string;
  valid: boolean;
  source?: string;
}

export interface Approval {
  id: string;
  taskId: string;
  toolName: string;
  toolInput: string;
  riskLevel: string;
  riskReason: string;
  status: string;
  decision?: string;
  feedback?: string;
  createdAt: string;
}

export interface Traffic {
  id: string;
  taskId: string;
  method: string;
  url: string;
  host: string;
  path?: string;
  statusCode: number;
  requestHeaders?: string;
  requestBody?: string;
  responseHeaders?: string;
  responseBody?: string;
  durationMs?: number;
  source?: string;
  runtimeId?: string;
  viaRuntimeId?: string;
  createdAt: string;
}

/** Metadata for one live controlled-browser session (read-only live view). */
export interface BrowserSession {
  id: string;
  url: string;
  title: string;
  control?: string;
  control_until?: string;
  /** True for a browser session running on a Fleet node rather than locally. */
  remote?: boolean;
  /** Fleet node ref/id reported for a remote session. */
  node?: string;
  /** Optional relay node used for remote browser traffic. */
  via?: string;
  /** Owning task id reported for a remote session (opaque id only). */
  task_id?: string;
  /** Drone runtime id when reported (opaque id only). */
  runtime_id?: string;
  profile?: string;
  headed?: boolean;
}

/** One operator annotation attached to a live browser session (in-memory). */
export interface BrowserAnnotation {
  id: string;
  text: string;
  x?: number;
  y?: number;
  url?: string;
  title?: string;
  author?: string;
  created_at?: string;
}

/**
 * One entry of a live browser session's bounded action timeline. Events are
 * safe summaries of actions (no typed text, cookie values or page content) and
 * are in-memory only.
 */
export interface BrowserEvent {
  id: string;
  time: string;
  type: string;
  actor?: string;
  summary: string;
  url?: string;
  title?: string;
  tab_id?: string;
  x?: number;
  y?: number;
  annotation_id?: string;
  artifact_id?: string;
  evidence_id?: string;
  sha256?: string;
}

/**
 * One retained frame of a local browser session's in-memory screencast
 * recording. `index` is a session-stable monotonic frame number used to fetch
 * the JPEG (`GET .../recording/{index}`); `time_ms` is relative to the oldest
 * retained frame and `at` is the absolute UTC capture time used to map
 * timeline events to the nearest frame.
 */
export interface BrowserRecordingFrame {
  index: number;
  time_ms: number;
  at: string;
  bytes?: number;
  tab_id?: string;
}

/** Read-only ring bounds reported by the recording manifest. */
export interface BrowserRecordingLimits {
  max_frames: number;
  max_duration_ms: number;
  max_bytes: number;
  max_frame_bytes?: number;
  jpeg_quality?: number;
  max_width?: number;
  max_height?: number;
  every_nth_frame?: number;
}

/**
 * Bounded screencast recording manifest for one live browser session. Local
 * sessions report `available: true` (even before the first frame), remote
 * Fleet sessions report `available: false` with `remote: true` and a reason.
 * Frames are in-memory only and cleared when the session closes.
 */
export interface BrowserRecording {
  session_id?: string;
  available: boolean;
  remote?: boolean;
  reason?: string;
  frame_count: number;
  duration_ms: number;
  frames: BrowserRecordingFrame[];
  dropped: number;
  bytes?: number;
  limits: BrowserRecordingLimits;
}

export type NodeRole = "brain" | "recon" | "verify" | "relay" | "oob" | "worker" | string;

export interface RuntimeNode {
  id: string;
  name: string;
  hostname: string;
  osArch: string;
  version: string;
  cwd?: string;
  model?: string;
  status: "online" | "busy" | "offline";
  activeTaskId?: string;
  capabilities?: string[];
  role?: NodeRole;
  tags?: string[];
  egressIp?: string;
  internalCidrs?: string[];
  tools?: string[];
  transport?: "local" | "ssh-stdio" | "ws" | string;
  sshTarget?: string;
  defaultVia?: string;
  activeSessions?: number;
  activeListeners?: number;
  latencyMs?: number;
  lastSeenAt: string;
}

export interface RelayAuditRecord {
  id: string;
  taskId?: string;
  srcRuntimeId: string;
  viaRuntimeId: string;
  target: string;
  roeHash?: string;
  outcome: "allowed" | "denied" | "dial_error" | "closed" | string;
  reason?: string;
  bytesTx: number;
  bytesRx: number;
  durationMs: number;
  createdAt: string;
}

export interface SSHNodeEnrollInput {
  name?: string;
  target: string;
  port?: number;
  identityFile?: string;
  role?: string;
  defaultVia?: string;
  ephemeral?: boolean;
}

export interface RuntimeToken {
  id: string;
  name: string;
  tokenPrefix: string;
  revoked: boolean;
  lastUsedAt?: string;
  createdAt: string;
}

export interface LiveTurnEntry {
  id: string;
  runId?: string;
  seq?: number;
  kind: "user" | "thinking" | "assistant" | "tool" | "system";
  title?: string;
  text?: string;
  toolName?: string;
  toolInput?: string;
  toolOutput?: string;
  durationMs?: number;
  isError?: boolean;
  streaming?: boolean;
  agentRunId?: string;
  agentName?: string;
  depth?: number;
  taskId?: string;
  issueKey?: string;
  timestamp: string;
}

export type AgentRunStatus = "queued" | "running" | "waiting_approval" | "completed" | "failed" | "cancelled";

export interface AgentRun {
  id: string;
  runtimeId?: string;
  parentTaskId?: string;
  issueKey?: string;
  taskId?: string;
  title: string;
  status: AgentRunStatus;
  background?: boolean;
  currentTool?: string;
  currentInput?: string;
  toolUseCount?: number;
  tokenCount?: number;
  error?: string;
  resultSummary?: string;
  startedAt: string;
  updatedAt: string;
  endedAt?: string;
}

/** Durable chat session (`ses_...`). Belongs to at most one engagement. */
export interface Conversation {
  id: string;
  title: string;
  taskId?: string;
  runtimeId?: string;
  createdAt: string;
  updatedAt: string;
  archivedAt?: string | null;
}

/** One durable execution segment; transcript source remains RunEvent. */
export interface Run {
  id: string;
  taskId: string;
  sessionId?: string;
  runtimeId?: string;
  parentRunId?: string;
  kind?: string;
  status: string;
  resultSubtype?: string;
  modelId?: string;
  errorText?: string;
  createdAt: string;
  updatedAt: string;
  endedAt?: string | null;
}

export interface RunTranscriptResponse {
  run: Run;
  transcript: LiveTurnEntry[];
}

export interface PendingApprovalPrompt {
  id: string;
  toolName: string;
  toolInput?: string;
  detail: string;
  reason: string;
  allowSessionTool: boolean;
  taskId?: string;
  issueKey?: string;
}

export interface CLISnapshot {
  runtimeId: string;
  runId?: string;
  conversationId?: string;
  conversationTitle?: string;
  runtimeName: string;
  hostname: string;
  osArch: string;
  version: string;
  cwd: string;
  model: string;
  workflow?: string;
  busy: boolean;
  queuedCount?: number;
  activeTaskId?: string;
  activeIssueKey?: string;
  proxyStatus?: string;
  pendingPrompt?: PendingApprovalPrompt;
  agentRuns?: AgentRun[];
  transcript?: LiveTurnEntry[];
}

export interface EgressStats {
  listenAddr: string;
  allowedRequests: number;
  blockedRequests: number;
  wafBlocks: number;
  upstream: {
    enabled: boolean;
    url?: string;
    includeLlm?: boolean;
    locked: boolean;
    lockReason?: string;
  };
}

export interface DashboardStats {
  tasks: number;
  activeTasks: number;
  completed: number;
  assets: number;
  findings: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  info: number;
  evidence?: number;
  traffic: number;
  pendingApprovals: number;
}

export interface BoardResponse {
  columns: BoardColumn[];
  tasks: Task[];
  dashboard: DashboardStats;
  egress: EgressStats;
  runtimes: RuntimeNode[];
  cliSnapshots: CLISnapshot[];
  pendingApprovals: Approval[];
  runningTasks: string[];
}

export interface TaskDetailResponse {
  task: Task;
  running: boolean;
  comments: TaskComment[];
  subTasks: Task[];
  hypotheses: Hypothesis[];
  approvals: Approval[];
  findings: Finding[];
  evidence: Evidence[];
  artifacts: Artifact[];
  assets: Asset[];
  coverage?: { total: number; tested: number; coveragePercent: number };
  /** Read-only goal-gate verdict; goal_met is blocked while allowed=false. */
  goalGate?: GoalGateVerdict;
  /** Compact world-state snapshot already returned by the daemon. */
  situation?: SituationBoard;
  traffic: Traffic[];
  identities: Identity[];
}

export interface Criterion {
  id: string;
  taskId: string;
  statement: string;
  checkMode?: string;
  required: boolean;
  status: string;
  confidence?: number;
  blocker?: string;
  evidenceIds?: string[];
}

export interface GoalGateVerdict {
  allowed: boolean;
  recommendedStatus: string;
  totalRequired: number;
  verifiedRequired: number;
  remaining?: Criterion[];
  blockers?: string[];
}

/** The subset of SituationBoard the Web task drawer consumes. */
export interface SituationBoard {
  criteria?: Criterion[];
  untestedTop?: Asset[];
  hypothesisCounts?: Record<string, number>;
  activeHypotheses?: Hypothesis[];
  waitingApprovals?: Hypothesis[];
  falsifiedDeadEnd?: Hypothesis[];
}

export interface UpdateStatus {
  currentVersion: string;
  latestVersion?: string;
  updateAvailable: boolean;
  updateEnabled?: boolean;
  updateMode?: string;
  url?: string;
  checkedAt?: string;
  fromCache?: boolean;
  disabled?: boolean;
  error?: string;
}

export interface UpdateProgressEvent {
  stage: "checking" | "downloading_binary" | "downloading_web_ui" | "installing" | "restarting" | "completed" | "error" | string;
  percent?: number;
  version?: string;
  message?: string;
  instanceId?: string;
}

export interface UpdateApplyResponse {
  ok: boolean;
  installed?: boolean;
  version?: string;
  mode?: string;
  restarting?: boolean;
  restartRequired?: boolean;
  previousInstanceId?: string;
  error?: string;
}

/* =====================================================================
   4-Zone Attack & Network Topology (pwnterm.topology/1)
   & Graph-Native Evidence Packets (pwnterm.evidence/1)
   ===================================================================== */

export type TopologyZoneId =
  | "control_plane"
  | "relays_and_proxies"
  | "external_surface"
  | "internal_subnets"
  | string;

export interface TopologyZone {
  id: TopologyZoneId;
  label: string;
  order: number;
  nodeCount: number;
}

export interface TopologyGroup {
  id: string;
  zone: TopologyZoneId;
  kind: "domain" | "cidr" | string;
  label: string;
  domain?: string;
  cidr?: string;
  memberIds?: string[];
}

export interface TopologyNodeMetrics {
  endpointCount?: number;
  serviceCount?: number;
  trafficCount?: number;
  evidenceCount?: number;
  verifiedFindingCount?: number;
  candidateFindingCount?: number;
  activeSessionCount?: number;
  callbackEventCount?: number;
}

export type TopologyNodeKind =
  | "coordinator"
  | "runtime"
  | "relay"
  | "proxy_profile"
  | "listener"
  | "oast"
  | "host"
  | "service"
  | "endpoint_group"
  | "session"
  | "identity"
  | "finding"
  | string;

export interface TopologyNode {
  id: string;
  zone: TopologyZoneId;
  zoneOrder: number;
  groupId?: string;
  kind: TopologyNodeKind;
  label: string;
  sublabel?: string;
  status?: string;
  host?: string;
  ip?: string;
  port?: number;
  protocol?: string;
  url?: string;
  cidrs?: string[];
  tech?: string[];
  targetGateState?: string;
  risk: "critical" | "high" | "medium" | "low" | "info" | "candidate" | "none" | string;
  verified?: boolean;
  verificationLevel?: string;
  severity?: "critical" | "high" | "medium" | "low" | "info" | string;
  runtimeId?: string;
  viaRuntimeId?: string;
  proxyProfile?: string;
  identityRoles?: string[];
  assetIds?: string[];
  findingIds?: string[];
  evidenceIds?: string[];
  sessionIds?: string[];
  sessionCastRelPath?: string;
  endpointSamples?: string[];
  metrics?: TopologyNodeMetrics;
  attrs?: Record<string, unknown>;
}

export type TopologyEdgeKind =
  | "control_link"
  | "relay_route"
  | "advertises_cidr"
  | "probed"
  | "session_tunnel"
  | "proves_finding"
  | "attack_edge"
  | "exposes_endpoints"
  | string;

export interface TopologyEdge {
  id: string;
  src: string;
  dst: string;
  kind: TopologyEdgeKind;
  rel?: string;
  label?: string;
  transport?: string;
  proxyProfile?: string;
  identityRoles?: string[];
  trafficCount?: number;
  verified: boolean;
  confidence?: number;
  evidenceIds?: string[];
  sessionIds?: string[];
  sessionCastRelPath?: string;
  attrs?: Record<string, unknown>;
}

export interface AttackEdge {
  id: number;
  taskId: string;
  src: string;
  dst: string;
  rel: string;
  evidenceId?: string;
  attemptId?: string;
  confidence: number;
  verified: boolean;
  createdAt: string;
}

export interface AttackPath {
  hops: AttackEdge[];
  fullyVerified: boolean;
  evidenceGrade: "evidence_backed" | "possible" | string;
  minConfidence: number;
  unverifiedGap?: string;
}

export interface TopologySummary {
  totalNodes: number;
  totalEdges: number;
  totalGroups: number;
  externalHosts: number;
  internalHosts: number;
  rolledUpEndpoints: number;
  activeRelays: number;
  proxyProfiles: number;
  activeSessions: number;
  verifiedFindings: number;
  candidateFindings: number;
}

export interface TopologySnapshot {
  schemaVersion: string;
  generatedAt: string;
  taskId?: string;
  issueKey?: string;
  taskName?: string;
  fleetOnly?: boolean;
  lastEventSeq?: number;
  zones: TopologyZone[];
  groups?: TopologyGroup[];
  nodes: TopologyNode[];
  edges: TopologyEdge[];
  attackPaths?: AttackPath[];
  summary: TopologySummary;
}

export interface EvidenceTruth {
  evidenceId: string;
  exists: boolean;
  verified: boolean;
  contradicted?: boolean;
  verifiedBy?: string;
  lastResult?: string;
  reason?: string;
}

export interface EvidenceGraphAnchor {
  fromRuntime: string;
  viaRuntime?: string;
  proxyProfile?: string;
  targetHost?: string;
  targetUrl?: string;
  targetPort?: number;
  targetAssetId?: string;
  identityRole?: string;
  identityRoles?: string[];
  relation: string;
  runId?: string;
  sessionId?: string;
}

export interface EvidencePayloadRef {
  sha256?: string;
  sizeBytes: number;
  inline: boolean;
  content?: string;
  blobRef?: string;
  blobRelPath?: string;
  artifactId?: string;
}

export interface EvidenceLinkEntry {
  targetKind: string;
  targetId: string;
  relation: string;
  confidence?: number;
  createdBy?: string;
  title?: string;
  status?: string;
  severity?: string;
  createdAt?: string;
}

export interface EvidenceVerificationReceipt {
  id: string;
  criterionId?: string;
  verifierRunId?: string;
  verifiedBy: string;
  trusted: boolean;
  method: string;
  result: string;
  oracleReceipt?: Record<string, unknown>;
  note?: string;
  createdAt: string;
}

export interface EvidenceVerificationBlock {
  truth: EvidenceTruth;
  receipts?: EvidenceVerificationReceipt[];
}

export interface GraphEvidenceDocument {
  schemaVersion: string;
  id: string;
  taskId: string;
  issueKey?: string;
  findingId?: string;
  kind: string;
  category?: EvidenceCategory | string;
  title: string;
  claim?: string;
  reproCmd?: string;
  sourceTool?: string;
  host?: string;
  path?: string;
  trust?: string;
  redactionState?: string;
  graph: EvidenceGraphAnchor;
  meta?: EvidenceMeta;
  payload: EvidencePayloadRef;
  links?: EvidenceLinkEntry[];
  verification: EvidenceVerificationBlock;
  capturedAt?: string;
  createdAt: string;
}

/* =====================================================================
   Exploration Projection (pwnterm.exploration-projection/1)
   Read-only typed lineage derived from a task's goal, intents, facts,
   findings and hints. See lib/exploration.ts for normalization/layout.
   ===================================================================== */

export type ExplorationNodeKind = "goal" | "intent" | "fact" | "finding" | "hint" | string;

export type ExplorationRelation = "spawns" | "derived_from" | "yields" | "proves" | string;

export interface ExplorationNode {
  id: string;
  kind: ExplorationNodeKind;
  title: string;
  status?: string;
  assetRefs?: string[];
  evidenceRefs?: string[];
  payload?: Record<string, unknown>;
}

export interface ExplorationEdge {
  src: string;
  dst: string;
  relation: ExplorationRelation;
  payload?: Record<string, unknown>;
}

export interface ExplorationAnchor {
  nodeId: string;
  assetId: string;
  assetType: string;
}

export interface ExplorationProjection {
  schemaVersion: string;
  taskId: string;
  issueKey?: string;
  nodes: ExplorationNode[];
  edges: ExplorationEdge[];
  anchors: ExplorationAnchor[];
}
