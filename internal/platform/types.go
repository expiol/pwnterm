// Package platform is the product-domain layer of PwnTerm: tasks
// (engagements), assets, findings, evidence, tool approvals, recorded HTTP
// traffic, reports, the activity timeline and the exploration graph.
//
// It is deliberately independent from the agent runtime. The CLI talks to a
// Store/Service; the agent runtime only reaches it through the workspace tools
// wired in internal/tools.
package platform

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"strings"
	"time"
)

// Task status values. A task is one authorized assessment run against a scope.
const (
	TaskQueued  = "queued"
	TaskRunning = "running"
	TaskPaused  = "paused"
	TaskDone    = "done"
	TaskFailed  = "failed"
	TaskStopped = "stopped"
)

// Multica-aligned 7 canonical Kanban board statuses.
const (
	BoardBacklog    = "backlog"
	BoardTodo       = "todo"
	BoardInProgress = "in_progress"
	BoardInReview   = "in_review"
	BoardBlocked    = "blocked"
	BoardDone       = "done"
	BoardCancelled  = "cancelled"
)

// Asset types, mirroring ARTEX's company asset taxonomy without the company
// layer (single-user CLI product).
const (
	AssetDomain   = "domain"
	AssetIP       = "ip"
	AssetURL      = "url"
	AssetService  = "service"
	AssetEndpoint = "endpoint"
	AssetApp      = "app"
)

// Finding severities and lifecycle states.
const (
	SeverityCritical = "critical"
	SeverityHigh     = "high"
	SeverityMedium   = "medium"
	SeverityLow      = "low"
	SeverityInfo     = "info"

	FindingOpen      = "open"
	FindingConfirmed = "confirmed"
	FindingRetest    = "retest"
	FindingFixed     = "fixed"
	FindingFalsePos  = "false_positive"
	FindingDuplicate = "duplicate"
)

// FindingStatuses returns the known finding lifecycle statuses in display order.
func FindingStatuses() []string {
	return []string{
		FindingCandidate,
		FindingOpen,
		FindingConfirmed,
		FindingRetest,
		FindingFixed,
		FindingFalsePos,
		FindingDuplicate,
	}
}

// IsValidFindingStatus reports whether status is a known finding lifecycle status.
func IsValidFindingStatus(status string) bool {
	for _, known := range FindingStatuses() {
		if status == known {
			return true
		}
	}
	return false
}

// Evidence kinds.
const (
	EvidenceCommand    = "command"
	EvidenceHTTP       = "http"
	EvidenceAuthMatrix = "auth_matrix"
	EvidenceFile       = "file"
	EvidenceScreenshot = "screenshot"
	EvidenceNote       = "note"
)

// Evidence semantic categories distinguish vulnerability proofs, verified
// defensive controls (negative/falsified hypothesis proofs), and key surface exposures.
const (
	EvidenceCategoryFindingProof    = "finding_proof"
	EvidenceCategoryControlVerified = "control_verified"
	EvidenceCategorySurfaceProof    = "surface_proof"
)

// Approval states.
const (
	ApprovalPending  = "pending"
	ApprovalApproved = "approved"
	ApprovalDenied   = "denied"
	ApprovalExpired  = "expired"
)

// Activity kinds drive the task timeline rendering.
const (
	ActivityTask     = "task"
	ActivityMessage  = "message"
	ActivityTool     = "tool"
	ActivityFinding  = "finding"
	ActivityAsset    = "asset"
	ActivityTarget   = "target"
	ActivityApproval = "approval"
	ActivityReport   = "report"
	ActivityError    = "error"
)

// Graph node kinds / edge relations (subset of ARTEX's exploration graph).
const (
	NodeGoal    = "goal"
	NodeIntent  = "intent"
	NodeFact    = "fact"
	NodeFinding = "finding"
	NodeHint    = "hint"

	EdgeSpawns      = "spawns"
	EdgeDerivedFrom = "derived_from"
	EdgeYields      = "yields"
	EdgeProves      = "proves"
)

// Risk levels for tool primitives and exploration hypotheses.
const (
	RiskL0Passive    = "L0" // Passive / local read-only inspection
	RiskL1LowActive  = "L1" // Low-noise targeted probing
	RiskL2Noisy      = "L2" // Bulk enumeration / scanning (rate-limited)
	RiskL3HighImpact = "L3" // State-mutating / high-impact validation (requires approval in unattended runs)
)

// Hypothesis lifecycle states for the non-blocking DAG orchestrator.
const (
	HypothesisPending         = "pending"
	HypothesisRunning         = "running"
	HypothesisWaitingApproval = "waiting_approval"
	HypothesisVerified        = "verified"
	HypothesisFalsified       = "falsified"
	HypothesisStalled         = "stalled"
)

// ScopePolicy defines deterministic network & URL boundaries for a task.
// Exclude rules always override Include rules.
type ScopePolicy struct {
	Include         []string `json:"include,omitempty"`
	Exclude         []string `json:"exclude,omitempty"`
	AllowedPorts    []int    `json:"allowedPorts,omitempty"`
	AllowPrivateIPs bool     `json:"allowPrivateIps,omitempty"`
	MaxRPS          float64  `json:"maxRps,omitempty"`
	WAFErrorRatio   float64  `json:"wafErrorRatio,omitempty"`
}

// TaskBudget bounds unattended runs to prevent runaway token spend or dead-end loops.
type TaskBudget struct {
	MaxTotalTurns      int     `json:"maxTotalTurns,omitempty"`
	MaxBranchTurns     int     `json:"maxBranchTurns,omitempty"`
	MaxStagnantTurns   int     `json:"maxStagnantTurns,omitempty"`
	MaxParallelWorkers int     `json:"maxParallelWorkers,omitempty"`
	MaxCostUSD         float64 `json:"maxCostUsd,omitempty"`
	MaxCostCNY         float64 `json:"maxCostCny,omitempty"`
	// ARTEX-style explicit token/turn budgets. Zero means unlimited; PwnTerm
	// does not apply a hidden default cap.
	MaxTokens        int64   `json:"maxTokens,omitempty"`
	MaxLLMTurns      int     `json:"maxLlmTurns,omitempty"`
	MaxIntentTokens  int64   `json:"maxIntentTokens,omitempty"`
	MaxIntentTurns   int     `json:"maxIntentTurns,omitempty"`
	MaxIntentCostUSD float64 `json:"maxIntentCostUsd,omitempty"`
	MaxIntentCostCNY float64 `json:"maxIntentCostCny,omitempty"`
}

// Identity holds one named role's authentication material for multi-identity replay/diff.
type Identity struct {
	ID                string            `json:"id"`
	TaskID            string            `json:"taskId"`
	RoleName          string            `json:"roleName"`
	Tenant            string            `json:"tenant,omitempty"`
	Kind              string            `json:"kind"` // header_set | cookie | bearer | basic | ssh_key
	Headers           map[string]string `json:"headers,omitempty"`
	CookiesRaw        string            `json:"cookiesRaw,omitempty"`
	CanaryURL         string            `json:"canaryUrl,omitempty"`
	ExpectedStatus    int               `json:"expectedStatus,omitempty"`
	ExpectedMarker    string            `json:"expectedMarker,omitempty"`
	RenewalRecipeJSON string            `json:"renewalRecipeJson,omitempty"`
	SessionVersion    int               `json:"sessionVersion,omitempty"`
	LastVerifiedAt    time.Time         `json:"lastVerifiedAt,omitempty"`
	Note              string            `json:"note,omitempty"`
	Valid             bool              `json:"valid"`
	Source            string            `json:"source,omitempty"`
	CreatedAt         time.Time         `json:"createdAt"`
	UpdatedAt         time.Time         `json:"updatedAt"`
}

// Hypothesis is an executable investigation node in the task's attack/exploration tree.
type Hypothesis struct {
	ID            string         `json:"id"`
	TaskID        string         `json:"taskId"`
	ParentID      string         `json:"parentId,omitempty"`
	Domain        string         `json:"domain"` // web | sast | infra | reverse | cloud
	TargetAssetID string         `json:"targetAssetId,omitempty"`
	TargetValue   string         `json:"targetValue,omitempty"`
	Title         string         `json:"title"`
	Rationale     string         `json:"rationale,omitempty"`
	Status        string         `json:"status"`
	Priority      int            `json:"priority"`
	RiskLevel     string         `json:"riskLevel"`
	Attempts      int            `json:"attempts"`
	MaxTurns      int            `json:"maxTurns"`
	StagnantTurns int            `json:"stagnantTurns"`
	SourceLoc     string         `json:"sourceLoc,omitempty"`
	Conclusion    string         `json:"conclusion,omitempty"`
	ApprovalID    string         `json:"approvalId,omitempty"`
	Checkpoint    map[string]any `json:"checkpoint,omitempty"`
	FindingID     string         `json:"findingId,omitempty"`
	// DependsOn lists same-task prerequisite hypothesis IDs that must be
	// evidence-verified before this branch may be dispatched. It is immutable
	// after creation (UpdateHypothesis never writes depends_on_json).
	DependsOn []string  `json:"dependsOn,omitempty"`
	CreatedAt time.Time `json:"createdAt"`
	UpdatedAt time.Time `json:"updatedAt"`
}

// Artifact points to cold-stored raw tool output paired with its distilled summary.
type Artifact struct {
	ID               string    `json:"id"`
	TaskID           string    `json:"taskId"`
	HypothesisID     string    `json:"hypothesisId,omitempty"`
	ToolName         string    `json:"toolName"`
	Kind             string    `json:"kind"`
	BlobPath         string    `json:"blobPath"`
	SHA256           string    `json:"sha256"`
	ByteSize         int64     `json:"byteSize"`
	DistilledSummary string    `json:"distilledSummary,omitempty"`
	RuntimeID        string    `json:"runtimeId,omitempty"`
	ViaRuntimeID     string    `json:"viaRuntimeId,omitempty"`
	CreatedAt        time.Time `json:"createdAt"`
}

// SteeringMessage is an operator mid-flight instruction delivered via TUI, Web, or IM.
type SteeringMessage struct {
	Seq         int64      `json:"seq"`
	TaskID      string     `json:"taskId"`
	Source      string     `json:"source"`
	Author      string     `json:"author,omitempty"`
	Instruction string     `json:"instruction"`
	ConsumedAt  *time.Time `json:"consumedAt,omitempty"`
	CreatedAt   time.Time  `json:"createdAt"`
}

// SituationBoard is a compact real-time world-graph snapshot rendered into prompts and UIs.
type SituationBoard struct {
	TaskID           string          `json:"taskId"`
	IssueKey         string          `json:"issueKey,omitempty"`
	BoardStatus      string          `json:"boardStatus,omitempty"`
	Goal             string          `json:"goal"`
	ObjectiveText    string          `json:"objectiveText,omitempty"`
	RoEVersion       int             `json:"roeVersion,omitempty"`
	RoEHash          string          `json:"roeHash,omitempty"`
	IncludeScope     []string        `json:"includeScope"`
	ExcludeScope     []string        `json:"excludeScope,omitempty"`
	Criteria         []Criterion     `json:"criteria,omitempty"`
	TotalAssets      int             `json:"totalAssets"`
	TestedAssets     int             `json:"testedAssets"`
	UntestedTop      []Asset         `json:"untestedTop,omitempty"`
	IdentityRoles    []string        `json:"identityRoles,omitempty"`
	HypothesisCounts map[string]int  `json:"hypothesisCounts"`
	ActiveHypotheses []Hypothesis    `json:"activeHypotheses,omitempty"`
	WaitingApprovals []Hypothesis    `json:"waitingApprovals,omitempty"`
	FalsifiedDeadEnd []Hypothesis    `json:"falsifiedDeadEnd,omitempty"`
	FindingsSummary  []Finding       `json:"findingsSummary,omitempty"`
	EvidenceCount    int             `json:"evidenceCount,omitempty"`
	RecentEvidence   []Evidence      `json:"recentEvidence,omitempty"`
	ActiveSessions   []StoredSession `json:"activeSessions,omitempty"`
	RecentAttempts   []AttemptRecord `json:"recentAttempts,omitempty"`
	AttackPaths      []AttackPath    `json:"attackPaths,omitempty"`
	PendingSteering  int             `json:"pendingSteering"`
}

// Task is one engagement / Kanban issue: key (PWN-N), goal, scope, lifecycle and rollup counters.
type Task struct {
	ID              string      `json:"id"`
	IssueNumber     int         `json:"issueNumber"`
	IssueKey        string      `json:"issueKey"`
	BoardStatus     string      `json:"boardStatus"`
	ParentID        string      `json:"parentId,omitempty"`
	AssigneeRuntime string      `json:"assigneeRuntime,omitempty"`
	Position        float64     `json:"position"`
	Name            string      `json:"name"`
	Goal            string      `json:"goal"`
	Description     string      `json:"description"`
	Scope           []string    `json:"scope"`
	ScopePolicy     ScopePolicy `json:"scopePolicy"`
	Budget          TaskBudget  `json:"budget"`
	Status          string      `json:"status"`
	Category        string      `json:"category"`
	Priority        int         `json:"priority"`
	SessionID       string      `json:"sessionId"`
	LLMProfileID    string      `json:"llmProfileId,omitempty"`
	// DefaultProxyProfile optionally binds this task to a named egress proxy
	// profile. Empty keeps the current global /proxy behaviour. Mutating these
	// fields requires operator confirmation (configure_engagement).
	DefaultProxyProfile  string   `json:"defaultProxyProfile,omitempty"`
	AllowedProxyProfiles []string `json:"allowedProxyProfiles,omitempty"`
	// AllowedPlugins is the operator-maintained plugin allowlist for this task
	// (v3.3 plugin core). A plugin is usable only when it is installed, enabled
	// and listed here (and permitted by the lockfile's plugin-side allowedTasks
	// restriction). The model can only select ids from this list; it can never
	// extend it. Mutations go through operator-only paths (configure_engagement
	// allowed_plugins requires interactive-only confirmation; /plugin task; the
	// `pwnterm plugin task` CLI).
	AllowedPlugins []string `json:"allowedPlugins,omitempty"`
	// ReportPluginID optionally records the operator-selected report content
	// pack for this task (v18 placeholder). v3.3 renders report packs through
	// the explicit `pwnterm plugin render <id> --task <ref>` path; future
	// configure_engagement report wiring can honour this field.
	ReportPluginID string `json:"reportPluginId,omitempty"`
	// TargetGateEnabled gates newly discovered hosts behind operator approval
	// (default true). Only an operator can disable it; the agent path requires
	// interactive-only confirmation in configure_engagement.
	TargetGateEnabled bool       `json:"targetGateEnabled"`
	CreatedAt         time.Time  `json:"createdAt"`
	UpdatedAt         time.Time  `json:"updatedAt"`
	StartedAt         *time.Time `json:"startedAt,omitempty"`
	CompletedAt       *time.Time `json:"completedAt,omitempty"`
	AutoRun           bool       `json:"autoRun"`
	AutoTurns         int        `json:"autoTurns"`
	Stats             TaskStats  `json:"stats"`
}

// TaskStats are derived counters shown on task cards and the dashboard.
type TaskStats struct {
	Assets       int   `json:"assets"`
	Findings     int   `json:"findings"`
	Critical     int   `json:"critical"`
	High         int   `json:"high"`
	Medium       int   `json:"medium"`
	Low          int   `json:"low"`
	Info         int   `json:"info"`
	Turns        int   `json:"turns"`
	Tokens       int64 `json:"tokens"`
	Comments     int   `json:"comments"`
	SubTasks     int   `json:"subTasks"`
	SubTasksDone int   `json:"subTasksDone"`
}

// Asset is one discovered target surface item, deduplicated per task.
type Asset struct {
	ID               string    `json:"id"`
	TaskID           string    `json:"taskId"`
	Type             string    `json:"type"`
	Value            string    `json:"value"`
	RootDomain       string    `json:"rootDomain,omitempty"`
	IP               string    `json:"ip,omitempty"`
	Port             int       `json:"port,omitempty"`
	Protocol         string    `json:"protocol,omitempty"`
	Service          string    `json:"service,omitempty"`
	Version          string    `json:"version,omitempty"`
	Banner           string    `json:"banner,omitempty"`
	TLSJSON          string    `json:"tlsJson,omitempty"`
	URL              string    `json:"url,omitempty"`
	Title            string    `json:"title,omitempty"`
	StatusCode       int       `json:"statusCode,omitempty"`
	Tech             []string  `json:"tech,omitempty"`
	Tags             []string  `json:"tags,omitempty"`
	Confidence       float64   `json:"confidence,omitempty"`
	Source           string    `json:"source,omitempty"`
	SourceEvidenceID string    `json:"sourceEvidenceId,omitempty"`
	RuntimeID        string    `json:"runtimeId,omitempty"`
	ViaRuntimeID     string    `json:"viaRuntimeId,omitempty"`
	FirstSeenAt      time.Time `json:"firstSeenAt"`
	LastSeenAt       time.Time `json:"lastSeenAt"`
}

// Finding is a confirmed or candidate vulnerability with reproduction detail.
type Finding struct {
	ID              string  `json:"id"`
	TaskID          string  `json:"taskId"`
	AssetID         string  `json:"assetId,omitempty"`
	Title           string  `json:"title"`
	Severity        string  `json:"severity"`
	Confidence      float64 `json:"confidence"`
	Status          string  `json:"status"`
	Category        string  `json:"category,omitempty"`
	Target          string  `json:"target,omitempty"`
	URL             string  `json:"url,omitempty"`
	Description     string  `json:"description,omitempty"`
	Impact          string  `json:"impact,omitempty"`
	Reproduction    string  `json:"reproduction,omitempty"`
	Remediation     string  `json:"remediation,omitempty"`
	Counterevidence string  `json:"counterevidence,omitempty"`
	Assumptions     string  `json:"assumptions,omitempty"`
	// Evidence-sufficiency fields. They are stored in the per-finding
	// supplemental note so existing databases need no schema migration.
	ClaimType          string   `json:"claimType,omitempty"`
	Quote              string   `json:"quote,omitempty"`
	ControlRequest     string   `json:"controlRequest,omitempty"`
	ControlEvidenceIDs []string `json:"controlEvidenceIds,omitempty"`
	// Operator-only override for a trusted contradiction on a high/critical
	// finding. Stored in the supplemental note; never set by an agent tool.
	ContradictionOverride       bool       `json:"contradictionOverride,omitempty"`
	ContradictionOverrideBy     string     `json:"contradictionOverrideBy,omitempty"`
	ContradictionOverrideReason string     `json:"contradictionOverrideReason,omitempty"`
	ContradictionOverrideNote   string     `json:"contradictionOverrideNote,omitempty"`
	ContradictionOverrideAt     *time.Time `json:"contradictionOverrideAt,omitempty"`
	// Operator adjudication of the finding's real-world validity/support.
	// Stored in the supplemental note; never set by an agent tool.
	Adjudication       string     `json:"adjudication,omitempty"`
	AdjudicationBy     string     `json:"adjudicationBy,omitempty"`
	AdjudicationReason string     `json:"adjudicationReason,omitempty"`
	AdjudicationNote   string     `json:"adjudicationNote,omitempty"`
	AdjudicationAt     *time.Time `json:"adjudicationAt,omitempty"`
	Request            string     `json:"request,omitempty"`
	Response           string     `json:"response,omitempty"`
	CVE                string     `json:"cve,omitempty"`
	CVSS               float64    `json:"cvss,omitempty"`
	Source             string     `json:"source,omitempty"`
	Tool               string     `json:"tool,omitempty"`
	EvidenceIDs        []string   `json:"evidenceIds,omitempty"`
	MergedInto         string     `json:"mergedInto,omitempty"`
	RetestCount        int        `json:"retestCount"`
	LastRetestedAt     *time.Time `json:"lastRetestedAt,omitempty"`
	RuntimeID          string     `json:"runtimeId,omitempty"`
	ViaRuntimeID       string     `json:"viaRuntimeId,omitempty"`
	CreatedAt          time.Time  `json:"createdAt"`
	UpdatedAt          time.Time  `json:"updatedAt"`
}

// Capture rule actions for the recording proxy.
const (
	CaptureAllow = "allow"
	CaptureBlock = "block"
)

// NotifyChannel is one delivery target for workspace events.
type NotifyChannel struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	Kind      string    `json:"kind"` // webhook | feishu
	URL       string    `json:"url"`
	Secret    string    `json:"secret,omitempty"`
	Events    []string  `json:"events"`
	Enabled   bool      `json:"enabled"`
	CreatedAt time.Time `json:"createdAt"`
	UpdatedAt time.Time `json:"updatedAt"`
}

// NotifyDelivery records one attempt to deliver an event.
type NotifyDelivery struct {
	ID        string    `json:"id"`
	ChannelID string    `json:"channelId"`
	Event     string    `json:"event"`
	Status    string    `json:"status"` // delivered | failed
	Error     string    `json:"error,omitempty"`
	CreatedAt time.Time `json:"createdAt"`
}

// Notification event kinds.
const (
	NotifyEventApproval = "approval_requested"
	NotifyEventFinding  = "finding"
	NotifyEventReport   = "report_generated"
	NotifyEventTask     = "task_done"
)

// NotifyEvent is the payload handed to the host notifier.
type NotifyEvent struct {
	Kind         string `json:"kind"`
	Title        string `json:"title"`
	Text         string `json:"text,omitempty"`
	TaskID       string `json:"taskId,omitempty"`
	TaskName     string `json:"taskName,omitempty"`
	Severity     string `json:"severity,omitempty"`
	URL          string `json:"url,omitempty"`
	ApprovalID   string `json:"approvalId,omitempty"`
	HypothesisID string `json:"hypothesisId,omitempty"`
}

// CaptureRule filters which hosts the recording proxy keeps. An empty allow
// list records everything not blocked.
type CaptureRule struct {
	ID        string    `json:"id"`
	Pattern   string    `json:"pattern"`
	Action    string    `json:"action"`
	Note      string    `json:"note,omitempty"`
	CreatedAt time.Time `json:"createdAt"`
}

// FindingRetestRecord records one verification attempt against a finding.
type FindingRetestRecord struct {
	ID        string    `json:"id"`
	FindingID string    `json:"findingId"`
	Status    string    `json:"status"` // still_vulnerable | fixed | inconclusive
	Note      string    `json:"note,omitempty"`
	TrafficID string    `json:"trafficId,omitempty"`
	CreatedAt time.Time `json:"createdAt"`
}

// EvidenceHTTPMeta holds structured HTTP exchange details for side-by-side inspection.
type EvidenceHTTPMeta struct {
	TrafficID       string `json:"trafficId,omitempty"`
	Method          string `json:"method,omitempty"`
	URL             string `json:"url,omitempty"`
	StatusCode      int    `json:"statusCode,omitempty"`
	DurationMS      int64  `json:"durationMs,omitempty"`
	ProxyProfile    string `json:"proxyProfile,omitempty"`
	IdentityRole    string `json:"identityRole,omitempty"`
	RequestHeaders  string `json:"requestHeaders,omitempty"`
	RequestBody     string `json:"requestBody,omitempty"`
	ResponseHeaders string `json:"responseHeaders,omitempty"`
	ResponseBody    string `json:"responseBody,omitempty"`
	Highlight       string `json:"highlight,omitempty"`
}

// EvidenceMatrixRow captures one role's response in a multi-role authorization replay matrix.
type EvidenceMatrixRow struct {
	Role       string   `json:"role"`
	StatusCode int      `json:"statusCode,omitempty"`
	BodyBytes  int      `json:"bodyBytes,omitempty"`
	JSONKeys   []string `json:"jsonKeys,omitempty"`
	TrafficID  string   `json:"trafficId,omitempty"`
	Preview    string   `json:"preview,omitempty"`
	Error      string   `json:"error,omitempty"`
}

// EvidenceMatrixMeta captures a multi-role authorization comparison proof.
type EvidenceMatrixMeta struct {
	Method     string              `json:"method,omitempty"`
	URL        string              `json:"url,omitempty"`
	TrafficIDs []string            `json:"trafficIds,omitempty"`
	Rows       []EvidenceMatrixRow `json:"rows,omitempty"`
	Summary    string              `json:"summary,omitempty"`
}

// EvidenceCommandMeta captures a structured command execution proof.
type EvidenceCommandMeta struct {
	Command   string `json:"command,omitempty"`
	ExitCode  int    `json:"exitCode,omitempty"`
	Output    string `json:"output,omitempty"`
	Highlight string `json:"highlight,omitempty"`
}

// EvidenceMeta carries structured proof details alongside canonical flat Content.
type EvidenceMeta struct {
	HTTP    *EvidenceHTTPMeta    `json:"http,omitempty"`
	Matrix  *EvidenceMatrixMeta  `json:"matrix,omitempty"`
	Command *EvidenceCommandMeta `json:"command,omitempty"`
	// Oracle carries the verbatim deterministic-oracle receipt JSON (see
	// internal/verify.Receipt) for run_oracle evidence. It is raw JSON so the
	// platform layer does not depend on the oracle implementation package; the
	// receipt is also stored in evidence_verifications.details so the trusted
	// authority row is self-describing.
	Oracle json.RawMessage `json:"oracle,omitempty"`
}

// EvidenceAnchor links an evidence item to the finding, hypothesis, or criterion it supports/contradicts.
type EvidenceAnchor struct {
	TargetKind string `json:"targetKind"` // finding | hypothesis | criterion
	TargetID   string `json:"targetId"`
	Relation   string `json:"relation,omitempty"` // supports | contradicts | reproduces
	Title      string `json:"title,omitempty"`
	Status     string `json:"status,omitempty"`
	Severity   string `json:"severity,omitempty"`
}

// Evidence is a content-addressed proof backing a finding, hypothesis, criterion, or surface observation.
type Evidence struct {
	ID                 string           `json:"id"`
	TaskID             string           `json:"taskId"`
	FindingID          string           `json:"findingId,omitempty"`
	RunID              string           `json:"runId,omitempty"`
	SessionID          string           `json:"sessionId,omitempty"`
	ArtifactID         string           `json:"artifactId,omitempty"`
	BlobRef            string           `json:"blobRef,omitempty"`
	Kind               string           `json:"kind"`
	Category           string           `json:"category,omitempty"`
	Title              string           `json:"title"`
	Claim              string           `json:"claim,omitempty"`
	ReproCmd           string           `json:"reproCmd,omitempty"`
	Content            string           `json:"content,omitempty"`
	Meta               *EvidenceMeta    `json:"meta,omitempty"`
	Links              []EvidenceAnchor `json:"links,omitempty"`
	Path               string           `json:"path,omitempty"`
	SHA256             string           `json:"sha256,omitempty"`
	Size               int64            `json:"size,omitempty"`
	SourceTool         string           `json:"sourceTool,omitempty"`
	Host               string           `json:"host,omitempty"`
	Trust              string           `json:"trust,omitempty"`
	RedactionState     string           `json:"redactionState,omitempty"`
	VerificationStatus string           `json:"verificationStatus,omitempty"`
	VerifierRunID      string           `json:"verifierRunId,omitempty"`
	RuntimeID          string           `json:"runtimeId,omitempty"`
	ViaRuntimeID       string           `json:"viaRuntimeId,omitempty"`
	CapturedAt         time.Time        `json:"capturedAt,omitempty"`
	CreatedAt          time.Time        `json:"createdAt"`
}

// Approval records a tool call that needed a human decision.
type Approval struct {
	ID         string     `json:"id"`
	TaskID     string     `json:"taskId"`
	SessionID  string     `json:"sessionId,omitempty"`
	TurnID     string     `json:"turnId,omitempty"`
	ToolUseID  string     `json:"toolUseId,omitempty"`
	ToolName   string     `json:"toolName"`
	ToolInput  string     `json:"toolInput"`
	RiskLevel  string     `json:"riskLevel,omitempty"`
	RiskReason string     `json:"riskReason,omitempty"`
	Status     string     `json:"status"`
	Decision   string     `json:"decision,omitempty"`
	Feedback   string     `json:"feedback,omitempty"`
	DecidedBy  string     `json:"decidedBy,omitempty"`
	DecidedAt  *time.Time `json:"decidedAt,omitempty"`
	CreatedAt  time.Time  `json:"createdAt"`
}

// Traffic is one recorded HTTP exchange.
type Traffic struct {
	ID              string `json:"id"`
	TaskID          string `json:"taskId"`
	Method          string `json:"method"`
	URL             string `json:"url"`
	Host            string `json:"host"`
	Path            string `json:"path,omitempty"`
	StatusCode      int    `json:"statusCode"`
	RequestHeaders  string `json:"requestHeaders,omitempty"`
	RequestBody     string `json:"requestBody,omitempty"`
	ResponseHeaders string `json:"responseHeaders,omitempty"`
	ResponseBody    string `json:"responseBody,omitempty"`
	RequestBlobRef  string `json:"requestBlobRef,omitempty"`
	ResponseBlobRef string `json:"responseBlobRef,omitempty"`
	IsBinary        bool   `json:"isBinary,omitempty"`
	DurationMS      int64  `json:"durationMs,omitempty"`
	Source          string `json:"source,omitempty"`
	// ProxyProfile attributes the exchange to a named egress proxy profile id
	// ("" = default/global route). Only the operator-defined id is recorded;
	// profile URLs and credentials are never persisted here.
	ProxyProfile string `json:"proxyProfile,omitempty"`
	// IdentityRole records which registered identity role produced the exchange
	// ("unauth" for credential-stripped probes; "" for legacy/unattributed
	// traffic). It is populated by traffic_replay_matrix and run_oracle and is
	// the attribution key for endpoint x role coverage.
	IdentityRole string    `json:"identityRole,omitempty"`
	RuntimeID    string    `json:"runtimeId,omitempty"`
	ViaRuntimeID string    `json:"viaRuntimeId,omitempty"`
	CreatedAt    time.Time `json:"createdAt"`
}

// OASTInteraction is one task-scoped HMAC-signed out-of-band callback endpoint.
type OASTInteraction struct {
	ID           string    `json:"id"`
	TaskID       string    `json:"taskId"`
	FindingID    string    `json:"findingId,omitempty"`
	Token        string    `json:"token"`
	SigHex       string    `json:"sigHex"`
	CallbackPath string    `json:"callbackPath"`
	CallbackURL  string    `json:"callbackUrl"`
	ListenAddr   string    `json:"listenAddr"`
	Label        string    `json:"label,omitempty"`
	Status       string    `json:"status"`
	ExpiresAt    time.Time `json:"expiresAt"`
	CreatedAt    time.Time `json:"createdAt"`
}

// OASTEvent records one inbound raw-wire HTTP callback received for an OASTInteraction.
type OASTEvent struct {
	ID             string    `json:"id"`
	InteractionID  string    `json:"interactionId"`
	TaskID         string    `json:"taskId"`
	RemoteAddr     string    `json:"remoteAddr"`
	Method         string    `json:"method"`
	Path           string    `json:"path"`
	HeadersSummary string    `json:"headersSummary,omitempty"`
	BodyPreview    string    `json:"bodyPreview,omitempty"`
	RawWireBlobRef string    `json:"rawWireBlobRef"`
	RawSHA256      string    `json:"rawSha256"`
	ByteSize       int64     `json:"byteSize"`
	HMACValid      bool      `json:"hmacValid"`
	Late           bool      `json:"late"`
	ReceivedAt     time.Time `json:"receivedAt"`
}

// AllocateOASTInput configures a new HMAC-signed callback interaction.
type AllocateOASTInput struct {
	TaskID     string `json:"taskId"`
	FindingID  string `json:"findingId,omitempty"`
	Label      string `json:"label,omitempty"`
	TTLSeconds int    `json:"ttlSeconds,omitempty"`
	BindAddr   string `json:"bindAddr,omitempty"`
}

// RequestMutatorRecord persists a task-scoped request signer/transformer recipe.
type RequestMutatorRecord struct {
	ID         string    `json:"id"`
	TaskID     string    `json:"taskId"`
	Name       string    `json:"name"`
	Kind       string    `json:"kind"`
	ConfigJSON string    `json:"configJson"`
	CreatedAt  time.Time `json:"createdAt"`
	UpdatedAt  time.Time `json:"updatedAt"`
}

// RaceProbeRunRecord persists an idempotency-keyed http_race_probe outcome per task.
type RaceProbeRunRecord struct {
	TaskID             string    `json:"taskId"`
	IdempotencyKey     string    `json:"idempotencyKey"`
	RequestFingerprint string    `json:"requestFingerprint"`
	ResultJSON         string    `json:"resultJson"`
	CreatedAt          time.Time `json:"createdAt"`
}

// Report is a rendered engagement deliverable.
type Report struct {
	ID           string `json:"id"`
	TaskID       string `json:"taskId"`
	Title        string `json:"title"`
	Format       string `json:"format"`
	Content      string `json:"content"`
	FindingCount int    `json:"findingCount"`
	// EvidenceVersion is a fingerprint of the task's findings/evidence/verification
	// state at generation time. Stale is computed at read time by comparing it
	// with the current task state.
	EvidenceVersion string    `json:"evidenceVersion,omitempty"`
	Stale           bool      `json:"stale,omitempty"`
	CreatedAt       time.Time `json:"createdAt"`
}

// Activity is one append-only timeline event. Seq is monotonic per database.
type Activity struct {
	Seq       int64          `json:"seq"`
	TaskID    string         `json:"taskId"`
	SessionID string         `json:"sessionId,omitempty"`
	Kind      string         `json:"kind"`
	Title     string         `json:"title"`
	Detail    string         `json:"detail,omitempty"`
	Payload   map[string]any `json:"payload,omitempty"`
	CreatedAt time.Time      `json:"createdAt"`
}

// GraphNode is one exploration-graph node.
type GraphNode struct {
	ID           string         `json:"id"`
	TaskID       string         `json:"taskId"`
	Kind         string         `json:"kind"`
	Title        string         `json:"title"`
	Status       string         `json:"status,omitempty"`
	Payload      map[string]any `json:"payload,omitempty"`
	RuntimeID    string         `json:"runtimeId,omitempty"`
	ViaRuntimeID string         `json:"viaRuntimeId,omitempty"`
	CreatedAt    time.Time      `json:"createdAt"`
	UpdatedAt    time.Time      `json:"updatedAt"`
}

// GraphEdge links two exploration nodes.
type GraphEdge struct {
	ID        int64     `json:"id"`
	TaskID    string    `json:"taskId"`
	Src       string    `json:"src"`
	Dst       string    `json:"dst"`
	Rel       string    `json:"rel"`
	CreatedAt time.Time `json:"createdAt"`
}

// Graph is the whole exploration graph of one task.
type Graph struct {
	Nodes []GraphNode `json:"nodes"`
	Edges []GraphEdge `json:"edges"`
}

// LLMProfile is a reusable model endpoint configuration. Tasks reference one by
// id; the default profile backs sessions without an explicit task profile.
type LLMProfile struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	Provider  string    `json:"provider"`
	BaseURL   string    `json:"baseUrl,omitempty"`
	APIKey    string    `json:"apiKey,omitempty"`
	Model     string    `json:"model"`
	IsDefault bool      `json:"isDefault"`
	CreatedAt time.Time `json:"createdAt"`
	UpdatedAt time.Time `json:"updatedAt"`
}

// CreateTaskInput is the payload for creating an engagement / Kanban issue.
type CreateTaskInput struct {
	Name                 string       `json:"name"`
	Goal                 string       `json:"goal"`
	Description          string       `json:"description"`
	Scope                []string     `json:"scope"`
	ScopePolicy          *ScopePolicy `json:"scopePolicy,omitempty"`
	Budget               *TaskBudget  `json:"budget,omitempty"`
	Category             string       `json:"category"`
	Priority             int          `json:"priority"`
	BoardStatus          string       `json:"boardStatus,omitempty"`
	ParentID             string       `json:"parentId,omitempty"`
	AssigneeRuntime      string       `json:"assigneeRuntime,omitempty"`
	LLMProfileID         string       `json:"llmProfileId"`
	DefaultProxyProfile  string       `json:"defaultProxyProfile,omitempty"`
	AllowedProxyProfiles []string     `json:"allowedProxyProfiles,omitempty"`
	AllowedPlugins       []string     `json:"allowedPlugins,omitempty"`
	ReportPluginID       string       `json:"reportPluginId,omitempty"`
	// TargetGateEnabled optionally disables the new-host approval gate at
	// creation. Nil defaults to true (gate ON).
	TargetGateEnabled *bool `json:"targetGateEnabled,omitempty"`
	AutoRun           bool  `json:"autoRun"`
	// ExplicitID & ExplicitIssueKey are used when syncing issues across Hub <-> CLI Runtime.
	ExplicitID          string `json:"explicitId,omitempty"`
	ExplicitIssueNumber int    `json:"explicitIssueNumber,omitempty"`
	ExplicitIssueKey    string `json:"explicitIssueKey,omitempty"`
}

// UpdateTaskInput patches task metadata; nil fields are left untouched.
type UpdateTaskInput struct {
	Name                 *string      `json:"name,omitempty"`
	Goal                 *string      `json:"goal,omitempty"`
	Description          *string      `json:"description,omitempty"`
	Scope                *[]string    `json:"scope,omitempty"`
	ScopePolicy          *ScopePolicy `json:"scopePolicy,omitempty"`
	Budget               *TaskBudget  `json:"budget,omitempty"`
	Category             *string      `json:"category,omitempty"`
	Priority             *int         `json:"priority,omitempty"`
	Status               *string      `json:"status,omitempty"`
	BoardStatus          *string      `json:"boardStatus,omitempty"`
	ParentID             *string      `json:"parentId,omitempty"`
	AssigneeRuntime      *string      `json:"assigneeRuntime,omitempty"`
	Position             *float64     `json:"position,omitempty"`
	LLMProfileID         *string      `json:"llmProfileId,omitempty"`
	DefaultProxyProfile  *string      `json:"defaultProxyProfile,omitempty"`
	AllowedProxyProfiles *[]string    `json:"allowedProxyProfiles,omitempty"`
	AllowedPlugins       *[]string    `json:"allowedPlugins,omitempty"`
	ReportPluginID       *string      `json:"reportPluginId,omitempty"`
	TargetGateEnabled    *bool        `json:"targetGateEnabled,omitempty"`
	AutoRun              *bool        `json:"autoRun,omitempty"`
}

// TaskFilter narrows ListTasks.
type TaskFilter struct {
	Status          string `json:"status,omitempty"`
	BoardStatus     string `json:"boardStatus,omitempty"`
	ParentID        string `json:"parentId,omitempty"`
	AssigneeRuntime string `json:"assigneeRuntime,omitempty"`
	Query           string `json:"query,omitempty"`
	Limit           int    `json:"limit,omitempty"`
	Offset          int    `json:"offset,omitempty"`
}

// FindingFilter narrows ListFindings.
type FindingFilter struct {
	TaskID    string `json:"taskId,omitempty"`
	RuntimeID string `json:"runtimeId,omitempty"`
	Severity  string `json:"severity,omitempty"`
	Status    string `json:"status,omitempty"`
	Query     string `json:"query,omitempty"`
	Limit     int    `json:"limit,omitempty"`
	Offset    int    `json:"offset,omitempty"`
}

// TrafficFilter narrows ListTraffic.
type TrafficFilter struct {
	TaskID    string `json:"taskId,omitempty"`
	RuntimeID string `json:"runtimeId,omitempty"`
	Host      string `json:"host,omitempty"`
	Status    int    `json:"status,omitempty"`
	Query     string `json:"query,omitempty"`
	Limit     int    `json:"limit,omitempty"`
	Offset    int    `json:"offset,omitempty"`
}

// RelayAuditRecord logs one cross-node TCP/HTTP relay attempt and its RoE verdict.
type RelayAuditRecord struct {
	ID           string    `json:"id"`
	TaskID       string    `json:"taskId,omitempty"`
	SrcRuntimeID string    `json:"srcRuntimeId"`
	ViaRuntimeID string    `json:"viaRuntimeId"`
	Target       string    `json:"target"`
	RoEHash      string    `json:"roeHash,omitempty"`
	Outcome      string    `json:"outcome"` // allowed | denied | dial_error | closed
	Reason       string    `json:"reason,omitempty"`
	BytesTX      int64     `json:"bytesTx"`
	BytesRX      int64     `json:"bytesRx"`
	DurationMS   int64     `json:"durationMs"`
	CreatedAt    time.Time `json:"createdAt"`
}

// DashboardStats powers the overview page.
type DashboardStats struct {
	Tasks        int            `json:"tasks"`
	ActiveTasks  int            `json:"activeTasks"`
	Completed    int            `json:"completed"`
	Assets       int            `json:"assets"`
	Findings     int            `json:"findings"`
	Critical     int            `json:"critical"`
	High         int            `json:"high"`
	Medium       int            `json:"medium"`
	Low          int            `json:"low"`
	Info         int            `json:"info"`
	Evidence     int            `json:"evidence"`
	Traffic      int            `json:"traffic"`
	Pending      int            `json:"pendingApprovals"`
	Tokens       int64          `json:"tokens"`
	ByStatus     map[string]int `json:"byStatus"`
	RecentTasks  []Task         `json:"recentTasks"`
	RecentFind   []Finding      `json:"recentFindings"`
	LastActivity *time.Time     `json:"lastActivity,omitempty"`
}

// NewID returns a prefixed, random 12-hex identifier, e.g. "tsk_9f2c1a7b4d3e".
func NewID(prefix string) string {
	var buf [6]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return prefix + "_" + strings.ReplaceAll(time.Now().Format("20060102150405.000000"), ".", "")
	}
	return prefix + "_" + hex.EncodeToString(buf[:])
}

// ValidTaskStatus reports whether status is a known lifecycle value.
func ValidTaskStatus(status string) bool {
	switch status {
	case TaskQueued, TaskRunning, TaskPaused, TaskDone, TaskFailed, TaskStopped:
		return true
	}
	return false
}

// ValidSeverity reports whether severity is a known finding severity.
func ValidSeverity(severity string) bool {
	switch severity {
	case SeverityCritical, SeverityHigh, SeverityMedium, SeverityLow, SeverityInfo:
		return true
	}
	return false
}

// Severities returns the known finding severities in display order.
func Severities() []string {
	return []string{SeverityCritical, SeverityHigh, SeverityMedium, SeverityLow, SeverityInfo}
}

// NormalizeSeverity maps common aliases onto canonical severities.
func NormalizeSeverity(severity string) string {
	switch strings.ToLower(strings.TrimSpace(severity)) {
	case "critical", "crit", "严重":
		return SeverityCritical
	case "high", "高":
		return SeverityHigh
	case "medium", "moderate", "中":
		return SeverityMedium
	case "low", "低":
		return SeverityLow
	case "info", "informational", "信息":
		return SeverityInfo
	}
	return SeverityInfo
}
