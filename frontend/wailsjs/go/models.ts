export namespace api {
	
	export class ContentBlockFile {
	    filename?: string;
	    file_data?: string;
	
	    static createFrom(source: any = {}) {
	        return new ContentBlockFile(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.filename = source["filename"];
	        this.file_data = source["file_data"];
	    }
	}
	export class ContentBlockURL {
	    url: string;
	
	    static createFrom(source: any = {}) {
	        return new ContentBlockURL(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.url = source["url"];
	    }
	}
	export class ContentBlockSource {
	    type: string;
	    media_type?: string;
	    data?: string;
	
	    static createFrom(source: any = {}) {
	        return new ContentBlockSource(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.type = source["type"];
	        this.media_type = source["media_type"];
	        this.data = source["data"];
	    }
	}
	export class ContentBlock {
	    type: string;
	    text?: string;
	    source?: ContentBlockSource;
	    image_url?: ContentBlockURL;
	    file?: ContentBlockFile;
	    media_type?: string;
	    id?: string;
	    name?: string;
	    input?: number[];
	    tool_use_id?: string;
	    content?: any;
	    thinking?: string;
	
	    static createFrom(source: any = {}) {
	        return new ContentBlock(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.type = source["type"];
	        this.text = source["text"];
	        this.source = this.convertValues(source["source"], ContentBlockSource);
	        this.image_url = this.convertValues(source["image_url"], ContentBlockURL);
	        this.file = this.convertValues(source["file"], ContentBlockFile);
	        this.media_type = source["media_type"];
	        this.id = source["id"];
	        this.name = source["name"];
	        this.input = source["input"];
	        this.tool_use_id = source["tool_use_id"];
	        this.content = source["content"];
	        this.thinking = source["thinking"];
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	
	
	
	export class Message {
	    role: string;
	    content: ContentBlock[];
	
	    static createFrom(source: any = {}) {
	        return new Message(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.role = source["role"];
	        this.content = this.convertValues(source["content"], ContentBlock);
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}

}

export namespace capture {
	
	export class ReplayInput {
	    trafficId: string;
	    taskId?: string;
	    method?: string;
	    url?: string;
	    headers?: string;
	    body?: string;
	
	    static createFrom(source: any = {}) {
	        return new ReplayInput(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.trafficId = source["trafficId"];
	        this.taskId = source["taskId"];
	        this.method = source["method"];
	        this.url = source["url"];
	        this.headers = source["headers"];
	        this.body = source["body"];
	    }
	}
	export class Status {
	    running: boolean;
	    addr: string;
	    taskId?: string;
	    caCertPath?: string;
	    recorded: number;
	    // Go type: time
	    startedAt?: any;
	    error?: string;
	
	    static createFrom(source: any = {}) {
	        return new Status(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.running = source["running"];
	        this.addr = source["addr"];
	        this.taskId = source["taskId"];
	        this.caCertPath = source["caCertPath"];
	        this.recorded = source["recorded"];
	        this.startedAt = this.convertValues(source["startedAt"], null);
	        this.error = source["error"];
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}

}

export namespace desktop {
	
	export class ToolRepository {
	    id: string;
	    name: string;
	    repository: string;
	    localPath?: string;
	    repositoryPath?: string;
	    iconPath?: string;
	    iconData?: string;
	    category?: string;
	    enabled: boolean;
	    installed: boolean;
	    builtIn?: boolean;
	    description?: string;
	    lastUpdated?: number;
	    error?: string;
	
	    static createFrom(source: any = {}) {
	        return new ToolRepository(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.id = source["id"];
	        this.name = source["name"];
	        this.repository = source["repository"];
	        this.localPath = source["localPath"];
	        this.repositoryPath = source["repositoryPath"];
	        this.iconPath = source["iconPath"];
	        this.iconData = source["iconData"];
	        this.category = source["category"];
	        this.enabled = source["enabled"];
	        this.installed = source["installed"];
	        this.builtIn = source["builtIn"];
	        this.description = source["description"];
	        this.lastUpdated = source["lastUpdated"];
	        this.error = source["error"];
	    }
	}
	export class DesktopPermissionRule {
	    id?: string;
	    source: string;
	    behavior: string;
	    toolName: string;
	    ruleContent?: string;
	    createdAt?: number;
	
	    static createFrom(source: any = {}) {
	        return new DesktopPermissionRule(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.id = source["id"];
	        this.source = source["source"];
	        this.behavior = source["behavior"];
	        this.toolName = source["toolName"];
	        this.ruleContent = source["ruleContent"];
	        this.createdAt = source["createdAt"];
	    }
	}
	export class AppSettings {
	    provider: string;
	    baseUrl: string;
	    apiKey: string;
	    model: string;
	    maxTurns: number;
	    maxTurnsMode: string;
	    cwd: string;
	    language: string;
	    permissionMode: string;
	    sandboxMode: string;
	    dangerousCommandConfirm: boolean;
	    permissionRules?: DesktopPermissionRule[];
	    toolRepositories?: ToolRepository[];
	    memory?: memory.Settings;
	
	    static createFrom(source: any = {}) {
	        return new AppSettings(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.provider = source["provider"];
	        this.baseUrl = source["baseUrl"];
	        this.apiKey = source["apiKey"];
	        this.model = source["model"];
	        this.maxTurns = source["maxTurns"];
	        this.maxTurnsMode = source["maxTurnsMode"];
	        this.cwd = source["cwd"];
	        this.language = source["language"];
	        this.permissionMode = source["permissionMode"];
	        this.sandboxMode = source["sandboxMode"];
	        this.dangerousCommandConfirm = source["dangerousCommandConfirm"];
	        this.permissionRules = this.convertValues(source["permissionRules"], DesktopPermissionRule);
	        this.toolRepositories = this.convertValues(source["toolRepositories"], ToolRepository);
	        this.memory = this.convertValues(source["memory"], memory.Settings);
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class ChatAttachment {
	    id?: string;
	    path: string;
	    name?: string;
	    mimeType?: string;
	    size?: number;
	    mode?: string;
	    error?: string;
	
	    static createFrom(source: any = {}) {
	        return new ChatAttachment(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.id = source["id"];
	        this.path = source["path"];
	        this.name = source["name"];
	        this.mimeType = source["mimeType"];
	        this.size = source["size"];
	        this.mode = source["mode"];
	        this.error = source["error"];
	    }
	}
	export class CronTaskInput {
	    name?: string;
	    schedule: string;
	    command?: string;
	    agentPrompt?: string;
	
	    static createFrom(source: any = {}) {
	        return new CronTaskInput(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.name = source["name"];
	        this.schedule = source["schedule"];
	        this.command = source["command"];
	        this.agentPrompt = source["agentPrompt"];
	    }
	}
	export class DesktopPermissionDecision {
	    requestId: string;
	    decision: string;
	    scope?: string;
	    feedback?: string;
	
	    static createFrom(source: any = {}) {
	        return new DesktopPermissionDecision(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.requestId = source["requestId"];
	        this.decision = source["decision"];
	        this.scope = source["scope"];
	        this.feedback = source["feedback"];
	    }
	}
	
	export class EffectiveLLM {
	    provider: string;
	    model: string;
	    baseUrl?: string;
	    profileId?: string;
	    profileName?: string;
	    source: string;
	
	    static createFrom(source: any = {}) {
	        return new EffectiveLLM(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.provider = source["provider"];
	        this.model = source["model"];
	        this.baseUrl = source["baseUrl"];
	        this.profileId = source["profileId"];
	        this.profileName = source["profileName"];
	        this.source = source["source"];
	    }
	}
	export class GoalInput {
	    text: string;
	    mode?: string;
	    pattern?: string;
	    command?: string;
	    maxBlocks?: number;
	
	    static createFrom(source: any = {}) {
	        return new GoalInput(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.text = source["text"];
	        this.mode = source["mode"];
	        this.pattern = source["pattern"];
	        this.command = source["command"];
	        this.maxBlocks = source["maxBlocks"];
	    }
	}
	export class GoalModeState {
	    active: boolean;
	    text?: string;
	    mode?: string;
	    pattern?: string;
	    command?: string;
	    maxBlocks?: number;
	
	    static createFrom(source: any = {}) {
	        return new GoalModeState(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.active = source["active"];
	        this.text = source["text"];
	        this.mode = source["mode"];
	        this.pattern = source["pattern"];
	        this.command = source["command"];
	        this.maxBlocks = source["maxBlocks"];
	    }
	}
	export class MCPServerInfo {
	    name: string;
	    transport: string;
	    scope: string;
	    status: string;
	    command?: string;
	    url?: string;
	    toolCount: number;
	    error?: string;
	
	    static createFrom(source: any = {}) {
	        return new MCPServerInfo(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.name = source["name"];
	        this.transport = source["transport"];
	        this.scope = source["scope"];
	        this.status = source["status"];
	        this.command = source["command"];
	        this.url = source["url"];
	        this.toolCount = source["toolCount"];
	        this.error = source["error"];
	    }
	}
	export class MCPServerInput {
	    name: string;
	    transport: string;
	    scope?: string;
	    command?: string;
	    args?: string[];
	    env?: Record<string, string>;
	    url?: string;
	    headers?: Record<string, string>;
	
	    static createFrom(source: any = {}) {
	        return new MCPServerInput(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.name = source["name"];
	        this.transport = source["transport"];
	        this.scope = source["scope"];
	        this.command = source["command"];
	        this.args = source["args"];
	        this.env = source["env"];
	        this.url = source["url"];
	        this.headers = source["headers"];
	    }
	}
	export class MergeFindingsResult {
	    finding: platform.Finding;
	    merged: number;
	
	    static createFrom(source: any = {}) {
	        return new MergeFindingsResult(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.finding = this.convertValues(source["finding"], platform.Finding);
	        this.merged = source["merged"];
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class PlanModeState {
	    active: boolean;
	    mode?: string;
	    preMode?: string;
	
	    static createFrom(source: any = {}) {
	        return new PlanModeState(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.active = source["active"];
	        this.mode = source["mode"];
	        this.preMode = source["preMode"];
	    }
	}
	export class SessionTurnRequest {
	    sessionId?: string;
	    prompt: string;
	    attachments?: ChatAttachment[];
	    rerunFromMessageId?: string;
	
	    static createFrom(source: any = {}) {
	        return new SessionTurnRequest(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.sessionId = source["sessionId"];
	        this.prompt = source["prompt"];
	        this.attachments = this.convertValues(source["attachments"], ChatAttachment);
	        this.rerunFromMessageId = source["rerunFromMessageId"];
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class SessionTurnResponse {
	    sessionId: string;
	    turnId: string;
	    queued: boolean;
	
	    static createFrom(source: any = {}) {
	        return new SessionTurnResponse(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.sessionId = source["sessionId"];
	        this.turnId = source["turnId"];
	        this.queued = source["queued"];
	    }
	}
	export class TaskDetail {
	    task: platform.Task;
	    assets: platform.Asset[];
	    findings: platform.Finding[];
	    activity: platform.Activity[];
	    graph: platform.Graph;
	    approvals: platform.Approval[];
	    traffic: platform.Traffic[];
	    reports: platform.Report[];
	    evidence: platform.Evidence[];
	
	    static createFrom(source: any = {}) {
	        return new TaskDetail(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.task = this.convertValues(source["task"], platform.Task);
	        this.assets = this.convertValues(source["assets"], platform.Asset);
	        this.findings = this.convertValues(source["findings"], platform.Finding);
	        this.activity = this.convertValues(source["activity"], platform.Activity);
	        this.graph = this.convertValues(source["graph"], platform.Graph);
	        this.approvals = this.convertValues(source["approvals"], platform.Approval);
	        this.traffic = this.convertValues(source["traffic"], platform.Traffic);
	        this.reports = this.convertValues(source["reports"], platform.Report);
	        this.evidence = this.convertValues(source["evidence"], platform.Evidence);
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	
	export class ToolRepositoryInput {
	    name: string;
	    repository: string;
	
	    static createFrom(source: any = {}) {
	        return new ToolRepositoryInput(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.name = source["name"];
	        this.repository = source["repository"];
	    }
	}

}

export namespace memory {
	
	export class TokenUsage {
	    inputTokens: number;
	    outputTokens: number;
	    totalTokens: number;
	    estimated: boolean;
	    updatedAt?: number;
	
	    static createFrom(source: any = {}) {
	        return new TokenUsage(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.inputTokens = source["inputTokens"];
	        this.outputTokens = source["outputTokens"];
	        this.totalTokens = source["totalTokens"];
	        this.estimated = source["estimated"];
	        this.updatedAt = source["updatedAt"];
	    }
	}
	export class ChatMessage {
	    type: string;
	    id?: string;
	    sessionId?: string;
	    turnId?: string;
	    role?: string;
	    content: string;
	    toolName?: string;
	    toolUseId?: string;
	    toolInput?: string;
	    artifactId?: string;
	    artifactKind?: string;
	    artifactChars?: number;
	    artifactBytes?: number;
	    artifactPreviewChars?: number;
	    contentTruncated?: boolean;
	    isError?: boolean;
	    phase?: string;
	    mode?: string;
	    duration?: number;
	    timestamp: number;
	    usage?: TokenUsage;
	
	    static createFrom(source: any = {}) {
	        return new ChatMessage(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.type = source["type"];
	        this.id = source["id"];
	        this.sessionId = source["sessionId"];
	        this.turnId = source["turnId"];
	        this.role = source["role"];
	        this.content = source["content"];
	        this.toolName = source["toolName"];
	        this.toolUseId = source["toolUseId"];
	        this.toolInput = source["toolInput"];
	        this.artifactId = source["artifactId"];
	        this.artifactKind = source["artifactKind"];
	        this.artifactChars = source["artifactChars"];
	        this.artifactBytes = source["artifactBytes"];
	        this.artifactPreviewChars = source["artifactPreviewChars"];
	        this.contentTruncated = source["contentTruncated"];
	        this.isError = source["isError"];
	        this.phase = source["phase"];
	        this.mode = source["mode"];
	        this.duration = source["duration"];
	        this.timestamp = source["timestamp"];
	        this.usage = this.convertValues(source["usage"], TokenUsage);
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class TokenUsageEvent {
	    timestamp: number;
	    sessionId?: string;
	    turnId?: string;
	    provider?: string;
	    model?: string;
	    inputTokens: number;
	    outputTokens: number;
	    totalTokens: number;
	    estimated: boolean;
	
	    static createFrom(source: any = {}) {
	        return new TokenUsageEvent(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.timestamp = source["timestamp"];
	        this.sessionId = source["sessionId"];
	        this.turnId = source["turnId"];
	        this.provider = source["provider"];
	        this.model = source["model"];
	        this.inputTokens = source["inputTokens"];
	        this.outputTokens = source["outputTokens"];
	        this.totalTokens = source["totalTokens"];
	        this.estimated = source["estimated"];
	    }
	}
	export class ChatSession {
	    id: string;
	    title: string;
	    createdAt: number;
	    updatedAt: number;
	    messages: ChatMessage[];
	    apiMessages: api.Message[];
	    usage?: TokenUsage;
	    tokenEvents?: TokenUsageEvent[];
	
	    static createFrom(source: any = {}) {
	        return new ChatSession(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.id = source["id"];
	        this.title = source["title"];
	        this.createdAt = source["createdAt"];
	        this.updatedAt = source["updatedAt"];
	        this.messages = this.convertValues(source["messages"], ChatMessage);
	        this.apiMessages = this.convertValues(source["apiMessages"], api.Message);
	        this.usage = this.convertValues(source["usage"], TokenUsage);
	        this.tokenEvents = this.convertValues(source["tokenEvents"], TokenUsageEvent);
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class ChatSessionSummary {
	    id: string;
	    title: string;
	    updatedAt: number;
	    count: number;
	    usage?: TokenUsage;
	
	    static createFrom(source: any = {}) {
	        return new ChatSessionSummary(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.id = source["id"];
	        this.title = source["title"];
	        this.updatedAt = source["updatedAt"];
	        this.count = source["count"];
	        this.usage = this.convertValues(source["usage"], TokenUsage);
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class Entry {
	    id: string;
	    scope: string;
	    category: string;
	    text: string;
	    summary?: string;
	    evidence?: string;
	    confidence: number;
	    sourceSessionId?: string;
	    sourceTurnId?: string;
	    repoId?: string;
	    cwd?: string;
	    tags?: string[];
	    expiresAt?: number;
	    supersedesId?: string;
	    redactionStatus?: string;
	    createdAt: number;
	    updatedAt: number;
	    deletedAt?: number;
	
	    static createFrom(source: any = {}) {
	        return new Entry(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.id = source["id"];
	        this.scope = source["scope"];
	        this.category = source["category"];
	        this.text = source["text"];
	        this.summary = source["summary"];
	        this.evidence = source["evidence"];
	        this.confidence = source["confidence"];
	        this.sourceSessionId = source["sourceSessionId"];
	        this.sourceTurnId = source["sourceTurnId"];
	        this.repoId = source["repoId"];
	        this.cwd = source["cwd"];
	        this.tags = source["tags"];
	        this.expiresAt = source["expiresAt"];
	        this.supersedesId = source["supersedesId"];
	        this.redactionStatus = source["redactionStatus"];
	        this.createdAt = source["createdAt"];
	        this.updatedAt = source["updatedAt"];
	        this.deletedAt = source["deletedAt"];
	    }
	}
	export class EvidenceEntry {
	    id: string;
	    sessionId: string;
	    turnId?: string;
	    source?: string;
	    toolName?: string;
	    title: string;
	    evidence: string;
	    severity?: string;
	    target?: string;
	    path?: string;
	    timestamp: number;
	    confidence: number;
	
	    static createFrom(source: any = {}) {
	        return new EvidenceEntry(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.id = source["id"];
	        this.sessionId = source["sessionId"];
	        this.turnId = source["turnId"];
	        this.source = source["source"];
	        this.toolName = source["toolName"];
	        this.title = source["title"];
	        this.evidence = source["evidence"];
	        this.severity = source["severity"];
	        this.target = source["target"];
	        this.path = source["path"];
	        this.timestamp = source["timestamp"];
	        this.confidence = source["confidence"];
	    }
	}
	export class FeatureStatus {
	    sqlite: boolean;
	    sqliteVersion?: string;
	    fts5: boolean;
	    localVector: boolean;
	    vectorVersion?: string;
	    degraded?: boolean;
	    degradedReason?: string;
	
	    static createFrom(source: any = {}) {
	        return new FeatureStatus(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.sqlite = source["sqlite"];
	        this.sqliteVersion = source["sqliteVersion"];
	        this.fts5 = source["fts5"];
	        this.localVector = source["localVector"];
	        this.vectorVersion = source["vectorVersion"];
	        this.degraded = source["degraded"];
	        this.degradedReason = source["degradedReason"];
	    }
	}
	export class MessageArtifact {
	    id: string;
	    sessionId: string;
	    messageRowId: number;
	    messageId?: string;
	    kind: string;
	    toolName?: string;
	    toolUseId?: string;
	    blockIndex?: number;
	    content?: string;
	    contentJson?: string;
	    mimeType?: string;
	    originalChars: number;
	    originalBytes: number;
	    previewChars: number;
	    sha256?: string;
	    createdAt: number;
	
	    static createFrom(source: any = {}) {
	        return new MessageArtifact(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.id = source["id"];
	        this.sessionId = source["sessionId"];
	        this.messageRowId = source["messageRowId"];
	        this.messageId = source["messageId"];
	        this.kind = source["kind"];
	        this.toolName = source["toolName"];
	        this.toolUseId = source["toolUseId"];
	        this.blockIndex = source["blockIndex"];
	        this.content = source["content"];
	        this.contentJson = source["contentJson"];
	        this.mimeType = source["mimeType"];
	        this.originalChars = source["originalChars"];
	        this.originalBytes = source["originalBytes"];
	        this.previewChars = source["previewChars"];
	        this.sha256 = source["sha256"];
	        this.createdAt = source["createdAt"];
	    }
	}
	export class Settings {
	    enabled: boolean;
	    useMemories: boolean;
	    autoGenerate: boolean;
	    useHumanRules: boolean;
	    humanRules: string;
	    vectorBackend: string;
	    qdrantURL?: string;
	    qdrantAPIKey?: string;
	    embeddingProvider: string;
	    embeddingBaseURL?: string;
	    embeddingAPIKey?: string;
	    embeddingModel?: string;
	    embeddingDimensions: number;
	    rerankEnabled: boolean;
	    rerankProvider?: string;
	    rerankBaseURL?: string;
	    rerankAPIKey?: string;
	    rerankModel?: string;
	    summarizerProvider: string;
	    summarizerModel?: string;
	    maxInjectedTokens: number;
	    disableDurableMemoryOnExternalContext: boolean;
	
	    static createFrom(source: any = {}) {
	        return new Settings(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.enabled = source["enabled"];
	        this.useMemories = source["useMemories"];
	        this.autoGenerate = source["autoGenerate"];
	        this.useHumanRules = source["useHumanRules"];
	        this.humanRules = source["humanRules"];
	        this.vectorBackend = source["vectorBackend"];
	        this.qdrantURL = source["qdrantURL"];
	        this.qdrantAPIKey = source["qdrantAPIKey"];
	        this.embeddingProvider = source["embeddingProvider"];
	        this.embeddingBaseURL = source["embeddingBaseURL"];
	        this.embeddingAPIKey = source["embeddingAPIKey"];
	        this.embeddingModel = source["embeddingModel"];
	        this.embeddingDimensions = source["embeddingDimensions"];
	        this.rerankEnabled = source["rerankEnabled"];
	        this.rerankProvider = source["rerankProvider"];
	        this.rerankBaseURL = source["rerankBaseURL"];
	        this.rerankAPIKey = source["rerankAPIKey"];
	        this.rerankModel = source["rerankModel"];
	        this.summarizerProvider = source["summarizerProvider"];
	        this.summarizerModel = source["summarizerModel"];
	        this.maxInjectedTokens = source["maxInjectedTokens"];
	        this.disableDurableMemoryOnExternalContext = source["disableDurableMemoryOnExternalContext"];
	    }
	}
	
	export class TokenUsageDay {
	    date: string;
	    inputTokens: number;
	    outputTokens: number;
	    totalTokens: number;
	    sessions: number;
	    turns: number;
	    requests: number;
	
	    static createFrom(source: any = {}) {
	        return new TokenUsageDay(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.date = source["date"];
	        this.inputTokens = source["inputTokens"];
	        this.outputTokens = source["outputTokens"];
	        this.totalTokens = source["totalTokens"];
	        this.sessions = source["sessions"];
	        this.turns = source["turns"];
	        this.requests = source["requests"];
	    }
	}
	
	export class TokenUsageSummary {
	    total: TokenUsage;
	    today: TokenUsage;
	    days: TokenUsageDay[];
	    sessions: number;
	    turns: number;
	    requests: number;
	    updatedAt?: number;
	
	    static createFrom(source: any = {}) {
	        return new TokenUsageSummary(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.total = this.convertValues(source["total"], TokenUsage);
	        this.today = this.convertValues(source["today"], TokenUsage);
	        this.days = this.convertValues(source["days"], TokenUsageDay);
	        this.sessions = source["sessions"];
	        this.turns = source["turns"];
	        this.requests = source["requests"];
	        this.updatedAt = source["updatedAt"];
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}

}

export namespace platform {
	
	export class Activity {
	    seq: number;
	    taskId: string;
	    sessionId?: string;
	    kind: string;
	    title: string;
	    detail?: string;
	    payload?: Record<string, any>;
	    // Go type: time
	    createdAt: any;
	
	    static createFrom(source: any = {}) {
	        return new Activity(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.seq = source["seq"];
	        this.taskId = source["taskId"];
	        this.sessionId = source["sessionId"];
	        this.kind = source["kind"];
	        this.title = source["title"];
	        this.detail = source["detail"];
	        this.payload = source["payload"];
	        this.createdAt = this.convertValues(source["createdAt"], null);
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class Approval {
	    id: string;
	    taskId: string;
	    sessionId?: string;
	    turnId?: string;
	    toolUseId?: string;
	    toolName: string;
	    toolInput: string;
	    riskLevel?: string;
	    riskReason?: string;
	    status: string;
	    decision?: string;
	    feedback?: string;
	    decidedBy?: string;
	    // Go type: time
	    decidedAt?: any;
	    // Go type: time
	    createdAt: any;
	
	    static createFrom(source: any = {}) {
	        return new Approval(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.id = source["id"];
	        this.taskId = source["taskId"];
	        this.sessionId = source["sessionId"];
	        this.turnId = source["turnId"];
	        this.toolUseId = source["toolUseId"];
	        this.toolName = source["toolName"];
	        this.toolInput = source["toolInput"];
	        this.riskLevel = source["riskLevel"];
	        this.riskReason = source["riskReason"];
	        this.status = source["status"];
	        this.decision = source["decision"];
	        this.feedback = source["feedback"];
	        this.decidedBy = source["decidedBy"];
	        this.decidedAt = this.convertValues(source["decidedAt"], null);
	        this.createdAt = this.convertValues(source["createdAt"], null);
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class Asset {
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
	    // Go type: time
	    firstSeenAt: any;
	    // Go type: time
	    lastSeenAt: any;
	
	    static createFrom(source: any = {}) {
	        return new Asset(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.id = source["id"];
	        this.taskId = source["taskId"];
	        this.type = source["type"];
	        this.value = source["value"];
	        this.rootDomain = source["rootDomain"];
	        this.ip = source["ip"];
	        this.port = source["port"];
	        this.url = source["url"];
	        this.title = source["title"];
	        this.statusCode = source["statusCode"];
	        this.tech = source["tech"];
	        this.tags = source["tags"];
	        this.source = source["source"];
	        this.firstSeenAt = this.convertValues(source["firstSeenAt"], null);
	        this.lastSeenAt = this.convertValues(source["lastSeenAt"], null);
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class CaptureRule {
	    id: string;
	    pattern: string;
	    action: string;
	    note?: string;
	    // Go type: time
	    createdAt: any;
	
	    static createFrom(source: any = {}) {
	        return new CaptureRule(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.id = source["id"];
	        this.pattern = source["pattern"];
	        this.action = source["action"];
	        this.note = source["note"];
	        this.createdAt = this.convertValues(source["createdAt"], null);
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class CreateTaskInput {
	    name: string;
	    goal: string;
	    description: string;
	    scope: string[];
	    category: string;
	    priority: number;
	    llmProfileId: string;
	    autoRun: boolean;
	
	    static createFrom(source: any = {}) {
	        return new CreateTaskInput(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.name = source["name"];
	        this.goal = source["goal"];
	        this.description = source["description"];
	        this.scope = source["scope"];
	        this.category = source["category"];
	        this.priority = source["priority"];
	        this.llmProfileId = source["llmProfileId"];
	        this.autoRun = source["autoRun"];
	    }
	}
	export class Finding {
	    id: string;
	    taskId: string;
	    assetId?: string;
	    title: string;
	    severity: string;
	    confidence: number;
	    status: string;
	    category?: string;
	    target?: string;
	    url?: string;
	    description?: string;
	    impact?: string;
	    reproduction?: string;
	    remediation?: string;
	    request?: string;
	    response?: string;
	    cve?: string;
	    cvss?: number;
	    source?: string;
	    tool?: string;
	    evidenceIds?: string[];
	    mergedInto?: string;
	    retestCount: number;
	    // Go type: time
	    lastRetestedAt?: any;
	    // Go type: time
	    createdAt: any;
	    // Go type: time
	    updatedAt: any;
	
	    static createFrom(source: any = {}) {
	        return new Finding(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.id = source["id"];
	        this.taskId = source["taskId"];
	        this.assetId = source["assetId"];
	        this.title = source["title"];
	        this.severity = source["severity"];
	        this.confidence = source["confidence"];
	        this.status = source["status"];
	        this.category = source["category"];
	        this.target = source["target"];
	        this.url = source["url"];
	        this.description = source["description"];
	        this.impact = source["impact"];
	        this.reproduction = source["reproduction"];
	        this.remediation = source["remediation"];
	        this.request = source["request"];
	        this.response = source["response"];
	        this.cve = source["cve"];
	        this.cvss = source["cvss"];
	        this.source = source["source"];
	        this.tool = source["tool"];
	        this.evidenceIds = source["evidenceIds"];
	        this.mergedInto = source["mergedInto"];
	        this.retestCount = source["retestCount"];
	        this.lastRetestedAt = this.convertValues(source["lastRetestedAt"], null);
	        this.createdAt = this.convertValues(source["createdAt"], null);
	        this.updatedAt = this.convertValues(source["updatedAt"], null);
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class TaskStats {
	    assets: number;
	    findings: number;
	    critical: number;
	    high: number;
	    medium: number;
	    low: number;
	    info: number;
	    turns: number;
	    tokens: number;
	
	    static createFrom(source: any = {}) {
	        return new TaskStats(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.assets = source["assets"];
	        this.findings = source["findings"];
	        this.critical = source["critical"];
	        this.high = source["high"];
	        this.medium = source["medium"];
	        this.low = source["low"];
	        this.info = source["info"];
	        this.turns = source["turns"];
	        this.tokens = source["tokens"];
	    }
	}
	export class Task {
	    id: string;
	    name: string;
	    goal: string;
	    description: string;
	    scope: string[];
	    status: string;
	    category: string;
	    priority: number;
	    sessionId: string;
	    llmProfileId?: string;
	    // Go type: time
	    createdAt: any;
	    // Go type: time
	    updatedAt: any;
	    // Go type: time
	    startedAt?: any;
	    // Go type: time
	    completedAt?: any;
	    autoRun: boolean;
	    autoTurns: number;
	    stats: TaskStats;
	
	    static createFrom(source: any = {}) {
	        return new Task(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.id = source["id"];
	        this.name = source["name"];
	        this.goal = source["goal"];
	        this.description = source["description"];
	        this.scope = source["scope"];
	        this.status = source["status"];
	        this.category = source["category"];
	        this.priority = source["priority"];
	        this.sessionId = source["sessionId"];
	        this.llmProfileId = source["llmProfileId"];
	        this.createdAt = this.convertValues(source["createdAt"], null);
	        this.updatedAt = this.convertValues(source["updatedAt"], null);
	        this.startedAt = this.convertValues(source["startedAt"], null);
	        this.completedAt = this.convertValues(source["completedAt"], null);
	        this.autoRun = source["autoRun"];
	        this.autoTurns = source["autoTurns"];
	        this.stats = this.convertValues(source["stats"], TaskStats);
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class DashboardStats {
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
	    traffic: number;
	    pendingApprovals: number;
	    tokens: number;
	    byStatus: Record<string, number>;
	    recentTasks: Task[];
	    recentFindings: Finding[];
	    // Go type: time
	    lastActivity?: any;
	
	    static createFrom(source: any = {}) {
	        return new DashboardStats(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.tasks = source["tasks"];
	        this.activeTasks = source["activeTasks"];
	        this.completed = source["completed"];
	        this.assets = source["assets"];
	        this.findings = source["findings"];
	        this.critical = source["critical"];
	        this.high = source["high"];
	        this.medium = source["medium"];
	        this.low = source["low"];
	        this.info = source["info"];
	        this.traffic = source["traffic"];
	        this.pendingApprovals = source["pendingApprovals"];
	        this.tokens = source["tokens"];
	        this.byStatus = source["byStatus"];
	        this.recentTasks = this.convertValues(source["recentTasks"], Task);
	        this.recentFindings = this.convertValues(source["recentFindings"], Finding);
	        this.lastActivity = this.convertValues(source["lastActivity"], null);
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class Evidence {
	    id: string;
	    taskId: string;
	    findingId?: string;
	    sessionId?: string;
	    kind: string;
	    title: string;
	    content?: string;
	    path?: string;
	    sha256?: string;
	    size?: number;
	    // Go type: time
	    createdAt: any;
	
	    static createFrom(source: any = {}) {
	        return new Evidence(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.id = source["id"];
	        this.taskId = source["taskId"];
	        this.findingId = source["findingId"];
	        this.sessionId = source["sessionId"];
	        this.kind = source["kind"];
	        this.title = source["title"];
	        this.content = source["content"];
	        this.path = source["path"];
	        this.sha256 = source["sha256"];
	        this.size = source["size"];
	        this.createdAt = this.convertValues(source["createdAt"], null);
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	
	export class FindingFilter {
	    taskId?: string;
	    severity?: string;
	    status?: string;
	    query?: string;
	    limit?: number;
	    offset?: number;
	
	    static createFrom(source: any = {}) {
	        return new FindingFilter(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.taskId = source["taskId"];
	        this.severity = source["severity"];
	        this.status = source["status"];
	        this.query = source["query"];
	        this.limit = source["limit"];
	        this.offset = source["offset"];
	    }
	}
	export class FindingRetestRecord {
	    id: string;
	    findingId: string;
	    status: string;
	    note?: string;
	    trafficId?: string;
	    // Go type: time
	    createdAt: any;
	
	    static createFrom(source: any = {}) {
	        return new FindingRetestRecord(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.id = source["id"];
	        this.findingId = source["findingId"];
	        this.status = source["status"];
	        this.note = source["note"];
	        this.trafficId = source["trafficId"];
	        this.createdAt = this.convertValues(source["createdAt"], null);
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class GraphEdge {
	    id: number;
	    taskId: string;
	    src: string;
	    dst: string;
	    rel: string;
	    // Go type: time
	    createdAt: any;
	
	    static createFrom(source: any = {}) {
	        return new GraphEdge(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.id = source["id"];
	        this.taskId = source["taskId"];
	        this.src = source["src"];
	        this.dst = source["dst"];
	        this.rel = source["rel"];
	        this.createdAt = this.convertValues(source["createdAt"], null);
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class GraphNode {
	    id: string;
	    taskId: string;
	    kind: string;
	    title: string;
	    status?: string;
	    payload?: Record<string, any>;
	    // Go type: time
	    createdAt: any;
	    // Go type: time
	    updatedAt: any;
	
	    static createFrom(source: any = {}) {
	        return new GraphNode(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.id = source["id"];
	        this.taskId = source["taskId"];
	        this.kind = source["kind"];
	        this.title = source["title"];
	        this.status = source["status"];
	        this.payload = source["payload"];
	        this.createdAt = this.convertValues(source["createdAt"], null);
	        this.updatedAt = this.convertValues(source["updatedAt"], null);
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class Graph {
	    nodes: GraphNode[];
	    edges: GraphEdge[];
	
	    static createFrom(source: any = {}) {
	        return new Graph(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.nodes = this.convertValues(source["nodes"], GraphNode);
	        this.edges = this.convertValues(source["edges"], GraphEdge);
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	
	
	export class LLMProfile {
	    id: string;
	    name: string;
	    provider: string;
	    baseUrl?: string;
	    apiKey?: string;
	    model: string;
	    isDefault: boolean;
	    // Go type: time
	    createdAt: any;
	    // Go type: time
	    updatedAt: any;
	
	    static createFrom(source: any = {}) {
	        return new LLMProfile(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.id = source["id"];
	        this.name = source["name"];
	        this.provider = source["provider"];
	        this.baseUrl = source["baseUrl"];
	        this.apiKey = source["apiKey"];
	        this.model = source["model"];
	        this.isDefault = source["isDefault"];
	        this.createdAt = this.convertValues(source["createdAt"], null);
	        this.updatedAt = this.convertValues(source["updatedAt"], null);
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class NotifyChannel {
	    id: string;
	    name: string;
	    kind: string;
	    url: string;
	    secret?: string;
	    events: string[];
	    enabled: boolean;
	    // Go type: time
	    createdAt: any;
	    // Go type: time
	    updatedAt: any;
	
	    static createFrom(source: any = {}) {
	        return new NotifyChannel(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.id = source["id"];
	        this.name = source["name"];
	        this.kind = source["kind"];
	        this.url = source["url"];
	        this.secret = source["secret"];
	        this.events = source["events"];
	        this.enabled = source["enabled"];
	        this.createdAt = this.convertValues(source["createdAt"], null);
	        this.updatedAt = this.convertValues(source["updatedAt"], null);
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class NotifyDelivery {
	    id: string;
	    channelId: string;
	    event: string;
	    status: string;
	    error?: string;
	    // Go type: time
	    createdAt: any;
	
	    static createFrom(source: any = {}) {
	        return new NotifyDelivery(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.id = source["id"];
	        this.channelId = source["channelId"];
	        this.event = source["event"];
	        this.status = source["status"];
	        this.error = source["error"];
	        this.createdAt = this.convertValues(source["createdAt"], null);
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class Report {
	    id: string;
	    taskId: string;
	    title: string;
	    format: string;
	    content: string;
	    findingCount: number;
	    // Go type: time
	    createdAt: any;
	
	    static createFrom(source: any = {}) {
	        return new Report(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.id = source["id"];
	        this.taskId = source["taskId"];
	        this.title = source["title"];
	        this.format = source["format"];
	        this.content = source["content"];
	        this.findingCount = source["findingCount"];
	        this.createdAt = this.convertValues(source["createdAt"], null);
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	
	export class TaskCoverage {
	    taskId: string;
	    total: number;
	    tested: number;
	    untested: number;
	    ratio: number;
	    untestedAssets: Asset[];
	
	    static createFrom(source: any = {}) {
	        return new TaskCoverage(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.taskId = source["taskId"];
	        this.total = source["total"];
	        this.tested = source["tested"];
	        this.untested = source["untested"];
	        this.ratio = source["ratio"];
	        this.untestedAssets = this.convertValues(source["untestedAssets"], Asset);
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class TaskFilter {
	    status?: string;
	    query?: string;
	    limit?: number;
	    offset?: number;
	
	    static createFrom(source: any = {}) {
	        return new TaskFilter(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.status = source["status"];
	        this.query = source["query"];
	        this.limit = source["limit"];
	        this.offset = source["offset"];
	    }
	}
	
	export class Traffic {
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
	    // Go type: time
	    createdAt: any;
	
	    static createFrom(source: any = {}) {
	        return new Traffic(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.id = source["id"];
	        this.taskId = source["taskId"];
	        this.method = source["method"];
	        this.url = source["url"];
	        this.host = source["host"];
	        this.path = source["path"];
	        this.statusCode = source["statusCode"];
	        this.requestHeaders = source["requestHeaders"];
	        this.requestBody = source["requestBody"];
	        this.responseHeaders = source["responseHeaders"];
	        this.responseBody = source["responseBody"];
	        this.durationMs = source["durationMs"];
	        this.source = source["source"];
	        this.createdAt = this.convertValues(source["createdAt"], null);
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class TrafficFilter {
	    taskId?: string;
	    host?: string;
	    query?: string;
	    limit?: number;
	    offset?: number;
	
	    static createFrom(source: any = {}) {
	        return new TrafficFilter(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.taskId = source["taskId"];
	        this.host = source["host"];
	        this.query = source["query"];
	        this.limit = source["limit"];
	        this.offset = source["offset"];
	    }
	}
	export class UpdateTaskInput {
	    name?: string;
	    goal?: string;
	    description?: string;
	    scope?: string[];
	    category?: string;
	    priority?: number;
	    status?: string;
	    llmProfileId?: string;
	    autoRun?: boolean;
	
	    static createFrom(source: any = {}) {
	        return new UpdateTaskInput(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.name = source["name"];
	        this.goal = source["goal"];
	        this.description = source["description"];
	        this.scope = source["scope"];
	        this.category = source["category"];
	        this.priority = source["priority"];
	        this.status = source["status"];
	        this.llmProfileId = source["llmProfileId"];
	        this.autoRun = source["autoRun"];
	    }
	}

}

export namespace services {
	
	export class CronTask {
	    id: string;
	    name?: string;
	    schedule: string;
	    command?: string;
	    agentPrompt?: string;
	    cwd?: string;
	    enabled: boolean;
	    lastRunUnix?: number;
	    lastError?: string;
	
	    static createFrom(source: any = {}) {
	        return new CronTask(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.id = source["id"];
	        this.name = source["name"];
	        this.schedule = source["schedule"];
	        this.command = source["command"];
	        this.agentPrompt = source["agentPrompt"];
	        this.cwd = source["cwd"];
	        this.enabled = source["enabled"];
	        this.lastRunUnix = source["lastRunUnix"];
	        this.lastError = source["lastError"];
	    }
	}

}

