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

