package platform

import (
	"encoding/json"
	"net"
	"net/url"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

// Canonical RoE technique classes and their primary MITRE ATT&CK mappings.
const (
	TechniqueNonTarget         = "non_target"
	TechniqueRecon             = "recon"              // T1595 / T1592
	TechniqueActiveScan        = "active_scan"        // T1595.001 / T1046
	TechniqueAuthTesting       = "auth_testing"       // T1078
	TechniqueControlledPoC     = "controlled_poc"     // T1190 (bounded non-destructive validation)
	TechniqueCredentialAccess  = "credential_access"  // T1110 / T1555
	TechniqueLateralMovement   = "lateral_movement"   // T1021
	TechniquePersistence       = "persistence"        // T1543 / T1053 / T1505
	TechniquePhishing          = "phishing"           // T1566
	TechniqueSocialEngineering = "social_engineering" // T1598
	TechniquePhysical          = "physical"           // T1200
	TechniqueDoS               = "dos"                // T1498 / T1499
	TechniqueExfiltration      = "exfiltration"       // T1041 / T1048
	TechniqueDestructive       = "destructive"        // T1485 / T1486 / T1561
	TechniqueLocalAdmin        = "local_admin"
)

var techniqueATTCKMap = map[string]string{
	TechniqueRecon:             "T1595",
	TechniqueActiveScan:        "T1046",
	TechniqueAuthTesting:       "T1078",
	TechniqueControlledPoC:     "T1190",
	TechniqueCredentialAccess:  "T1110",
	TechniqueLateralMovement:   "T1021",
	TechniquePersistence:       "T1543",
	TechniquePhishing:          "T1566",
	TechniqueSocialEngineering: "T1598",
	TechniquePhysical:          "T1200",
	TechniqueDoS:               "T1499",
	TechniqueExfiltration:      "T1041",
	TechniqueDestructive:       "T1485",
}

// ATTCKForTechnique returns the representative MITRE ATT&CK technique ID.
func ATTCKForTechnique(tech string) string {
	return techniqueATTCKMap[strings.ToLower(strings.TrimSpace(tech))]
}

// ActionClassification is the host-determined RoE classification of a tool call.
type ActionClassification struct {
	Technique         string   `json:"technique"`
	ATTCKID           string   `json:"attckId,omitempty"`
	Targets           []string `json:"targets,omitempty"`
	Ports             []int    `json:"ports,omitempty"`
	BypassesProxy     bool     `json:"bypassesProxy,omitempty"`
	ScopeUnverifiable bool     `json:"scopeUnverifiable,omitempty"`
	HighRisk          bool     `json:"highRisk,omitempty"`
	NoiseLevel        string   `json:"noiseLevel,omitempty"`
	Reason            string   `json:"reason,omitempty"`
}

// rawSocketBinaries do not honor HTTP_PROXY / ALL_PROXY environment variables,
// so their target arguments must be statically extracted and checked against RoE.
var rawSocketBinaries = map[string]string{
	"nmap":       TechniqueActiveScan,
	"masscan":    TechniqueActiveScan,
	"naabu":      TechniqueActiveScan,
	"rustscan":   TechniqueActiveScan,
	"zmap":       TechniqueActiveScan,
	"nc":         TechniqueControlledPoC,
	"ncat":       TechniqueControlledPoC,
	"netcat":     TechniqueControlledPoC,
	"socat":      TechniqueControlledPoC,
	"ssh":        TechniqueLateralMovement,
	"scp":        TechniqueLateralMovement,
	"sftp":       TechniqueLateralMovement,
	"telnet":     TechniqueLateralMovement,
	"ftp":        TechniqueControlledPoC,
	"dig":        TechniqueRecon,
	"nslookup":   TechniqueRecon,
	"host":       TechniqueRecon,
	"whois":      TechniqueRecon,
	"ping":       TechniqueRecon,
	"traceroute": TechniqueRecon,
	"redis-cli":  TechniqueControlledPoC,
	"psql":       TechniqueControlledPoC,
	"mysql":      TechniqueControlledPoC,
	"mongosh":    TechniqueControlledPoC,
	"smbclient":  TechniqueLateralMovement,
	"evil-winrm": TechniqueLateralMovement,
	"xfreerdp":   TechniqueLateralMovement,
}

var proxyAwareOffensiveBinaries = map[string]string{
	"curl":        TechniqueRecon,
	"wget":        TechniqueRecon,
	"httpx":       TechniqueRecon,
	"subfinder":   TechniqueRecon,
	"katana":      TechniqueActiveScan,
	"ffuf":        TechniqueActiveScan,
	"gobuster":    TechniqueActiveScan,
	"feroxbuster": TechniqueActiveScan,
	"dirsearch":   TechniqueActiveScan,
	"nikto":       TechniqueActiveScan,
	"nuclei":      TechniqueControlledPoC,
	"sqlmap":      TechniqueControlledPoC,
	"dalfox":      TechniqueControlledPoC,
	"hydra":       TechniqueCredentialAccess,
	"medusa":      TechniqueCredentialAccess,
	"ncrack":      TechniqueCredentialAccess,
	"john":        TechniqueCredentialAccess,
	"hashcat":     TechniqueCredentialAccess,
	"msfconsole":  TechniqueControlledPoC,
	"msfvenom":    TechniquePersistence,
}

var inlineInterpreterBinaries = map[string]bool{
	"python":     true,
	"python3":    true,
	"perl":       true,
	"ruby":       true,
	"node":       true,
	"php":        true,
	"pwsh":       true,
	"powershell": true,
	"sh":         true,
	"bash":       true,
	"zsh":        true,
}

var urlInArgRE = regexp.MustCompile(`https?://[^\s'"<>]+`)
var hostPortInArgRE = regexp.MustCompile(`^([a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)+|\d{1,3}(?:\.\d{1,3}){3})(?::(\d{1,5}))?$`)

// ClassifyToolAction deterministically classifies a tool invocation into an
// RoE technique, extracts static target hosts/ports where possible, and marks
// raw-socket / dynamic interpreter commands whose target scope cannot be
// statically verified.
func ClassifyToolAction(toolName string, rawInput json.RawMessage) ActionClassification {
	name := strings.TrimSpace(toolName)
	switch name {
	case "Read", "Glob", "Grep", "LSP", "TodoWrite", "Skill", "ToolSearch",
		"AskUserQuestion", "EnterPlanMode", "ExitPlanMode", "TaskGet", "TaskList",
		"browser_agent",
		"list_findings", "list_assets", "list_identities", "list_hypotheses",
		"traffic_search", "read_artifact_slice", "session_list", "session_attach_info",
		"listener_list", "attack_paths",
		// v3.5.1: plugin_search only reads the bundled/installed plugin catalog
		// and local plugin state — no target traffic, no host mutation.
		"plugin_search":
		return ActionClassification{
			Technique:  TechniqueNonTarget,
			NoiseLevel: "none",
		}

	case "configure_engagement", "configure_runtime", "propose_roe", "manage_criteria", "TaskKill", "plugin_install", "tool_install":
		return ActionClassification{
			Technique:  TechniqueLocalAdmin,
			NoiseLevel: "none",
		}

	case "upsert_identity", "report_finding", "insert_assets", "record_fact",
		"record_retest", "propose_hypothesis", "update_hypothesis", "record_evidence",
		"record_graph_edge", "sync_recon", "memory_note", "goal_met":
		return ActionClassification{
			Technique:  TechniqueNonTarget,
			NoiseLevel: "none",
		}

	case "http_request":
		var req struct {
			Method string `json:"method"`
			URL    string `json:"url"`
		}
		_ = json.Unmarshal(rawInput, &req)
		tech := TechniqueRecon
		noise := "low"
		m := strings.ToUpper(strings.TrimSpace(req.Method))
		if m != "" && m != "GET" && m != "HEAD" && m != "OPTIONS" {
			tech = TechniqueControlledPoC
			noise = "medium"
		}
		targets, ports := extractURLTarget(req.URL)
		return ActionClassification{
			Technique:  tech,
			ATTCKID:    ATTCKForTechnique(tech),
			Targets:    targets,
			Ports:      ports,
			NoiseLevel: noise,
		}

	case "WebFetch":
		var req struct {
			URL string `json:"url"`
		}
		_ = json.Unmarshal(rawInput, &req)
		targets, ports := extractURLTarget(req.URL)
		return ActionClassification{
			Technique:  TechniqueRecon,
			ATTCKID:    ATTCKForTechnique(TechniqueRecon),
			Targets:    targets,
			Ports:      ports,
			NoiseLevel: "low",
		}

	case "browser":
		// One browser tool covers both observation and page interaction. Opening
		// or navigating to a URL (including opening a new tab with a URL) is
		// treated like a recon request; clicking/typing, evaluating page JS,
		// uploading local files, triggering downloads, handling JS dialogs or
		// setting/deleting cookies can cause state changes and is classified as a
		// controlled PoC. Snapshot/screenshot/list/close/wait/scroll/storage/dom,
		// the local file/download/console/HAR observation actions (downloads,
		// download_wait, console, console_clear, har, har_clear), plus local tab
		// bookkeeping (tabs/switch_tab/close_tab), the CDP-level cookie listing and
		// the read-only operator annotations listing and the local named-profile
		// listing (profiles), are non-target. profile_delete only deletes a local
		// browser profile directory (no target traffic) and is local_admin/none.
		var req struct {
			Action string `json:"action"`
			URL    string `json:"url"`
			Domain string `json:"domain"`
		}
		_ = json.Unmarshal(rawInput, &req)
		action := strings.ToLower(strings.TrimSpace(req.Action))
		if action == "profile_delete" {
			return ActionClassification{
				Technique:  TechniqueLocalAdmin,
				NoiseLevel: "none",
			}
		}
		switch action {
		case "snapshot", "screenshot", "list", "close", "wait", "scroll", "storage", "dom", "tabs", "switch_tab", "close_tab", "cookies", "annotations",
			"downloads", "download_wait", "console", "console_clear", "har", "har_clear", "profiles":
			return ActionClassification{
				Technique:  TechniqueNonTarget,
				NoiseLevel: "none",
			}
		}
		targets, ports := extractURLTarget(req.URL)
		tech := TechniqueRecon
		noise := "low"
		switch action {
		case "click", "type", "press", "evaluate", "upload", "download", "dialog":
			// Data transfer into the page (upload), page-initiated file download
			// and explicit JS dialog handling are conservatively controlled PoCs.
			tech = TechniqueControlledPoC
			noise = "medium"
		case "cookie_set", "cookie_delete":
			// Cookie writes change target session state even though no extra
			// request is made. Classify conservatively as a controlled PoC and
			// attribute the cookie domain when only domain (no URL) is given.
			tech = TechniqueControlledPoC
			noise = "medium"
			if len(targets) == 0 {
				if domain := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(req.Domain)), "."); domain != "" {
					targets = []string{domain}
				}
			}
		}
		return ActionClassification{
			Technique:  tech,
			ATTCKID:    ATTCKForTechnique(tech),
			Targets:    targets,
			Ports:      ports,
			NoiseLevel: noise,
		}

	case "traffic_replay_matrix":
		var req struct {
			URL string `json:"url"`
		}
		_ = json.Unmarshal(rawInput, &req)
		targets, ports := extractURLTarget(req.URL)
		return ActionClassification{
			Technique:  TechniqueAuthTesting,
			ATTCKID:    ATTCKForTechnique(TechniqueAuthTesting),
			Targets:    targets,
			Ports:      ports,
			NoiseLevel: "medium",
		}

	case "listener_open":
		var req struct {
			BindAddr string `json:"bind_addr"`
			Port     int    `json:"port"`
		}
		_ = json.Unmarshal(rawInput, &req)
		var ports []int
		if req.Port > 0 {
			ports = []int{req.Port}
		}
		return ActionClassification{
			Technique:     TechniqueControlledPoC,
			ATTCKID:       ATTCKForTechnique(TechniqueControlledPoC),
			Ports:         ports,
			BypassesProxy: true,
			HighRisk:      !isLoopbackBindAddr(req.BindAddr),
			NoiseLevel:    "medium",
			Reason:        "opens local callback/tunnel listener port",
		}

	case "session_read", "session_resize", "session_close", "listener_close":
		return ActionClassification{
			Technique:  TechniqueNonTarget,
			NoiseLevel: "none",
		}

	case "Bash", "session_open", "session_send", "session_exec":
		var payload struct {
			Command string `json:"command"`
			Input   string `json:"input"`
			Target  string `json:"target"`
		}
		_ = json.Unmarshal(rawInput, &payload)
		cmd := strings.TrimSpace(payload.Command)
		if cmd == "" {
			cmd = strings.TrimSpace(payload.Input)
		}
		cls := ClassifyShellCommand(cmd)
		if t := strings.TrimSpace(payload.Target); t != "" {
			cls.Targets = appendUniqueString(cls.Targets, t)
		}
		return cls
	}

	if strings.HasPrefix(name, "mcp__") {
		return ActionClassification{
			Technique:         TechniqueControlledPoC,
			ATTCKID:           ATTCKForTechnique(TechniqueControlledPoC),
			ScopeUnverifiable: true,
			NoiseLevel:        "medium",
			Reason:            "external MCP tool call",
		}
	}

	return ActionClassification{
		Technique:  TechniqueControlledPoC,
		ATTCKID:    ATTCKForTechnique(TechniqueControlledPoC),
		NoiseLevel: "low",
	}
}

// ClassifyShellCommand analyzes a shell command string to infer the highest-risk
// RoE technique, extract visible target hosts/ports, and flag raw-socket or
// dynamic-interpreter calls whose target scope cannot be proven statically.
func ClassifyShellCommand(cmd string) ActionClassification {
	cmd = strings.TrimSpace(cmd)
	if cmd == "" {
		return ActionClassification{Technique: TechniqueNonTarget, NoiseLevel: "none"}
	}
	lower := strings.ToLower(cmd)

	// 1. Destructive / DoS / Persistence high-signal patterns.
	if containsAnyToken(lower, "mkfs", "shred ", "dd if=/dev/zero", "dd if=/dev/urandom", "shutdown", "reboot", "init 0", "drop database", "truncate table") ||
		regexp.MustCompile(`(?i)\brm\s+-[a-z]*r[a-z]*f\b`).MatchString(cmd) {
		t, p := extractTargetsFromCommandTokens(strings.Fields(cmd))
		return ActionClassification{
			Technique:  TechniqueDestructive,
			ATTCKID:    ATTCKForTechnique(TechniqueDestructive),
			Targets:    t,
			Ports:      p,
			HighRisk:   true,
			NoiseLevel: "high",
			Reason:     "destructive filesystem/system/database command pattern",
		}
	}
	if containsAnyToken(lower, "hping3 --flood", "slowloris", "wrk -t", "siege -c", "ab -n ", ":(){ :|:& };:") {
		t, p := extractTargetsFromCommandTokens(strings.Fields(cmd))
		return ActionClassification{
			Technique:  TechniqueDoS,
			ATTCKID:    ATTCKForTechnique(TechniqueDoS),
			Targets:    t,
			Ports:      p,
			HighRisk:   true,
			NoiseLevel: "high",
			Reason:     "load/flood denial-of-service tool pattern",
		}
	}
	if containsAnyToken(lower, "crontab ", "/etc/cron", "systemctl enable", "launchctl load", "authorized_keys", "msfvenom", "useradd ", "adduser ") {
		t, p := extractTargetsFromCommandTokens(strings.Fields(cmd))
		return ActionClassification{
			Technique:  TechniquePersistence,
			ATTCKID:    ATTCKForTechnique(TechniquePersistence),
			Targets:    t,
			Ports:      p,
			HighRisk:   true,
			NoiseLevel: "high",
			Reason:     "persistence or account creation pattern",
		}
	}

	segments := splitShellSegments(cmd)
	bestTech := TechniqueNonTarget
	bestRank := 0
	bypassesProxy := false
	scopeUnverifiable := false
	noise := "low"
	var targets []string
	var ports []int
	var reasons []string

	if strings.Contains(cmd, "$(") || strings.Contains(cmd, "`") {
		// Command substitution combined with network binaries can hide target addresses.
		reasons = append(reasons, "contains shell command substitution")
	}

	for _, seg := range segments {
		tokens := stripLeadingEnvAndWrappers(splitShellWords(strings.TrimSpace(seg)))
		if len(tokens) == 0 {
			continue
		}
		bin := strings.ToLower(filepath.Base(tokens[0]))
		var segTargets []string
		var segPorts []int
		_, isRawNetwork := rawSocketBinaries[bin]
		_, isProxyNetwork := proxyAwareOffensiveBinaries[bin]
		if isRawNetwork || isProxyNetwork {
			segTargets, segPorts = extractTargetsFromCommandTokens(tokens[1:])
			for _, t := range segTargets {
				targets = appendUniqueString(targets, t)
			}
			for _, p := range segPorts {
				ports = appendUniqueInt(ports, p)
			}
		}

		// openssl s_client is a raw-socket TLS probe.
		if bin == "openssl" && len(tokens) > 1 && strings.EqualFold(tokens[1], "s_client") {
			bypassesProxy = true
			if rank := techniqueRank(TechniqueRecon); rank > bestRank {
				bestRank = rank
				bestTech = TechniqueRecon
			}
			if len(segTargets) == 0 {
				scopeUnverifiable = true
				reasons = append(reasons, "openssl s_client without statically verifiable host")
			}
			continue
		}

		if tech, ok := rawSocketBinaries[bin]; ok {
			bypassesProxy = true
			if rank := techniqueRank(tech); rank > bestRank {
				bestRank = rank
				bestTech = tech
			}
			if tech == TechniqueActiveScan || tech == TechniqueLateralMovement {
				noise = "medium"
			}
			if len(segTargets) == 0 || strings.Contains(seg, "$") || strings.Contains(seg, "`") || hasInputFileTargetFlag(bin, tokens[1:]) {
				scopeUnverifiable = true
				reasons = append(reasons, bin+" bypasses egress proxy and target list cannot be proven statically")
			}
			continue
		}

		if tech, ok := proxyAwareOffensiveBinaries[bin]; ok {
			if rank := techniqueRank(tech); rank > bestRank {
				bestRank = rank
				bestTech = tech
			}
			if tech == TechniqueActiveScan || tech == TechniqueCredentialAccess {
				noise = "medium"
			}
			continue
		}

		if inlineInterpreterBinaries[bin] && hasInlineCodeExecution(bin, tokens[1:]) {
			joined := strings.ToLower(strings.Join(tokens[1:], " "))
			if containsAnyToken(joined, "socket", "urllib", "requests", "httpx", "aiohttp", "net/http", "fetch(", "curl", "paramiko", "pwntools", "pwn") {
				bypassesProxy = true
				scopeUnverifiable = true
				if rank := techniqueRank(TechniqueControlledPoC); rank > bestRank {
					bestRank = rank
					bestTech = TechniqueControlledPoC
				}
				reasons = append(reasons, bin+" inline network script cannot be statically scope-verified")
			}
		}
	}

	if bestTech == TechniqueNonTarget && len(targets) > 0 {
		bestTech = TechniqueRecon
	}

	return ActionClassification{
		Technique:         bestTech,
		ATTCKID:           ATTCKForTechnique(bestTech),
		Targets:           targets,
		Ports:             ports,
		BypassesProxy:     bypassesProxy,
		ScopeUnverifiable: scopeUnverifiable,
		HighRisk:          techniqueRank(bestTech) >= techniqueRank(TechniqueCredentialAccess),
		NoiseLevel:        noise,
		Reason:            strings.Join(reasons, "; "),
	}
}

func stripLeadingEnvAndWrappers(tokens []string) []string {
	i := 0
	for i < len(tokens) {
		tok := tokens[i]
		if strings.Contains(tok, "=") && !strings.HasPrefix(tok, "-") {
			i++
			continue
		}
		base := strings.ToLower(filepath.Base(tok))
		if base == "timeout" {
			i++
			for i < len(tokens) && strings.HasPrefix(tokens[i], "-") {
				i++
			}
			if i < len(tokens) {
				i++ // duration arg
			}
			continue
		}
		if base == "nice" || base == "nohup" || base == "stdbuf" {
			i++
			for i < len(tokens) && strings.HasPrefix(tokens[i], "-") {
				i++
			}
			continue
		}
		if base == "do" || base == "then" || base == "else" || base == "elif" {
			i++
			continue
		}
		break
	}
	return tokens[i:]
}

// splitShellSegments splits on unquoted ; & | and newlines. A regexp split
// would incorrectly break User-Agent values such as "Windows NT 10.0; Win64".
func splitShellSegments(cmd string) []string {
	var segments []string
	var b strings.Builder
	var quote rune
	escaped := false
	flush := func() {
		if s := strings.TrimSpace(b.String()); s != "" {
			segments = append(segments, s)
		}
		b.Reset()
	}
	for _, r := range cmd {
		if escaped {
			b.WriteRune(r)
			escaped = false
			continue
		}
		if r == '\\' && quote != '\'' {
			b.WriteRune(r)
			escaped = true
			continue
		}
		if quote != 0 {
			b.WriteRune(r)
			if r == quote {
				quote = 0
			}
			continue
		}
		if r == '\'' || r == '"' {
			quote = r
			b.WriteRune(r)
			continue
		}
		if r == ';' || r == '&' || r == '|' || r == '\n' {
			flush()
			continue
		}
		b.WriteRune(r)
	}
	flush()
	return segments
}

// splitShellWords tokenizes one shell segment while preserving quoted values
// as a single argument (so a header like "Origin: https://x" is one token and
// can be skipped as the value of -H instead of being mistaken for a target).
func splitShellWords(s string) []string {
	var words []string
	var b strings.Builder
	var quote rune
	escaped := false
	inWord := false
	flush := func() {
		if inWord {
			words = append(words, b.String())
			b.Reset()
			inWord = false
		}
	}
	for _, r := range s {
		if escaped {
			b.WriteRune(r)
			inWord = true
			escaped = false
			continue
		}
		if r == '\\' && quote != '\'' {
			escaped = true
			inWord = true
			continue
		}
		if quote != 0 {
			if r == quote {
				quote = 0
			} else {
				b.WriteRune(r)
			}
			inWord = true
			continue
		}
		if r == '\'' || r == '"' {
			quote = r
			inWord = true
			continue
		}
		if r == ' ' || r == '\t' || r == '\n' {
			flush()
			continue
		}
		b.WriteRune(r)
		inWord = true
	}
	flush()
	return words
}

func hasInlineCodeExecution(bin string, args []string) bool {
	for _, a := range args {
		switch bin {
		case "python", "python3", "ruby", "sh", "bash", "zsh":
			if a == "-c" {
				return true
			}
		case "perl", "node":
			if a == "-e" {
				return true
			}
		case "php":
			if a == "-r" {
				return true
			}
		case "pwsh", "powershell":
			la := strings.ToLower(a)
			if la == "-c" || la == "-command" || la == "-enc" || la == "-encodedcommand" {
				return true
			}
		}
	}
	return false
}

func hasInputFileTargetFlag(bin string, args []string) bool {
	for _, a := range args {
		if (bin == "nmap" || bin == "masscan") && (a == "-iL" || strings.HasPrefix(a, "-iL")) {
			return true
		}
		if (bin == "naabu" || bin == "httpx" || bin == "nuclei") && (a == "-l" || a == "-list") {
			return true
		}
	}
	return false
}

func extractTargetsFromCommandTokens(tokens []string) ([]string, []int) {
	var targets []string
	var ports []int
	for i := 0; i < len(tokens); i++ {
		tok := strings.Trim(tokens[i], `"'`)
		if tok == "" {
			continue
		}
		if (tok == "-p" || tok == "--port" || tok == "--ports") && i+1 < len(tokens) {
			for _, part := range strings.Split(tokens[i+1], ",") {
				if p, err := strconv.Atoi(strings.TrimSpace(part)); err == nil && p > 0 && p <= 65535 {
					ports = appendUniqueInt(ports, p)
				}
			}
			i++
			continue
		}
		if strings.HasPrefix(tok, "-") {
			if commandFlagTakesValue(tok) {
				i++
			}
			continue
		}
		if matches := urlInArgRE.FindAllString(tok, -1); len(matches) > 0 {
			for _, rawURL := range matches {
				t, p := extractURLTarget(rawURL)
				for _, item := range t {
					targets = appendUniqueString(targets, item)
				}
				for _, port := range p {
					ports = appendUniqueInt(ports, port)
				}
			}
			continue
		}
		// user@host syntax (ssh/scp)
		candidate := tok
		if at := strings.LastIndex(candidate, "@"); at >= 0 {
			candidate = candidate[at+1:]
		}
		if colonIdx := strings.Index(candidate, ":"); colonIdx > 0 && strings.Contains(candidate[colonIdx+1:], "/") {
			// scp user@host:/remote/path
			candidate = candidate[:colonIdx]
		}
		if ip, ipNet, err := net.ParseCIDR(candidate); err == nil && ip != nil && ipNet != nil {
			targets = appendUniqueString(targets, candidate)
			continue
		}
		if ip := net.ParseIP(candidate); ip != nil {
			targets = appendUniqueString(targets, candidate)
			continue
		}
		// Any remaining token containing path slashes or shell redirection operators
		// (URLs, user@host:/path, and CIDRs were already handled above) is a local
		// filesystem path, never a network hostname.
		if strings.Contains(candidate, "/") || strings.Contains(candidate, "\\") || strings.HasPrefix(candidate, ">") || strings.HasPrefix(candidate, "<") {
			continue
		}
		if m := hostPortInArgRE.FindStringSubmatch(candidate); len(m) == 3 {
			// Ignore common filenames like hosts.txt, script.py, output.json, report.md
			// and pure numeric versions such as Windows NT 10.0.
			if strings.ContainsAny(m[1], "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ") && !looksLikeLocalFilename(m[1]) {
				targets = appendUniqueString(targets, m[1])
				if m[2] != "" {
					if p, err := strconv.Atoi(m[2]); err == nil && p > 0 && p <= 65535 {
						ports = appendUniqueInt(ports, p)
					}
				}
			}
		}
	}
	return targets, ports
}

var localNonNetworkBinaries = map[string]bool{
	"printf": true, "echo": true, "sleep": true, "cat": true, "ls": true, "cd": true,
	"pwd": true, "mkdir": true, "touch": true, "cp": true, "mv": true, "rm": true,
	"head": true, "tail": true, "wc": true, "grep": true, "rg": true, "sed": true,
	"awk": true, "jq": true, "sort": true, "uniq": true, "cut": true, "tr": true,
	"date": true, "true": true, "false": true, "test": true, "[": true, "chmod": true,
	"chown": true, "find": true, "stat": true, "file": true, "strings": true,
	"xxd": true, "hexdump": true, "shasum": true, "sha256sum": true, "md5": true,
	"base64": true, "tar": true, "unzip": true, "zip": true, "git": true,
	"for": true, "do": true, "done": true, "if": true, "then": true, "else": true,
	"elif": true, "fi": true, "while": true, "until": true, "case": true, "esac": true,
	"select": true, "function": true, "time": true,
}

func isLoopbackBindAddr(addr string) bool {
	a := strings.ToLower(strings.TrimSpace(addr))
	if a == "" || a == "localhost" || a == "127.0.0.1" || a == "::1" || a == "[::1]" {
		return true
	}
	if ip := net.ParseIP(a); ip != nil && ip.IsLoopback() {
		return true
	}
	return false
}

var commonFileExts = map[string]bool{
	".txt": true, ".json": true, ".jsonl": true, ".xml": true, ".yaml": true, ".yml": true,
	".md": true, ".html": true, ".csv": true, ".log": true, ".go": true, ".py": true,
	".js": true, ".ts": true, ".sh": true, ".sql": true, ".db": true, ".zip": true,
	".tar": true, ".gz": true, ".png": true, ".jpg": true, ".jpeg": true, ".webp": true,
	".svg": true, ".ico": true, ".map": true, ".css": true, ".woff": true, ".woff2": true,
	".ttf": true, ".pdf": true, ".bak": true, ".old": true, ".out": true, ".tmp": true,
}

func looksLikeLocalFilename(s string) bool {
	ext := strings.ToLower(filepath.Ext(s))
	return commonFileExts[ext]
}

func commandFlagTakesValue(flag string) bool {
	flag = strings.ToLower(strings.TrimSpace(flag))
	switch flag {
	case "-a", "--user-agent", "-h", "--header", "-e", "--referer", "-b", "--cookie",
		"-d", "--data", "--data-raw", "--data-binary", "--data-urlencode",
		"-f", "--form", "-u", "--user", "--proxy-user", "-x", "--proxy",
		"-o", "--output", "-t", "--connect-timeout", "-m", "--max-time":
		return true
	}
	return false
}

func extractURLTarget(rawURL string) ([]string, []int) {
	rawURL = strings.TrimSpace(rawURL)
	if rawURL == "" {
		return nil, nil
	}
	// Strip shell-variable suffixes from the authority before url.Parse, since
	// a literal "${path}" makes net/url reject the whole URL.
	if scheme := strings.Index(rawURL, "://"); scheme >= 0 {
		start := scheme + 3
		end := len(rawURL)
		if rel := strings.IndexAny(rawURL[start:], "/?#"); rel >= 0 {
			end = start + rel
		}
		authority := rawURL[start:end]
		if cut := strings.IndexAny(authority, "$\\{}"); cut >= 0 {
			rawURL = rawURL[:start] + authority[:cut] + rawURL[end:]
		}
	}
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" {
		return nil, nil
	}
	host := u.Hostname()
	if host == "" {
		return nil, nil
	}
	// Models commonly build URLs in shell loops as https://host$p or
	// https://host${path}. The literal token is not a real hostname; the
	// egress proxy still enforces the actual socket target at request time.
	if i := strings.IndexAny(host, "$\\{}"); i >= 0 {
		host = host[:i]
	}
	if host == "" {
		return nil, nil
	}
	var ports []int
	if portStr := u.Port(); portStr != "" {
		if p, err := strconv.Atoi(portStr); err == nil && p > 0 && p <= 65535 {
			ports = append(ports, p)
		}
	} else if strings.EqualFold(u.Scheme, "https") {
		ports = append(ports, 443)
	} else if strings.EqualFold(u.Scheme, "http") {
		ports = append(ports, 80)
	}
	return []string{strings.ToLower(host)}, ports
}

func techniqueRank(tech string) int {
	switch tech {
	case TechniqueNonTarget, TechniqueLocalAdmin:
		return 0
	case TechniqueRecon:
		return 1
	case TechniqueActiveScan:
		return 2
	case TechniqueAuthTesting:
		return 3
	case TechniqueControlledPoC:
		return 4
	case TechniqueCredentialAccess:
		return 5
	case TechniqueLateralMovement:
		return 6
	case TechniqueExfiltration:
		return 7
	case TechniquePersistence:
		return 8
	case TechniquePhishing, TechniqueSocialEngineering, TechniquePhysical:
		return 9
	case TechniqueDoS, TechniqueDestructive:
		return 10
	default:
		return 4
	}
}

func containsAnyToken(haystack string, needles ...string) bool {
	for _, n := range needles {
		if strings.Contains(haystack, n) {
			return true
		}
	}
	return false
}

func appendUniqueString(slice []string, val string) []string {
	val = strings.TrimSpace(val)
	if val == "" {
		return slice
	}
	for _, item := range slice {
		if strings.EqualFold(item, val) {
			return slice
		}
	}
	return append(slice, val)
}

func appendUniqueInt(slice []int, val int) []int {
	if val <= 0 {
		return slice
	}
	for _, item := range slice {
		if item == val {
			return slice
		}
	}
	return append(slice, val)
}
