package drone

import (
	"context"
	"net"
	"net/http"
	"os"
	"os/exec"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/expiol/pwnterm/internal/browser"
	"github.com/expiol/pwnterm/internal/fleet"
	"github.com/expiol/pwnterm/internal/platform"
)

var knownTools = []string{
	"nmap", "nuclei", "subfinder", "httpx", "ffuf", "gobuster", "curl",
	"python3", "python", "ssh", "dig", "nc", "ncat", "socat", "chisel",
	"sqlmap", "dirsearch", "masscan", "rustscan", "wpscan", "nikto", "wget",
	"openssl", "tcpdump", "tshark", "jq", "git", "docker", "kubectl",
}

// ProbeProfile inspects the local host and returns a fully-populated
// platform.RuntimeNode for the drone's hello/heartbeat frames.
func ProbeProfile(cfg Config) platform.RuntimeNode {
	host, _ := os.Hostname()
	id := strings.TrimSpace(cfg.ID)
	if id == "" {
		id = "rt_" + sanitize(host)
	}
	name := strings.TrimSpace(cfg.Name)
	if name == "" {
		name = host
	}
	if name == "" {
		name = id
	}
	role := fleet.NormalizeRole(cfg.Role)
	if role == "" || role == fleet.RoleWorker {
		role = inferRole()
	}
	osArch := runtime.GOOS + "/" + runtime.GOARCH
	transport := fleet.TransportWS
	if cfg.Stdio {
		transport = fleet.TransportSSHStdio
	}
	capabilities := []string{"drone_v1", "exec_v1", "http_v1", "session_v1", "listener_v1", "relay_v1"}
	chrome := strings.TrimSpace(cfg.BrowserChromePath)
	if chrome == "" {
		chrome = browser.FindChromeExecutable()
	}
	if chrome != "" {
		capabilities = append(capabilities, "browser_v1")
	}
	return platform.RuntimeNode{
		ID:            id,
		Name:          name,
		Hostname:      host,
		OSArch:        osArch,
		Cwd:           cfg.Cwd,
		Status:        "online",
		Capabilities:  capabilities,
		Role:          role,
		Tags:          append([]string(nil), cfg.Tags...),
		EgressIP:      detectPublicIP(cfg.PublicIPURL),
		InternalCIDRs: detectInternalCIDRs(),
		Tools:         detectTools(),
		Transport:     transport,
		LastSeenAt:    time.Now(),
	}
}

func sanitize(raw string) string {
	raw = strings.ToLower(strings.TrimSpace(raw))
	var b strings.Builder
	for _, r := range raw {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		} else if r == '.' {
			b.WriteRune('-')
		}
	}
	s := strings.Trim(b.String(), "-_")
	if s == "" {
		s = "local"
	}
	if len(s) > 28 {
		s = s[:28]
	}
	return s
}

func inferRole() string {
	tools := detectTools()
	switch {
	case hasAny(tools, "nmap", "subfinder", "httpx", "nuclei", "masscan", "rustscan"):
		return fleet.RoleRecon
	case hasAny(tools, "sqlmap", "ffuf", "dirsearch", "wpscan", "nikto", "gobuster"):
		return fleet.RoleVerify
	case hasAny(tools, "chisel", "socat", "nc", "ncat"):
		return fleet.RoleRelay
	default:
		return fleet.RoleWorker
	}
}

func hasAny(hay []string, needles ...string) bool {
	set := make(map[string]bool, len(hay))
	for _, h := range hay {
		set[h] = true
	}
	for _, n := range needles {
		if set[n] {
			return true
		}
	}
	return false
}

// detectInternalCIDRs returns non-loopback RFC1918 / ULA interface networks.
func detectInternalCIDRs() []string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var out []string
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			var ip net.IP
			switch v := a.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}
			if ip == nil {
				continue
			}
			if ip.IsLoopback() || ip.IsLinkLocalUnicast() {
				continue
			}
			if isPrivateOrULA(ip) {
				out = append(out, cidrString(a))
			}
		}
	}
	sort.Strings(out)
	return out
}

func isPrivateOrULA(ip net.IP) bool {
	if ip4 := ip.To4(); ip4 != nil {
		return ip4.IsPrivate()
	}
	// IPv6 ULA is fc00::/7.
	return len(ip) == net.IPv6len && ip[0]&0xfe == 0xfc
}

func cidrString(a net.Addr) string {
	switch v := a.(type) {
	case *net.IPNet:
		return v.String()
	case *net.IPAddr:
		ones := 128
		if v.IP.To4() != nil {
			ones = 32
		}
		return (&net.IPNet{IP: v.IP, Mask: net.CIDRMask(ones, ones)}).String()
	}
	return a.String()
}

func detectTools() []string {
	var out []string
	seen := map[string]bool{}
	for _, tool := range knownTools {
		if _, err := exec.LookPath(tool); err == nil && !seen[tool] {
			out = append(out, tool)
			seen[tool] = true
		}
	}
	sort.Strings(out)
	return out
}

// detectPublicIP probes outbound egress IP with a very short timeout so
// airgapped/offline drones never hang on startup.
func detectPublicIP(override string) string {
	url := strings.TrimSpace(override)
	if url == "" {
		url = "https://api.ipify.org"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return ""
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	buf := make([]byte, 64)
	n, _ := resp.Body.Read(buf)
	ip := strings.TrimSpace(string(buf[:n]))
	if net.ParseIP(ip) == nil {
		return ""
	}
	return ip
}
