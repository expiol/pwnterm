package tools

import (
	"archive/zip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/types"
)

func TestADTriageCertipyBloodHoundZipAndHashes(t *testing.T) {
	t.Setenv("PWNTERM_HOME", t.TempDir())
	work := t.TempDir()

	zipPath := filepath.Join(work, "bh_bundle.zip")
	zf, err := os.Create(zipPath)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(zf)

	certipyJSON := `{
  "Certificate Authorities": {
    "0": {
      "CA Name": "CORP-ROOT-CA",
      "User Specified SAN": "Enabled",
      "Web Enrollment": "Enabled",
      "Permissions": {
        "Access Rights": {
          "ManageCA": ["CORP.LOCAL\\Domain Users"]
        }
      }
    }
  },
  "Certificate Templates": {
    "0": {
      "Template Name": "VulnClientAuth",
      "Enabled": true,
      "Enrollee Supplies Subject": true,
      "Client Authentication": true,
      "Requires Manager Approval": false,
      "Authorized Signatures Required": 0,
      "Enrollment Rights": ["CORP.LOCAL\\Domain Users"],
      "Permissions": {
        "Object Control Permissions": {
          "WriteDaclPrincipals": ["CORP.LOCAL\\Authenticated Users"]
        }
      }
    }
  }
}`
	w1, _ := zw.Create("certipy.json")
	_, _ = w1.Write([]byte(certipyJSON))

	bhUsersJSON := `{
  "meta": {"type": "users"},
  "data": [
    {
      "Properties": {
        "name": "SVC_SQL@CORP.LOCAL",
        "enabled": true,
        "hasspn": true,
        "dontreqpreauth": true,
        "unconstraineddelegation": true,
        "isdc": false,
        "serviceprincipalnames": ["MSSQLSvc/sql01.corp.local:1433"]
      },
      "AllowedToAct": [{"PrincipalName": "WEB01$@CORP.LOCAL"}],
      "Aces": [{"RightName": "AddKeyCredentialLink", "PrincipalName": "CORP.LOCAL\\Domain Users"}]
    }
  ]
}`
	w2, _ := zw.Create("users.json")
	_, _ = w2.Write([]byte(bhUsersJSON))

	hashText := "$krb5tgs$23$*svc_sql$CORP.LOCAL$MSSQLSvc/sql01*$0123456789abcdef0123456789abcdef$fedcba9876543210\n" +
		"$krb5asrep$23$legacy_user@CORP.LOCAL:abcdef0123456789abcdef0123456789$112233445566\n"
	w3, _ := zw.Create("hashes.txt")
	_, _ = w3.Write([]byte(hashText))
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	_ = zf.Close()

	tool := newADTriageTool()
	args, _ := json.Marshal(map[string]any{"path": zipPath})
	res, err := tool.Call(context.Background(), args, &types.ToolContext{ToolUseId: "tu_ad"}, nil, nil, nil)
	if err != nil {
		t.Fatalf("ad_triage failed: %v", err)
	}
	outStr, _ := res.Output.(string)
	for _, wantRule := range []string{"ESC1", "ESC4", "ESC6", "ESC7", "ESC8", "AD-DELEG-UNCONSTRAINED", "AD-DELEG-RBCD", "AD-KRB-NOPREAUTH", "AD-KRB-USER-SPN", "AD-ACL-KEYCREDENTIALLINK"} {
		if !strings.Contains(outStr, wantRule) {
			t.Errorf("ad_triage output missing rule %s:\n%s", wantRule, outStr)
		}
	}
	if !strings.Contains(outStr, "13100") || !strings.Contains(outStr, "18200") {
		t.Errorf("ad_triage output missing hashcat modes 13100/18200:\n%s", outStr)
	}
	// Ensure full hash secret tail is masked, not echoed verbatim.
	if strings.Contains(outStr, "0123456789abcdef0123456789abcdef") {
		t.Errorf("ad_triage leaked unmasked Kerberos hash body:\n%s", outStr)
	}
}

func TestCloudAuditIAMK8sAndTFStateRedaction(t *testing.T) {
	pwnHome := t.TempDir()
	t.Setenv("PWNTERM_HOME", pwnHome)

	// Path guard must block PWNTERM_HOME.
	blockedFile := filepath.Join(pwnHome, "secret.json")
	_ = os.WriteFile(blockedFile, []byte(`{}`), 0o600)
	tool := newCloudAuditTool()
	badArgs, _ := json.Marshal(map[string]any{"path": blockedFile})
	if _, err := tool.Call(context.Background(), badArgs, nil, nil, nil, nil); err == nil {
		t.Fatal("cloud_audit failed to block sensitive PWNTERM_HOME path")
	}

	dir := t.TempDir()
	iamPolicy := `{
  "Version": "2012-10-17",
  "Statement": [
    {"Sid": "PassAndRun", "Effect": "Allow", "Action": ["iam:PassRole", "lambda:CreateFunction"], "Resource": "*"}
  ]
}`
	_ = os.WriteFile(filepath.Join(dir, "policy.json"), []byte(iamPolicy), 0o600)

	k8sYAML := `apiVersion: v1
kind: Pod
metadata:
  name: breakout-pod
spec:
  hostPID: true
  containers:
    - name: app
      securityContext:
        privileged: true
      volumeMounts:
        - mountPath: /var/run/docker.sock
          name: sock
  volumes:
    - name: sock
      hostPath:
        path: /var/run/docker.sock
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: secret-reader
rules:
  - apiGroups: [""]
    resources: ["secrets"]
    verbs: ["*"]
`
	_ = os.WriteFile(filepath.Join(dir, "manifest.yaml"), []byte(k8sYAML), 0o600)

	rawSecret := "superSecretDBPassword987654"
	tfState := fmt.Sprintf(`{
  "version": 4,
  "terraform_version": "1.8.0",
  "resources": [
    {
      "type": "aws_db_instance",
      "name": "prod",
      "instances": [
        {"attributes": {"master_password": %q, "password_arn": "arn:aws:secretsmanager:us-east-1:123:secret:ok"}}
      ]
    }
  ]
}`, rawSecret)
	_ = os.WriteFile(filepath.Join(dir, "terraform.tfstate"), []byte(tfState), 0o600)

	args, _ := json.Marshal(map[string]any{"path": dir})
	res, err := tool.Call(context.Background(), args, &types.ToolContext{ToolUseId: "tu_cloud"}, nil, nil, nil)
	if err != nil {
		t.Fatalf("cloud_audit failed: %v", err)
	}
	outStr, _ := res.Output.(string)
	for _, want := range []string{
		"IAM-PASSROLE-ESCALATION",
		"K8S-PRIVILEGED-CONTAINER",
		"K8S-HOST-NAMESPACE",
		"K8S-SENSITIVE-HOSTPATH",
		"K8S-RBAC-OVERPERMISSIVE",
		"TFSTATE-CLEARTEXT-SECRET",
	} {
		if !strings.Contains(outStr, want) {
			t.Errorf("cloud_audit missing rule %s:\n%s", want, outStr)
		}
	}
	if strings.Contains(outStr, rawSecret) {
		t.Fatalf("cloud_audit leaked raw tfstate secret %q:\n%s", rawSecret, outStr)
	}
	if strings.Contains(outStr, "password_arn") {
		t.Fatalf("cloud_audit falsely flagged _arn field as cleartext secret:\n%s", outStr)
	}
}

func TestBinTriageInspectsCurrentTestBinary(t *testing.T) {
	t.Setenv("PWNTERM_HOME", t.TempDir())
	exe, err := os.Executable()
	if err != nil {
		t.Skipf("os.Executable unavailable: %v", err)
	}
	tool := newBinTriageTool()
	args, _ := json.Marshal(map[string]any{"path": exe, "max_strings": 10})
	res, err := tool.Call(context.Background(), args, &types.ToolContext{ToolUseId: "tu_bin"}, nil, nil, nil)
	if err != nil {
		t.Fatalf("bin_triage failed on %s: %v", exe, err)
	}
	var parsed map[string]any
	if err := json.Unmarshal([]byte(res.Output.(string)), &parsed); err != nil {
		t.Fatalf("unmarshal bin_triage output: %v", err)
	}
	format, _ := parsed["format"].(string)
	if format != "Mach-O" && format != "ELF" && format != "PE" {
		t.Fatalf("unexpected binary format %q", format)
	}
	sections, _ := parsed["sections"].([]any)
	if len(sections) == 0 {
		t.Fatalf("expected non-empty sections in bin_triage report: %+v", parsed)
	}
}

func TestHTTPRaceProbeH2SinglePacketMultiStream(t *testing.T) {
	t.Setenv("PWNTERM_HOME", t.TempDir())
	var connCount atomic.Int32
	var reqCount atomic.Int32
	var redeemOnce atomic.Int32

	mux := http.NewServeMux()
	mux.HandleFunc("/api/coupon/redeem", func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		n := reqCount.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Proto-Major", fmt.Sprintf("%d", r.ProtoMajor))
		if redeemOnce.CompareAndSwap(0, 1) {
			w.WriteHeader(http.StatusOK)
			_, _ = fmt.Fprintf(w, `{"redeemed":true,"seq":%d,"echo":%q}`, n, string(body))
			return
		}
		w.WriteHeader(http.StatusConflict)
		_, _ = fmt.Fprintf(w, `{"redeemed":false,"seq":%d}`, n)
	})

	var remoteAddrs sync.Map
	var nonH2Requests atomic.Int32
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		remoteAddrs.Store(r.RemoteAddr, true)
		if r.ProtoMajor != 2 {
			nonH2Requests.Add(1)
		}
		connCount.Add(1)
		mux.ServeHTTP(w, r)
	})

	srv := httptest.NewUnstartedServer(handler)
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()

	store, err := platform.Open(filepath.Join(t.TempDir(), "platform.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	svc := platform.NewService(store)

	ctx := context.Background()
	task, err := store.CreateTask(ctx, platform.CreateTaskInput{
		Goal:  "H2 Race Probe Test",
		Scope: []string{"127.0.0.1"},
	})
	if err != nil {
		t.Fatal(err)
	}

	set := &platformToolset{service: svc, boundTaskID: task.ID}
	probe := newHTTPRaceProbeTool(set)
	rawArgs, _ := json.Marshal(map[string]any{
		"url":             srv.URL + "/api/coupon/redeem",
		"method":          "POST",
		"body":            `{"code":"SPRING2026"}`,
		"headers":         map[string]string{"Content-Type": "application/json"},
		"concurrency":     6,
		"protocol":        "h2_single_packet",
		"idempotency_key": "h2-race-1",
		"insecure":        true,
	})
	res, err := probe.Call(ctx, rawArgs, &types.ToolContext{ToolUseId: "tu_h2"}, nil, nil, nil)
	if err != nil {
		t.Fatalf("http_race_probe(h2_single_packet) failed: %v", err)
	}
	var payload map[string]any
	if err := json.Unmarshal([]byte(res.Output.(string)), &payload); err != nil {
		t.Fatalf("unmarshal race output: %v", err)
	}
	if payload["protocol_used"] != "h2_single_packet" {
		t.Fatalf("protocol_used = %v, want h2_single_packet", payload["protocol_used"])
	}
	uniqueConns := 0
	remoteAddrs.Range(func(_, _ any) bool {
		uniqueConns++
		return true
	})
	if uniqueConns != 1 {
		t.Fatalf("distinct TLS connections = %d, want 1 (true single-connection HTTP/2 multiplexing)", uniqueConns)
	}
	if nonH2 := nonH2Requests.Load(); nonH2 != 0 {
		t.Fatalf("expected all requests on HTTP/2, saw %d non-H2 requests", nonH2)
	}
	if got := reqCount.Load(); got != 6 {
		t.Fatalf("server saw %d requests, want 6", got)
	}
	if payload["responses_diverged"] != true {
		t.Fatalf("expected responses_diverged=true (1x 200 + 5x 409), got %+v", payload)
	}
	trfIDs, _ := payload["traffic_ids"].([]any)
	if len(trfIDs) != 6 {
		t.Fatalf("expected 6 recorded workspace traffic entries, got %d", len(trfIDs))
	}
}

func TestReportFindingCVSSVectorAndEpistemicFields(t *testing.T) {
	t.Setenv("PWNTERM_HOME", t.TempDir())
	store, err := platform.Open(filepath.Join(t.TempDir(), "platform.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	svc := platform.NewService(store)

	ctx := context.Background()
	task, err := store.CreateTask(ctx, platform.CreateTaskInput{
		Goal:  "CVSS Vector Test",
		Scope: []string{"api.example.com"},
	})
	if err != nil {
		t.Fatal(err)
	}

	pTools := NewPlatformToolsForTask(svc, "ses_test", task.ID)
	var rf types.Tool
	for _, tl := range pTools {
		if tl.Name() == "report_finding" {
			rf = tl
			break
		}
	}
	if rf == nil {
		t.Fatal("report_finding tool not found")
	}

	// Pass severity="critical" with a 6.5 medium CVSS vector — tool must deterministically align score=6.5 and severity="medium".
	args, _ := json.Marshal(map[string]any{
		"title":           "Cross-tenant order read",
		"severity":        "critical",
		"target":          "api.example.com",
		"cvss_vector":     "AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
		"counterevidence": []string{"Nonexistent order 999999 returned 404", "Cache-Control: no-store verified"},
		"assumptions":     "user_a and user_b belong to distinct tenants",
	})
	if _, err := rf.Call(ctx, args, &types.ToolContext{ToolUseId: "tu_rf"}, nil, nil, nil); err != nil {
		t.Fatalf("report_finding failed: %v", err)
	}

	findings, err := svc.Store().ListFindings(ctx, platform.FindingFilter{TaskID: task.ID, Limit: 10})
	if err != nil || len(findings) != 1 {
		t.Fatalf("ListFindings: len=%d err=%v", len(findings), err)
	}
	got := findings[0]
	if got.Severity != "medium" || got.CVSS != 6.5 {
		t.Fatalf("finding severity=%q cvss=%.1f, want medium / 6.5", got.Severity, got.CVSS)
	}
	if !strings.Contains(got.Counterevidence, "Nonexistent order 999999") {
		t.Fatalf("Counterevidence not persisted: %q", got.Counterevidence)
	}
	if got.Assumptions != "user_a and user_b belong to distinct tenants" {
		t.Fatalf("Assumptions not persisted: %q", got.Assumptions)
	}
}

func TestSecurityHardeningSymlinkGuardEnvStripAndHPACKCaps(t *testing.T) {
	pwnHome := t.TempDir()
	t.Setenv("PWNTERM_HOME", pwnHome)

	// 1. Directory-walk symlink pointing inside PWNTERM_HOME must be blocked (never read).
	secretState := filepath.Join(pwnHome, "leaked.tfstate")
	_ = os.WriteFile(secretState, []byte(`{"version":4,"terraform_version":"1.8.0","resources":[{"type":"aws_db","name":"x","instances":[{"attributes":{"password":"topSecretOperatorToken123"}}]}]}`), 0o600)

	auditDir := t.TempDir()
	_ = os.Symlink(secretState, filepath.Join(auditDir, "symlinked.tfstate"))
	ca := newCloudAuditTool()
	rawArgs, _ := json.Marshal(map[string]any{"path": auditDir})
	res, err := ca.Call(context.Background(), rawArgs, &types.ToolContext{ToolUseId: "tu_sym"}, nil, nil, nil)
	if err != nil {
		t.Fatalf("cloud_audit dir walk error: %v", err)
	}
	if strings.Contains(res.Output.(string), "TFSTATE-CLEARTEXT-SECRET") || strings.Contains(res.Output.(string), "topS") {
		t.Fatalf("symlink into PWNTERM_HOME bypassed audit directory-walk guard:\n%s", res.Output.(string))
	}

	// 2. CommandEnvironment must strip PWNTERM_AUDIT_HMAC_KEY from child processes.
	childEnv := CommandEnvironment([]string{"PATH=/usr/bin", "PWNTERM_AUDIT_HMAC_KEY=super-secret-hmac", "FOO=bar"})
	for _, entry := range childEnv {
		if strings.HasPrefix(strings.ToUpper(entry), "PWNTERM_AUDIT_HMAC_KEY=") {
			t.Fatalf("CommandEnvironment leaked PWNTERM_AUDIT_HMAC_KEY into subprocess env: %v", childEnv)
		}
	}

	// 3. HPACK decoder must reject 1-byte indexed header amplification bombs (>256 fields).
	dec := newHPACKDecoder(4096)
	bomb := make([]byte, 400)
	for i := range bomb {
		bomb[i] = 0x88 // indexed :status 200 (static table entry 8)
	}
	if _, derr := dec.decodeBlock(bomb); derr == nil {
		t.Fatal("HPACK decodeBlock failed to block >256-header indexed amplification")
	}
}
