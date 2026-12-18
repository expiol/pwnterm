package platform

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"strings"
	"testing"
)

func TestFindingsCSVAndBundle(t *testing.T) {
	ctx := context.Background()
	store := newTestStore(t)
	service := NewService(store)

	task, err := store.CreateTask(ctx, CreateTaskInput{Goal: "export", Name: "报告/导出:测试"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.CreateFinding(ctx, Finding{
		TaskID: task.ID, Title: "=HYPERLINK(\"http://evil\")", Severity: "high",
		Target: "example.com", Description: "包含,逗号与\"引号\"", Remediation: "修复",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.CreateFinding(ctx, Finding{
		TaskID: task.ID, Title: "SQL 注入", Severity: "critical", Description: "line1\nline2",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.CreateFinding(ctx, Finding{
		TaskID: task.ID, Title: "<img src=x onerror=alert(1)>", Severity: "low",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.UpsertAsset(ctx, Asset{TaskID: task.ID, Type: AssetDomain, Value: "example.com", Tech: []string{"nginx", "php"}}); err != nil {
		t.Fatal(err)
	}

	data, err := service.FindingsCSV(ctx, task.ID)
	if err != nil {
		t.Fatalf("findings csv: %v", err)
	}
	if !bytes.HasPrefix(data, []byte("\uFEFF")) {
		t.Fatal("CSV should start with a UTF-8 BOM")
	}
	records, err := csv.NewReader(bytes.NewReader(bytes.TrimPrefix(data, []byte("\uFEFF")))).ReadAll()
	if err != nil {
		t.Fatalf("parse csv: %v", err)
	}
	if len(records) != 4 {
		t.Fatalf("records = %d, want 4", len(records))
	}
	if len(records[0]) != 15 {
		t.Fatalf("header columns = %d, want 15", len(records[0]))
	}
	injected := false
	for _, record := range records[1:] {
		if strings.HasPrefix(record[1], "'=") {
			injected = true
		}
	}
	if !injected {
		t.Fatal("spreadsheet formula should be neutralised with a leading quote")
	}

	name, bundle, err := service.ExportBundle(ctx, task.ID)
	if err != nil {
		t.Fatalf("bundle: %v", err)
	}
	if !strings.HasSuffix(name, ".zip") || strings.ContainsAny(name, "/\\:*?\"<>|") {
		t.Fatalf("bundle filename not sanitized: %q", name)
	}
	reader, err := zip.NewReader(bytes.NewReader(bundle), int64(len(bundle)))
	if err != nil {
		t.Fatalf("open zip: %v", err)
	}
	files := map[string][]byte{}
	for _, file := range reader.File {
		rc, err := file.Open()
		if err != nil {
			t.Fatal(err)
		}
		var buf bytes.Buffer
		_, _ = buf.ReadFrom(rc)
		_ = rc.Close()
		files[file.Name] = buf.Bytes()
	}
	for _, want := range []string{"report.md", "report.html", "findings.csv", "assets.csv", "activity.json", "task.json"} {
		if _, ok := files[want]; !ok {
			t.Fatalf("bundle missing %s (have %v)", want, keysOf(files))
		}
	}
	if !strings.Contains(string(files["report.md"]), "SQL 注入") {
		t.Fatal("report should include findings")
	}
	if !strings.Contains(string(files["task.json"]), task.ID) {
		t.Fatal("task.json should include the task")
	}
	if !strings.Contains(string(files["report.html"]), "SQL 注入") {
		t.Fatal("html report should include findings")
	}
	if !strings.Contains(string(files["report.html"]), "&lt;img src=x") {
		t.Fatal("html report should escape markup in finding titles")
	}
	if strings.Contains(string(files["report.html"]), "<img src=x onerror") {
		t.Fatal("raw markup leaked into the html report")
	}
}

func keysOf(m map[string][]byte) []string {
	out := make([]string, 0, len(m))
	for key := range m {
		out = append(out, key)
	}
	return out
}

func TestEvidenceBundleIncludesTrafficArtifactsAndManifest(t *testing.T) {
	ctx := context.Background()
	store := newTestStore(t)
	service := NewService(store)
	task, err := store.CreateTask(ctx, CreateTaskInput{Goal: "evidence bundle", Name: "Evidence Task"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.UpsertAsset(ctx, Asset{TaskID: task.ID, Type: AssetDomain, Value: "evidence.example.test"}); err != nil {
		t.Fatal(err)
	}
	tr, err := store.AddTraffic(ctx, Traffic{
		TaskID:          task.ID,
		Method:          "POST",
		URL:             "http://evidence.example.test/api/upload?token=secret",
		Path:            "/api/upload",
		StatusCode:      201,
		RequestHeaders:  "Content-Type: application/json\nAuthorization: Bearer super-secret\nX-Pwnterm-Capture-Truncated: true\nX-Pwnterm-Original-Bytes: 409600",
		RequestBody:     `{"captured":"prefix"}`,
		ResponseHeaders: "Content-Type: application/json\nX-Pwnterm-Capture-Truncated: true",
		ResponseBody:    `{"ok":true,"id":42}`,
		Source:          "egress_proxy",
	})
	if err != nil {
		t.Fatalf("AddTraffic: %v", err)
	}
	artifact, err := store.SaveArtifact(ctx, Artifact{TaskID: task.ID, ToolName: "Bash", Kind: "raw_output"}, []byte("raw artifact bytes for evidence"))
	if err != nil {
		t.Fatalf("SaveArtifact: %v", err)
	}

	name, bundle, err := service.ExportBundle(ctx, task.ID)
	if err != nil {
		t.Fatalf("ExportBundle: %v", err)
	}
	if !strings.HasSuffix(name, ".zip") {
		t.Fatalf("name = %q, want .zip", name)
	}
	reader, err := zip.NewReader(bytes.NewReader(bundle), int64(len(bundle)))
	if err != nil {
		t.Fatalf("open zip: %v", err)
	}
	files := map[string][]byte{}
	for _, file := range reader.File {
		rc, err := file.Open()
		if err != nil {
			t.Fatal(err)
		}
		var buf bytes.Buffer
		_, _ = buf.ReadFrom(rc)
		_ = rc.Close()
		files[file.Name] = buf.Bytes()
	}
	for _, want := range []string{
		"report.md", "report.html", "findings.csv", "findings.json", "assets.csv", "assets.json",
		"traffic.json", "evidence.json", "activity.json", "task.json", "artifacts/index.json",
		"manifest.json", "sha256sums.txt", "artifacts/" + artifact.SHA256 + ".blob",
	} {
		if _, ok := files[want]; !ok {
			t.Fatalf("evidence bundle missing %s (have %v)", want, keysOf(files))
		}
	}
	var trafficList []Traffic
	if err := json.Unmarshal(files["traffic.json"], &trafficList); err != nil {
		t.Fatalf("traffic.json decode: %v", err)
	}
	if len(trafficList) != 1 || trafficList[0].ID != tr.ID || trafficList[0].Path != "/api/upload" {
		t.Fatalf("traffic.json = %+v, want recorded exchange", trafficList)
	}
	if !strings.Contains(trafficList[0].ResponseHeaders, "X-Pwnterm-Capture-Truncated: true") {
		t.Fatalf("truncation marker lost in traffic.json: %q", trafficList[0].ResponseHeaders)
	}
	if string(files["artifacts/"+artifact.SHA256+".blob"]) != "raw artifact bytes for evidence" {
		t.Fatalf("artifact blob content mismatch: %q", files["artifacts/"+artifact.SHA256+".blob"])
	}

	var manifest evidenceBundleManifest
	if err := json.Unmarshal(files["manifest.json"], &manifest); err != nil {
		t.Fatalf("manifest.json decode: %v", err)
	}
	if manifest.SchemaVersion != EvidenceBundleSchemaVersion || manifest.TaskID != task.ID {
		t.Fatalf("manifest header = %+v", manifest)
	}
	if manifest.TrafficCount != 1 || manifest.ArtifactCount != 1 {
		t.Fatalf("manifest counts traffic=%d artifacts=%d, want 1/1", manifest.TrafficCount, manifest.ArtifactCount)
	}
	if len(manifest.Files) == 0 {
		t.Fatal("manifest has no files")
	}
	manifestPaths := map[string]bool{}
	for _, entry := range manifest.Files {
		manifestPaths[entry.Path] = true
		data, ok := files[entry.Path]
		if !ok {
			t.Fatalf("manifest references missing file %q", entry.Path)
		}
		if entry.SizeBytes != len(data) {
			t.Fatalf("manifest size for %s = %d, actual %d", entry.Path, entry.SizeBytes, len(data))
		}
		if entry.SHA256 != sha256Hex(data) {
			t.Fatalf("manifest SHA-256 for %s = %s, actual %s", entry.Path, entry.SHA256, sha256Hex(data))
		}
	}
	// Every payload file must be covered by both manifest and sha256sums.txt.
	sums := map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(string(files["sha256sums.txt"])), "\n") {
		parts := strings.SplitN(line, "  ", 2)
		if len(parts) != 2 {
			t.Fatalf("malformed sha256sums line %q", line)
		}
		sums[parts[1]] = parts[0]
	}
	for path, data := range files {
		if path == "manifest.json" || path == "sha256sums.txt" {
			continue
		}
		if !manifestPaths[path] {
			t.Fatalf("file %s missing from manifest", path)
		}
		if sums[path] != sha256Hex(data) {
			t.Fatalf("sha256sums hash for %s = %q, actual %s", path, sums[path], sha256Hex(data))
		}
	}
}
