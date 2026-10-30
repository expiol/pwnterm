package platform

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/csv"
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
