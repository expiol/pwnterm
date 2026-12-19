package drone

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/expiol/pwnterm/internal/browser"
	"github.com/expiol/pwnterm/internal/fleet"
)

func TestRemoteDownloadPayloadBoundsAndNoPaths(t *testing.T) {
	dir := t.TempDir()
	body := "remote download payload body"
	path := filepath.Join(dir, "report.txt")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	s := &droneBrowserSession{id: "br_transfer_1"}
	payload, err := remoteDownloadPayload(s, nil, browser.DownloadBatch{
		Dir: dir,
		Files: []browser.DownloadFile{{
			Name: "report.txt", Path: path, Size: int64(len(body)),
		}},
		Count: 1, TotalBytes: int64(len(body)),
	}, "downloaded")
	if err != nil {
		t.Fatalf("remoteDownloadPayload: %v", err)
	}
	if payload["dir"] != nil {
		t.Fatalf("payload exposed drone dir: %v", payload["dir"])
	}
	if payload["count"] != 1 || payload["total_bytes"] != int64(len(body)) || payload["status"] != "downloaded" {
		t.Fatalf("payload summary = %v", payload)
	}
	files, _ := payload["files"].([]map[string]any)
	if len(files) != 1 {
		t.Fatalf("files = %#v", payload["files"])
	}
	f := files[0]
	if f["name"] != "report.txt" || f["path"] != nil || f["dir"] != nil || f["sha256"] == "" {
		t.Fatalf("file metadata = %v", f)
	}
	if data, ok := f["data"].([]byte); !ok || string(data) != body {
		t.Fatalf("file data = %#v, want body", f["data"])
	}

	// An over-cap transfer fails explicitly before reading the file; the file
	// remains on the drone and is not truncated/partially returned.
	tooBig := filepath.Join(dir, "big.bin")
	if err := os.WriteFile(tooBig, []byte("x"), 0o600); err != nil {
		t.Fatalf("write big: %v", err)
	}
	_, err = remoteDownloadPayload(s, nil, browser.DownloadBatch{
		Files: []browser.DownloadFile{{
			Name: "big.bin", Path: tooBig, Size: fleet.MaxRemoteBrowserTransferBytes + 1,
		}},
		Count: 1, TotalBytes: fleet.MaxRemoteBrowserTransferBytes + 1,
	}, "downloaded")
	if err == nil || !strings.Contains(err.Error(), "exceeds the") {
		t.Fatalf("over-cap download error = %v, want explicit exceeds-the-cap error", err)
	}
	if _, statErr := os.Stat(tooBig); statErr != nil {
		t.Fatalf("over-cap file should remain on the drone temp dir: %v", statErr)
	}
	// More files than the per-transfer cap are rejected.
	many := make([]browser.DownloadFile, 0, fleet.MaxRemoteBrowserTransferFiles+1)
	for i := 0; i < fleet.MaxRemoteBrowserTransferFiles+1; i++ {
		many = append(many, browser.DownloadFile{Name: "f", Path: path, Size: 1})
	}
	if _, err := remoteDownloadPayload(s, nil, browser.DownloadBatch{Files: many}, "downloaded"); err == nil || !strings.Contains(err.Error(), "remote transfer limit") {
		t.Fatalf("too-many-files download error = %v, want remote transfer limit", err)
	}
}

func TestRemoteUploadValidationAndSessionStagingCleanup(t *testing.T) {
	d := &Drone{}
	s := &droneBrowserSession{id: "br_upload_1"}
	cases := []struct {
		name string
		req  fleet.RemoteBrowserActionRequest
		want string
	}{
		{name: "missing selector", req: fleet.RemoteBrowserActionRequest{Files: []fleet.RemoteBrowserUploadFile{{Name: "a.txt", Data: []byte("x")}}}, want: "requires selector"},
		{name: "no files", req: fleet.RemoteBrowserActionRequest{Selector: "#f"}, want: "at least one file"},
		{name: "invalid name slash", req: fleet.RemoteBrowserActionRequest{Selector: "#f", Files: []fleet.RemoteBrowserUploadFile{{Name: "../a.txt", Data: []byte("x")}}}, want: "file name is invalid"},
		{name: "empty name", req: fleet.RemoteBrowserActionRequest{Selector: "#f", Files: []fleet.RemoteBrowserUploadFile{{Name: " ", Data: []byte("x")}}}, want: "file name is invalid"},
		{name: "too many files", req: fleet.RemoteBrowserActionRequest{Selector: "#f", Files: makeUploadFiles(fleet.MaxRemoteBrowserTransferFiles + 1)}, want: "at most"},
		{name: "over cap", req: fleet.RemoteBrowserActionRequest{Selector: "#f", Files: []fleet.RemoteBrowserUploadFile{{Name: "a.txt", Data: make([]byte, fleet.MaxRemoteBrowserTransferBytes+1)}}}, want: "remote transfer limit"},
	}
	for _, tc := range cases {
		_, err := d.execRemoteBrowserUpload(s, nil, &tc.req)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: error = %v, want substring %q", tc.name, err, tc.want)
		}
	}
	if s.uploadDir != "" || s.uploadBytes != 0 {
		t.Fatalf("rejected uploads staged files: dir=%q bytes=%d", s.uploadDir, s.uploadBytes)
	}

	// Session teardown removes the staged upload dir (files must stay readable
	// until then because Chrome may lazily read them after UploadFiles returns).
	dir := t.TempDir()
	nested := filepath.Join(dir, "u1", "f0")
	if err := os.MkdirAll(nested, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(nested, "a.txt"), []byte("x"), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	s.uploadDir = dir
	if err := teardownDroneBrowserSession(s); err != nil {
		t.Fatalf("teardown: %v", err)
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("upload staging dir survived teardown: %v", err)
	}
}

func makeUploadFiles(n int) []fleet.RemoteBrowserUploadFile {
	out := make([]fleet.RemoteBrowserUploadFile, 0, n)
	for i := 0; i < n; i++ {
		out = append(out, fleet.RemoteBrowserUploadFile{Name: "f", Data: []byte("x")})
	}
	return out
}

func TestValidRemoteBrowserActionParity(t *testing.T) {
	for _, action := range []string{
		"navigate", "snapshot", "wait", "scroll", "storage", "dom", "click", "type", "press",
		"evaluate", "screenshot", "tabs", "new_tab", "switch_tab", "close_tab", "cookies",
		"cookie_set", "cookie_delete", "close", "dialog", "console", "console_clear",
		"har", "har_clear", "upload", "download", "downloads", "download_wait",
		"click_at", "type_text", "dialog_auto",
	} {
		if !validRemoteBrowserAction(action) {
			t.Errorf("validRemoteBrowserAction(%q) = false, want true", action)
		}
	}
	for _, action := range []string{"open", "profiles", "profile_delete", "list", "annotations", "bogus", ""} {
		if validRemoteBrowserAction(action) {
			t.Errorf("validRemoteBrowserAction(%q) = true, want false", action)
		}
	}
}
