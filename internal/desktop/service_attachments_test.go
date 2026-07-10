package desktop

import (
	"os"
	"path/filepath"
	"testing"
)

func TestReadAttachmentBytesEnforcesLimit(t *testing.T) {
	path := filepath.Join(t.TempDir(), "blob.bin")
	payload := make([]byte, 1024)
	if err := os.WriteFile(path, payload, 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	got, err := readAttachmentBytes(path, 1024)
	if err != nil {
		t.Fatalf("readAttachmentBytes(limit=1024) error = %v", err)
	}
	if len(got) != 1024 {
		t.Fatalf("read %d bytes, want 1024", len(got))
	}

	if _, err := readAttachmentBytes(path, 1023); err == nil {
		t.Fatal("readAttachmentBytes(limit=1023) = nil error, want over-limit rejection")
	}
}

func TestAttachmentWithFileInfoIgnoresClientSize(t *testing.T) {
	path := filepath.Join(t.TempDir(), "note.txt")
	if err := os.WriteFile(path, make([]byte, 100), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	// A client that under-reports Size must not override the real on-disk size.
	item, err := attachmentWithFileInfo(ChatAttachment{Path: path, Size: 1})
	if err != nil {
		t.Fatalf("attachmentWithFileInfo error = %v", err)
	}
	if item.Size != 100 {
		t.Fatalf("prepared size = %d, want 100 (real stat size)", item.Size)
	}
}
