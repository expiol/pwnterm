package browser

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/chromedp/cdproto/cdp"
	"github.com/chromedp/cdproto/dom"
	"github.com/chromedp/cdproto/runtime"
	"github.com/chromedp/chromedp"
)

const (
	// MaxUploadFiles is the largest number of local files one upload action may
	// attach to a file input.
	MaxUploadFiles = 8
	// MaxUploadTotalBytes bounds the combined size of the files in one upload.
	// The bound is checked before Chrome is launched or the input is touched.
	MaxUploadTotalBytes int64 = 64 << 20
	// MaxUploadPathLen bounds one caller-supplied path string.
	MaxUploadPathLen = 4096
)

// UploadFile describes one validated local file selected for upload. Path is
// the resolved real path (symlinks followed) passed to Chrome; Name is the
// basename. File contents are never stored in this struct, events or results.
type UploadFile struct {
	Name string `json:"name"`
	Path string `json:"path"`
	Size int64  `json:"size"`
}

// UploadResult is returned by Session.UploadFiles after the file input has
// been populated through the CDP DOM domain.
type UploadResult struct {
	Selector   string       `json:"selector"`
	Files      []UploadFile `json:"files"`
	FileCount  int          `json:"file_count"`
	TotalBytes int64        `json:"total_bytes"`
}

// ResolveUploadPaths validates caller-supplied upload paths and resolves them
// to absolute real file paths.
//
// Rules:
//   - At least one path and at most MaxUploadFiles paths; empty paths are
//     rejected. Duplicate resolved files are dropped (counted once).
//   - Relative paths are joined against cwd (the tool/workspace working
//     directory) and must stay inside it both lexically and after symlink
//     resolution. An empty cwd makes relative paths an error; use an absolute
//     path instead.
//   - Absolute paths are explicit caller intent and may point anywhere readable.
//   - The target must exist and be a regular file: directories and special
//     files are rejected; symlinks are followed to the real regular file.
//   - Combined size is bounded by MaxUploadTotalBytes.
//
// Only metadata is inspected here; file contents are read later by Chrome.
func ResolveUploadPaths(paths []string, cwd string) ([]UploadFile, error) {
	if len(paths) == 0 {
		return nil, fmt.Errorf("upload requires at least one path")
	}
	if len(paths) > MaxUploadFiles {
		return nil, fmt.Errorf("upload accepts at most %d files", MaxUploadFiles)
	}
	cwd = strings.TrimSpace(cwd)
	base := ""
	if cwd != "" {
		abs, err := filepath.Abs(cwd)
		if err != nil {
			return nil, fmt.Errorf("resolve working directory for upload: %w", err)
		}
		base = abs
		if real, err := filepath.EvalSymlinks(abs); err == nil {
			base = real
		}
	}

	out := make([]UploadFile, 0, len(paths))
	seen := make(map[string]bool, len(paths))
	var total int64
	for i, raw := range paths {
		p := strings.TrimSpace(raw)
		if p == "" {
			return nil, fmt.Errorf("upload path %d is empty", i+1)
		}
		if len(p) > MaxUploadPathLen {
			return nil, fmt.Errorf("upload path %d is longer than %d bytes", i+1, MaxUploadPathLen)
		}
		if strings.ContainsRune(p, 0) {
			return nil, fmt.Errorf("upload path %d contains a NUL byte", i+1)
		}
		relative := !filepath.IsAbs(p)
		candidate := p
		if relative {
			if base == "" {
				return nil, fmt.Errorf("upload path %q is relative but no working directory is available; pass an absolute path", p)
			}
			candidate = filepath.Join(base, p)
		}
		candidate = filepath.Clean(candidate)
		if relative && !pathWithin(base, candidate) {
			return nil, fmt.Errorf("upload path %q escapes the working directory; use an absolute path to upload files outside it", p)
		}
		real, err := filepath.EvalSymlinks(candidate)
		if err != nil {
			if os.IsNotExist(err) {
				return nil, fmt.Errorf("upload file %q does not exist", p)
			}
			return nil, fmt.Errorf("resolve upload file %q: %w", p, err)
		}
		if relative && !pathWithin(base, real) {
			return nil, fmt.Errorf("upload path %q resolves outside the working directory (symlink escape); use an absolute path to upload it", p)
		}
		info, err := os.Stat(real)
		if err != nil {
			return nil, fmt.Errorf("stat upload file %q: %w", p, err)
		}
		if !info.Mode().IsRegular() {
			return nil, fmt.Errorf("upload path %q is not a regular file", p)
		}
		if info.Size() > MaxUploadTotalBytes {
			return nil, fmt.Errorf("upload file %q is %d bytes, exceeds the %d-byte upload limit", p, info.Size(), MaxUploadTotalBytes)
		}
		if seen[real] {
			continue
		}
		total += info.Size()
		if total > MaxUploadTotalBytes {
			return nil, fmt.Errorf("upload total size exceeds the %d-byte limit", MaxUploadTotalBytes)
		}
		seen[real] = true
		out = append(out, UploadFile{Name: filepath.Base(real), Path: real, Size: info.Size()})
	}
	return out, nil
}

// pathWithin reports whether target is base or inside base (both cleaned
// absolute paths).
func pathWithin(base, target string) bool {
	rel, err := filepath.Rel(base, target)
	if err != nil {
		return false
	}
	return rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)))
}

// UploadFiles sets the files of the first <input type="file"> matching selector
// on the active tab using the raw CDP DOM command DOM.setFileInputFiles. It
// rejects selectors that match nothing, non-file inputs, and multi-file
// selection on inputs without the `multiple` attribute. Paths must be absolute
// local file paths; tool callers should resolve workspace-relative paths with
// ResolveUploadPaths first. Chrome reads the files; their contents are never
// copied into events, results or error messages.
//
// The node is located with Runtime.evaluate + DOM.requestNode instead of
// DOM.getDocument + DOM.querySelector: calling DOM.getDocument directly
// replaces chromedp's cached child-node list with the requested depth and can
// make later chromedp selectors (Click/Type/SendKeys) wait forever on nodes
// that are no longer tracked.
func (s *Session) UploadFiles(selector string, paths []string) (UploadResult, error) {
	sel := strings.TrimSpace(selector)
	if sel == "" {
		return UploadResult{}, fmt.Errorf("upload selector is required")
	}
	files, err := ResolveUploadPaths(paths, "")
	if err != nil {
		return UploadResult{}, err
	}
	abs := make([]string, 0, len(files))
	for _, f := range files {
		abs = append(abs, f.Path)
	}
	res := UploadResult{Selector: sel, Files: files, FileCount: len(files)}
	for _, f := range files {
		res.TotalBytes += f.Size
	}

	// A CSS selector is embedded as a JSON string literal so quoting is safe for
	// arbitrary selectors (quotes, backslashes, attribute selectors).
	selJSON, err := json.Marshal(sel)
	if err != nil {
		return UploadResult{}, fmt.Errorf("encode selector: %w", err)
	}
	expr := "document.querySelector(" + string(selJSON) + ")"
	err = s.withActiveTab(func(tab *Tab) error {
		return s.runTabLocked(tab, defaultActionTimeout, chromedp.ActionFunc(func(ctx context.Context) error {
			obj, ex, err := runtime.Evaluate(expr).Do(ctx)
			if err != nil {
				return fmt.Errorf("query selector %q: %w (if the page is still loading, call action=wait for the selector first)", sel, err)
			}
			if ex != nil {
				return fmt.Errorf("invalid selector %q: %s", sel, clipString(ex.Text, 200))
			}
			if obj == nil || obj.ObjectID == "" {
				return fmt.Errorf("selector %q matched no element", sel)
			}
			nodeID, err := dom.RequestNode(obj.ObjectID).Do(ctx)
			if err != nil {
				return fmt.Errorf("resolve selector %q to a DOM node: %w", sel, err)
			}
			if nodeID == 0 {
				return fmt.Errorf("selector %q matched no element", sel)
			}
			desc, err := dom.DescribeNode().WithNodeID(nodeID).Do(ctx)
			if err != nil {
				return fmt.Errorf("describe selector %q: %w", sel, err)
			}
			if err := checkFileInputNode(desc, len(abs)); err != nil {
				return fmt.Errorf("selector %q: %w", sel, err)
			}
			if err := dom.SetFileInputFiles(abs).WithNodeID(nodeID).Do(ctx); err != nil {
				return fmt.Errorf("set input files: %w", err)
			}
			return nil
		}))
	})
	if err != nil {
		return UploadResult{}, err
	}
	return res, nil
}

// checkFileInputNode verifies the node is an <input type="file"> and, when
// more than one file is supplied, that the input accepts multiple files.
func checkFileInputNode(node *cdp.Node, fileCount int) error {
	if node == nil {
		return fmt.Errorf("selector matched no node")
	}
	name := strings.ToUpper(strings.TrimSpace(node.NodeName))
	if name != "INPUT" {
		return fmt.Errorf("matched <%s>, not an <input type=\"file\">", strings.ToLower(strings.TrimSpace(node.NodeName)))
	}
	attrs := map[string]string{}
	for i := 0; i+1 < len(node.Attributes); i += 2 {
		attrs[strings.ToLower(node.Attributes[i])] = node.Attributes[i+1]
	}
	if !strings.EqualFold(strings.TrimSpace(attrs["type"]), "file") {
		return fmt.Errorf("matched <input type=%q>, not an <input type=\"file\">", attrs["type"])
	}
	if fileCount > 1 {
		if _, ok := attrs["multiple"]; !ok {
			return fmt.Errorf("input does not accept multiple files (missing `multiple` attribute); upload one file at a time")
		}
	}
	return nil
}
