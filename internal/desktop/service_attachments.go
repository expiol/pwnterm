package desktop

import (
	"archive/zip"
	"autopentest-go/internal/api"
	"bytes"
	"context"
	"crypto/sha1"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"mime"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"
)

func prepareChatAttachments(settings AppSettings, attachments []ChatAttachment) ([]preparedAttachment, []api.ContentBlock, string, error) {
	if len(attachments) == 0 {
		return nil, nil, "", nil
	}
	multimodal := modelSupportsAttachments(settings)
	prepared := make([]preparedAttachment, 0, len(attachments))
	blocks := make([]api.ContentBlock, 0, len(attachments))
	var text strings.Builder

	for _, attachment := range attachments {
		item, err := prepareChatAttachment(settings, attachment, multimodal)
		if err != nil {
			return nil, nil, "", err
		}
		prepared = append(prepared, item)
		blocks = append(blocks, item.Blocks...)
		if item.Text != "" {
			if text.Len() == 0 {
				text.WriteString("<uploaded_files>\n")
			}
			text.WriteString(item.Text)
			if !strings.HasSuffix(item.Text, "\n") {
				text.WriteString("\n")
			}
		}
	}
	if text.Len() > 0 {
		text.WriteString("</uploaded_files>")
	}
	return prepared, blocks, text.String(), nil
}

func prepareChatAttachment(settings AppSettings, attachment ChatAttachment, multimodal bool) (preparedAttachment, error) {
	item, err := attachmentWithFileInfo(attachment)
	if err != nil {
		return item, err
	}
	if item.Size > maxAttachmentBytes {
		item.Notice = fmt.Sprintf("文件超过 %s，未上传。", formatBytes(item.Size))
		item.Mode = "skipped"
		item.Supported = false
		return item, nil
	}

	data, err := readAttachmentBytes(item.Path, maxAttachmentBytes)
	if err != nil {
		return item, fmt.Errorf("failed to read attachment %s: %w", item.Name, err)
	}
	item.MimeType = detectAttachmentMime(item.Path, item.MimeType, data)

	switch {
	case isImageMime(item.MimeType):
		if multimodal {
			encoded := base64.StdEncoding.EncodeToString(data)
			item.Blocks = append(item.Blocks, providerImageBlock(settings.Provider, item.MimeType, encoded))
			item.Mode = "multimodal"
			item.Supported = true
		} else {
			extracted, extractErr := extractImageText(item.Path)
			if extractErr != nil || strings.TrimSpace(extracted) == "" {
				if extractErr != nil {
					item.Notice = fmt.Sprintf("图片 OCR 解析失败：%s", extractErr.Error())
				} else {
					item.Notice = "图片 OCR 未解析出文本。"
				}
				item.Mode = "unsupported"
				break
			}
			item.Text = formatAttachmentText(item, truncateRunes(extracted, maxExtractedAttachmentChars))
			item.Mode = "text"
			item.Supported = true
		}
	case isPDFMime(item.MimeType, item.Path):
		if multimodal {
			encoded := base64.StdEncoding.EncodeToString(data)
			item.Blocks = append(item.Blocks, providerPDFBlock(settings.Provider, item.Name, item.MimeType, encoded))
			item.Mode = "multimodal"
			item.Supported = true
		} else {
			extracted, extractErr := extractPDFText(item.Path)
			if extractErr != nil || strings.TrimSpace(extracted) == "" {
				if extractErr != nil {
					item.Notice = fmt.Sprintf("PDF 文本解析失败：%s", extractErr.Error())
				} else {
					item.Notice = "PDF 未解析出文本。"
				}
				item.Mode = "unsupported"
				break
			}
			item.Text = formatAttachmentText(item, truncateRunes(extracted, maxExtractedAttachmentChars))
			item.Mode = "text"
			item.Supported = true
		}
	case isOfficeOpenXMLAttachment(item.Path):
		extracted, extractErr := extractOfficeOpenXMLText(item.Path)
		if extractErr != nil || strings.TrimSpace(extracted) == "" {
			if extractErr != nil {
				item.Notice = fmt.Sprintf("Office 文档解析失败：%s", extractErr.Error())
			} else {
				item.Notice = "Office 文档未解析出文本。"
			}
			item.Mode = "unsupported"
			break
		}
		item.Text = formatAttachmentText(item, truncateRunes(extracted, maxExtractedAttachmentChars))
		item.Mode = "text"
		item.Supported = true
	case isTextAttachment(item.MimeType, item.Path, data):
		if len(data) > maxTextAttachmentBytes {
			data = data[:maxTextAttachmentBytes]
			item.Notice = fmt.Sprintf("文本文件超过 %s，已截取前 %s。", formatBytes(item.Size), formatBytes(maxTextAttachmentBytes))
		}
		content := sanitizeAttachmentText(data)
		if strings.TrimSpace(content) == "" {
			item.Notice = "文本文件为空或无法解码。"
			item.Mode = "unsupported"
			break
		}
		item.Text = formatAttachmentText(item, truncateRunes(content, maxExtractedAttachmentChars))
		item.Mode = "text"
		item.Supported = true
	default:
		item.Notice = "当前文件类型无法直接解析；请使用支持该格式的多模态模型，或转换为文本后上传。"
		item.Mode = "unsupported"
	}
	return item, nil
}

func attachmentWithFileInfo(attachment ChatAttachment) (preparedAttachment, error) {
	path := strings.TrimSpace(attachment.Path)
	if path == "" {
		return preparedAttachment{}, fmt.Errorf("attachment path is required")
	}
	info, err := os.Stat(path)
	if err != nil {
		return preparedAttachment{}, fmt.Errorf("failed to stat attachment %s: %w", path, err)
	}
	if info.IsDir() {
		return preparedAttachment{}, fmt.Errorf("attachment is a directory: %s", path)
	}
	name := strings.TrimSpace(attachment.Name)
	if name == "" {
		name = filepath.Base(path)
	}
	// Always trust the on-disk size from Stat rather than the client-provided
	// value; a small claimed size must never let an oversized file through the
	// gate below.
	size := info.Size()
	return preparedAttachment{
		Input:    attachment,
		Path:     path,
		Name:     name,
		MimeType: strings.TrimSpace(attachment.MimeType),
		Size:     size,
	}, nil
}

// readAttachmentBytes reads a file into memory but never more than limit bytes.
// It reads one byte past the limit so a file that grew past the stat-based size
// gate (a TOCTOU size bypass) is rejected instead of being loaded wholesale.
func readAttachmentBytes(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("attachment exceeds %d bytes", limit)
	}
	return data, nil
}

func describeAttachmentPath(path string) (ChatAttachment, error) {
	info, err := os.Stat(path)
	if err != nil {
		return ChatAttachment{}, err
	}
	if info.IsDir() {
		return ChatAttachment{}, fmt.Errorf("directories are not supported")
	}
	return ChatAttachment{
		ID:       stableAttachmentID(path),
		Path:     path,
		Name:     filepath.Base(path),
		MimeType: detectAttachmentMime(path, "", nil),
		Size:     info.Size(),
	}, nil
}

func providerImageBlock(provider, mediaType, encoded string) api.ContentBlock {
	if strings.EqualFold(provider, api.ProviderAnthropic) {
		return api.ContentBlock{
			Type: "image",
			Source: &api.ContentBlockSource{
				Type:      "base64",
				MediaType: mediaType,
				Data:      encoded,
			},
		}
	}
	return api.ContentBlock{
		Type:     "image",
		ImageURL: &api.ContentBlockURL{URL: "data:" + mediaType + ";base64," + encoded},
	}
}

func providerPDFBlock(provider, name, mediaType, encoded string) api.ContentBlock {
	if strings.EqualFold(provider, api.ProviderAnthropic) {
		return api.ContentBlock{
			Type: "document",
			Source: &api.ContentBlockSource{
				Type:      "base64",
				MediaType: mediaType,
				Data:      encoded,
			},
		}
	}
	return api.ContentBlock{
		Type: "file",
		File: &api.ContentBlockFile{
			Filename: name,
			FileData: "data:" + mediaType + ";base64," + encoded,
		},
	}
}

func extractPDFText(path string) (string, error) {
	if _, err := exec.LookPath("pdftotext"); err != nil {
		return "", fmt.Errorf("pdftotext not found")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "pdftotext", "-layout", "-enc", "UTF-8", path, "-")
	output, err := cmd.Output()
	if ctx.Err() != nil {
		return "", fmt.Errorf("pdftotext timed out")
	}
	if err != nil {
		return "", err
	}
	return sanitizeAttachmentText(output), nil
}

func extractImageText(path string) (string, error) {
	if _, err := exec.LookPath("tesseract"); err != nil {
		return "", fmt.Errorf("tesseract not found")
	}
	output, err := runTesseract(path, "eng+chi_sim")
	if err != nil || strings.TrimSpace(output) == "" {
		fallbackOutput, fallbackErr := runTesseract(path, "")
		if fallbackErr == nil && strings.TrimSpace(fallbackOutput) != "" {
			return fallbackOutput, nil
		}
		if err != nil {
			return "", err
		}
		if fallbackErr != nil {
			return "", fallbackErr
		}
	}
	return output, nil
}

func runTesseract(path, language string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	args := []string{path, "stdout"}
	if language != "" {
		args = append(args, "-l", language)
	}
	cmd := exec.CommandContext(ctx, "tesseract", args...)
	output, err := cmd.Output()
	if ctx.Err() != nil {
		return "", fmt.Errorf("tesseract timed out")
	}
	if err != nil {
		return "", err
	}
	return sanitizeAttachmentText(output), nil
}

// maxOOXMLEntryBytes bounds how many uncompressed bytes we read from a single
// OOXML zip entry. A small .docx/.xlsx/.pptx can otherwise be a zip bomb whose
// entries expand to gigabytes during XML parsing.
const maxOOXMLEntryBytes = 64 * 1024 * 1024

var errOOXMLEntryTooLarge = fmt.Errorf("office document part exceeds %d bytes", maxOOXMLEntryBytes)

// zipEntryLimitReader wraps a zip entry reader and fails (instead of silently
// truncating) once the decompressed output exceeds the cap.
type zipEntryLimitReader struct {
	rc        io.ReadCloser
	remaining int64
}

func (z *zipEntryLimitReader) Read(p []byte) (int, error) {
	if z.remaining <= 0 {
		return 0, errOOXMLEntryTooLarge
	}
	if int64(len(p)) > z.remaining {
		p = p[:z.remaining]
	}
	n, err := z.rc.Read(p)
	z.remaining -= int64(n)
	return n, err
}

func (z *zipEntryLimitReader) Close() error { return z.rc.Close() }

// openZipEntryLimited opens a zip entry with a hard cap on decompressed bytes.
func openZipEntryLimited(file *zip.File) (io.ReadCloser, error) {
	rc, err := file.Open()
	if err != nil {
		return nil, err
	}
	// +1 so a part exactly at the cap still reads cleanly; only genuine overflow errors.
	return &zipEntryLimitReader{rc: rc, remaining: maxOOXMLEntryBytes + 1}, nil
}

func extractOfficeOpenXMLText(path string) (string, error) {
	reader, err := zip.OpenReader(path)
	if err != nil {
		return "", err
	}
	defer reader.Close()

	switch strings.ToLower(filepath.Ext(path)) {
	case ".docx":
		return extractDocxText(reader.File)
	case ".xlsx":
		return extractXlsxText(reader.File)
	case ".pptx":
		return extractPptxText(reader.File)
	default:
		return "", fmt.Errorf("unsupported Office document")
	}
}

func extractDocxText(files []*zip.File) (string, error) {
	var parts []string
	for _, file := range files {
		name := strings.ToLower(file.Name)
		if name != "word/document.xml" && !strings.HasPrefix(name, "word/header") && !strings.HasPrefix(name, "word/footer") {
			continue
		}
		text, err := extractXMLText(file, map[string]bool{"t": true})
		if err != nil {
			return "", err
		}
		if strings.TrimSpace(text) != "" {
			parts = append(parts, text)
		}
	}
	return strings.Join(parts, "\n\n"), nil
}

func extractPptxText(files []*zip.File) (string, error) {
	var parts []string
	for _, file := range files {
		name := strings.ToLower(file.Name)
		if !strings.HasPrefix(name, "ppt/slides/slide") || !strings.HasSuffix(name, ".xml") {
			continue
		}
		text, err := extractXMLText(file, map[string]bool{"t": true})
		if err != nil {
			return "", err
		}
		if strings.TrimSpace(text) != "" {
			parts = append(parts, text)
		}
	}
	return strings.Join(parts, "\n\n"), nil
}

func extractXlsxText(files []*zip.File) (string, error) {
	sharedStrings, err := readXlsxSharedStrings(files)
	if err != nil {
		return "", err
	}
	var sheets []string
	for _, file := range files {
		name := strings.ToLower(file.Name)
		if !strings.HasPrefix(name, "xl/worksheets/sheet") || !strings.HasSuffix(name, ".xml") {
			continue
		}
		text, err := extractXlsxSheetText(file, sharedStrings)
		if err != nil {
			return "", err
		}
		if strings.TrimSpace(text) != "" {
			sheets = append(sheets, text)
		}
	}
	return strings.Join(sheets, "\n\n"), nil
}

func readXlsxSharedStrings(files []*zip.File) ([]string, error) {
	for _, file := range files {
		if strings.ToLower(file.Name) != "xl/sharedstrings.xml" {
			continue
		}
		var stringsOut []string
		text, err := extractXMLText(file, map[string]bool{"t": true})
		if err != nil {
			return nil, err
		}
		for _, line := range strings.Split(text, "\n") {
			if trimmed := strings.TrimSpace(line); trimmed != "" {
				stringsOut = append(stringsOut, trimmed)
			}
		}
		return stringsOut, nil
	}
	return nil, nil
}

func extractXlsxSheetText(file *zip.File, sharedStrings []string) (string, error) {
	reader, err := openZipEntryLimited(file)
	if err != nil {
		return "", err
	}
	defer reader.Close()

	decoder := xml.NewDecoder(reader)
	var cells []string
	cellType := ""
	inValue := false
	var value strings.Builder
	for {
		token, err := decoder.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return "", err
		}
		switch t := token.(type) {
		case xml.StartElement:
			switch t.Name.Local {
			case "c":
				cellType = ""
				for _, attr := range t.Attr {
					if attr.Name.Local == "t" {
						cellType = attr.Value
						break
					}
				}
			case "v", "t":
				inValue = true
				value.Reset()
			}
		case xml.CharData:
			if inValue {
				value.Write([]byte(t))
			}
		case xml.EndElement:
			switch t.Name.Local {
			case "v", "t":
				inValue = false
				cell := strings.TrimSpace(value.String())
				if cellType == "s" {
					if index, ok := parseInt(cell); ok && index >= 0 && index < len(sharedStrings) {
						cell = sharedStrings[index]
					}
				}
				if cell != "" {
					cells = append(cells, cell)
				}
			case "row":
				if len(cells) > 0 {
					cells = append(cells, "\n")
				}
			}
		}
	}
	return strings.TrimSpace(strings.Join(cells, "\t")), nil
}

func extractXMLText(file *zip.File, textElements map[string]bool) (string, error) {
	reader, err := openZipEntryLimited(file)
	if err != nil {
		return "", err
	}
	defer reader.Close()

	decoder := xml.NewDecoder(reader)
	var parts []string
	capturing := false
	var current strings.Builder
	for {
		token, err := decoder.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return "", err
		}
		switch t := token.(type) {
		case xml.StartElement:
			if textElements[t.Name.Local] {
				capturing = true
				current.Reset()
			}
		case xml.CharData:
			if capturing {
				current.Write([]byte(t))
			}
		case xml.EndElement:
			if capturing && textElements[t.Name.Local] {
				capturing = false
				if text := strings.TrimSpace(current.String()); text != "" {
					parts = append(parts, text)
				}
			}
		}
	}
	return strings.Join(parts, "\n"), nil
}

func formatAttachmentText(item preparedAttachment, content string) string {
	var b strings.Builder
	b.WriteString("<file name=\"")
	b.WriteString(escapeAttachmentAttribute(item.Name))
	b.WriteString("\"")
	if item.MimeType != "" {
		b.WriteString(" mime=\"")
		b.WriteString(escapeAttachmentAttribute(item.MimeType))
		b.WriteString("\"")
	}
	if item.Size > 0 {
		b.WriteString(" size=\"")
		b.WriteString(formatBytes(item.Size))
		b.WriteString("\"")
	}
	b.WriteString(">\n")
	b.WriteString(content)
	if !strings.HasSuffix(content, "\n") {
		b.WriteString("\n")
	}
	b.WriteString("</file>\n")
	return b.String()
}

func appendAttachmentDisplaySummary(prompt string, attachments []preparedAttachment) string {
	if len(attachments) == 0 {
		return prompt
	}
	var b strings.Builder
	if strings.TrimSpace(prompt) != "" {
		b.WriteString(prompt)
		b.WriteString("\n\n")
	}
	b.WriteString("上传文件：")
	for i, item := range attachments {
		if i > 0 {
			b.WriteString("；")
		}
		b.WriteString(item.Name)
		if item.Size > 0 {
			b.WriteString(" (")
			b.WriteString(formatBytes(item.Size))
			b.WriteString(")")
		}
		switch item.Mode {
		case "multimodal":
			b.WriteString(" [多模态直传]")
		case "text":
			b.WriteString(" [已解析为文本]")
		case "skipped":
			b.WriteString(" [已跳过]")
		case "unsupported":
			b.WriteString(" [未解析]")
		}
		if item.Notice != "" {
			b.WriteString("：")
			b.WriteString(item.Notice)
		}
	}
	return b.String()
}

func attachmentModelSummary(attachments []preparedAttachment) string {
	if len(attachments) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("<uploaded_file_status>\n")
	for _, item := range attachments {
		b.WriteString("- ")
		b.WriteString(item.Name)
		if item.Size > 0 {
			b.WriteString(" (")
			b.WriteString(formatBytes(item.Size))
			b.WriteString(")")
		}
		switch item.Mode {
		case "multimodal":
			b.WriteString(": attached as multimodal content")
		case "text":
			b.WriteString(": extracted as text below")
		case "skipped":
			b.WriteString(": skipped")
		case "unsupported":
			b.WriteString(": not parsed")
		default:
			b.WriteString(": attached")
		}
		if item.Notice != "" {
			b.WriteString(" - ")
			b.WriteString(item.Notice)
		}
		b.WriteString("\n")
	}
	b.WriteString("</uploaded_file_status>")
	return b.String()
}

func modelSupportsAttachments(settings AppSettings) bool {
	model := strings.ToLower(strings.TrimSpace(settings.Model))
	provider := strings.ToLower(strings.TrimSpace(settings.Provider))
	if provider == api.ProviderAnthropic {
		return strings.Contains(model, "claude-3") || strings.Contains(model, "claude-4")
	}
	for _, marker := range []string{
		"gpt-4o",
		"gpt-4.1",
		"gpt-5",
		"o3",
		"o4",
		"vision",
		"vl",
		"gemini",
		"qwen-vl",
		"llava",
	} {
		if strings.Contains(model, marker) {
			return true
		}
	}
	return false
}

func detectAttachmentMime(path, provided string, data []byte) string {
	if provided = strings.TrimSpace(provided); provided != "" {
		return provided
	}
	if ext := strings.ToLower(filepath.Ext(path)); ext != "" {
		if value := mime.TypeByExtension(ext); value != "" {
			return strings.Split(value, ";")[0]
		}
		switch ext {
		case ".md", ".markdown":
			return "text/markdown"
		case ".log", ".env", ".gitignore", ".dockerignore", ".yml", ".yaml", ".toml":
			return "text/plain"
		case ".pdf":
			return "application/pdf"
		}
	}
	if len(data) > 0 {
		if bytes.HasPrefix(data, []byte("%PDF-")) {
			return "application/pdf"
		}
		if bytes.HasPrefix(data, []byte{0xff, 0xd8, 0xff}) {
			return "image/jpeg"
		}
		if bytes.HasPrefix(data, []byte{0x89, 0x50, 0x4e, 0x47}) {
			return "image/png"
		}
		if bytes.HasPrefix(data, []byte("GIF87a")) || bytes.HasPrefix(data, []byte("GIF89a")) {
			return "image/gif"
		}
		if bytes.HasPrefix(data, []byte("RIFF")) && len(data) > 12 && string(data[8:12]) == "WEBP" {
			return "image/webp"
		}
	}
	return ""
}

func isImageMime(mimeType string) bool {
	mimeType = strings.ToLower(strings.TrimSpace(mimeType))
	return strings.HasPrefix(mimeType, "image/")
}

func isPDFMime(mimeType, path string) bool {
	return strings.EqualFold(mimeType, "application/pdf") || strings.EqualFold(filepath.Ext(path), ".pdf")
}

func isOfficeOpenXMLAttachment(path string) bool {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".docx", ".xlsx", ".pptx":
		return true
	default:
		return false
	}
}

func isTextAttachment(mimeType, path string, data []byte) bool {
	mimeType = strings.ToLower(strings.TrimSpace(mimeType))
	if strings.HasPrefix(mimeType, "text/") {
		return true
	}
	switch strings.ToLower(filepath.Ext(path)) {
	case ".txt", ".md", ".markdown", ".json", ".jsonl", ".yaml", ".yml", ".toml", ".xml", ".html", ".htm", ".csv", ".tsv", ".log", ".env", ".ini", ".conf", ".cfg",
		".go", ".js", ".jsx", ".ts", ".tsx", ".py", ".java", ".c", ".cc", ".cpp", ".h", ".hpp", ".rs", ".rb", ".php", ".sh", ".zsh", ".bash", ".ps1", ".sql", ".css", ".scss", ".less":
		return true
	}
	if len(data) == 0 {
		return false
	}
	if bytes.IndexByte(data[:min(len(data), 4096)], 0) >= 0 {
		return false
	}
	return utf8.Valid(data)
}

func parseInt(value string) (int, bool) {
	var result int
	if value == "" {
		return 0, false
	}
	for _, r := range value {
		if r < '0' || r > '9' {
			return 0, false
		}
		result = result*10 + int(r-'0')
	}
	return result, true
}

func sanitizeAttachmentText(data []byte) string {
	text := string(bytes.ReplaceAll(data, []byte{0}, []byte{}))
	text = strings.ReplaceAll(text, "\r\n", "\n")
	text = strings.ReplaceAll(text, "\r", "\n")
	return text
}

func truncateRunes(value string, limit int) string {
	if limit <= 0 {
		return ""
	}
	runes := []rune(value)
	if len(runes) <= limit {
		return value
	}
	return string(runes[:limit]) + "\n\n[...内容已截断...]"
}

func escapeAttachmentAttribute(value string) string {
	return strings.NewReplacer("&", "&amp;", "\"", "&quot;", "<", "&lt;", ">", "&gt;").Replace(value)
}

func stableAttachmentID(path string) string {
	sum := sha1.Sum([]byte(path))
	return fmt.Sprintf("attachment-%x", sum[:8])
}

func formatBytes(size int64) string {
	const unit = 1024
	if size < unit {
		return fmt.Sprintf("%d B", size)
	}
	div, exp := int64(unit), 0
	for n := size / unit; n >= unit; n /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(size)/float64(div), "KMGTPE"[exp])
}
