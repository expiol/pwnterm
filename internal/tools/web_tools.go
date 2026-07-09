package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"autopentest-go/internal/constants"
	"autopentest-go/internal/types"
	"autopentest-go/internal/utils"
)

// WebFetchTool fetches content from URLs.
type WebFetchTool struct {
	*BaseTool
	client *http.Client
}

// NewWebFetchTool creates a new web fetch tool.
func NewWebFetchTool() *WebFetchTool {
	return &WebFetchTool{
		BaseTool: &BaseTool{
			name:        constants.ToolWebFetch,
			description: constants.DescWebFetch,
			inputSchema: convertSchema(constants.GetWebFetchToolSchema()),
			isEnabled:   true,
			isReadOnly:  true,
		},
	}
}

// Call fetches content from URLs.
func (t *WebFetchTool) Call(ctx context.Context, args json.RawMessage, toolCtx *types.ToolContext, canUseTool types.CanUseToolFunc, parentMessage *types.Message, onProgress func(progress any)) (*types.ToolResult, error) {
	var input struct {
		URLs []string `json:"urls"`
	}
	if err := json.Unmarshal(args, &input); err != nil {
		return nil, fmt.Errorf("failed to parse input: %w", err)
	}

	var results []string
	client := t.client
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}

	for _, rawURL := range input.URLs {
		parsedURL, err := url.Parse(rawURL)
		if err != nil {
			results = append(results, fmt.Sprintf("Error: invalid URL %s: %v", rawURL, err))
			continue
		}
		if parsedURL.Scheme != "http" && parsedURL.Scheme != "https" {
			results = append(results, fmt.Sprintf("Error: unsupported URL scheme for %s", rawURL))
			continue
		}

		req, err := http.NewRequestWithContext(ctx, "GET", parsedURL.String(), nil)
		if err != nil {
			results = append(results, fmt.Sprintf("Error: failed to create request for %s: %v", rawURL, err))
			continue
		}

		req.Header.Set("User-Agent", utils.GetWebFetchUserAgent())
		resp, err := client.Do(req)
		if err != nil {
			results = append(results, fmt.Sprintf("Error: failed to fetch %s: %v", rawURL, err))
			continue
		}

		body, err := io.ReadAll(resp.Body)
		closeErr := resp.Body.Close()
		if err != nil {
			results = append(results, fmt.Sprintf("Error: failed to read response from %s: %v", rawURL, err))
			continue
		}
		if closeErr != nil {
			results = append(results, fmt.Sprintf("Error: failed to close response from %s: %v", rawURL, closeErr))
			continue
		}

		// Convert HTML to markdown-like format
		content := string(body)
		if strings.Contains(resp.Header.Get("Content-Type"), "text/html") {
			content = htmlToMarkdown(content)
		}

		results = append(results, fmt.Sprintf("=== %s ===\n%s", rawURL, content))
	}

	return &types.ToolResult{
		Output:    strings.Join(results, "\n\n"),
		ToolUseID: toolCtx.ToolUseId,
	}, nil
}

// htmlToMarkdown converts basic HTML to markdown-like format
func htmlToMarkdown(html string) string {
	// Remove scripts and styles
	html = regexp.MustCompile(`<script[^>]*>.*?</script>`).ReplaceAllString(html, "")
	html = regexp.MustCompile(`<style[^>]*>.*?</style>`).ReplaceAllString(html, "")

	// Convert headers
	html = regexp.MustCompile(`<h1[^>]*>(.*?)</h1>`).ReplaceAllString(html, "# $1\n")
	html = regexp.MustCompile(`<h2[^>]*>(.*?)</h2>`).ReplaceAllString(html, "## $1\n")
	html = regexp.MustCompile(`<h3[^>]*>(.*?)</h3>`).ReplaceAllString(html, "### $1\n")

	// Convert links
	html = regexp.MustCompile(`<a[^>]*href="([^"]*)"[^>]*>(.*?)</a>`).ReplaceAllString(html, "[$2]($1)")

	// Convert paragraphs and divs
	html = regexp.MustCompile(`</?p[^>]*>`).ReplaceAllString(html, "\n")
	html = regexp.MustCompile(`</?div[^>]*>`).ReplaceAllString(html, "\n")

	// Remove remaining HTML tags
	html = regexp.MustCompile(`<[^>]+>`).ReplaceAllString(html, "")

	// Clean up whitespace
	html = regexp.MustCompile(`\n{3,}`).ReplaceAllString(html, "\n\n")
	html = strings.TrimSpace(html)

	return html
}
