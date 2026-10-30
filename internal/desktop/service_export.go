package desktop

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"autopentest-go/internal/platform"
)

// Engagement exports: CSV tables and a ZIP bundle.

// SuggestBundleName returns the default ZIP filename for a task.
func (a *Service) SuggestBundleName(taskID string) string {
	svc, err := a.platformRef()
	if err != nil {
		return "autopentest-export.zip"
	}
	if task, err := svc.Store().GetTask(a.platformCtx(), taskID); err == nil && strings.TrimSpace(task.Name) != "" {
		return task.Name + ".zip"
	}
	return "autopentest-export.zip"
}

// ExportFindingsCSV writes the task's findings table to path.
func (a *Service) ExportFindingsCSV(taskID, path string) (string, error) {
	svc, err := a.platformRef()
	if err != nil {
		return "", err
	}
	path = strings.TrimSpace(path)
	if path == "" {
		return "", fmt.Errorf("export path is required")
	}
	ctx := a.platformCtx()
	data, err := svc.FindingsCSV(ctx, taskID)
	if err != nil {
		return "", err
	}
	if err := writeExportFile(path, data); err != nil {
		return "", err
	}
	a.recordExport(ctx, taskID, "发现 CSV", path)
	return path, nil
}

// ExportTaskBundle writes report.md + findings.csv + assets.csv + JSON to a ZIP.
func (a *Service) ExportTaskBundle(taskID, path string) (string, error) {
	svc, err := a.platformRef()
	if err != nil {
		return "", err
	}
	path = strings.TrimSpace(path)
	if path == "" {
		return "", fmt.Errorf("export path is required")
	}
	ctx := a.platformCtx()
	_, data, err := svc.ExportBundle(ctx, taskID)
	if err != nil {
		return "", err
	}
	if err := writeExportFile(path, data); err != nil {
		return "", err
	}
	a.recordExport(ctx, taskID, "任务包 ZIP", path)
	return path, nil
}

func (a *Service) recordExport(ctx context.Context, taskID, label, path string) {
	if a.platform == nil || strings.TrimSpace(taskID) == "" {
		return
	}
	_, _ = a.platform.RecordActivity(ctx, platform.Activity{
		TaskID: taskID, Kind: platform.ActivityReport, Title: "导出：" + label,
		Detail: filepath.Base(path),
	})
}

func writeExportFile(path string, data []byte) error {
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	return os.WriteFile(path, data, 0o644)
}
