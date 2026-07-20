package storage

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// MigrateLegacyGlobal moves the previous XDG/macOS storage layout into the
// unified AutoPentest Go home. Existing destination files always win, making
// the migration safe to retry after a partial run.
func MigrateLegacyGlobal(layout Layout) error {
	// Legacy XDG/macOS locations belong to the user's default home. Tests and
	// isolated runs commonly override AUTOPENTEST_HOME; those layouts must
	// never consume or delete files from the real user profile.
	home, ok := defaultUserHomeForLayout(layout)
	if !ok {
		return nil
	}
	if err := layout.Ensure(); err != nil {
		return err
	}

	oldConfig := filepath.Join(home, ".config", "autopentest")
	oldCache := filepath.Join(home, ".cache", "autopentest")
	oldData := filepath.Join(home, ".local", "share", "autopentest")
	oldAppSupport := filepath.Join(home, "Library", "Application Support", "autopentest-go")

	moves := [][2]string{
		{filepath.Join(oldConfig, "desktop.json"), layout.SettingsFile},
		{filepath.Join(oldConfig, "config.json"), layout.CLIConfigFile},
		{filepath.Join(oldConfig, "mcp.json"), layout.MCPFile},
		{filepath.Join(oldConfig, ".credentials.json"), layout.CredentialsFile},
		{filepath.Join(oldConfig, ".oauth.lock"), layout.OAuthLockFile},
		{filepath.Join(oldConfig, "audit.log"), layout.AuditLogFile},
		{filepath.Join(oldConfig, "scheduled_tasks.json"), layout.ScheduledTasksFile},
		{filepath.Join(oldCache, "state.json"), layout.StateFile},
		{filepath.Join(oldCache, "scheduled_tasks.json"), layout.ScheduledTasksFile},
		{filepath.Join(oldCache, "tasks"), layout.TasksDir},
		{filepath.Join(oldCache, "plugin-cache"), layout.PluginCacheDir},
		{filepath.Join(oldData, "plugins"), layout.PluginsDir},
		{filepath.Join(oldConfig, "plugins"), layout.PluginsDir},
		{filepath.Join(oldConfig, "rules"), layout.RulesDir},
		{filepath.Join(oldConfig, "memory"), filepath.Join(layout.LegacyDir, "memory")},
		{filepath.Join(oldConfig, "history"), filepath.Join(layout.LegacyDir, "history")},
		{filepath.Join(oldConfig, "history-v2.marker"), filepath.Join(layout.LegacyDir, "history-v2.marker")},
		{filepath.Join(oldAppSupport, "desktop-settings.json"), filepath.Join(layout.LegacyDir, "desktop-settings.json")},
	}

	var errs []error
	for _, move := range moves {
		if err := moveIfDestinationMissing(move[0], move[1]); err != nil {
			errs = append(errs, err)
		}
	}
	if err := moveSQLiteDatabaseIfDestinationMissing(
		filepath.Join(oldConfig, "usage", "usage.db"),
		layout.DatabaseFile,
	); err != nil {
		errs = append(errs, err)
	}
	removeEmptyParents(filepath.Join(oldConfig, "usage"), filepath.Join(home, ".config"))
	removeEmptyParents(oldConfig, filepath.Join(home, ".config"))
	removeEmptyParents(oldCache, filepath.Join(home, ".cache"))
	removeEmptyParents(oldData, filepath.Join(home, ".local", "share"))
	removeEmptyParents(oldAppSupport, filepath.Join(home, "Library", "Application Support"))
	return errors.Join(errs...)
}

// MigrateLegacyProject moves application-owned project files out of cwd and
// into the unified global home. It intentionally ignores custom layouts so a
// test or isolated run cannot consume the caller's real repository state.
func MigrateLegacyProject(layout Layout, cwd string) error {
	if _, ok := defaultUserHomeForLayout(layout); !ok {
		return nil
	}
	projectRoot := canonicalProjectRoot(cwd)
	if !hasLegacyProjectState(projectRoot, layout.Home) {
		return nil
	}
	if err := layout.Ensure(); err != nil {
		return err
	}

	project := layout.Project(projectRoot)
	if err := os.MkdirAll(project.Root, 0700); err != nil {
		return err
	}

	var errs []error
	legacyDesktopDir := filepath.Join(projectRoot, ".autopentest-go")
	if !sameFilesystemPath(legacyDesktopDir, layout.Home) {
		if err := mergeLegacySettings(
			filepath.Join(legacyDesktopDir, "config.json"),
			layout.SettingsFile,
		); err != nil {
			errs = append(errs, err)
		}
		if err := moveIfDestinationMissing(
			filepath.Join(legacyDesktopDir, "audit.log"),
			layout.AuditLogFile,
		); err != nil {
			errs = append(errs, err)
		}
	}

	moves := [][2]string{
		{filepath.Join(projectRoot, ".autopentest", "project.json"), project.ConfigFile},
		{filepath.Join(projectRoot, ".mcp.json"), project.MCPFile},
		{filepath.Join(projectRoot, ".autopentest", "plugins"), project.PluginsDir},
		{filepath.Join(projectRoot, ".autopentest", "rules"), project.RulesDir},
		{filepath.Join(projectRoot, ".agents", "skills"), layout.SkillsDir},
		{filepath.Join(projectRoot, ".agents", "disabled-skills"), layout.DisabledSkillsDir},
		{filepath.Join(projectRoot, ".agents", "tool-repos"), layout.ToolRepositoriesDir},
		{filepath.Join(projectRoot, ".claude", "worktrees"), project.WorktreesDir},
	}
	for _, move := range moves {
		if err := mergePath(move[0], move[1]); err != nil {
			errs = append(errs, err)
		}
	}

	// Preserve any remaining legacy desktop files (audit/history/memory) in a
	// centralized per-project archive rather than discarding them.
	if !sameFilesystemPath(legacyDesktopDir, layout.Home) {
		archive := filepath.Join(layout.LegacyDir, "projects", project.ID, "cwd-state")
		if err := mergePath(legacyDesktopDir, archive); err != nil {
			errs = append(errs, err)
		}
	}

	removeEmptyParents(filepath.Join(projectRoot, ".autopentest"), projectRoot)
	removeEmptyParents(filepath.Join(projectRoot, ".agents"), projectRoot)
	removeEmptyParents(filepath.Join(projectRoot, ".claude", "worktrees"), projectRoot)
	removeEmptyParents(legacyDesktopDir, projectRoot)
	return errors.Join(errs...)
}

func hasLegacyProjectState(projectRoot, layoutHome string) bool {
	paths := []string{
		filepath.Join(projectRoot, ".autopentest"),
		filepath.Join(projectRoot, ".agents", "skills"),
		filepath.Join(projectRoot, ".agents", "disabled-skills"),
		filepath.Join(projectRoot, ".agents", "tool-repos"),
		filepath.Join(projectRoot, ".claude", "worktrees"),
		filepath.Join(projectRoot, ".mcp.json"),
	}
	legacyDesktopDir := filepath.Join(projectRoot, ".autopentest-go")
	if !sameFilesystemPath(legacyDesktopDir, layoutHome) {
		paths = append(paths, legacyDesktopDir)
	}
	for _, path := range paths {
		if _, err := os.Lstat(path); err == nil {
			return true
		}
	}
	return false
}

func defaultUserHomeForLayout(layout Layout) (string, bool) {
	home := strings.TrimSpace(os.Getenv("HOME"))
	if home == "" {
		home, _ = os.UserHomeDir()
	}
	if home == "" {
		return "", false
	}
	defaultLayout := New(filepath.Join(home, defaultHomeName))
	return home, sameFilesystemPath(layout.Home, defaultLayout.Home)
}

func sameFilesystemPath(a, b string) bool {
	absA, errA := filepath.Abs(strings.TrimSpace(a))
	absB, errB := filepath.Abs(strings.TrimSpace(b))
	if errA != nil || errB != nil {
		return filepath.Clean(a) == filepath.Clean(b)
	}
	return filepath.Clean(absA) == filepath.Clean(absB)
}

// moveSQLiteDatabaseIfDestinationMissing moves WAL/SHM sidecars before the
// main database. The main file acts as the completion marker, preventing
// sidecars from an older database being attached to an existing destination.
func moveSQLiteDatabaseIfDestinationMissing(source, destination string) error {
	if _, err := os.Lstat(source); err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if _, err := os.Lstat(destination); err == nil {
		return nil
	} else if !os.IsNotExist(err) {
		return err
	}
	for _, suffix := range []string{"-wal", "-shm"} {
		if err := moveIfDestinationMissing(source+suffix, destination+suffix); err != nil {
			return err
		}
	}
	return moveIfDestinationMissing(source, destination)
}

func moveIfDestinationMissing(source, destination string) error {
	if _, err := os.Lstat(source); err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if _, err := os.Lstat(destination); err == nil {
		return nil
	} else if !os.IsNotExist(err) {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(destination), 0700); err != nil {
		return err
	}
	if err := os.Rename(source, destination); err == nil {
		return nil
	}
	if err := copyPath(source, destination); err != nil {
		return err
	}
	return os.RemoveAll(source)
}

func mergePath(source, destination string) error {
	sourceInfo, err := os.Lstat(source)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	destinationInfo, err := os.Lstat(destination)
	if os.IsNotExist(err) {
		return moveIfDestinationMissing(source, destination)
	}
	if err != nil {
		return err
	}
	if sourceInfo.IsDir() && destinationInfo.IsDir() {
		entries, err := os.ReadDir(source)
		if err != nil {
			return err
		}
		var errs []error
		for _, entry := range entries {
			if err := mergePath(
				filepath.Join(source, entry.Name()),
				filepath.Join(destination, entry.Name()),
			); err != nil {
				errs = append(errs, err)
			}
		}
		if len(errs) == 0 {
			_ = os.Remove(source)
		}
		return errors.Join(errs...)
	}
	equal, err := equalPaths(source, destination)
	if err != nil {
		return err
	}
	if equal {
		return os.RemoveAll(source)
	}
	return fmt.Errorf("legacy migration conflict: %s already exists", destination)
}

func equalPaths(a, b string) (bool, error) {
	aInfo, err := os.Lstat(a)
	if err != nil {
		return false, err
	}
	bInfo, err := os.Lstat(b)
	if err != nil {
		return false, err
	}
	if aInfo.Mode()&os.ModeSymlink != 0 || bInfo.Mode()&os.ModeSymlink != 0 {
		if aInfo.Mode()&os.ModeSymlink == 0 || bInfo.Mode()&os.ModeSymlink == 0 {
			return false, nil
		}
		aTarget, err := os.Readlink(a)
		if err != nil {
			return false, err
		}
		bTarget, err := os.Readlink(b)
		return aTarget == bTarget, err
	}
	if !aInfo.Mode().IsRegular() || !bInfo.Mode().IsRegular() {
		return false, nil
	}
	if aInfo.Size() != bInfo.Size() {
		return false, nil
	}
	aData, err := os.ReadFile(a)
	if err != nil {
		return false, err
	}
	bData, err := os.ReadFile(b)
	if err != nil {
		return false, err
	}
	return bytes.Equal(aData, bData), nil
}

func mergeLegacySettings(source, destination string) error {
	if sameFilesystemPath(source, destination) {
		return nil
	}
	if _, err := os.Lstat(source); err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if _, err := os.Lstat(destination); os.IsNotExist(err) {
		return moveIfDestinationMissing(source, destination)
	} else if err != nil {
		return err
	}

	sourceData, err := os.ReadFile(source)
	if err != nil {
		return err
	}
	destinationData, err := os.ReadFile(destination)
	if err != nil {
		return err
	}
	var sourceObject map[string]any
	if err := json.Unmarshal(sourceData, &sourceObject); err != nil {
		return fmt.Errorf("parse legacy settings %s: %w", source, err)
	}
	var destinationObject map[string]any
	if err := json.Unmarshal(destinationData, &destinationObject); err != nil {
		return fmt.Errorf("parse settings %s: %w", destination, err)
	}
	mergeJSONObject(destinationObject, sourceObject, "")
	if err := writeJSONAtomic(destination, destinationObject); err != nil {
		return err
	}
	return os.Remove(source)
}

func mergeJSONObject(destination, source map[string]any, path string) {
	for key, sourceValue := range source {
		fieldPath := key
		if path != "" {
			fieldPath = path + "." + key
		}
		destinationValue, exists := destination[key]
		if !exists || destinationValue == nil {
			destination[key] = sourceValue
			continue
		}
		destinationMap, destinationIsMap := destinationValue.(map[string]any)
		sourceMap, sourceIsMap := sourceValue.(map[string]any)
		if destinationIsMap && sourceIsMap {
			mergeJSONObject(destinationMap, sourceMap, fieldPath)
			continue
		}
		if fieldPath == "toolRepositories" || fieldPath == "permissionRules" {
			destinationArray, destinationIsArray := destinationValue.([]any)
			sourceArray, sourceIsArray := sourceValue.([]any)
			if destinationIsArray && sourceIsArray {
				destination[key] = mergeJSONArray(destinationArray, sourceArray, fieldPath)
			}
		}
	}
}

func mergeJSONArray(destination, source []any, fieldPath string) []any {
	result := append([]any(nil), destination...)
	indexes := make(map[string]int, len(result))
	for index, value := range result {
		indexes[jsonArrayIdentity(value, fieldPath)] = index
	}
	for _, sourceValue := range source {
		identity := jsonArrayIdentity(sourceValue, fieldPath)
		if index, exists := indexes[identity]; exists {
			destinationMap, destinationIsMap := result[index].(map[string]any)
			sourceMap, sourceIsMap := sourceValue.(map[string]any)
			if destinationIsMap && sourceIsMap {
				mergeJSONObject(destinationMap, sourceMap, fieldPath+"[]")
			}
			continue
		}
		indexes[identity] = len(result)
		result = append(result, sourceValue)
	}
	return result
}

func jsonArrayIdentity(value any, fieldPath string) string {
	if fieldPath == "toolRepositories" {
		if object, ok := value.(map[string]any); ok {
			for _, key := range []string{"id", "repository", "name"} {
				if text, ok := object[key].(string); ok && strings.TrimSpace(text) != "" {
					return key + ":" + strings.TrimSpace(text)
				}
			}
		}
	}
	data, _ := json.Marshal(value)
	return string(data)
}

func writeJSONAtomic(path string, value any) error {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	temp, err := os.CreateTemp(filepath.Dir(path), ".settings-*.tmp")
	if err != nil {
		return err
	}
	tempPath := temp.Name()
	committed := false
	defer func() {
		_ = temp.Close()
		if !committed {
			_ = os.Remove(tempPath)
		}
	}()
	if err := temp.Chmod(0600); err != nil {
		return err
	}
	if _, err := temp.Write(data); err != nil {
		return err
	}
	if err := temp.Sync(); err != nil {
		return err
	}
	if err := temp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tempPath, path); err != nil {
		return err
	}
	committed = true
	return nil
}

func copyPath(source, destination string) error {
	info, err := os.Lstat(source)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		target, err := os.Readlink(source)
		if err != nil {
			return err
		}
		return os.Symlink(target, destination)
	}
	if !info.IsDir() {
		return copyFile(source, destination, info.Mode().Perm())
	}
	if err := os.MkdirAll(destination, info.Mode().Perm()); err != nil {
		return err
	}
	entries, err := os.ReadDir(source)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if err := copyPath(filepath.Join(source, entry.Name()), filepath.Join(destination, entry.Name())); err != nil {
			return err
		}
	}
	return nil
}

func copyFile(source, destination string, mode os.FileMode) error {
	src, err := os.Open(source)
	if err != nil {
		return err
	}
	defer src.Close()
	dst, err := os.OpenFile(destination, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
	if err != nil {
		return err
	}
	copied := false
	defer func() {
		_ = dst.Close()
		if !copied {
			_ = os.Remove(destination)
		}
	}()
	if _, err := io.Copy(dst, src); err != nil {
		return err
	}
	if err := dst.Sync(); err != nil {
		return err
	}
	copied = true
	return dst.Close()
}

func removeEmptyParents(path, stop string) {
	for path != "" && filepath.Clean(path) != filepath.Clean(stop) {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return
		}
		path = filepath.Dir(path)
	}
}
