package tools

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// commandEnvironment supplements the sparse PATH inherited by desktop
// applications with common user-level tool locations. User Go binaries are
// intentionally preferred to package-manager binaries because commands such as
// httpx can otherwise resolve to an unrelated executable with the same name.
func commandEnvironment(base []string) []string {
	pathKey := "PATH"
	currentPath := ""
	env := make([]string, 0, len(base)+1)
	for _, entry := range base {
		key, value, ok := strings.Cut(entry, "=")
		if ok && strings.EqualFold(key, "PATH") {
			pathKey = key
			currentPath = value
			continue
		}
		env = append(env, entry)
	}

	paths := make([]string, 0, 16)
	paths = appendExecutablePath(paths, os.Getenv("GOBIN"))
	for _, goPath := range filepath.SplitList(os.Getenv("GOPATH")) {
		paths = appendExecutablePath(paths, filepath.Join(goPath, "bin"))
	}
	if home, err := os.UserHomeDir(); err == nil {
		paths = appendExecutablePath(paths, filepath.Join(home, "go", "bin"))
		paths = appendExecutablePath(paths, filepath.Join(home, ".local", "bin"))
	}
	if runtime.GOOS == "darwin" {
		paths = appendExecutablePath(paths,
			"/opt/homebrew/bin",
			"/opt/homebrew/sbin",
			"/usr/local/bin",
			"/usr/local/sbin",
		)
	} else if runtime.GOOS != "windows" {
		paths = appendExecutablePath(paths, "/usr/local/bin", "/usr/local/sbin")
	}
	for _, path := range filepath.SplitList(currentPath) {
		paths = appendExecutablePath(paths, path)
	}
	if runtime.GOOS != "windows" {
		paths = appendExecutablePath(paths, "/usr/bin", "/bin", "/usr/sbin", "/sbin")
	}

	env = append(env, pathKey+"="+strings.Join(paths, string(os.PathListSeparator)))
	return env
}

func appendExecutablePath(paths []string, candidates ...string) []string {
	for _, candidate := range candidates {
		candidate = strings.TrimSpace(candidate)
		if candidate == "" {
			continue
		}
		candidate = filepath.Clean(candidate)
		duplicate := false
		for _, existing := range paths {
			if existing == candidate {
				duplicate = true
				break
			}
		}
		if !duplicate {
			paths = append(paths, candidate)
		}
	}
	return paths
}
