package platform

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// SemVer represents a parsed Semantic Version (Major.Minor.Patch[-Prerelease][+Build]).
type SemVer struct {
	Major      int    `json:"major"`
	Minor      int    `json:"minor"`
	Patch      int    `json:"patch"`
	Prerelease string `json:"prerelease,omitempty"`
	Build      string `json:"build,omitempty"`
}

// String formats SemVer in canonical Major.Minor.Patch[-Prerelease][+Build] form.
func (v SemVer) String() string {
	base := fmt.Sprintf("%d.%d.%d", v.Major, v.Minor, v.Patch)
	if v.Prerelease != "" {
		base += "-" + v.Prerelease
	}
	if v.Build != "" {
		base += "+" + v.Build
	}
	return base
}

// Compare compares two SemVer values according to SemVer 2.0.0 precedence rules
// (build metadata is ignored; prerelease has lower precedence than normal release).
func (v SemVer) Compare(other SemVer) int {
	if v.Major != other.Major {
		if v.Major < other.Major {
			return -1
		}
		return 1
	}
	if v.Minor != other.Minor {
		if v.Minor < other.Minor {
			return -1
		}
		return 1
	}
	if v.Patch != other.Patch {
		if v.Patch < other.Patch {
			return -1
		}
		return 1
	}
	if v.Prerelease == "" && other.Prerelease == "" {
		return 0
	}
	if v.Prerelease == "" {
		return 1
	}
	if other.Prerelease == "" {
		return -1
	}
	return comparePrerelease(v.Prerelease, other.Prerelease)
}

func comparePrerelease(a, b string) int {
	aParts := strings.Split(a, ".")
	bParts := strings.Split(b, ".")
	n := len(aParts)
	if len(bParts) < n {
		n = len(bParts)
	}
	for i := 0; i < n; i++ {
		ap, bp := aParts[i], bParts[i]
		if ap == bp {
			continue
		}
		aNum, aIsNum := parseNonNegInt(ap)
		bNum, bIsNum := parseNonNegInt(bp)
		switch {
		case aIsNum && bIsNum:
			if aNum < bNum {
				return -1
			}
			return 1
		case aIsNum && !bIsNum:
			return -1
		case !aIsNum && bIsNum:
			return 1
		default:
			if ap < bp {
				return -1
			}
			return 1
		}
	}
	if len(aParts) < len(bParts) {
		return -1
	}
	if len(aParts) > len(bParts) {
		return 1
	}
	return 0
}

func parseNonNegInt(s string) (int, bool) {
	if s == "" {
		return 0, false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, false
		}
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < 0 {
		return 0, false
	}
	return n, true
}

// ParseSemVer parses a concrete version string, normalizing a leading "v"/"V"
// and 2-part versions like "1.2" -> "1.2.0".
func ParseSemVer(raw string) (SemVer, error) {
	v, parts, err := parseSemVerInternal(raw, false)
	if err != nil {
		return SemVer{}, err
	}
	if parts < 2 {
		return SemVer{}, fmt.Errorf("invalid semver %q: expected at least major.minor", raw)
	}
	return v, nil
}

func parseSemVerInternal(raw string, allowSingleMajor bool) (SemVer, int, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return SemVer{}, 0, fmt.Errorf("empty semver")
	}
	if s[0] == 'v' || s[0] == 'V' {
		s = strings.TrimSpace(s[1:])
	}
	if s == "" {
		return SemVer{}, 0, fmt.Errorf("invalid semver %q", raw)
	}

	var build, prerelease string
	if plusIdx := strings.IndexByte(s, '+'); plusIdx >= 0 {
		build = s[plusIdx+1:]
		if build == "" {
			return SemVer{}, 0, fmt.Errorf("invalid empty build metadata in %q", raw)
		}
		s = s[:plusIdx]
	}
	if dashIdx := strings.IndexByte(s, '-'); dashIdx >= 0 {
		prerelease = s[dashIdx+1:]
		if prerelease == "" {
			return SemVer{}, 0, fmt.Errorf("invalid empty prerelease in %q", raw)
		}
		s = s[:dashIdx]
	}

	segs := strings.Split(s, ".")
	if len(segs) > 3 || (!allowSingleMajor && len(segs) < 2) || len(segs) < 1 {
		return SemVer{}, 0, fmt.Errorf("invalid semver core %q", raw)
	}

	nums := [3]int{}
	for i, seg := range segs {
		n, ok := parseNonNegInt(seg)
		if !ok {
			return SemVer{}, 0, fmt.Errorf("invalid numeric segment %q in semver %q", seg, raw)
		}
		nums[i] = n
	}

	return SemVer{
		Major:      nums[0],
		Minor:      nums[1],
		Patch:      nums[2],
		Prerelease: prerelease,
		Build:      build,
	}, len(segs), nil
}

type semverComparator func(SemVer) bool

// CheckSemVerRange deterministically evaluates whether version satisfies rangeExpr.
// Supported syntax: =, >, >=, <, <=, ^, ~, wildcards (*, 1.x, 1.2.*), hyphen ranges
// (1.0.0 - 2.0.0), space/comma-separated AND comparators, and || OR groups.
func CheckSemVerRange(version, rangeExpr string) (bool, error) {
	ver, err := ParseSemVer(version)
	if err != nil {
		return false, err
	}
	expr := strings.TrimSpace(rangeExpr)
	if expr == "" {
		return false, fmt.Errorf("empty semver range expression")
	}

	orBranches := strings.Split(expr, "||")
	matchedAny := false
	for _, rawBranch := range orBranches {
		branch := strings.TrimSpace(rawBranch)
		if branch == "" {
			return false, fmt.Errorf("empty OR branch in semver range %q", rangeExpr)
		}
		comps, berr := parseSemVerAndBranch(branch)
		if berr != nil {
			return false, berr
		}
		branchMatch := true
		for _, fn := range comps {
			if !fn(ver) {
				branchMatch = false
				break
			}
		}
		if branchMatch {
			matchedAny = true
		}
	}
	return matchedAny, nil
}

func parseSemVerAndBranch(branch string) ([]semverComparator, error) {
	// Normalize commas to spaces and collapse operator + whitespace ("<= 1.2.0" -> "<=1.2.0").
	clean := strings.ReplaceAll(branch, ",", " ")
	rawTokens := strings.Fields(clean)
	if len(rawTokens) == 0 {
		return nil, fmt.Errorf("empty comparator group")
	}

	tokens := make([]string, 0, len(rawTokens))
	for i := 0; i < len(rawTokens); i++ {
		tok := rawTokens[i]
		// Hyphen range: "1.2.0 - 2.3.0"
		if tok == "-" {
			if len(tokens) == 0 || i+1 >= len(rawTokens) {
				return nil, fmt.Errorf("invalid hyphen range in %q", branch)
			}
			prev := tokens[len(tokens)-1]
			if strings.HasPrefix(prev, ">") || strings.HasPrefix(prev, "<") || strings.HasPrefix(prev, "=") || strings.HasPrefix(prev, "^") || strings.HasPrefix(prev, "~") {
				return nil, fmt.Errorf("invalid hyphen range lower bound %q in %q", prev, branch)
			}
			tokens[len(tokens)-1] = ">=" + prev
			i++
			upperTok := rawTokens[i]
			// If upper bound is partial like "1.2", hyphen range includes all 1.2.x (< 1.3.0-0).
			if upperVer, parts, uerr := parseSemVerInternal(upperTok, true); uerr == nil && parts < 3 && upperVer.Prerelease == "" {
				if parts == 1 {
					tokens = append(tokens, fmt.Sprintf("<%d.0.0-0", upperVer.Major+1))
				} else {
					tokens = append(tokens, fmt.Sprintf("<%d.%d.0-0", upperVer.Major, upperVer.Minor+1))
				}
			} else {
				tokens = append(tokens, "<="+upperTok)
			}
			continue
		}
		// Standalone operator followed by version token: ">= 1.2.0"
		if isBareSemVerOp(tok) {
			if i+1 >= len(rawTokens) {
				return nil, fmt.Errorf("dangling operator %q in %q", tok, branch)
			}
			i++
			tokens = append(tokens, tok+rawTokens[i])
			continue
		}
		tokens = append(tokens, tok)
	}

	comps := make([]semverComparator, 0, len(tokens))
	for _, tok := range tokens {
		fn, err := compileSemVerToken(tok)
		if err != nil {
			return nil, err
		}
		comps = append(comps, fn)
	}
	return comps, nil
}

func isBareSemVerOp(tok string) bool {
	switch tok {
	case "=", "==", ">", ">=", "<", "<=", "^", "~":
		return true
	default:
		return false
	}
}

func compileSemVerToken(tok string) (semverComparator, error) {
	tok = strings.TrimSpace(tok)
	if tok == "*" || tok == "x" || tok == "X" {
		return func(v SemVer) bool { return true }, nil
	}

	op := "="
	rest := tok
	for _, prefix := range []string{">=", "<=", "==", "^", "~", ">", "<", "="} {
		if strings.HasPrefix(tok, prefix) {
			op = prefix
			if op == "==" {
				op = "="
			}
			rest = strings.TrimSpace(tok[len(prefix):])
			break
		}
	}
	if rest == "" {
		return nil, fmt.Errorf("missing version in comparator %q", tok)
	}

	// Wildcard x-ranges: 1.x, 1.*, 1.2.x, 1.2.* (with =, ^, or bare)
	if op == "=" && isWildcardVersion(rest) {
		return compileWildcardRange(rest)
	}

	target, parts, err := parseSemVerInternal(rest, true)
	if err != nil {
		return nil, fmt.Errorf("invalid comparator %q: %w", tok, err)
	}

	switch op {
	case "=":
		if parts < 2 {
			// Bare major "1" -> >=1.0.0 <2.0.0-0
			lower := SemVer{Major: target.Major, Minor: 0, Patch: 0}
			upper := SemVer{Major: target.Major + 1, Minor: 0, Patch: 0, Prerelease: "0"}
			return func(v SemVer) bool {
				return v.Compare(lower) >= 0 && v.Compare(upper) < 0
			}, nil
		}
		return func(v SemVer) bool { return v.Compare(target) == 0 }, nil
	case ">":
		return func(v SemVer) bool { return v.Compare(target) > 0 }, nil
	case ">=":
		return func(v SemVer) bool { return v.Compare(target) >= 0 }, nil
	case "<":
		return func(v SemVer) bool { return v.Compare(target) < 0 }, nil
	case "<=":
		return func(v SemVer) bool { return v.Compare(target) <= 0 }, nil
	case "^":
		var upper SemVer
		switch {
		case target.Major > 0:
			upper = SemVer{Major: target.Major + 1, Minor: 0, Patch: 0, Prerelease: "0"}
		case parts == 1:
			// ^0 -> <1.0.0-0
			upper = SemVer{Major: 1, Minor: 0, Patch: 0, Prerelease: "0"}
		case target.Minor > 0:
			upper = SemVer{Major: 0, Minor: target.Minor + 1, Patch: 0, Prerelease: "0"}
		case parts == 2:
			// ^0.0 -> <0.1.0-0
			upper = SemVer{Major: 0, Minor: 1, Patch: 0, Prerelease: "0"}
		default:
			upper = SemVer{Major: 0, Minor: 0, Patch: target.Patch + 1, Prerelease: "0"}
		}
		return func(v SemVer) bool {
			return v.Compare(target) >= 0 && v.Compare(upper) < 0
		}, nil
	case "~":
		var upper SemVer
		if parts == 1 {
			upper = SemVer{Major: target.Major + 1, Minor: 0, Patch: 0, Prerelease: "0"}
		} else {
			upper = SemVer{Major: target.Major, Minor: target.Minor + 1, Patch: 0, Prerelease: "0"}
		}
		return func(v SemVer) bool {
			return v.Compare(target) >= 0 && v.Compare(upper) < 0
		}, nil
	default:
		return nil, fmt.Errorf("unsupported operator %q in %q", op, tok)
	}
}

func isWildcardVersion(s string) bool {
	s = strings.TrimPrefix(strings.TrimPrefix(s, "v"), "V")
	for _, seg := range strings.Split(s, ".") {
		if seg == "*" || seg == "x" || seg == "X" {
			return true
		}
	}
	return false
}

func compileWildcardRange(raw string) (semverComparator, error) {
	s := strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(raw), "v"), "V")
	segs := strings.Split(s, ".")
	if len(segs) > 3 {
		return nil, fmt.Errorf("invalid wildcard version %q", raw)
	}
	if segs[0] == "*" || segs[0] == "x" || segs[0] == "X" {
		return func(v SemVer) bool { return true }, nil
	}
	maj, ok := parseNonNegInt(segs[0])
	if !ok {
		return nil, fmt.Errorf("invalid wildcard version %q", raw)
	}
	if len(segs) == 1 || segs[1] == "*" || segs[1] == "x" || segs[1] == "X" {
		lower := SemVer{Major: maj}
		upper := SemVer{Major: maj + 1, Prerelease: "0"}
		return func(v SemVer) bool { return v.Compare(lower) >= 0 && v.Compare(upper) < 0 }, nil
	}
	minVer, ok := parseNonNegInt(segs[1])
	if !ok {
		return nil, fmt.Errorf("invalid wildcard version %q", raw)
	}
	lower := SemVer{Major: maj, Minor: minVer}
	upper := SemVer{Major: maj, Minor: minVer + 1, Prerelease: "0"}
	return func(v SemVer) bool { return v.Compare(lower) >= 0 && v.Compare(upper) < 0 }, nil
}

// -----------------------------------------------------------------------------
// Dependency Manifest Parsing
// -----------------------------------------------------------------------------

// Supported dependency ecosystems.
const (
	EcosystemNPM      = "npm"
	EcosystemGo       = "go"
	EcosystemPyPI     = "pypi"
	EcosystemComposer = "composer"
)

// DependencyItem represents one resolved or declared package dependency from a manifest.
type DependencyItem struct {
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
	Version   string `json:"version"`
	DevOnly   bool   `json:"devOnly,omitempty"`
	Source    string `json:"source,omitempty"`
}

var pypiNormalizePattern = regexp.MustCompile(`[-_.]+`)

func normalizePackageName(ecosystem, name string) string {
	ecosystem = strings.ToLower(strings.TrimSpace(ecosystem))
	name = strings.TrimSpace(name)
	switch ecosystem {
	case EcosystemNPM, EcosystemComposer:
		return strings.ToLower(name)
	case EcosystemPyPI:
		return pypiNormalizePattern.ReplaceAllString(strings.ToLower(name), "-")
	case EcosystemGo:
		return name
	default:
		return strings.ToLower(name)
	}
}

// ParseDependencyManifest parses package.json, package-lock.json, go.mod,
// requirements.txt, or composer.lock into deterministic DependencyItem entries.
func ParseDependencyManifest(filename, content string) ([]DependencyItem, error) {
	trimmedName := strings.TrimSpace(filename)
	normSlash := strings.ReplaceAll(trimmedName, "\\", "/")
	base := strings.ToLower(filepath.Base(normSlash))

	var items []DependencyItem
	var err error
	switch {
	case base == "package.json":
		items, err = parsePackageJSON(trimmedName, content)
	case base == "package-lock.json":
		items, err = parsePackageLockJSON(trimmedName, content)
	case base == "go.mod":
		items, err = parseGoMod(trimmedName, content)
	case base == "requirements.txt" || (strings.HasPrefix(base, "requirements") && strings.HasSuffix(base, ".txt")):
		items, err = parseRequirementsTxt(trimmedName, content)
	case base == "composer.lock":
		items, err = parseComposerLock(trimmedName, content)
	default:
		return nil, fmt.Errorf("unsupported dependency manifest %q", filename)
	}
	if err != nil {
		return nil, err
	}
	return deduplicateAndSortDependencies(items), nil
}

func deduplicateAndSortDependencies(in []DependencyItem) []DependencyItem {
	type key struct {
		eco, name, ver string
	}
	byKey := make(map[key]DependencyItem, len(in))
	for _, item := range in {
		item.Ecosystem = strings.ToLower(strings.TrimSpace(item.Ecosystem))
		item.Name = normalizePackageName(item.Ecosystem, item.Name)
		item.Version = strings.TrimSpace(item.Version)
		if item.Ecosystem == "" || item.Name == "" || item.Version == "" {
			continue
		}
		k := key{eco: item.Ecosystem, name: item.Name, ver: item.Version}
		if prev, exists := byKey[k]; exists {
			// If a dependency appears in both prod and dev, mark it as prod (DevOnly=false).
			if !item.DevOnly && prev.DevOnly {
				prev.DevOnly = false
				byKey[k] = prev
			}
			continue
		}
		byKey[k] = item
	}
	out := make([]DependencyItem, 0, len(byKey))
	for _, v := range byKey {
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Ecosystem != out[j].Ecosystem {
			return out[i].Ecosystem < out[j].Ecosystem
		}
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].Version < out[j].Version
	})
	return out
}

func cleanDeclaredSemVer(spec string) (string, bool) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return "", false
	}
	lower := strings.ToLower(spec)
	for _, skipPrefix := range []string{"workspace:", "file:", "link:", "git+", "git:", "github:", "http://", "https://", "npm:"} {
		if strings.HasPrefix(lower, skipPrefix) {
			if strings.HasPrefix(lower, "npm:") {
				if at := strings.LastIndexByte(spec, '@'); at > 4 {
					spec = spec[at+1:]
				} else {
					return "", false
				}
			} else {
				return "", false
			}
		}
	}
	// Take the first constraint if an OR / compound range was written, and strip leading range operators.
	if idx := strings.Index(spec, "||"); idx > 0 {
		spec = strings.TrimSpace(spec[:idx])
	}
	if fields := strings.Fields(strings.ReplaceAll(spec, ",", " ")); len(fields) > 0 {
		if isBareSemVerOp(fields[0]) && len(fields) >= 2 {
			spec = fields[1]
		} else {
			spec = fields[0]
		}
	}
	spec = strings.TrimLeft(spec, "^~=>< ")
	spec = strings.TrimPrefix(strings.TrimPrefix(spec, "v"), "V")
	if parsed, err := ParseSemVer(spec); err == nil {
		return parsed.String(), true
	}
	return "", false
}

func parsePackageJSON(source, content string) ([]DependencyItem, error) {
	var doc struct {
		Dependencies         map[string]string `json:"dependencies"`
		DevDependencies      map[string]string `json:"devDependencies"`
		OptionalDependencies map[string]string `json:"optionalDependencies"`
		PeerDependencies     map[string]string `json:"peerDependencies"`
	}
	if err := json.Unmarshal([]byte(content), &doc); err != nil {
		return nil, fmt.Errorf("parse package.json: %w", err)
	}
	var out []DependencyItem
	collect := func(m map[string]string, dev bool) {
		for name, spec := range m {
			if ver, ok := cleanDeclaredSemVer(spec); ok {
				out = append(out, DependencyItem{
					Ecosystem: EcosystemNPM,
					Name:      name,
					Version:   ver,
					DevOnly:   dev,
					Source:    source,
				})
			}
		}
	}
	collect(doc.Dependencies, false)
	collect(doc.OptionalDependencies, false)
	collect(doc.PeerDependencies, false)
	collect(doc.DevDependencies, true)
	return out, nil
}

type npmLockV1Dep struct {
	Version      string                  `json:"version"`
	Dev          bool                    `json:"dev"`
	Dependencies map[string]npmLockV1Dep `json:"dependencies"`
}

func parsePackageLockJSON(source, content string) ([]DependencyItem, error) {
	var doc struct {
		Packages map[string]struct {
			Name    string `json:"name"`
			Version string `json:"version"`
			Dev     bool   `json:"dev"`
		} `json:"packages"`
		Dependencies map[string]npmLockV1Dep `json:"dependencies"`
	}
	if err := json.Unmarshal([]byte(content), &doc); err != nil {
		return nil, fmt.Errorf("parse package-lock.json: %w", err)
	}
	var out []DependencyItem
	if len(doc.Packages) > 0 {
		for pkgPath, entry := range doc.Packages {
			if pkgPath == "" {
				continue
			}
			name := strings.TrimSpace(entry.Name)
			if name == "" {
				if idx := strings.LastIndex(pkgPath, "node_modules/"); idx >= 0 {
					name = pkgPath[idx+len("node_modules/"):]
				} else {
					name = pkgPath
				}
			}
			if ver, ok := cleanDeclaredSemVer(entry.Version); ok && name != "" {
				out = append(out, DependencyItem{
					Ecosystem: EcosystemNPM,
					Name:      name,
					Version:   ver,
					DevOnly:   entry.Dev,
					Source:    source,
				})
			}
		}
	}
	var walkV1 func(deps map[string]npmLockV1Dep)
	walkV1 = func(deps map[string]npmLockV1Dep) {
		for name, dep := range deps {
			if ver, ok := cleanDeclaredSemVer(dep.Version); ok {
				out = append(out, DependencyItem{
					Ecosystem: EcosystemNPM,
					Name:      name,
					Version:   ver,
					DevOnly:   dep.Dev,
					Source:    source,
				})
			}
			if len(dep.Dependencies) > 0 {
				walkV1(dep.Dependencies)
			}
		}
	}
	if len(out) == 0 && len(doc.Dependencies) > 0 {
		walkV1(doc.Dependencies)
	}
	return out, nil
}

type goModVersion struct {
	name string
	ver  string
}

func parseGoMod(source, content string) ([]DependencyItem, error) {
	requires := make([]goModVersion, 0)
	replaces := make(map[string]goModVersion)

	inRequireBlock := false
	inReplaceBlock := false

	for _, rawLine := range strings.Split(content, "\n") {
		line := rawLine
		if idx := strings.Index(line, "//"); idx >= 0 {
			line = line[:idx]
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if line == ")" {
			inRequireBlock = false
			inReplaceBlock = false
			continue
		}
		if strings.HasPrefix(line, "require") && (len(line) == 7 || line[7] == ' ' || line[7] == '\t' || line[7] == '(') {
			rest := strings.TrimSpace(line[len("require"):])
			if strings.HasPrefix(rest, "(") {
				inRequireBlock = true
				rest = strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(rest, "("), ")"))
				if rest == "" {
					continue
				}
			}
			fields := strings.Fields(rest)
			if len(fields) >= 2 {
				requires = append(requires, goModVersion{name: strings.Trim(fields[0], `"`), ver: fields[1]})
			}
			continue
		}
		if strings.HasPrefix(line, "replace") && (len(line) == 7 || line[7] == ' ' || line[7] == '\t' || line[7] == '(') {
			rest := strings.TrimSpace(line[len("replace"):])
			if strings.HasPrefix(rest, "(") {
				inReplaceBlock = true
				rest = strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(rest, "("), ")"))
				if rest == "" {
					continue
				}
			}
			parseGoModReplaceLine(rest, replaces)
			continue
		}
		if inRequireBlock {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				requires = append(requires, goModVersion{name: strings.Trim(fields[0], `"`), ver: fields[1]})
			}
			continue
		}
		if inReplaceBlock {
			parseGoModReplaceLine(line, replaces)
		}
	}

	out := make([]DependencyItem, 0, len(requires))
	for _, req := range requires {
		eff := req
		if rep, ok := replaces[req.name+"@"+req.ver]; ok {
			eff = rep
		} else if rep, ok := replaces[req.name]; ok {
			eff = rep
		}
		if eff.ver == "" {
			// Local filesystem replace (e.g. => ../local) has no module version.
			continue
		}
		cleanVer := strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(eff.ver), "v"), "V")
		if parsed, err := ParseSemVer(cleanVer); err == nil {
			out = append(out, DependencyItem{
				Ecosystem: EcosystemGo,
				Name:      eff.name,
				Version:   parsed.String(),
				Source:    source,
			})
		}
	}
	return out, nil
}

func parseGoModReplaceLine(line string, replaces map[string]goModVersion) {
	lhs, rhs, ok := strings.Cut(line, "=>")
	if !ok {
		return
	}
	lhsFields := strings.Fields(lhs)
	rhsFields := strings.Fields(rhs)
	if len(lhsFields) == 0 || len(rhsFields) == 0 {
		return
	}
	key := strings.Trim(lhsFields[0], `"`)
	if len(lhsFields) >= 2 {
		key = key + "@" + lhsFields[1]
	}
	if len(rhsFields) >= 2 {
		replaces[key] = goModVersion{name: strings.Trim(rhsFields[0], `"`), ver: rhsFields[1]}
	} else {
		// Local directory replacement.
		replaces[key] = goModVersion{name: rhsFields[0], ver: ""}
	}
}

var pyRequirementSplitRE = regexp.MustCompile(`^(?P<name>[A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*(?P<op>===|==|~=|>=|<=|>|<)\s*(?P<ver>[^\s,;]+)`)

func parseRequirementsTxt(source, content string) ([]DependencyItem, error) {
	var out []DependencyItem
	var logicalLines []string
	var current strings.Builder

	for _, rawLine := range strings.Split(content, "\n") {
		line := strings.TrimRight(rawLine, "\r")
		if idx := strings.IndexByte(line, '#'); idx >= 0 {
			line = line[:idx]
		}
		trimmed := strings.TrimSpace(line)
		if strings.HasSuffix(trimmed, `\`) {
			current.WriteString(strings.TrimSpace(strings.TrimSuffix(trimmed, `\`)))
			current.WriteByte(' ')
			continue
		}
		if current.Len() > 0 {
			current.WriteString(trimmed)
			logicalLines = append(logicalLines, strings.TrimSpace(current.String()))
			current.Reset()
		} else if trimmed != "" {
			logicalLines = append(logicalLines, trimmed)
		}
	}
	if current.Len() > 0 {
		logicalLines = append(logicalLines, strings.TrimSpace(current.String()))
	}

	for _, line := range logicalLines {
		if line == "" || strings.HasPrefix(line, "-") || strings.Contains(line, "://") || strings.HasPrefix(line, "git+") {
			continue
		}
		if semi := strings.IndexByte(line, ';'); semi >= 0 {
			line = strings.TrimSpace(line[:semi])
		}
		if hashIdx := strings.Index(line, "--hash"); hashIdx >= 0 {
			line = strings.TrimSpace(line[:hashIdx])
		}
		m := pyRequirementSplitRE.FindStringSubmatch(line)
		if len(m) != 4 {
			continue
		}
		pkgName := m[1]
		op := m[2]
		rawVer := strings.TrimSpace(m[3])
		if op == "<" || op == ">" {
			// Upper/strict exclusive bounds without a pinned lower/exact version are not concrete installed versions.
			continue
		}
		if parsed, err := ParseSemVer(rawVer); err == nil {
			out = append(out, DependencyItem{
				Ecosystem: EcosystemPyPI,
				Name:      pkgName,
				Version:   parsed.String(),
				Source:    source,
			})
		}
	}
	return out, nil
}

func parseComposerLock(source, content string) ([]DependencyItem, error) {
	var doc struct {
		Packages []struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		} `json:"packages"`
		PackagesDev []struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		} `json:"packages-dev"`
	}
	if err := json.Unmarshal([]byte(content), &doc); err != nil {
		return nil, fmt.Errorf("parse composer.lock: %w", err)
	}
	var out []DependencyItem
	for _, pkg := range doc.Packages {
		if parsed, err := ParseSemVer(pkg.Version); err == nil && strings.TrimSpace(pkg.Name) != "" {
			out = append(out, DependencyItem{
				Ecosystem: EcosystemComposer,
				Name:      pkg.Name,
				Version:   parsed.String(),
				DevOnly:   false,
				Source:    source,
			})
		}
	}
	for _, pkg := range doc.PackagesDev {
		if parsed, err := ParseSemVer(pkg.Version); err == nil && strings.TrimSpace(pkg.Name) != "" {
			out = append(out, DependencyItem{
				Ecosystem: EcosystemComposer,
				Name:      pkg.Name,
				Version:   parsed.String(),
				DevOnly:   true,
				Source:    source,
			})
		}
	}
	return out, nil
}

// -----------------------------------------------------------------------------
// Advisories & Deterministic Dependency Evaluation
// -----------------------------------------------------------------------------

// VulnAdvisory represents a deterministic SemVer vulnerability advisory rule.
type VulnAdvisory struct {
	ID             string    `json:"id"`
	TaskID         string    `json:"taskId,omitempty"`
	AdvisoryID     string    `json:"advisoryId"`
	Ecosystem      string    `json:"ecosystem"`
	PackageName    string    `json:"packageName"`
	AffectedRanges []string  `json:"affectedRanges"`
	Severity       string    `json:"severity"`
	Title          string    `json:"title"`
	CVEID          string    `json:"cveId,omitempty"`
	FixedVersion   string    `json:"fixedVersion,omitempty"`
	CreatedAt      time.Time `json:"createdAt,omitempty"`
}

// VulnMatch records a deterministic hit between an installed/declared dependency
// and a SemVer vulnerability advisory.
type VulnMatch struct {
	Ecosystem        string   `json:"ecosystem"`
	PackageName      string   `json:"packageName"`
	InstalledVersion string   `json:"installedVersion"`
	DevOnly          bool     `json:"devOnly,omitempty"`
	Source           string   `json:"source,omitempty"`
	AdvisoryID       string   `json:"advisoryId"`
	CVEID            string   `json:"cveId,omitempty"`
	Severity         string   `json:"severity"`
	Title            string   `json:"title"`
	AffectedRanges   []string `json:"affectedRanges"`
	MatchedRange     string   `json:"matchedRange"`
	FixedVersion     string   `json:"fixedVersion,omitempty"`
}

// BuiltinVulnAdvisories returns a curated, zero-network baseline set of 12
// well-known OSS vulnerability advisories with verified CVE IDs and SemVer ranges.
func BuiltinVulnAdvisories() []VulnAdvisory {
	return []VulnAdvisory{
		{
			ID:             "builtin_npm_lodash_cve_2021_23337",
			AdvisoryID:     "GHSA-35jh-r3h4-6jhm",
			Ecosystem:      EcosystemNPM,
			PackageName:    "lodash",
			AffectedRanges: []string{"<4.17.21"},
			Severity:       SeverityHigh,
			Title:          "Command injection via template in lodash",
			CVEID:          "CVE-2021-23337",
			FixedVersion:   "4.17.21",
		},
		{
			ID:             "builtin_npm_jsonwebtoken_cve_2022_23529",
			AdvisoryID:     "GHSA-27h2-hvpr-p74q",
			Ecosystem:      EcosystemNPM,
			PackageName:    "jsonwebtoken",
			AffectedRanges: []string{"<9.0.0"},
			Severity:       SeverityHigh,
			Title:          "Improper secretOrPrivateKey validation in jsonwebtoken",
			CVEID:          "CVE-2022-23529",
			FixedVersion:   "9.0.0",
		},
		{
			ID:             "builtin_npm_axios_cve_2023_45857",
			AdvisoryID:     "GHSA-wf5p-g6vw-rhxx",
			Ecosystem:      EcosystemNPM,
			PackageName:    "axios",
			AffectedRanges: []string{">=0.8.1 <1.6.0"},
			Severity:       SeverityMedium,
			Title:          "CSRF token exposure in cross-site requests in axios",
			CVEID:          "CVE-2023-45857",
			FixedVersion:   "1.6.0",
		},
		{
			ID:             "builtin_npm_express_cve_2024_29041",
			AdvisoryID:     "GHSA-rv95-896h-c2vc",
			Ecosystem:      EcosystemNPM,
			PackageName:    "express",
			AffectedRanges: []string{"<4.19.2 || >=5.0.0-alpha.1 <5.0.0-beta.3"},
			Severity:       SeverityMedium,
			Title:          "Open redirect via malformed URLs in express",
			CVEID:          "CVE-2024-29041",
			FixedVersion:   "4.19.2",
		},
		{
			ID:             "builtin_npm_next_cve_2025_29927",
			AdvisoryID:     "GHSA-f82v-jwr5-mffw",
			Ecosystem:      EcosystemNPM,
			PackageName:    "next",
			AffectedRanges: []string{">=11.1.4 <12.3.5 || >=13.0.0 <13.5.9 || >=14.0.0 <14.2.25 || >=15.0.0 <15.2.3"},
			Severity:       SeverityCritical,
			Title:          "Authorization bypass in Next.js middleware via x-middleware-subrequest",
			CVEID:          "CVE-2025-29927",
			FixedVersion:   "15.2.3",
		},
		{
			ID:             "builtin_npm_minimist_cve_2021_44906",
			AdvisoryID:     "GHSA-xvch-5gv4-984h",
			Ecosystem:      EcosystemNPM,
			PackageName:    "minimist",
			AffectedRanges: []string{"<1.2.6"},
			Severity:       SeverityCritical,
			Title:          "Prototype pollution in minimist",
			CVEID:          "CVE-2021-44906",
			FixedVersion:   "1.2.6",
		},
		{
			ID:             "builtin_npm_semver_cve_2022_25883",
			AdvisoryID:     "GHSA-c2qf-rxjj-qqgw",
			Ecosystem:      EcosystemNPM,
			PackageName:    "semver",
			AffectedRanges: []string{"<5.7.2 || >=6.0.0 <6.3.1 || >=7.0.0 <7.5.2"},
			Severity:       SeverityHigh,
			Title:          "Regular expression denial of service (ReDoS) in semver",
			CVEID:          "CVE-2022-25883",
			FixedVersion:   "7.5.2",
		},
		{
			ID:             "builtin_go_x_net_cve_2023_44487",
			AdvisoryID:     "GO-2023-2102",
			Ecosystem:      EcosystemGo,
			PackageName:    "golang.org/x/net",
			AffectedRanges: []string{"<0.17.0"},
			Severity:       SeverityHigh,
			Title:          "HTTP/2 Rapid Reset denial of service in golang.org/x/net",
			CVEID:          "CVE-2023-44487",
			FixedVersion:   "0.17.0",
		},
		{
			ID:             "builtin_go_x_crypto_cve_2023_48795",
			AdvisoryID:     "GO-2023-2402",
			Ecosystem:      EcosystemGo,
			PackageName:    "golang.org/x/crypto",
			AffectedRanges: []string{"<0.17.0"},
			Severity:       SeverityMedium,
			Title:          "SSH Terrapin prefix truncation weakness in golang.org/x/crypto",
			CVEID:          "CVE-2023-48795",
			FixedVersion:   "0.17.0",
		},
		{
			ID:             "builtin_pypi_pyyaml_cve_2020_14343",
			AdvisoryID:     "GHSA-8q59-q68h-6hv4",
			Ecosystem:      EcosystemPyPI,
			PackageName:    "pyyaml",
			AffectedRanges: []string{"<5.4.0"},
			Severity:       SeverityCritical,
			Title:          "Arbitrary code execution via untrusted YAML in PyYAML",
			CVEID:          "CVE-2020-14343",
			FixedVersion:   "5.4.0",
		},
		{
			ID:             "builtin_pypi_jinja2_cve_2024_22195",
			AdvisoryID:     "GHSA-h5c8-rqwp-cp95",
			Ecosystem:      EcosystemPyPI,
			PackageName:    "jinja2",
			AffectedRanges: []string{"<3.1.3"},
			Severity:       SeverityMedium,
			Title:          "Cross-site scripting via xmlattr filter attribute keys in Jinja2",
			CVEID:          "CVE-2024-22195",
			FixedVersion:   "3.1.3",
		},
		{
			ID:             "builtin_pypi_urllib3_cve_2023_45803",
			AdvisoryID:     "GHSA-g4mx-q9vg-27p4",
			Ecosystem:      EcosystemPyPI,
			PackageName:    "urllib3",
			AffectedRanges: []string{"<1.26.18 || >=2.0.0 <2.0.7"},
			Severity:       SeverityMedium,
			Title:          "Request body not stripped after redirect in urllib3",
			CVEID:          "CVE-2023-45803",
			FixedVersion:   "2.0.7",
		},
	}
}

// UpsertVulnAdvisories validates and stores task-scoped SemVer advisories.
func (s *Store) UpsertVulnAdvisories(ctx context.Context, taskID string, advisories []VulnAdvisory) (int, error) {
	taskID = strings.TrimSpace(taskID)
	if taskID == "" {
		return 0, fmt.Errorf("task_id is required")
	}
	if len(advisories) == 0 {
		return 0, nil
	}

	type prepared struct {
		adv        VulnAdvisory
		rangesJSON string
	}
	ready := make([]prepared, 0, len(advisories))
	now := time.Now().UTC()

	for _, adv := range advisories {
		adv.Ecosystem = strings.ToLower(strings.TrimSpace(adv.Ecosystem))
		adv.PackageName = normalizePackageName(adv.Ecosystem, adv.PackageName)
		adv.CVEID = strings.TrimSpace(adv.CVEID)
		adv.AdvisoryID = strings.TrimSpace(adv.AdvisoryID)
		if adv.AdvisoryID == "" {
			adv.AdvisoryID = adv.CVEID
		}
		if adv.AdvisoryID == "" || adv.Ecosystem == "" || adv.PackageName == "" {
			return 0, fmt.Errorf("advisory_id (or cve_id), ecosystem, and package_name are required")
		}
		cleanRanges := make([]string, 0, len(adv.AffectedRanges))
		for _, r := range adv.AffectedRanges {
			r = strings.TrimSpace(r)
			if r == "" {
				continue
			}
			if _, rerr := CheckSemVerRange("1.0.0", r); rerr != nil {
				return 0, fmt.Errorf("invalid semver range %q on advisory %s: %w", r, adv.AdvisoryID, rerr)
			}
			cleanRanges = append(cleanRanges, r)
		}
		if len(cleanRanges) == 0 {
			return 0, fmt.Errorf("advisory %s must declare at least one affected_range", adv.AdvisoryID)
		}
		adv.AffectedRanges = cleanRanges
		if strings.TrimSpace(adv.Severity) == "" {
			adv.Severity = SeverityMedium
		} else {
			adv.Severity = NormalizeSeverity(adv.Severity)
		}
		adv.Title = strings.TrimSpace(adv.Title)
		adv.FixedVersion = strings.TrimSpace(adv.FixedVersion)
		if strings.TrimSpace(adv.ID) == "" {
			adv.ID = NewID("adv")
		}
		if adv.CreatedAt.IsZero() {
			adv.CreatedAt = now
		}
		rawRanges, merr := json.Marshal(adv.AffectedRanges)
		if merr != nil {
			return 0, merr
		}
		ready = append(ready, prepared{adv: adv, rangesJSON: string(rawRanges)})
	}

	err := s.WithWriteTx(ctx, func(tx *sql.Tx) error {
		for _, item := range ready {
			a := item.adv
			if _, xerr := tx.ExecContext(ctx, `INSERT INTO vuln_advisories
				(id, task_id, advisory_id, ecosystem, package_name, affected_ranges_json, severity, title, cve_id, fixed_version, created_at)
				VALUES(?,?,?,?,?,?,?,?,?,?,?)
				ON CONFLICT(task_id, advisory_id, ecosystem, package_name) DO UPDATE SET
					affected_ranges_json = excluded.affected_ranges_json,
					severity = excluded.severity,
					title = CASE WHEN excluded.title != '' THEN excluded.title ELSE vuln_advisories.title END,
					cve_id = CASE WHEN excluded.cve_id != '' THEN excluded.cve_id ELSE vuln_advisories.cve_id END,
					fixed_version = CASE WHEN excluded.fixed_version != '' THEN excluded.fixed_version ELSE vuln_advisories.fixed_version END`,
				a.ID, taskID, a.AdvisoryID, a.Ecosystem, a.PackageName, item.rangesJSON,
				a.Severity, a.Title, a.CVEID, a.FixedVersion, ms(a.CreatedAt)); xerr != nil {
				return xerr
			}
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	return len(ready), nil
}

// ListVulnAdvisories lists stored task-scoped SemVer advisories filtered by
// optional ecosystem and packageName.
func (s *Store) ListVulnAdvisories(ctx context.Context, taskID, ecosystem, packageName string) ([]VulnAdvisory, error) {
	taskID = strings.TrimSpace(taskID)
	if taskID == "" {
		return nil, fmt.Errorf("task_id is required")
	}
	clauses := []string{"task_id = ?"}
	args := []any{taskID}
	eco := strings.ToLower(strings.TrimSpace(ecosystem))
	if eco != "" {
		clauses = append(clauses, "ecosystem = ?")
		args = append(args, eco)
	}
	if pkg := strings.TrimSpace(packageName); pkg != "" {
		normPkg := normalizePackageName(eco, pkg)
		clauses = append(clauses, "package_name = ?")
		args = append(args, normPkg)
	}
	rows, err := s.ReadDB().QueryContext(ctx, `SELECT id, task_id, advisory_id, ecosystem, package_name,
		affected_ranges_json, severity, title, cve_id, fixed_version, created_at
		FROM vuln_advisories WHERE `+strings.Join(clauses, " AND ")+` ORDER BY created_at ASC, id ASC`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []VulnAdvisory
	for rows.Next() {
		var a VulnAdvisory
		var rangesRaw string
		var created int64
		if err := rows.Scan(&a.ID, &a.TaskID, &a.AdvisoryID, &a.Ecosystem, &a.PackageName,
			&rangesRaw, &a.Severity, &a.Title, &a.CVEID, &a.FixedVersion, &created); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(rangesRaw), &a.AffectedRanges)
		a.CreatedAt = fromMS(created)
		out = append(out, a)
	}
	return out, rows.Err()
}

// EvaluateDependencies deterministically matches dependencies against task-scoped
// advisories (when taskID is non-empty) and optional built-in OSS advisories.
func (s *Store) EvaluateDependencies(ctx context.Context, taskID string, deps []DependencyItem, includeBuiltins bool) ([]VulnMatch, error) {
	if len(deps) == 0 {
		return nil, nil
	}
	type pkgKey struct {
		eco  string
		name string
	}
	type advDedupKey struct {
		advID string
		eco   string
		name  string
	}

	advisoriesByPkg := make(map[pkgKey][]VulnAdvisory)
	seenAdv := make(map[advDedupKey]bool)

	addAdv := func(a VulnAdvisory) {
		eco := strings.ToLower(strings.TrimSpace(a.Ecosystem))
		name := normalizePackageName(eco, a.PackageName)
		if eco == "" || name == "" || a.AdvisoryID == "" {
			return
		}
		dk := advDedupKey{advID: a.AdvisoryID, eco: eco, name: name}
		if seenAdv[dk] {
			return
		}
		seenAdv[dk] = true
		a.Ecosystem = eco
		a.PackageName = name
		pk := pkgKey{eco: eco, name: name}
		advisoriesByPkg[pk] = append(advisoriesByPkg[pk], a)
	}

	if trimmedTask := strings.TrimSpace(taskID); trimmedTask != "" && s != nil && s.db != nil {
		stored, err := s.ListVulnAdvisories(ctx, trimmedTask, "", "")
		if err != nil {
			return nil, err
		}
		for _, a := range stored {
			addAdv(a)
		}
	}
	if includeBuiltins {
		for _, a := range BuiltinVulnAdvisories() {
			addAdv(a)
		}
	}

	type matchKey struct {
		eco, pkg, ver, advID string
	}
	seenMatch := make(map[matchKey]bool)
	var matches []VulnMatch

	for _, dep := range deps {
		eco := strings.ToLower(strings.TrimSpace(dep.Ecosystem))
		pkg := normalizePackageName(eco, dep.Name)
		ver := strings.TrimSpace(dep.Version)
		if eco == "" || pkg == "" || ver == "" {
			continue
		}
		if _, verr := ParseSemVer(ver); verr != nil {
			continue
		}
		candidates := advisoriesByPkg[pkgKey{eco: eco, name: pkg}]
		for _, adv := range candidates {
			for _, rng := range adv.AffectedRanges {
				hit, rerr := CheckSemVerRange(ver, rng)
				if rerr != nil || !hit {
					continue
				}
				mk := matchKey{eco: eco, pkg: pkg, ver: ver, advID: adv.AdvisoryID}
				if seenMatch[mk] {
					break
				}
				seenMatch[mk] = true
				matches = append(matches, VulnMatch{
					Ecosystem:        eco,
					PackageName:      pkg,
					InstalledVersion: ver,
					DevOnly:          dep.DevOnly,
					Source:           dep.Source,
					AdvisoryID:       adv.AdvisoryID,
					CVEID:            adv.CVEID,
					Severity:         NormalizeSeverity(adv.Severity),
					Title:            adv.Title,
					AffectedRanges:   append([]string(nil), adv.AffectedRanges...),
					MatchedRange:     rng,
					FixedVersion:     adv.FixedVersion,
				})
				break
			}
		}
	}

	sevRank := map[string]int{
		SeverityCritical: 0,
		SeverityHigh:     1,
		SeverityMedium:   2,
		SeverityLow:      3,
		SeverityInfo:     4,
	}
	sort.Slice(matches, func(i, j int) bool {
		ri, rj := sevRank[matches[i].Severity], sevRank[matches[j].Severity]
		if ri != rj {
			return ri < rj
		}
		if matches[i].Ecosystem != matches[j].Ecosystem {
			return matches[i].Ecosystem < matches[j].Ecosystem
		}
		if matches[i].PackageName != matches[j].PackageName {
			return matches[i].PackageName < matches[j].PackageName
		}
		if matches[i].InstalledVersion != matches[j].InstalledVersion {
			return matches[i].InstalledVersion < matches[j].InstalledVersion
		}
		return matches[i].AdvisoryID < matches[j].AdvisoryID
	})
	return matches, nil
}
