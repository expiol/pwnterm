package tools

import (
	"bytes"
	"context"
	"debug/elf"
	"debug/macho"
	"debug/pe"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"regexp"
	"sort"
	"strings"

	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/types"
)

const (
	toolBinTriage = "bin_triage"

	binTriageMaxFileBytes   = 64 * 1024 * 1024
	binTriageMaxStringScan  = 8 * 1024 * 1024
	binTriageMaxStringsKept = 40
)

type binTriageTool struct {
	*BaseTool
}

func newBinTriageTool() *binTriageTool {
	schema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"path": map[string]any{
				"type":        "string",
				"description": "Local path to an ELF, PE, or Mach-O binary file.",
			},
			"max_strings": map[string]any{
				"type":        "integer",
				"description": "Maximum number of high-signal URL/path/format strings returned (default 25, max 80).",
			},
		},
		"required":             []string{"path"},
		"additionalProperties": false,
	}
	return &binTriageTool{
		BaseTool: newReadOnlyPlatformBase(
			toolBinTriage,
			"Pure-Go offline binary metadata and hardening inspector (ELF, PE, Mach-O). Reports architecture, compiler/security mitigations (NX/DEP, PIE/ASLR, RELRO, Stack Canary, CFG, FORTIFY, RPATH), section Shannon entropy for packing/encryption detection, categorized symbol imports, and high-signal embedded URLs/paths.",
			schema,
		),
	}
}

type binarySectionSummary struct {
	Name        string  `json:"name"`
	Addr        string  `json:"addr"`
	Size        uint64  `json:"size"`
	Entropy     float64 `json:"entropy"`
	HighEntropy bool    `json:"high_entropy"`
}

var (
	memoryUnsafeFuncs = map[string]bool{
		"gets": true, "strcpy": true, "strcat": true, "sprintf": true, "vsprintf": true,
		"scanf": true, "sscanf": true, "fscanf": true, "realpath": true, "getwd": true,
	}
	processExecFuncs = map[string]bool{
		"system": true, "popen": true, "execve": true, "execl": true, "execlp": true,
		"execvp": true, "posix_spawn": true, "winexec": true, "createprocessa": true,
		"createprocessw": true, "shellexecutea": true, "shellexecutew": true,
	}
	networkIOFuncs = map[string]bool{
		"socket": true, "connect": true, "bind": true, "listen": true, "accept": true,
		"recv": true, "recvfrom": true, "send": true, "sendto": true, "getaddrinfo": true,
		"wsastartup": true, "internetopena": true, "winhttpopen": true,
	}
	cryptoFuncs = map[string]bool{
		"evp_encryptinit_ex": true, "evp_decryptinit_ex": true, "aes_set_encrypt_key": true,
		"md5_init": true, "sha256_init": true, "cryptencrypt": true, "bcryptencrypt": true,
		"cccrypt": true,
	}

	reInterestingString = regexp.MustCompile(`(?i)(https?://[^\s"'<>]+|/[a-z0-9_.-]+/[a-z0-9_./-]+|[a-z]:\\[a-z0-9_.\\-]+|%[0-9]*\$?[nsx]|flag\{[^}]{1,64}\})`)
)

func (t *binTriageTool) Call(_ context.Context, args json.RawMessage, toolCtx *types.ToolContext, _ types.CanUseToolFunc, _ *types.Message, _ func(any)) (*types.ToolResult, error) {
	var in struct {
		Path       string `json:"path"`
		MaxStrings int    `json:"max_strings"`
	}
	dec := json.NewDecoder(bytes.NewReader(args))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		return nil, fmt.Errorf("invalid bin_triage input: %w", err)
	}
	resolved, info, err := resolveSafeAuditPath(in.Path)
	if err != nil {
		return nil, err
	}
	if info.IsDir() {
		return nil, fmt.Errorf("path %q is a directory; bin_triage expects a binary file", resolved)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("refusing to inspect non-regular file %q", resolved)
	}
	if info.Size() > binTriageMaxFileBytes {
		return nil, fmt.Errorf("binary %q (%d bytes) exceeds %d MiB inspection cap", resolved, info.Size(), binTriageMaxFileBytes/(1024*1024))
	}
	maxStrings := in.MaxStrings
	if maxStrings <= 0 {
		maxStrings = 25
	}
	if maxStrings > 80 {
		maxStrings = 80
	}

	report, err := inspectBinaryFile(resolved, info.Size(), maxStrings)
	if err != nil {
		return nil, err
	}
	pretty, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return nil, err
	}
	return &types.ToolResult{Output: string(pretty), ToolUseID: toolUseIDFromContext(toolCtx)}, nil
}

func inspectBinaryFile(path string, size int64, maxStrings int) (map[string]any, error) {
	if ef, err := elf.Open(path); err == nil {
		defer ef.Close()
		out := inspectELF(ef, size)
		out["interesting_strings"] = extractInterestingStringsFromFile(path, maxStrings)
		return out, nil
	}
	if pf, err := pe.Open(path); err == nil {
		defer pf.Close()
		out := inspectPE(pf, size)
		out["interesting_strings"] = extractInterestingStringsFromFile(path, maxStrings)
		return out, nil
	}
	if mf, err := macho.Open(path); err == nil {
		defer mf.Close()
		out := inspectMachO(mf, size)
		out["interesting_strings"] = extractInterestingStringsFromFile(path, maxStrings)
		return out, nil
	}
	if fat, err := macho.OpenFat(path); err == nil {
		defer fat.Close()
		if len(fat.Arches) > 0 {
			out := inspectMachO(fat.Arches[0].File, size)
			var arches []string
			for _, a := range fat.Arches {
				arches = append(arches, a.Cpu.String())
			}
			out["fat_architectures"] = arches
			out["interesting_strings"] = extractInterestingStringsFromFile(path, maxStrings)
			return out, nil
		}
	}
	return nil, fmt.Errorf("unsupported binary format for %q (expected ELF, PE, or Mach-O)", path)
}

func inspectELF(ef *elf.File, size int64) map[string]any {
	nx := true
	hasGNUStack := false
	hasRelroProg := false
	hasInterp := false
	for _, p := range ef.Progs {
		switch p.Type {
		case elf.PT_GNU_STACK:
			hasGNUStack = true
			nx = (p.Flags & elf.PF_X) == 0
		case elf.PT_GNU_RELRO:
			hasRelroProg = true
		case elf.PT_INTERP:
			hasInterp = true
		}
	}
	if !hasGNUStack {
		nx = false
	}

	bindNow := false
	if dyn, err := ef.DynValue(elf.DT_BIND_NOW); err == nil && len(dyn) > 0 {
		bindNow = true
	}
	if flags, err := ef.DynValue(elf.DT_FLAGS); err == nil {
		for _, fl := range flags {
			if (fl & uint64(elf.DF_BIND_NOW)) != 0 {
				bindNow = true
			}
		}
	}
	noPIE := false
	const elfDF1NoPIE uint64 = 0x08000000
	if flags1, err := ef.DynValue(elf.DT_FLAGS_1); err == nil {
		for _, fl := range flags1 {
			if (fl & uint64(elf.DF_1_NOW)) != 0 {
				bindNow = true
			}
			if (fl & elfDF1NoPIE) != 0 {
				noPIE = true
			}
		}
	}

	relro := "none"
	if hasRelroProg {
		if bindNow {
			relro = "full"
		} else {
			relro = "partial"
		}
	}
	pie := ef.Type == elf.ET_DYN && !noPIE && (hasInterp || bindNow || hasRelroProg)

	var allSyms []string
	stripped := true
	if syms, err := ef.Symbols(); err == nil && len(syms) > 0 {
		stripped = false
		for _, s := range syms {
			allSyms = append(allSyms, s.Name)
		}
	}
	if dsyms, err := ef.DynamicSymbols(); err == nil {
		for _, s := range dsyms {
			allSyms = append(allSyms, s.Name)
		}
	}

	canary := false
	fortify := false
	for _, s := range allSyms {
		sl := strings.ToLower(s)
		if strings.Contains(sl, "stack_chk_fail") || strings.Contains(sl, "stack_chk_guard") {
			canary = true
		}
		if strings.HasPrefix(sl, "__") && strings.HasSuffix(sl, "_chk") {
			fortify = true
		}
	}

	rpaths, _ := ef.DynString(elf.DT_RPATH)
	runpaths, _ := ef.DynString(elf.DT_RUNPATH)
	libs, _ := ef.ImportedLibraries()

	var sections []binarySectionSummary
	for _, sec := range ef.Sections {
		if sec.Name == "" {
			continue
		}
		ent := 0.0
		if sec.Type != elf.SHT_NOBITS && sec.Size > 0 && sec.Size <= 16*1024*1024 {
			if data, rerr := sec.Data(); rerr == nil {
				ent = shannonEntropy(data)
			}
		}
		sections = append(sections, binarySectionSummary{
			Name:        sec.Name,
			Addr:        fmt.Sprintf("0x%x", sec.Addr),
			Size:        sec.Size,
			Entropy:     ent,
			HighEntropy: ent >= 7.20 && sec.Size >= 256,
		})
	}

	return map[string]any{
		"format":      "ELF",
		"arch":        ef.Machine.String(),
		"class":       ef.Class.String(),
		"endianness":  ef.ByteOrder.String(),
		"entry_point": fmt.Sprintf("0x%x", ef.Entry),
		"size_bytes":  size,
		"stripped":    stripped,
		"mitigations": map[string]any{
			"nx":           nx,
			"pie":          pie,
			"relro":        relro,
			"stack_canary": canary,
			"fortify":      fortify,
			"rpath":        rpaths,
			"runpath":      runpaths,
		},
		"libraries":           libs,
		"categorized_imports": categorizeSymbols(allSyms),
		"sections":            sections,
	}
}

func inspectPE(pf *pe.File, size int64) map[string]any {
	var dllChars uint16
	var entry uint32
	class := "PE32"
	switch oh := pf.OptionalHeader.(type) {
	case *pe.OptionalHeader32:
		dllChars = oh.DllCharacteristics
		entry = oh.AddressOfEntryPoint
	case *pe.OptionalHeader64:
		class = "PE32+"
		dllChars = oh.DllCharacteristics
		entry = oh.AddressOfEntryPoint
	}

	aslr := (dllChars & 0x0040) != 0          // IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE
	highEntropyVA := (dllChars & 0x0020) != 0 // IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA
	depNX := (dllChars & 0x0100) != 0         // IMAGE_DLLCHARACTERISTICS_NX_COMPAT
	forceInteg := (dllChars & 0x0080) != 0    // IMAGE_DLLCHARACTERISTICS_FORCE_INTEGRITY
	cfg := (dllChars & 0x4000) != 0           // IMAGE_DLLCHARACTERISTICS_GUARD_CF

	impSyms, _ := pf.ImportedSymbols()
	impLibs, _ := pf.ImportedLibraries()

	var sections []binarySectionSummary
	for _, sec := range pf.Sections {
		ent := 0.0
		if sec.Size > 0 && sec.Size <= 16*1024*1024 {
			if data, rerr := sec.Data(); rerr == nil {
				ent = shannonEntropy(data)
			}
		}
		sections = append(sections, binarySectionSummary{
			Name:        sec.Name,
			Addr:        fmt.Sprintf("0x%x", sec.VirtualAddress),
			Size:        uint64(sec.Size),
			Entropy:     ent,
			HighEntropy: ent >= 7.20 && sec.Size >= 256,
		})
	}

	return map[string]any{
		"format":      "PE",
		"arch":        fmt.Sprintf("0x%x", pf.Machine),
		"class":       class,
		"entry_point": fmt.Sprintf("0x%x", entry),
		"size_bytes":  size,
		"mitigations": map[string]any{
			"aslr":            aslr,
			"high_entropy_va": highEntropyVA,
			"dep_nx":          depNX,
			"cfg":             cfg,
			"force_integrity": forceInteg,
		},
		"libraries":           impLibs,
		"categorized_imports": categorizeSymbols(impSyms),
		"sections":            sections,
	}
}

func inspectMachO(mf *macho.File, size int64) map[string]any {
	const (
		machoFlagPIE             uint32 = 0x200000
		machoFlagNoHeapExecution uint32 = 0x1000000
		machoFlagAllowStackExec  uint32 = 0x20000
	)
	pie := (mf.Flags & machoFlagPIE) != 0
	nxHeap := (mf.Flags & machoFlagNoHeapExecution) != 0
	nxStack := (mf.Flags & machoFlagAllowStackExec) == 0

	impSyms, _ := mf.ImportedSymbols()
	impLibs, _ := mf.ImportedLibraries()
	var allSyms []string
	allSyms = append(allSyms, impSyms...)
	if mf.Symtab != nil {
		for _, s := range mf.Symtab.Syms {
			allSyms = append(allSyms, s.Name)
		}
	}

	canary := false
	arc := false
	for _, s := range allSyms {
		sl := strings.ToLower(s)
		if strings.Contains(sl, "stack_chk_fail") || strings.Contains(sl, "stack_chk_guard") {
			canary = true
		}
		if sl == "_objc_release" || sl == "objc_release" {
			arc = true
		}
	}

	hasRestrict := false
	var sections []binarySectionSummary
	for _, sec := range mf.Sections {
		if strings.EqualFold(sec.Seg, "__RESTRICT") {
			hasRestrict = true
		}
		ent := 0.0
		if sec.Size > 0 && sec.Size <= 16*1024*1024 {
			if data, rerr := sec.Data(); rerr == nil {
				ent = shannonEntropy(data)
			}
		}
		sections = append(sections, binarySectionSummary{
			Name:        sec.Seg + "." + sec.Name,
			Addr:        fmt.Sprintf("0x%x", sec.Addr),
			Size:        sec.Size,
			Entropy:     ent,
			HighEntropy: ent >= 7.20 && sec.Size >= 256,
		})
	}

	return map[string]any{
		"format":     "Mach-O",
		"arch":       mf.Cpu.String(),
		"endianness": mf.ByteOrder.String(),
		"size_bytes": size,
		"mitigations": map[string]any{
			"pie":          pie,
			"nx_stack":     nxStack,
			"nx_heap":      nxHeap,
			"stack_canary": canary,
			"arc":          arc,
			"restrict_seg": hasRestrict,
		},
		"libraries":           impLibs,
		"categorized_imports": categorizeSymbols(allSyms),
		"sections":            sections,
	}
}

func shannonEntropy(data []byte) float64 {
	if len(data) == 0 {
		return 0.0
	}
	var freq [256]int
	for _, b := range data {
		freq[b]++
	}
	n := float64(len(data))
	ent := 0.0
	for _, c := range freq {
		if c == 0 {
			continue
		}
		p := float64(c) / n
		ent -= p * math.Log2(p)
	}
	return math.Round(ent*100) / 100
}

func categorizeSymbols(raw []string) map[string][]string {
	cats := map[string]map[string]bool{
		"memory_unsafe": {},
		"process_exec":  {},
		"network_io":    {},
		"crypto":        {},
	}
	for _, sym := range raw {
		clean := strings.TrimSpace(sym)
		if idx := strings.IndexByte(clean, ':'); idx > 0 {
			clean = clean[:idx]
		}
		if idx := strings.IndexByte(clean, '@'); idx > 0 {
			clean = clean[:idx]
		}
		clean = strings.TrimLeft(clean, "_")
		lower := strings.ToLower(clean)
		if memoryUnsafeFuncs[lower] {
			cats["memory_unsafe"][clean] = true
		}
		if processExecFuncs[lower] {
			cats["process_exec"][clean] = true
		}
		if networkIOFuncs[lower] {
			cats["network_io"][clean] = true
		}
		if cryptoFuncs[lower] {
			cats["crypto"][clean] = true
		}
	}
	out := map[string][]string{}
	for cat, set := range cats {
		if len(set) == 0 {
			continue
		}
		list := make([]string, 0, len(set))
		for k := range set {
			list = append(list, k)
		}
		sort.Strings(list)
		out[cat] = list
	}
	return out
}

func extractInterestingStringsFromFile(path string, limit int) []string {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	buf := make([]byte, binTriageMaxStringScan)
	n, _ := f.Read(buf)
	if n <= 0 {
		return nil
	}
	buf = buf[:n]

	var runs []string
	var cur []byte
	flush := func() {
		if len(cur) >= 6 && len(cur) <= 200 {
			s := string(cur)
			if reInterestingString.MatchString(s) {
				if strings.HasPrefix(strings.ToLower(s), "http://") || strings.HasPrefix(strings.ToLower(s), "https://") {
					s = platform.RedactURL(s)
				}
				runs = append(runs, s)
			}
		}
		cur = cur[:0]
	}
	for _, b := range buf {
		if b >= 0x20 && b <= 0x7e {
			cur = append(cur, b)
		} else {
			flush()
		}
	}
	flush()

	seen := map[string]bool{}
	out := make([]string, 0, min(limit, binTriageMaxStringsKept))
	for _, s := range runs {
		if seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
		if len(out) >= limit {
			break
		}
	}
	return out
}
