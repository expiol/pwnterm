package main

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/expiol/pwnterm/internal/contextbudget"
)

// tokenCountValue is a pflag.Value that accepts token counts in plain or
// human-readable form (300000, 300k, 1m, 1.5m) and "auto" (0).
type tokenCountValue struct {
	set   bool
	value int
}

func (v *tokenCountValue) String() string {
	if !v.set {
		return ""
	}
	return strconv.Itoa(v.value)
}

func (v *tokenCountValue) Set(raw string) error {
	raw = strings.TrimSpace(raw)
	if strings.EqualFold(raw, "auto") {
		v.set = true
		v.value = 0
		return nil
	}
	n, err := contextbudget.ParseTokens(raw)
	if err != nil {
		return fmt.Errorf("invalid token count %q: expected e.g. 300000, 300k or 1m", raw)
	}
	v.set = true
	v.value = n
	return nil
}

func (v *tokenCountValue) Type() string { return "tokens" }
