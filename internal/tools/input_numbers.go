package tools

import (
	"fmt"
	"math/big"
	"strconv"
	"strings"
)

type toolInteger int

func (value *toolInteger) UnmarshalJSON(data []byte) error {
	text := strings.TrimSpace(string(data))
	number, ok := new(big.Rat).SetString(text)
	if !ok || !number.IsInt() {
		return fmt.Errorf("%q must be an integer", text)
	}
	numerator := number.Num()
	if !numerator.IsInt64() {
		return fmt.Errorf("%q is outside the supported integer range", text)
	}
	parsed := numerator.Int64()
	if strconv.IntSize == 32 && (parsed < -1<<31 || parsed > 1<<31-1) {
		return fmt.Errorf("%q is outside the supported integer range", text)
	}
	*value = toolInteger(parsed)
	return nil
}

func commandTimeoutMillisecondsFor(value *toolInteger, defaultMs, maxMs int, allowZero bool) (int, error) {
	if value == nil {
		return defaultMs, nil
	}
	timeout := int(*value)
	if timeout == 0 && allowZero {
		return 0, nil
	}
	if timeout < 1 || timeout > maxMs {
		return 0, fmt.Errorf("timeout must be between 1 and %d milliseconds", maxMs)
	}
	return timeout, nil
}
