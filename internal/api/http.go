package api

import (
	"errors"
	"fmt"
	"strings"

	internalapi "github.com/expiol/pwnterm/internal/services/api"
)

// ErrStreamInterrupted is re-exported for existing callers; stream transport
// errors are produced by internal/services/api.
var ErrStreamInterrupted = internalapi.ErrStreamInterrupted

// ErrStreamIdleTimeout is re-exported for callers that distinguish a stalled
// stream body from other interruptions. Idle timeout errors wrap both
// ErrStreamIdleTimeout and ErrStreamInterrupted.
var ErrStreamIdleTimeout = internalapi.ErrStreamIdleTimeout

func formatAPIError(provider string, err error) error {
	if err == nil {
		return nil
	}
	var cannotRetry *internalapi.CannotRetryError
	if errors.As(err, &cannotRetry) && cannotRetry.OriginalError != nil {
		err = cannotRetry.OriginalError
	}
	// Wrap with %w so callers can still errors.Is/errors.As the underlying
	// *APIError, ErrStreamInterrupted, etc. through the provider-prefixed error.
	var apiErr *internalapi.APIError
	if errors.As(err, &apiErr) {
		if apiErr.Message != "" {
			return fmt.Errorf("%s API error: %s: %w", provider, apiErr.Message, err)
		}
		return fmt.Errorf("%s API error (status %d): %w", provider, apiErr.Status, err)
	}
	return fmt.Errorf("%s API error: %w", provider, err)
}

func trimTrailingSlash(value string) string {
	return strings.TrimRight(value, "/")
}
