package api

import (
	"errors"
	"fmt"
	"strings"

	internalapi "claude-code-go/internal/services/api"
)

// ErrStreamInterrupted is re-exported for existing callers; stream transport
// errors are produced by internal/services/api.
var ErrStreamInterrupted = internalapi.ErrStreamInterrupted

func formatAPIError(provider string, err error) error {
	if err == nil {
		return nil
	}
	var cannotRetry *internalapi.CannotRetryError
	if errors.As(err, &cannotRetry) && cannotRetry.OriginalError != nil {
		err = cannotRetry.OriginalError
	}
	var apiErr *internalapi.APIError
	if errors.As(err, &apiErr) {
		if apiErr.Message != "" {
			return fmt.Errorf("%s API error: %s", provider, apiErr.Message)
		}
		return fmt.Errorf("%s API error: %d", provider, apiErr.Status)
	}
	return err
}

func trimTrailingSlash(value string) string {
	return strings.TrimRight(value, "/")
}
