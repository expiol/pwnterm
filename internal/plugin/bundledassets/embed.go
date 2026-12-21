// Package bundledassets embeds the first-party plugin packages shipped under
// examples/plugins/ so `pwnterm plugin catalog` and `pwnterm plugin add` work
// from any installation (brew/npm/binary) without the repository checkout, and
// without reading any files from the working directory.
//
// The embedded copies are byte-for-byte mirrors of examples/plugins/**; the
// test in internal/plugin/catalog_test.go fails if they drift. Update both
// trees together when one of these packages changes.
//
// c2-mock is an internal test-only reference adapter embedded for the C2 E2E
// tests. It is hidden from the default catalog; the other five are real
// first-party integrations.
package bundledassets

import "embed"

// Plugins embeds plugins/<id>/... exactly as it appears under examples/plugins.
//
//go:embed plugins
var Plugins embed.FS
