// Package demoassets embeds copies of the six example plugin packages shipped
// under examples/plugins/ so `pwnterm plugin examples` and `pwnterm plugin demo`
// work from any installation (brew/npm/binary) without the repository checkout,
// and without reading any files from the working directory.
//
// The embedded copies are byte-for-byte mirrors of examples/plugins/**; the
// test in internal/plugin/demo_test.go fails if they drift. Update both trees
// together when an example changes.
package demoassets

import "embed"

// Plugins embeds plugins/<id>/... exactly as it appears under examples/plugins.
//
//go:embed plugins
var Plugins embed.FS
