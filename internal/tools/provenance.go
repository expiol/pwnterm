package tools

import (
	"context"
	"strings"

	"github.com/expiol/pwnterm/internal/fleet"
	"github.com/expiol/pwnterm/internal/platform"
)

// resolveProvenanceRuntimeRef normalizes a node reference supplied to a
// workspace tool (`@recon-box`, a display name, or a canonical runtime ID) to
// the canonical runtime ID stored in provenance columns.  Without this, a
// perfectly valid alias such as @recon-box is persisted verbatim and no longer
// matches the node filter or joins against the runtimes table.
func resolveProvenanceRuntimeRef(ctx context.Context, store *platform.Store, ref string) string {
	ref = strings.TrimSpace(ref)
	if ref == "" || store == nil || strings.HasPrefix(ref, "rt_") {
		return ref
	}
	nodes, err := store.ListRuntimes(ctx)
	if err != nil {
		return ref
	}
	if node, ok := fleet.ResolveNode(nodes, ref); ok {
		return node.ID
	}
	return ref
}

func canonicalProvenance(ctx context.Context, store *platform.Store, callNode, callVia, pinnedNode, pinnedVia string) (string, string) {
	node, via := effectiveNodeAndVia(callNode, callVia, pinnedNode, pinnedVia)
	return resolveProvenanceRuntimeRef(ctx, store, node), resolveProvenanceRuntimeRef(ctx, store, via)
}
