package plugin

import "errors"

// Sentinel errors callers (CLI, MCP launcher, C2 broker) can match with
// errors.Is to produce stable user-facing decisions.
var (
	// ErrNotInstalled means no lockfile entry exists for the plugin id.
	ErrNotInstalled = errors.New("plugin is not installed")
	// ErrNotEnabled means the plugin is installed (and verified) but disabled.
	ErrNotEnabled = errors.New("plugin is disabled")
	// ErrNotAuthorized means the plugin is not authorized for the task: either
	// the task's allowedPlugins does not include it, or the lockfile's
	// allowedTasks restriction excludes the task.
	ErrNotAuthorized = errors.New("plugin is not authorized for this task")
	// ErrPackageTampered means the on-disk manifest/files no longer match the
	// hashes recorded at install time.
	ErrPackageTampered = errors.New("plugin package failed integrity verification")
	// ErrSignatureRequired means an executable plugin kind was installed
	// without a verified signature.
	ErrSignatureRequired = errors.New("plugin signature is required for executable plugin kinds")
	// ErrSignatureInvalid means a signature was supplied but did not verify
	// against any trusted key.
	ErrSignatureInvalid = errors.New("plugin signature is invalid")
	// ErrOfficialSignatureRequired is retained for source compatibility only.
	// Since v3.4 a binary entrypoint may be signed by a compiled-in official
	// key OR by an operator --pubkey trusted key, so this sentinel is no
	// longer returned.
	ErrOfficialSignatureRequired = errors.New("binary plugin entrypoints no longer require a compiled-in official PwnTerm signing key")
	// ErrThirdPartyExecRequiresSandbox is returned by launch preparation for a
	// binary entrypoint when no usable OS sandbox backend exists on this host
	// (macOS Seatbelt / Linux bubblewrap), and by LaunchPolicy.Argv when a
	// caller asks for the raw binary argv. Third-party executables are never
	// launched unsandboxed.
	ErrThirdPartyExecRequiresSandbox = errors.New("third-party plugin executables require an OS sandbox, but no usable OS sandbox backend is available on this host (macOS Seatbelt /usr/bin/sandbox-exec or Linux bubblewrap); refusing to launch unsandboxed")
	// ErrUnsupportedEntrypoint means the manifest entrypoint cannot be launched
	// under the v3.4 policy.
	ErrUnsupportedEntrypoint = errors.New("unsupported plugin entrypoint")
	// ErrHashMismatch means the operator-supplied SHA-256 did not match the
	// downloaded archive or local directory digest.
	ErrHashMismatch = errors.New("plugin SHA-256 does not match")
	// ErrDownloadClientRequired means a URL plugin install was attempted without
	// an injected egress-aware HTTP client. URL installs fail closed so they can
	// never bypass the operator's pinned egress proxy / kill-switch.
	ErrDownloadClientRequired = errors.New("URL plugin install requires an egress-aware HTTP client")
)
