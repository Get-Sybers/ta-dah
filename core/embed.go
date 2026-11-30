// Package core embeds ta-dah's single source of truth into the binary: the
// detection and mapping rules (ruleset.json) and the fake business contexts
// (context/*.json). The algorithm that consumes them is specified in SPEC.md.
//
// Editing these files changes behaviour after a rebuild; to try edits without
// rebuilding, point the binary at this directory with --core or TADAH_CORE.
package core

import "embed"

// FS holds ruleset.json and context/*.json.
//
//go:embed ruleset.json context/*.json
var FS embed.FS
