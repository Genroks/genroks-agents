// Package version holds build information, set with -ldflags at release time.
package version

// Version is the agent version. Overridden by the build.
var Version = "0.0.0-dev"

// Commit is the git commit of the build. Overridden by the build.
var Commit = ""
