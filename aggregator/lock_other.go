//go:build !unix

package aggregator

// Lock is a no-op where flock is not available: run one `serve` per
// directory.
func Lock(dir string) (func(), error) { return func() {}, nil }
