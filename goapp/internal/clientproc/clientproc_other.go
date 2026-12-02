//go:build !windows

// Package clientproc maps a proxied TCP connection back to the process that
// opened it. Other platforms do not need it for the Windows EC debugging flow,
// so Lookup always reports "unknown" there.
package clientproc

// Lookup returns the pid and executable name that owns localAddr. It is only
// implemented on Windows.
func Lookup(localAddr string) (uint32, string) { return 0, "" }

// Describe returns a short "name pid N" description, or "" off Windows.
func Describe(localAddr string) string { return "" }
