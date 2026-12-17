//go:build windows

package main

import "os"

// Windows has no cheap inode; 0 means "unknown", and resume falls back to the size check.
func fileID(os.FileInfo) uint64 { return 0 }
