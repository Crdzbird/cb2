//go:build !cb2_pkgconfig && !(darwin && (amd64 || arm64)) && !(linux && (amd64 || arm64)) && !(windows && amd64)

package cb2

/*
#error "cb2 has no engine for this platform: install the C library and build with -tags cb2_pkgconfig, see README.md"
*/
import "C"
