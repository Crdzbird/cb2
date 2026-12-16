//go:build !cb2_pkgconfig

package cb2

/*
#cgo CFLAGS: -DCB2_C_STATIC
#cgo LDFLAGS: ${SRCDIR}/internal/engine/darwin_arm64/libcb2_c.a -lc++
*/
import "C"

import _ "github.com/Crdzbird/cb2/bindings/go/internal/engine/darwin_arm64"
