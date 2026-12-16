//go:build !cb2_pkgconfig

package cb2

/*
#cgo CFLAGS: -DCB2_C_STATIC
#cgo LDFLAGS: ${SRCDIR}/internal/engine/windows_amd64/libcb2_c.a -ladvapi32 -Wl,-Bstatic -lwinpthread -Wl,-Bdynamic
*/
import "C"

import _ "github.com/Crdzbird/cb2/bindings/go/internal/engine/windows_amd64"
