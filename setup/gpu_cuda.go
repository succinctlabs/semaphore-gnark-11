//go:build cuda

package setup

// #cgo CFLAGS: -I/usr/local/cuda/include
// #cgo LDFLAGS: -L/usr/local/cuda/lib64 -lcuda -lnvrtc
import "C"

import _ "embed"

//go:embed gpu/kernels.cu
var backendSource string
