//go:build metal

package setup

// #cgo LDFLAGS: -framework Metal -framework Foundation
import "C"

import _ "embed"

//go:embed gpu/kernels.metal
var backendSource string
