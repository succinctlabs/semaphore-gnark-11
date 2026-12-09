//go:build cuda || metal

package setup

/*
#include <stdlib.h>
#include "gpu.h"
*/
import "C"

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"unsafe"

	curve "github.com/consensys/gnark-crypto/ecc/bls12-381"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
)

//go:embed gpu/curve.h
var curveSource string

var initGPU = sync.OnceValue(func() error {
	kernels := curveSource + backendSource
	hash := sha256.Sum256([]byte(kernels))
	cacheDir, err := os.UserCacheDir()
	if err != nil {
		cacheDir = os.TempDir()
	}
	cacheDir = filepath.Join(cacheDir, "semaphore-gnark-11")
	if err := os.MkdirAll(cacheDir, 0o755); err != nil {
		return err
	}
	source := C.CString(kernels)
	defer C.free(unsafe.Pointer(source))
	cachePrefix := C.CString(filepath.Join(cacheDir, hex.EncodeToString(hash[:])))
	defer C.free(unsafe.Pointer(cachePrefix))
	if C.gpu_init(source, cachePrefix) != 0 {
		return fmt.Errorf("starting the GPU: %s", C.GoString(C.gpu_error()))
	}
	return nil
})

func lagrangeG1(powers []curve.G1Affine, twiddles []fr.Element, nInv *fr.Element) error {
	return gpuLagrange(powers, twiddles, nInv, 0)
}

func lagrangeG2(powers []curve.G2Affine, twiddles []fr.Element, nInv *fr.Element) error {
	return gpuLagrange(powers, twiddles, nInv, 1)
}

func scaleG1(points []curve.G1Affine, scalars []fr.Element) error {
	return gpuScale(points, scalars, 0)
}

func scaleG2(points []curve.G2Affine, scalars []fr.Element) error {
	return gpuScale(points, scalars, 1)
}

func gpuLagrange[T any](powers []T, twiddles []fr.Element, nInv *fr.Element, g2 C.int) error {
	if err := initGPU(); err != nil {
		return err
	}
	inverseTwiddles := canonical(twiddles)
	inverse := canonical([]fr.Element{*nInv})
	if C.gpu_lagrange(g2, unsafe.Pointer(unsafe.SliceData(powers)), C.uint(len(powers)),
		unsafe.Pointer(unsafe.SliceData(inverseTwiddles)), unsafe.Pointer(unsafe.SliceData(inverse))) != 0 {
		return fmt.Errorf("computing the Lagrange basis on the GPU: %s", C.GoString(C.gpu_error()))
	}
	return nil
}

func gpuScale[T any](points []T, scalars []fr.Element, g2 C.int) error {
	if len(points) == 0 {
		return nil
	}
	if err := initGPU(); err != nil {
		return err
	}
	s := canonical(scalars)
	if C.gpu_scale(g2, unsafe.Pointer(unsafe.SliceData(points)), unsafe.Pointer(unsafe.SliceData(s)), C.uint(len(points))) != 0 {
		return fmt.Errorf("multiplying points on the GPU: %s", C.GoString(C.gpu_error()))
	}
	return nil
}

func canonical(elements []fr.Element) [][4]uint64 {
	out := make([][4]uint64, len(elements))
	parallelize(len(elements), func(start, end int) {
		for i := start; i < end; i++ {
			out[i] = elements[i].Bits()
		}
	})
	return out
}
