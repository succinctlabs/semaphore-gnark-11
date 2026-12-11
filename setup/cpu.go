//go:build !cuda && !metal

package setup

import (
	curve "github.com/consensys/gnark-crypto/ecc/bls12-381"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr/fft"
)

func lagrangeG1(domain *fft.Domain, powers []curve.G1Affine) ([]curve.G1Affine, error) {
	return lagrange(domain, powers), nil
}

func lagrangeG2(domain *fft.Domain, powers []curve.G2Affine) ([]curve.G2Affine, error) {
	return lagrange(domain, powers), nil
}

func scaleG1(points []curve.G1Affine, scalars []fr.Element) error {
	scale(points, scalars)
	return nil
}

func scaleG2(points []curve.G2Affine, scalars []fr.Element) error {
	scale(points, scalars)
	return nil
}
