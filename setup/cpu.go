//go:build !cuda && !metal

package setup

import (
	curve "github.com/consensys/gnark-crypto/ecc/bls12-381"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
)

func lagrangeG1(powers []curve.G1Affine, twiddles []fr.Element, nInv *fr.Element) error {
	lagrange(powers, twiddles, nInv)
	return nil
}

func lagrangeG2(powers []curve.G2Affine, twiddles []fr.Element, nInv *fr.Element) error {
	lagrange(powers, twiddles, nInv)
	return nil
}

func scaleG1(points []curve.G1Affine, scalars []fr.Element) error {
	scale(points, scalars)
	return nil
}

func scaleG2(points []curve.G2Affine, scalars []fr.Element) error {
	scale(points, scalars)
	return nil
}
