//go:build cuda || metal

package setup

import (
	"math/big"
	"reflect"
	"slices"
	"testing"

	curve "github.com/consensys/gnark-crypto/ecc/bls12-381"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr/fft"
)

func TestGPULagrangeMatchesCPU(t *testing.T) {
	for _, n := range []int{2, 8, 1 << 10} {
		domain := fft.NewDomain(uint64(n), fft.WithoutPrecompute())
		one := fr.One()
		twiddles := powers(&one, &domain.GeneratorInv, 0, n/2)
		g1, g2 := randomPoints(n)
		wantG1, wantG2 := slices.Clone(g1), slices.Clone(g2)
		lagrange(wantG1, twiddles, &domain.CardinalityInv)
		lagrange(wantG2, twiddles, &domain.CardinalityInv)
		if err := lagrangeG1(g1, twiddles, &domain.CardinalityInv); err != nil {
			t.Fatal(err)
		}
		if err := lagrangeG2(g2, twiddles, &domain.CardinalityInv); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(g1, wantG1) {
			t.Errorf("G1 differs for n = %d", n)
		}
		if !reflect.DeepEqual(g2, wantG2) {
			t.Errorf("G2 differs for n = %d", n)
		}
	}
}

func TestGPUScaleMatchesCPU(t *testing.T) {
	const n = 300
	g1, g2 := randomPoints(n)
	scalars := make([]fr.Element, n)
	for i := range scalars {
		scalars[i].SetRandom()
	}
	scalars[1].SetZero()
	scalars[2].SetOne()
	scalars[3].SetInt64(-1)
	scalars[4].SetUint64(1 << 63)
	scalars[5].SetInt64(-2)

	wantG1, wantG2 := slices.Clone(g1), slices.Clone(g2)
	scale(wantG1, scalars)
	scale(wantG2, scalars)
	if err := scaleG1(g1, scalars); err != nil {
		t.Fatal(err)
	}
	if err := scaleG2(g2, scalars); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(g1, wantG1) {
		t.Error("G1 differs")
	}
	if !reflect.DeepEqual(g2, wantG2) {
		t.Error("G2 differs")
	}
}

func randomPoints(n int) ([]curve.G1Affine, []curve.G2Affine) {
	g1 := make([]curve.G1Affine, n)
	g2 := make([]curve.G2Affine, n)
	for i := 1; i < n; i++ {
		var s fr.Element
		s.SetRandom()
		var b big.Int
		s.BigInt(&b)
		g1[i].ScalarMultiplicationBase(&b)
		g2[i].ScalarMultiplicationBase(&b)
	}
	if n > 4 {
		g1[3] = g1[2]
		g2[3] = g2[2]
		g1[4].Neg(&g1[2])
		g2[4].Neg(&g2[2])
	}
	return g1, g2
}
