package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
)

func TestReadR1CSAcceptsOnlyBLS12381(t *testing.T) {
	for _, curve := range []ecc.ID{ecc.BN254, ecc.BLS12_381} {
		ccs, err := frontend.Compile(curve.ScalarField(), r1cs.NewBuilder, &squareCircuit{})
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(t.TempDir(), "r1cs")
		file, err := os.Create(path)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ccs.WriteTo(file); err != nil {
			t.Fatal(err)
		}
		file.Close()

		_, err = readR1CS(path)
		if (err == nil) != (curve == ecc.BLS12_381) {
			t.Errorf("%s: unexpected result %v", curve, err)
		}
	}
}

type squareCircuit struct {
	X, Y frontend.Variable
}

func (c *squareCircuit) Define(api frontend.API) error {
	api.AssertIsEqual(api.Mul(c.X, c.X), c.Y)
	return nil
}
