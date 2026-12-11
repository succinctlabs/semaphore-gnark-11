package test

import (
	"bytes"
	"reflect"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark/backend/groth16/bls12-381/mpcsetup"
	cs "github.com/consensys/gnark/constraint/bls12-381"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
	"github.com/consensys/gnark/std/rangecheck"
	"github.com/mattstam/semaphore-gnark-11/setup"
)

func TestSetupMatchesGnark(t *testing.T) {
	for name, circuit := range map[string]frontend.Circuit{"mimc": &Circuit{}, "commitments": &commitmentCircuit{}} {
		t.Run(name, func(t *testing.T) {
			ccs, err := frontend.Compile(ecc.BLS12_381.ScalarField(), r1cs.NewBuilder, circuit)
			if err != nil {
				t.Fatal(err)
			}
			system := ccs.(*cs.R1CS)
			phase1 := mpcsetup.NewPhase1(ecc.NextPowerOfTwo(uint64(system.GetNbConstraints())))
			phase1.Contribute()
			var phase1Bytes bytes.Buffer
			if _, err := phase1.WriteTo(&phase1Bytes); err != nil {
				t.Fatal(err)
			}
			beacon := []byte("beacon")

			wantCommons := phase1.Seal(beacon)
			var wantPhase2 mpcsetup.Phase2
			wantEvals := wantPhase2.Initialize(system, &wantCommons)

			commons, hash, err := setup.ReadPhase1(&phase1Bytes)
			if err != nil {
				t.Fatal(err)
			}
			if err := setup.SealPhase1(&commons, hash, beacon); err != nil {
				t.Fatal(err)
			}
			phase2, evals, err := setup.InitializePhase2(system, &commons)
			if err != nil {
				t.Fatal(err)
			}

			if !reflect.DeepEqual(commons, wantCommons) {
				t.Error("sealed phase 1 differs from gnark")
			}
			if !reflect.DeepEqual(phase2, wantPhase2) {
				t.Error("phase 2 differs from gnark")
			}
			if !reflect.DeepEqual(evals, wantEvals) {
				t.Error("evaluations differ from gnark")
			}
		})
	}
}

func TestInitializePhase2RejectsCircuitLargerThanPhase1(t *testing.T) {
	ccs, err := frontend.Compile(ecc.BLS12_381.ScalarField(), r1cs.NewBuilder, &commitmentCircuit{})
	if err != nil {
		t.Fatal(err)
	}
	commons := mpcsetup.NewPhase1(2).Seal(nil)
	if _, _, err := setup.InitializePhase2(ccs.(*cs.R1CS), &commons); err == nil {
		t.Fatal("expected an error")
	}
}

type commitmentCircuit struct {
	X frontend.Variable
	Y frontend.Variable `gnark:",public"`
}

func (c *commitmentCircuit) Define(api frontend.API) error {
	x := c.X
	for i := range 5000 {
		x = api.Mul(api.Add(api.Mul(x, 2), -i), api.Sub(x, c.Y))
	}
	commitment, err := api.(frontend.Committer).Commit(x, c.X)
	if err != nil {
		return err
	}
	api.AssertIsDifferent(commitment, c.Y)
	rangecheck.New(api).Check(c.X, 8)
	return nil
}
