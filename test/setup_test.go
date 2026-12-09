package test

import (
	"bytes"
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
			phase1Beacon, phase2Beacon := []byte("phase 1 beacon"), []byte("phase 2 beacon")

			commons := phase1.Seal(phase1Beacon)
			var wantPhase2 mpcsetup.Phase2
			wantEvals := wantPhase2.Initialize(system, &commons)
			var wantPhase2Bytes bytes.Buffer
			if _, err := wantPhase2.WriteTo(&wantPhase2Bytes); err != nil {
				t.Fatal(err)
			}

			var phase2Bytes, evalsBytes bytes.Buffer
			if err := setup.InitializePhase2(bytes.NewReader(phase1Bytes.Bytes()), phase1Beacon, system, &phase2Bytes, &evalsBytes); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(phase2Bytes.Bytes(), wantPhase2Bytes.Bytes()) {
				t.Error("phase 2 differs from gnark")
			}

			wantPhase2.Contribute()
			var contribution bytes.Buffer
			if _, err := wantPhase2.WriteTo(&contribution); err != nil {
				t.Fatal(err)
			}
			wantPk, wantVk := wantPhase2.Seal(&commons, &wantEvals, phase2Beacon)
			var wantPkBytes, wantVkBytes bytes.Buffer
			if err := wantPk.WriteDump(&wantPkBytes); err != nil {
				t.Fatal(err)
			}
			if _, err := wantVk.WriteTo(&wantVkBytes); err != nil {
				t.Fatal(err)
			}

			var pkBytes, vkBytes bytes.Buffer
			if err := setup.WriteKeys(bytes.NewReader(phase1Bytes.Bytes()), phase1Beacon, &contribution, &evalsBytes, phase2Beacon, &pkBytes, &vkBytes); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(pkBytes.Bytes(), wantPkBytes.Bytes()) {
				t.Error("proving key differs from gnark")
			}
			if !bytes.Equal(vkBytes.Bytes(), wantVkBytes.Bytes()) {
				t.Error("verifying key differs from gnark")
			}
		})
	}
}

func TestInitializePhase2RejectsCircuitLargerThanPhase1(t *testing.T) {
	ccs, err := frontend.Compile(ecc.BLS12_381.ScalarField(), r1cs.NewBuilder, &commitmentCircuit{})
	if err != nil {
		t.Fatal(err)
	}
	var phase1Bytes, phase2Bytes, evalsBytes bytes.Buffer
	if _, err := mpcsetup.NewPhase1(2).WriteTo(&phase1Bytes); err != nil {
		t.Fatal(err)
	}
	if err := setup.InitializePhase2(bytes.NewReader(phase1Bytes.Bytes()), nil, ccs.(*cs.R1CS), &phase2Bytes, &evalsBytes); err == nil {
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
