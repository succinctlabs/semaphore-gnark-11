package test

import (
	"bytes"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	curve "github.com/consensys/gnark-crypto/ecc/bls12-381"
	"github.com/consensys/gnark/backend/groth16/bls12-381/mpcsetup"
	cs "github.com/consensys/gnark/constraint/bls12-381"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
	"github.com/consensys/gnark/std/rangecheck"
	"github.com/mattstam/semaphore-gnark-11/setup"
)

func TestSetupMatchesGnark(t *testing.T) {
	type variant struct {
		circuit        frontend.Circuit
		phase1Multiple uint64
	}
	for name, v := range map[string]variant{
		"mimc":           {&Circuit{}, 1},
		"commitments":    {&commitmentCircuit{}, 1},
		"larger phase 1": {&Circuit{}, 4},
	} {
		t.Run(name, func(t *testing.T) {
			ccs, err := frontend.Compile(ecc.BLS12_381.ScalarField(), r1cs.NewBuilder, v.circuit)
			if err != nil {
				t.Fatal(err)
			}
			system := ccs.(*cs.R1CS)
			size := ecc.NextPowerOfTwo(uint64(system.GetNbConstraints()))
			phase1 := mpcsetup.NewPhase1(v.phase1Multiple * size)
			phase1.Contribute()
			var phase1Bytes bytes.Buffer
			if _, err := phase1.WriteTo(&phase1Bytes); err != nil {
				t.Fatal(err)
			}
			phase1Beacon, phase2Beacon := []byte("phase 1 beacon"), []byte("phase 2 beacon")

			commons := phase1.Seal(phase1Beacon)
			commons.G1.Tau, commons.G2.Tau = commons.G1.Tau[:2*size-1], commons.G2.Tau[:size]
			commons.G1.AlphaTau, commons.G1.BetaTau = commons.G1.AlphaTau[:size], commons.G1.BetaTau[:size]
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

func TestVerifyContributionAcceptsOnlyValidContributions(t *testing.T) {
	ccs, err := frontend.Compile(ecc.BLS12_381.ScalarField(), r1cs.NewBuilder, &commitmentCircuit{})
	if err != nil {
		t.Fatal(err)
	}
	system := ccs.(*cs.R1CS)
	commons := mpcsetup.NewPhase1(ecc.NextPowerOfTwo(uint64(system.GetNbConstraints()))).Seal(nil)
	var phase2 mpcsetup.Phase2
	phase2.Initialize(system, &commons)
	var prevBytes, nextBytes bytes.Buffer
	if _, err := phase2.WriteTo(&prevBytes); err != nil {
		t.Fatal(err)
	}
	phase2.Contribute()
	if _, err := phase2.WriteTo(&nextBytes); err != nil {
		t.Fatal(err)
	}
	var checked, total int64
	verify := func(corrupt func(*mpcsetup.Phase2)) error {
		var prev, next mpcsetup.Phase2
		if _, err := prev.ReadFrom(bytes.NewReader(prevBytes.Bytes())); err != nil {
			t.Fatal(err)
		}
		if _, err := next.ReadFrom(bytes.NewReader(nextBytes.Bytes())); err != nil {
			t.Fatal(err)
		}
		corrupt(&next)
		return setup.VerifyContribution(&prev, &next, func(c, all int64) { checked, total = c, all })
	}
	if err := verify(func(*mpcsetup.Phase2) {}); err != nil {
		t.Fatal(err)
	}
	if checked == 0 || checked != total {
		t.Fatalf("reported %d of %d bytes", checked, total)
	}

	double := func(p *curve.G1Affine) { p.Double(p) }
	corruptions := map[string]func(*mpcsetup.Phase2){
		"first Z":     func(p *mpcsetup.Phase2) { double(&p.Parameters.G1.Z[0]) },
		"middle Z":    func(p *mpcsetup.Phase2) { double(&p.Parameters.G1.Z[len(p.Parameters.G1.Z)/2]) },
		"last Z":      func(p *mpcsetup.Phase2) { double(&p.Parameters.G1.Z[len(p.Parameters.G1.Z)-1]) },
		"missing Z":   func(p *mpcsetup.Phase2) { p.Parameters.G1.Z = p.Parameters.G1.Z[1:] },
		"first PKK":   func(p *mpcsetup.Phase2) { double(&p.Parameters.G1.PKK[0]) },
		"last PKK":    func(p *mpcsetup.Phase2) { double(&p.Parameters.G1.PKK[len(p.Parameters.G1.PKK)-1]) },
		"delta in G1": func(p *mpcsetup.Phase2) { double(&p.Parameters.G1.Delta) },
		"delta in G2": func(p *mpcsetup.Phase2) { p.Parameters.G2.Delta.Double(&p.Parameters.G2.Delta) },
		"sigma CKK":   func(p *mpcsetup.Phase2) { double(&p.Parameters.G1.SigmaCKK[0][0]) },
		"sigma in G2": func(p *mpcsetup.Phase2) { p.Parameters.G2.Sigma[0].Double(&p.Parameters.G2.Sigma[0]) },
		"delta proof": func(p *mpcsetup.Phase2) { p.Delta = p.Sigmas[0] },
		"sigma proof": func(p *mpcsetup.Phase2) { p.Sigmas[0] = p.Delta },
		"challenge":   func(p *mpcsetup.Phase2) { p.Challenge[0] ^= 1 },
	}
	for name, corrupt := range corruptions {
		t.Run(name, func(t *testing.T) {
			if verify(corrupt) == nil {
				t.Fatal("accepted the contribution")
			}
		})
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
