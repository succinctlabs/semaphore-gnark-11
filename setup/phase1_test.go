package setup

import (
	"bytes"
	"testing"

	curve "github.com/consensys/gnark-crypto/ecc/bls12-381"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	"github.com/consensys/gnark/backend/groth16/bls12-381/mpcsetup"
)

func TestContributePhase1IsValidForGnark(t *testing.T) {
	phase1Chunk = 3
	prev := mpcsetup.NewPhase1(8)
	prev.Contribute()
	var prevBytes, nextBytes bytes.Buffer
	if _, err := prev.WriteTo(&prevBytes); err != nil {
		t.Fatal(err)
	}
	if err := ContributePhase1(bytes.NewReader(prevBytes.Bytes()), &nextBytes, noProgress); err != nil {
		t.Fatal(err)
	}
	var next mpcsetup.Phase1
	if _, err := next.ReadFrom(&nextBytes); err != nil {
		t.Fatal(err)
	}
	if err := prev.Verify(&next); err != nil {
		t.Fatal(err)
	}
}

func TestPhase1ReportsEachChunkUntilAllBytesAreDone(t *testing.T) {
	phase1Chunk = 3
	phase1 := mpcsetup.NewPhase1(8)
	phase1.Contribute()
	var prevBytes, nextBytes bytes.Buffer
	if _, err := phase1.WriteTo(&prevBytes); err != nil {
		t.Fatal(err)
	}
	prev := bytes.NewReader(prevBytes.Bytes())
	var written, checked [][2]int64
	if err := ContributePhase1(prev, &nextBytes, func(done, total int64) {
		written = append(written, [2]int64{done, total})
	}); err != nil {
		t.Fatal(err)
	}
	if err := VerifyPhase1(prev, bytes.NewReader(nextBytes.Bytes()), func(done, total int64) {
		checked = append(checked, [2]int64{done, total})
	}); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		reports [][2]int64
		total   int64
	}{"written": {written, 30*g1Size + 7*g2Size}, "checked": {checked, 28*g1Size + 7*g2Size}} {
		if len(c.reports) != 14 || c.reports[0] != [2]int64{3 * g1Size, c.total} || c.reports[13] != [2]int64{c.total, c.total} {
			t.Fatalf("%s: reported %v", name, c.reports)
		}
	}
}

func TestVerifyPhase1AcceptsOnlyValidContributions(t *testing.T) {
	phase1Chunk = 3
	phase1 := mpcsetup.NewPhase1(8)
	phase1.Contribute()
	var prevBytes, ownBytes, gnarkBytes, otherSize bytes.Buffer
	if _, err := phase1.WriteTo(&prevBytes); err != nil {
		t.Fatal(err)
	}
	prev := bytes.NewReader(prevBytes.Bytes())
	if err := ContributePhase1(prev, &ownBytes, noProgress); err != nil {
		t.Fatal(err)
	}
	phase1.Contribute()
	if _, err := phase1.WriteTo(&gnarkBytes); err != nil {
		t.Fatal(err)
	}
	for name, next := range map[string][]byte{"own": ownBytes.Bytes(), "gnark": gnarkBytes.Bytes()} {
		if err := VerifyPhase1(prev, bytes.NewReader(next), noProgress); err != nil {
			t.Fatalf("rejected the contribution of %s: %v", name, err)
		}
	}

	layout, err := readPhase1(bytes.NewReader(ownBytes.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	proofSize := (layout.tauG1 - 8 - g2Size) / 3
	doubleG1 := func(offset int64) func([]byte) {
		return func(file []byte) {
			var p curve.G1Affine
			if _, err := p.SetBytes(file[offset : offset+g1Size]); err != nil {
				t.Fatal(err)
			}
			b := p.Double(&p).Bytes()
			copy(file[offset:], b[:])
		}
	}
	doubleG2 := func(offset int64) func([]byte) {
		return func(file []byte) {
			var p curve.G2Affine
			if _, err := p.SetBytes(file[offset : offset+g2Size]); err != nil {
				t.Fatal(err)
			}
			b := p.Double(&p).Bytes()
			copy(file[offset:], b[:])
		}
	}
	corruptions := map[string]func([]byte){
		"first tau in G1":       doubleG1(layout.tauG1),
		"tau in G1 at a chunk":  doubleG1(layout.tauG1 + 3*g1Size),
		"tau in G1 after chunk": doubleG1(layout.tauG1 + 4*g1Size),
		"last tau in G1":        doubleG1(layout.tauG1 + 13*g1Size),
		"first tau in G2":       doubleG2(layout.tauG2),
		"tau in G2 at a chunk":  doubleG2(layout.tauG2 + 3*g2Size),
		"last tau in G2":        doubleG2(layout.tauG2 + 6*g2Size),
		"first beta tau":        doubleG1(layout.betaTau),
		"second beta tau":       doubleG1(layout.betaTau + g1Size),
		"last beta tau":         doubleG1(layout.betaTau + 7*g1Size),
		"first alpha tau":       doubleG1(layout.alphaTau),
		"second alpha tau":      doubleG1(layout.alphaTau + g1Size),
		"last alpha tau":        doubleG1(layout.alphaTau + 7*g1Size),
		"beta in G2":            doubleG2(layout.tauG1 - g2Size),
		"tau proof":             func(file []byte) { copy(file, file[proofSize:2*proofSize]) },
		"alpha proof":           func(file []byte) { copy(file[proofSize:], file[2*proofSize:3*proofSize]) },
		"beta proof":            func(file []byte) { copy(file[2*proofSize:], file[:proofSize]) },
		"challenge":             func(file []byte) { file[len(file)-1] ^= 1 },
		"tau in G1 outside the subgroup": func(file []byte) {
			offset := layout.tauG1 + g1Size
			var p, outside curve.G1Affine
			if _, err := p.SetBytes(file[offset : offset+g1Size]); err != nil {
				t.Fatal(err)
			}
			var lowOrder curve.G1Jac
			for x := byte(1); lowOrder.Z.IsZero(); x++ {
				encoded := make([]byte, g1Size)
				encoded[0], encoded[g1Size-1] = 0x80, x
				if curve.NewDecoder(bytes.NewReader(encoded), curve.NoSubgroupChecks()).Decode(&outside) != nil {
					continue
				}
				var base curve.G1Jac
				base.FromAffine(&outside)
				for i := fr.Modulus().BitLen() - 1; i >= 0; i-- {
					lowOrder.DoubleAssign()
					if fr.Modulus().Bit(i) == 1 {
						lowOrder.AddAssign(&base)
					}
				}
			}
			b := p.Add(&p, outside.FromJacobian(&lowOrder)).Bytes()
			copy(file[offset:], b[:])
		},
	}
	for name, corrupt := range corruptions {
		t.Run(name, func(t *testing.T) {
			next := bytes.Clone(ownBytes.Bytes())
			corrupt(next)
			if VerifyPhase1(prev, bytes.NewReader(next), noProgress) == nil {
				t.Fatal("accepted the contribution")
			}
		})
	}

	smaller := mpcsetup.NewPhase1(4)
	smaller.Contribute()
	if _, err := smaller.WriteTo(&otherSize); err != nil {
		t.Fatal(err)
	}
	if VerifyPhase1(prev, bytes.NewReader(otherSize.Bytes()), noProgress) == nil {
		t.Fatal("accepted a contribution of another size")
	}
}

func noProgress(int64, int64) {}
