package test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"math/bits"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/consensys/gnark-crypto/ecc"
	curve "github.com/consensys/gnark-crypto/ecc/bls12-381"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fp"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/kzg"
	cryptompcsetup "github.com/consensys/gnark-crypto/ecc/bls12-381/mpcsetup"
	"github.com/consensys/gnark/backend/groth16/bls12-381/mpcsetup"
	"github.com/consensys/gnark/backend/plonk"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/scs"
	gnarkio "github.com/consensys/gnark/io"
	"github.com/mattstam/semaphore-gnark-11/powersoftau"
	"github.com/mattstam/semaphore-gnark-11/setup"
)

const filecoinTauG1Sha256 = "2d3c62eec11a4e83edd35ca1933a608c0148a10224b674834c64181571c9df21"

func TestGenerateChallenge(t *testing.T) {
	if err := os.MkdirAll("../build", 0755); err != nil {
		t.Fatal(err)
	}
	commons := randomCommons(10)
	if err := os.WriteFile("../build/challenge", challengeBytes(&commons), 0644); err != nil {
		t.Fatal(err)
	}
}

func TestReadChallengeAcceptsFilecoinPrefix(t *testing.T) {
	commons, err := readChallenge("testdata/challenge_19_power_1", 1)
	if err != nil {
		t.Fatal(err)
	}
	if len(commons.G1.Tau) != 3 || len(commons.G2.Tau) != 2 || len(commons.G1.AlphaTau) != 2 || len(commons.G1.BetaTau) != 2 {
		t.Fatalf("got %d, %d, %d and %d points", len(commons.G1.Tau), len(commons.G2.Tau), len(commons.G1.AlphaTau), len(commons.G1.BetaTau))
	}
	tau := commons.G1.Tau[1].RawBytes()
	digest := sha256.Sum256(tau[:])
	if hex.EncodeToString(digest[:]) != filecoinTauG1Sha256 {
		t.Fatalf("tau G1 has digest %x", digest)
	}
}

func TestReadChallengeTruncatesToRequestedPower(t *testing.T) {
	want := randomCommons(4)
	got, err := readChallenge(writeChallenge(t, challengeBytes(&want)), 3)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got.G1.Tau, want.G1.Tau[:15]) ||
		!slices.Equal(got.G2.Tau, want.G2.Tau[:8]) ||
		!slices.Equal(got.G1.AlphaTau, want.G1.AlphaTau[:8]) ||
		!slices.Equal(got.G1.BetaTau, want.G1.BetaTau[:8]) ||
		got.G2.Beta != want.G2.Beta {
		t.Fatal("the powers read differ from the first powers in the file")
	}
}

func TestReadChallengeRejectsInvalidPowers(t *testing.T) {
	torsion := curve.GeneratePointNotInG1(fp.NewElement(1))
	corruptions := map[string]func(*mpcsetup.SrsCommons){
		"tau g1 is not a geometric sequence":     func(c *mpcsetup.SrsCommons) { c.G1.Tau[5] = c.G1.Tau[6] },
		"tau g2 is not a geometric sequence":     func(c *mpcsetup.SrsCommons) { c.G2.Tau[5] = c.G2.Tau[6] },
		"alpha tau is not a geometric sequence":  func(c *mpcsetup.SrsCommons) { c.G1.AlphaTau[5] = c.G1.AlphaTau[6] },
		"beta tau is not a geometric sequence":   func(c *mpcsetup.SrsCommons) { c.G1.BetaTau[5] = c.G1.BetaTau[6] },
		"beta g2 does not match beta g1":         func(c *mpcsetup.SrsCommons) { c.G2.Beta = c.G2.Tau[1] },
		"alpha is zero":                          func(c *mpcsetup.SrsCommons) { clear(c.G1.AlphaTau) },
		"tau g1 does not start at the generator": doubleTauG1,
		"tau g2 does not start at the generator": doubleTauG2,
		"alpha tau has a point outside the subgroup": func(c *mpcsetup.SrsCommons) {
			var point curve.G1Jac
			point.FromAffine(&c.G1.AlphaTau[5])
			point.AddAssign(&torsion)
			c.G1.AlphaTau[5].FromJacobian(&point)
		},
	}
	for name, corrupt := range corruptions {
		t.Run(name, func(t *testing.T) {
			commons := randomCommons(3)
			corrupt(&commons)
			if _, err := readChallenge(writeChallenge(t, challengeBytes(&commons)), 3); err == nil {
				t.Fatal("accepted the challenge")
			}
		})
	}
}

func TestReadChallengeRejectsFileBelowRequestedPower(t *testing.T) {
	commons := randomCommons(3)
	if _, err := readChallenge(writeChallenge(t, challengeBytes(&commons)), 4); err == nil {
		t.Fatal("accepted the challenge")
	}
}

func TestReadChallengeRejectsTruncatedFile(t *testing.T) {
	commons := randomCommons(3)
	challenge := challengeBytes(&commons)
	if _, err := readChallenge(writeChallenge(t, challenge[:len(challenge)-1]), 3); err == nil {
		t.Fatal("accepted the challenge")
	}
}

func TestKzgSrsWorksWithPlonk(t *testing.T) {
	ccs, err := frontend.Compile(curve.ID.ScalarField(), scs.NewBuilder, &Circuit{})
	if err != nil {
		t.Fatal(err)
	}
	domain := ecc.NextPowerOfTwo(uint64(ccs.GetNbConstraints() + ccs.GetNbPublicVariables()))
	commons := randomCommons(bits.TrailingZeros64(domain))
	srs, err := setup.KzgSrs(bytes.NewReader(phase1Bytes(t, &commons)), int(domain)+3)
	if err != nil {
		t.Fatal(err)
	}
	lagrange := kzg.SRS{Vk: srs.Vk}
	if lagrange.Pk.G1, err = kzg.ToLagrangeG1(srs.Pk.G1[:domain]); err != nil {
		t.Fatal(err)
	}
	pk, vk, err := plonk.Setup(ccs, srs, &lagrange)
	if err != nil {
		t.Fatal(err)
	}

	witness, err := frontend.NewWitness(&Circuit{
		PreImage: "16130099170765464552823636852555369511329944820189892919423002775646948828469",
		Hash:     "8791766422525455185980675814845076441443662947059416063736889106252015893524",
	}, curve.ID.ScalarField())
	if err != nil {
		t.Fatal(err)
	}
	proof, err := plonk.Prove(ccs, pk, witness)
	if err != nil {
		t.Fatal(err)
	}
	publicWitness, err := witness.Public()
	if err != nil {
		t.Fatal(err)
	}
	if err := plonk.Verify(proof, vk, publicWitness); err != nil {
		t.Fatal(err)
	}
}

func TestKzgSrsRejectsInvalidPowers(t *testing.T) {
	corruptions := map[string]func(*mpcsetup.SrsCommons){
		"tau g1 is not a geometric sequence":     func(c *mpcsetup.SrsCommons) { c.G1.Tau[5] = c.G1.Tau[6] },
		"tau g2 does not match tau g1":           func(c *mpcsetup.SrsCommons) { c.G2.Tau[1] = c.G2.Tau[2] },
		"tau g1 does not start at the generator": doubleTauG1,
		"tau g2 does not start at the generator": doubleTauG2,
	}
	for name, corrupt := range corruptions {
		t.Run(name, func(t *testing.T) {
			commons := randomCommons(3)
			corrupt(&commons)
			if _, err := setup.KzgSrs(bytes.NewReader(phase1Bytes(t, &commons)), 15); err == nil {
				t.Fatal("accepted the phase 1")
			}
		})
	}
}

func TestKzgSrsRejectsSizeOutsidePhase1(t *testing.T) {
	commons := randomCommons(3)
	phase1 := phase1Bytes(t, &commons)
	for _, size := range []int{1, 16} {
		if _, err := setup.KzgSrs(bytes.NewReader(phase1), size); err == nil {
			t.Fatalf("accepted size %d", size)
		}
	}
}

func phase1Bytes(t *testing.T, commons *mpcsetup.SrsCommons) []byte {
	t.Helper()
	var phase1 bytes.Buffer
	var noProof cryptompcsetup.UpdateProof
	for range 3 {
		if _, err := noProof.WriteTo(&phase1); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := commons.WriteTo(&phase1); err != nil {
		t.Fatal(err)
	}
	if _, err := gnarkio.WriteBytesShort(nil, &phase1); err != nil {
		t.Fatal(err)
	}
	return phase1.Bytes()
}

func readChallenge(path string, power int) (commons mpcsetup.SrsCommons, err error) {
	var phase1 bytes.Buffer
	if err = powersoftau.WritePhase1(&phase1, path, power); err != nil {
		return commons, err
	}
	var noProof cryptompcsetup.UpdateProof
	for range 3 {
		if _, err = noProof.ReadFrom(&phase1); err != nil {
			return commons, err
		}
	}
	_, err = commons.ReadFrom(&phase1)
	return commons, err
}

func randomCommons(power int) mpcsetup.SrsCommons {
	phase1 := mpcsetup.NewPhase1(1 << power)
	phase1.Contribute()
	return phase1.Seal([]byte("test"))
}

func challengeBytes(commons *mpcsetup.SrsCommons) []byte {
	challenge := make([]byte, 64)
	appendG1 := func(points []curve.G1Affine) {
		for i := range points {
			raw := points[i].RawBytes()
			challenge = append(challenge, raw[:]...)
		}
	}
	appendG2 := func(points []curve.G2Affine) {
		for i := range points {
			raw := points[i].RawBytes()
			challenge = append(challenge, raw[:]...)
		}
	}
	appendG1(commons.G1.Tau)
	appendG2(commons.G2.Tau)
	appendG1(commons.G1.AlphaTau)
	appendG1(commons.G1.BetaTau)
	appendG2([]curve.G2Affine{commons.G2.Beta})
	return challenge
}

func writeChallenge(t *testing.T, challenge []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "challenge")
	if err := os.WriteFile(path, challenge, 0644); err != nil {
		t.Fatal(err)
	}
	return path
}

func doubleTauG1(commons *mpcsetup.SrsCommons) {
	for i := range commons.G1.Tau {
		commons.G1.Tau[i].Double(&commons.G1.Tau[i])
	}
}

func doubleTauG2(commons *mpcsetup.SrsCommons) {
	for i := range commons.G2.Tau {
		commons.G2.Tau[i].Double(&commons.G2.Tau[i])
	}
}
