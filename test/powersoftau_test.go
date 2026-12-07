package test

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"slices"
	"testing"

	curve "github.com/consensys/gnark-crypto/ecc/bls12-381"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fp"
	"github.com/consensys/gnark/backend/groth16/bls12-381/mpcsetup"
	"github.com/mattstam/semaphore-gnark-11/powersoftau"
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
	commons, err := powersoftau.ReadChallenge("testdata/challenge_19_power_1", 1)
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
	got, err := powersoftau.ReadChallenge(writeChallenge(t, challengeBytes(&want)), 3)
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
		"tau g1 is not a geometric sequence":    func(c *mpcsetup.SrsCommons) { c.G1.Tau[5] = c.G1.Tau[6] },
		"tau g2 is not a geometric sequence":    func(c *mpcsetup.SrsCommons) { c.G2.Tau[5] = c.G2.Tau[6] },
		"alpha tau is not a geometric sequence": func(c *mpcsetup.SrsCommons) { c.G1.AlphaTau[5] = c.G1.AlphaTau[6] },
		"beta tau is not a geometric sequence":  func(c *mpcsetup.SrsCommons) { c.G1.BetaTau[5] = c.G1.BetaTau[6] },
		"beta g2 does not match beta g1":        func(c *mpcsetup.SrsCommons) { c.G2.Beta = c.G2.Tau[1] },
		"alpha is zero":                         func(c *mpcsetup.SrsCommons) { clear(c.G1.AlphaTau) },
		"tau g1 does not start at the generator": func(c *mpcsetup.SrsCommons) {
			for i := range c.G1.Tau {
				c.G1.Tau[i].Double(&c.G1.Tau[i])
			}
		},
		"tau g2 does not start at the generator": func(c *mpcsetup.SrsCommons) {
			for i := range c.G2.Tau {
				c.G2.Tau[i].Double(&c.G2.Tau[i])
			}
		},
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
			if _, err := powersoftau.ReadChallenge(writeChallenge(t, challengeBytes(&commons)), 3); err == nil {
				t.Fatal("accepted the challenge")
			}
		})
	}
}

func TestReadChallengeRejectsFileBelowRequestedPower(t *testing.T) {
	commons := randomCommons(3)
	if _, err := powersoftau.ReadChallenge(writeChallenge(t, challengeBytes(&commons)), 4); err == nil {
		t.Fatal("accepted the challenge")
	}
}

func TestReadChallengeRejectsTruncatedFile(t *testing.T) {
	commons := randomCommons(3)
	challenge := challengeBytes(&commons)
	if _, err := powersoftau.ReadChallenge(writeChallenge(t, challenge[:len(challenge)-1]), 3); err == nil {
		t.Fatal("accepted the challenge")
	}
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
