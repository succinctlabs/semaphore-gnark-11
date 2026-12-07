package test

import (
	"os"
	"strconv"
	"testing"

	curve "github.com/consensys/gnark-crypto/ecc/bls12-381"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	native_mimc "github.com/consensys/gnark-crypto/ecc/bls12-381/fr/mimc"
	"github.com/consensys/gnark/backend/groth16"
	groth16Impl "github.com/consensys/gnark/backend/groth16/bls12-381"
	"github.com/consensys/gnark/backend/groth16/bls12-381/mpcsetup"
	cs "github.com/consensys/gnark/constraint/bls12-381"
	"github.com/consensys/gnark/frontend"
	"github.com/mattstam/semaphore-gnark-11/drand"
	"github.com/mattstam/semaphore-gnark-11/powersoftau"
)

type Config struct {
	ChallengePath                     string
	Phase1OutputPath                  string
	Phase2OutputPath                  string
	Phase2WithContributionsOutputPath string
	EvalsOutputPath                   string
	R1csPath                          string
	NContributionsPhase2              int
	PkOutputPath                      string
	VkOutputPath                      string
	Power                             int
}

func beaconForTest(t *testing.T, round uint64) []byte {
	t.Helper()
	beacon, err := drand.RandomnessFromRound(round)
	if err != nil {
		t.Fatalf("fetch drand round %d: %v", round, err)
	}
	return beacon
}

func TestEndToEnd(t *testing.T) {
	const phase1Round = uint64(1000)
	const phase2Round = uint64(2000)

	config := Config{
		ChallengePath:                     "../build/challenge",
		Phase1OutputPath:                  "../build/phase1",
		Phase2OutputPath:                  "../build/phase2",
		Phase2WithContributionsOutputPath: "../build/contributions",
		EvalsOutputPath:                   "../build/evals",
		R1csPath:                          "../build/r1cs",
		NContributionsPhase2:              3,
		PkOutputPath:                      "../build/pk",
		VkOutputPath:                      "../build/vk",
		Power:                             9,
	}

	r1csFile, err := os.Open(config.R1csPath)
	if err != nil {
		panic(err)
	}
	r1cs := cs.R1CS{}
	r1cs.ReadFrom(r1csFile)

	commons, err := powersoftau.ReadChallenge(config.ChallengePath, config.Power)
	if err != nil {
		panic(err)
	}

	phase1File, err := os.Create(config.Phase1OutputPath)
	if err != nil {
		panic(err)
	}

	err = powersoftau.WritePhase1(phase1File, &commons)
	if err != nil {
		panic(err)
	}
	phase1File.Close()

	phase1File, err = os.Open(config.Phase1OutputPath)
	if err != nil {
		panic(err)
	}
	phase1 := &mpcsetup.Phase1{}
	_, err = phase1.ReadFrom(phase1File)
	if err != nil {
		panic(err)
	}

	phase1Beacon := beaconForTest(t, phase1Round)
	phase2Beacon := beaconForTest(t, phase2Round)
	commons = phase1.Seal(phase1Beacon)

	// Initialize Phase2
	phase2 := &mpcsetup.Phase2{}
	evals := phase2.Initialize(&r1cs, &commons)

	phase2File, err := os.Create(config.Phase2OutputPath)
	if err != nil {
		panic(err)
	}
	phase2.WriteTo(phase2File)

	for i := 0; i < config.NContributionsPhase2; i++ {
		// Read the previous contribution
		prevFile, err := os.Open(config.Phase2OutputPath)
		if err != nil {
			panic(err)
		}
		prev := &mpcsetup.Phase2{}
		prev.ReadFrom(prevFile)
		prevFile.Close()

		phase2.Contribute()

		// Verify the contribution
		if err := prev.Verify(phase2); err != nil {
			panic(err)
		}

		phase2WithContributionFile, err := os.Create(config.Phase2WithContributionsOutputPath + "/contribution-" + strconv.Itoa(i))
		if err != nil {
			panic(err)
		}
		phase2.WriteTo(phase2WithContributionFile)
		phase2WithContributionFile.Close()

		// Update phase2 file for next iteration
		phase2File, err := os.Create(config.Phase2OutputPath)
		if err != nil {
			panic(err)
		}
		phase2.WriteTo(phase2File)
		phase2File.Close()
	}

	pk, vk := phase2.Seal(&commons, &evals, phase2Beacon)

	pkTyped := pk.(*groth16Impl.ProvingKey)
	vkTyped := vk.(*groth16Impl.VerifyingKey)

	pkFile, err := os.Create(config.PkOutputPath)
	if err != nil {
		panic(err)
	}
	pk.WriteDump(pkFile)
	pkFile.Close()

	vkFile, err := os.Create(config.VkOutputPath)
	if err != nil {
		panic(err)
	}
	vkTyped.WriteTo(vkFile)
	vkFile.Close()

	// Build the witness
	var preImage, hash fr.Element
	{
		m := native_mimc.NewMiMC()
		m.Write(preImage.Marshal())
		hash.SetBytes(m.Sum(nil))
	}

	witness, err := frontend.NewWitness(&Circuit{PreImage: preImage, Hash: hash}, curve.ID.ScalarField())
	if err != nil {
		panic(err)
	}

	pubWitness, err := witness.Public()
	if err != nil {
		panic(err)
	}

	// groth16: ensure proof is verified
	proof, err := groth16.Prove(&r1cs, pkTyped, witness)
	if err != nil {
		panic(err)
	}

	err = groth16.Verify(proof, vkTyped, pubWitness)
	if err != nil {
		panic(err)
	}
}
