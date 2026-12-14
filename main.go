package main

import (
	"log"
	"os"
	"runtime/debug"

	"github.com/urfave/cli/v2"
)

func main() {
	// The heap is mostly point arrays of several GB, and Go's default lets it double before it collects.
	debug.SetGCPercent(10)

	app := &cli.App{
		Name:      "setup",
		Usage:     "Use this tool to generate parameters of Groth16 via MPC",
		UsageText: "setup command [arguments...]",
		Commands: []*cli.Command{

			/* ----------------------------- Phase 1 Import ----------------------------- */
			{
				Name:        "p1i",
				Usage:       "p1i <inputChallenge> <power> <outputPh1>",
				Description: "Convert the first 2^power powers of a powersoftau challenge file into gnark's phase1 format",
				Action:      p1i,
			},
			/* ----------------------------- Phase 1 Upload to S3 ----------------------- */
			{
				Name:        "p1u",
				Usage:       "p1u <bucketName>",
				Description: "upload the imported phase 1 to an AWS S3 bucket",
				Action:      p1u,
			},
			/* ------------------------ Phase 1 presigned URLs -------------------------- */
			{
				Name:        "p1p",
				Usage:       "p1p <bucketName> <count>",
				Description: "Start the uploads of phase 1 contributions to the AWS S3 bucket and generate their presigned URLs",
				Action:      p1p,
			},
			/* --------------------------- Phase 1 Contribute --------------------------- */
			{
				Name:        "p1c",
				Usage:       "p1c <partPresignedUrl>... <completePresignedUrl> <bucketName>",
				Description: "contribute phase 1 randomness",
				Action:      p1c,
			},
			/* ----------------------------- Phase 1 Verify ----------------------------- */
			{
				Name:        "p1v",
				Usage:       "p1v <contributionIndex> <bucketName>",
				Description: "verify phase 1 contributions",
				Action:      p1v,
			},
			/* ----------------------------- KZG SRS Export ----------------------------- */
			{
				Name:        "srs",
				Usage:       "srs <inputPh1> <size> <outputSrs>",
				Description: "Convert the first <size> G1 powers of a phase 1 into a gnark KZG SRS for PLONK",
				Action:      srs,
			},
			/* --------------------------- Phase 2 Initialize --------------------------- */
			{
				Name:        "p2n",
				Usage:       "p2n <inputPh1> <inputR1cs> <outputPh2> <outputEvals>",
				Description: "initialize phase 2 for the given circuit",
				Action:      p2n,
				Flags: []cli.Flag{
					&cli.Uint64Flag{
						Name:     "beacon-round",
						Usage:    "drand round number for the phase1 beacon",
						Required: true,
					},
				},
			},
			/* ----------------------------- Phase 2 Upload to S3 ----------------------- */
			{
				Name:        "p2u",
				Usage:       "p2u <bucketName>",
				Description: "upload the initial phase 2 to an AWS S3 bucket",
				Action:      p2u,
			},
			/* --------------------------- Phase 2 Contribute --------------------------- */
			{
				Name:        "p2c",
				Usage:       "p2c <uploadPresignedUrl> <bucketName>",
				Description: "contribute phase 2 randomness for Groth16",
				Action:      p2c,
			},
			/* ----------------------------- Phase 2 Verify ----------------------------- */
			{
				Name:        "p2v",
				Usage:       "p2v <contributionIndex> <bucketName>",
				Description: "verify phase 2 contributions for Groth16",
				Action:      p2v,
			},
			/* ----------------------------- Generate presigned URLs -------------------- */
			{
				Name:        "presigned",
				Usage:       "presigned <bucketName> <count>",
				Description: "Generate presigned URLs used to upload contributions to the AWS S3 bucket",
				Action:      presigned,
			},
			/* ----------------------------- Keys Extraction ---------------------------- */
			{
				Name:        "key",
				Usage:       "key <phase1Path> <phase2Path> <phase2EvalsPath> <r1csPath>",
				Description: "extract proving and verifying keys",
				Action:      keys,
			},
			{
				Name:        "sol",
				Usage:       "sol <verifyingKey>",
				Description: "export verifier smart contract from verifying key",
				Action:      sol,
			},
		},
	}

	if err := app.Run(os.Args); err != nil {
		log.Fatal(err)
	}
}
