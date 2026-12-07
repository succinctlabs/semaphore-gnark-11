// Package powersoftau reads challenge files of the powersoftau ceremony tool.
package powersoftau

import (
	"errors"
	"fmt"
	"io"
	"math/bits"
	"os"
	"runtime"

	curve "github.com/consensys/gnark-crypto/ecc/bls12-381"
	cryptompcsetup "github.com/consensys/gnark-crypto/ecc/bls12-381/mpcsetup"
	"github.com/consensys/gnark/backend/groth16/bls12-381/mpcsetup"
	gnarkio "github.com/consensys/gnark/io"
	"golang.org/x/sync/errgroup"
)

// A challenge of n powers holds a hash, 2n-1 G1 and n G2 powers of tau, n alpha and n beta powers
// in G1, and beta in G2. All points are uncompressed.
const (
	hashSize     = 64
	g1Size       = curve.SizeOfG1AffineUncompressed
	g2Size       = curve.SizeOfG2AffineUncompressed
	fixedSize    = hashSize - g1Size + g2Size
	sizePerPower = 4*g1Size + g2Size
)

// ReadChallenge reads the first 2^power powers of tau from a challenge file and checks them.
func ReadChallenge(path string, power int) (commons mpcsetup.SrsCommons, err error) {
	file, err := os.Open(path)
	if err != nil {
		return commons, err
	}
	defer file.Close()

	info, err := file.Stat()
	if err != nil {
		return commons, err
	}
	filePowers := (info.Size() - fixedSize) / sizePerPower
	if filePowers < 2 || bits.OnesCount64(uint64(filePowers)) != 1 || info.Size() != fixedSize+filePowers*sizePerPower {
		return commons, fmt.Errorf("%s is not a challenge file: it has %d bytes", path, info.Size())
	}
	if filePower := bits.TrailingZeros64(uint64(filePowers)); power < 1 || power > filePower {
		return commons, fmt.Errorf("%s has 2^%d powers, so the power must be between 1 and %d", path, filePower, filePower)
	}
	powers := 1 << power

	tauG1 := int64(hashSize)
	tauG2 := tauG1 + (2*filePowers-1)*g1Size
	alphaG1 := tauG2 + filePowers*g2Size
	betaG1 := alphaG1 + filePowers*g1Size
	betaG2 := betaG1 + filePowers*g1Size

	if commons.G1.Tau, err = readPoints[curve.G1Affine](file, tauG1, 2*powers-1, g1Size); err != nil {
		return commons, fmt.Errorf("tau in G1: %w", err)
	}
	if commons.G2.Tau, err = readPoints[curve.G2Affine](file, tauG2, powers, g2Size); err != nil {
		return commons, fmt.Errorf("tau in G2: %w", err)
	}
	if commons.G1.AlphaTau, err = readPoints[curve.G1Affine](file, alphaG1, powers, g1Size); err != nil {
		return commons, fmt.Errorf("alpha tau: %w", err)
	}
	if commons.G1.BetaTau, err = readPoints[curve.G1Affine](file, betaG1, powers, g1Size); err != nil {
		return commons, fmt.Errorf("beta tau: %w", err)
	}
	beta, err := readPoints[curve.G2Affine](file, betaG2, 1, g2Size)
	if err != nil {
		return commons, fmt.Errorf("beta in G2: %w", err)
	}
	commons.G2.Beta = beta[0]

	_, _, g1, g2 := curve.Generators()
	if commons.G1.Tau[0] != g1 || commons.G2.Tau[0] != g2 {
		return commons, errors.New("the powers of tau do not start at the generators")
	}
	var negG1 curve.G1Affine
	negG1.Neg(&g1)
	sameBeta, err := curve.PairingCheck(
		[]curve.G1Affine{commons.G1.BetaTau[0], negG1},
		[]curve.G2Affine{g2, commons.G2.Beta},
	)
	if err != nil {
		return commons, err
	}
	if !sameBeta {
		return commons, errors.New("beta in G2 does not match beta in G1")
	}
	err = cryptompcsetup.SameRatioMany(commons.G1.Tau, commons.G2.Tau, commons.G1.AlphaTau, commons.G1.BetaTau)
	if err != nil {
		return commons, fmt.Errorf("the powers do not share one tau: %w", err)
	}

	return commons, nil
}

// WritePhase1 writes commons as a gnark phase 1 that carries no contribution proofs.
func WritePhase1(w io.Writer, commons *mpcsetup.SrsCommons) error {
	// gnark's phase 1 layout: the proofs for tau, alpha and beta, the parameters, the challenge.
	var noProof cryptompcsetup.UpdateProof
	for range 3 {
		if _, err := noProof.WriteTo(w); err != nil {
			return err
		}
	}
	if _, err := commons.WriteTo(w); err != nil {
		return err
	}
	_, err := gnarkio.WriteBytesShort(nil, w)
	return err
}

type point[T any] interface {
	*T
	SetBytes([]byte) (int, error)
	IsInfinity() bool
}

func readPoints[T any, P point[T]](file io.ReaderAt, offset int64, count, size int) ([]T, error) {
	const chunk = 1 << 14
	points := make([]T, count)
	var group errgroup.Group
	group.SetLimit(runtime.GOMAXPROCS(0))
	for start := 0; start < count; start += chunk {
		end := min(start+chunk, count)
		group.Go(func() error {
			buf := make([]byte, (end-start)*size)
			if _, err := file.ReadAt(buf, offset+int64(start)*int64(size)); err != nil {
				return err
			}
			for i := start; i < end; i++ {
				p := P(&points[i])
				// SetBytes checks that the point is on the curve and in the subgroup.
				if n, err := p.SetBytes(buf[(i-start)*size:][:size]); err != nil {
					return fmt.Errorf("point %d: %w", i, err)
				} else if n != size || p.IsInfinity() {
					return fmt.Errorf("point %d is compressed or zero", i)
				}
			}
			return nil
		})
	}
	return points, group.Wait()
}
