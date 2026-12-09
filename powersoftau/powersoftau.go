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
	"github.com/consensys/gnark-crypto/ecc/bls12-381/kzg"
	cryptompcsetup "github.com/consensys/gnark-crypto/ecc/bls12-381/mpcsetup"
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

// WritePhase1 checks the first 2^power powers of tau of a challenge file and writes them as a gnark phase 1 that carries no contribution proofs.
func WritePhase1(w io.Writer, path string, power int) error {
	file, filePowers, err := openChallenge(path)
	if err != nil {
		return err
	}
	defer file.Close()

	if filePower := bits.TrailingZeros64(uint64(filePowers)); power < 1 || power > filePower {
		return fmt.Errorf("%s has 2^%d powers, so the power must be between 1 and %d", path, filePower, filePower)
	}
	powers := 1 << power

	tauG1 := int64(hashSize)
	tauG2 := tauG1 + (2*filePowers-1)*g1Size
	alphaG1 := tauG2 + filePowers*g2Size
	betaG1 := alphaG1 + filePowers*g1Size
	betaG2 := betaG1 + filePowers*g1Size

	tau1, err := readPoints[curve.G1Affine](file, tauG1, 2, g1Size)
	if err != nil {
		return fmt.Errorf("tau in G1: %w", err)
	}
	tau2, err := readPoints[curve.G2Affine](file, tauG2, 2, g2Size)
	if err != nil {
		return fmt.Errorf("tau in G2: %w", err)
	}
	betaTau, err := readPoints[curve.G1Affine](file, betaG1, 1, g1Size)
	if err != nil {
		return fmt.Errorf("beta tau: %w", err)
	}
	beta, err := readPoints[curve.G2Affine](file, betaG2, 1, g2Size)
	if err != nil {
		return fmt.Errorf("beta in G2: %w", err)
	}

	_, _, g1, g2 := curve.Generators()
	if tau1[0] != g1 || tau2[0] != g2 {
		return errors.New("the powers of tau do not start at the generators")
	}
	var negG1 curve.G1Affine
	negG1.Neg(&g1)
	sameBeta, err := curve.PairingCheck(
		[]curve.G1Affine{betaTau[0], negG1},
		[]curve.G2Affine{g2, beta[0]},
	)
	if err != nil {
		return err
	}
	if !sameBeta {
		return errors.New("beta in G2 does not match beta in G1")
	}

	// gnark's phase 1 layout: the proofs for tau, alpha and beta, the parameters, the challenge.
	var noProof cryptompcsetup.UpdateProof
	for range 3 {
		if _, err := noProof.WriteTo(w); err != nil {
			return err
		}
	}
	enc := curve.NewEncoder(w)
	if err := enc.Encode(uint64(powers)); err != nil {
		return err
	}
	if err := enc.Encode(&beta[0]); err != nil {
		return err
	}
	if err := writePoints[curve.G1Affine](enc, file, tauG1, 2*powers-1, g1Size, 1, tau2); err != nil {
		return fmt.Errorf("tau in G1: %w", err)
	}
	if err := writePoints[curve.G2Affine](enc, file, tauG2, powers, g2Size, 1, tau1); err != nil {
		return fmt.Errorf("tau in G2: %w", err)
	}
	if err := writePoints[curve.G1Affine](enc, file, betaG1, powers, g1Size, 0, tau2); err != nil {
		return fmt.Errorf("beta tau: %w", err)
	}
	if err := writePoints[curve.G1Affine](enc, file, alphaG1, powers, g1Size, 0, tau2); err != nil {
		return fmt.Errorf("alpha tau: %w", err)
	}
	_, err = gnarkio.WriteBytesShort(nil, w)
	return err
}

// ReadKzgSrs reads a KZG SRS of size G1 powers of tau from a challenge file and checks it.
func ReadKzgSrs(path string, size int) (*kzg.SRS, error) {
	file, filePowers, err := openChallenge(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()

	if size < 2 || int64(size) > 2*filePowers-1 {
		return nil, fmt.Errorf("%s has %d G1 powers, so the size must be between 2 and %d", path, 2*filePowers-1, 2*filePowers-1)
	}

	var srs kzg.SRS
	if srs.Pk.G1, err = readPoints[curve.G1Affine](file, hashSize, size, g1Size); err != nil {
		return nil, fmt.Errorf("tau in G1: %w", err)
	}
	tauG2, err := readPoints[curve.G2Affine](file, hashSize+(2*filePowers-1)*g1Size, 2, g2Size)
	if err != nil {
		return nil, fmt.Errorf("tau in G2: %w", err)
	}

	_, _, g1, g2 := curve.Generators()
	if srs.Pk.G1[0] != g1 || tauG2[0] != g2 {
		return nil, errors.New("the powers of tau do not start at the generators")
	}
	if err := cryptompcsetup.SameRatioMany(srs.Pk.G1, tauG2); err != nil {
		return nil, fmt.Errorf("the powers do not share one tau: %w", err)
	}

	srs.Vk.G1 = srs.Pk.G1[0]
	srs.Vk.G2 = [2]curve.G2Affine(tauG2)
	srs.Vk.Lines[0] = curve.PrecomputeLines(srs.Vk.G2[0])
	srs.Vk.Lines[1] = curve.PrecomputeLines(srs.Vk.G2[1])
	return &srs, nil
}

// writePoints checks that the count points at offset have the ratio of tauPair and writes them from point first on.
func writePoints[T any, P point[T]](enc *curve.Encoder, file io.ReaderAt, offset int64, count, size, first int, tauPair any) error {
	// Chunks keep the memory small. Each chunk starts at the last point of the one before, which chains their ratios.
	chunk := count/8 + 2
	for start := 0; start < count-1; start += chunk - 1 {
		points, err := readPoints[T, P](file, offset+int64(start)*int64(size), min(chunk, count-start), size)
		if err != nil {
			return fmt.Errorf("after point %d: %w", start, err)
		}
		if err := cryptompcsetup.SameRatioMany(points, tauPair); err != nil {
			return fmt.Errorf("the powers do not share one tau: %w", err)
		}
		for i := first; i < len(points); i++ {
			if err := enc.Encode(P(&points[i])); err != nil {
				return err
			}
		}
		first = 1
	}
	return nil
}

func openChallenge(path string) (file *os.File, filePowers int64, err error) {
	if file, err = os.Open(path); err != nil {
		return nil, 0, err
	}
	info, err := file.Stat()
	if err != nil {
		file.Close()
		return nil, 0, err
	}
	filePowers = (info.Size() - fixedSize) / sizePerPower
	if filePowers < 2 || bits.OnesCount64(uint64(filePowers)) != 1 || info.Size() != fixedSize+filePowers*sizePerPower {
		file.Close()
		return nil, 0, fmt.Errorf("%s is not a challenge file: it has %d bytes", path, info.Size())
	}
	return file, filePowers, nil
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
