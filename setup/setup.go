// Package setup runs the slow steps of gnark's Groth16 MPC setup on all CPUs.
package setup

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
	"math/bits"
	"runtime"
	"runtime/debug"
	"slices"
	"sync"
	"sync/atomic"

	"github.com/consensys/gnark-crypto/ecc"
	curve "github.com/consensys/gnark-crypto/ecc/bls12-381"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr/fft"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/kzg"
	cryptompcsetup "github.com/consensys/gnark-crypto/ecc/bls12-381/mpcsetup"
	groth16 "github.com/consensys/gnark/backend/groth16/bls12-381"
	"github.com/consensys/gnark/backend/groth16/bls12-381/mpcsetup"
	"github.com/consensys/gnark/constraint"
	cs "github.com/consensys/gnark/constraint/bls12-381"
	gnarkio "github.com/consensys/gnark/io"
)

const (
	g1Size = curve.SizeOfG1AffineCompressed
	g2Size = curve.SizeOfG2AffineCompressed
)

// The phase 1 commands hold this many points at a time, which takes about 1 GB for G2. Tests lower it.
var phase1Chunk = 1 << 22

// InitializePhase2 writes what gnark's Phase2.Initialize gives for the sealed phase 1.
func InitializePhase2(file io.ReaderAt, beacon []byte, r1cs *cs.R1CS, phase2Out, evalsOut io.Writer) error {
	phase1, err := openPhase1(file, beacon)
	if err != nil {
		return err
	}
	n := int(ecc.NextPowerOfTwo(uint64(r1cs.GetNbConstraints())))
	if n > phase1.n {
		return errors.New("the circuit has more constraints than the phase 1 has powers")
	}
	domain := fft.NewDomain(uint64(n), fft.WithoutPrecompute())
	one := fr.One()
	twiddles := powers(&one, &domain.GeneratorInv, 0, n/2)
	nbInternal, nbSecret, nbPublic := r1cs.GetNbVariables()
	nWires := nbInternal + nbSecret + nbPublic
	commitments := r1cs.CommitmentInfo.(constraint.Groth16Commitments)
	_, _, g1, g2 := curve.Generators()
	enc := curve.NewEncoder(evalsOut)

	basis := make([]curve.G1Affine, n)
	basis[0] = g1
	if err := readSealed(&phase1, phase1.tauG1, basis[1:], &one, 1, scaleG1); err != nil {
		return err
	}
	z := make([]curve.G1Affine, n)
	if err := readSealed(&phase1, phase1.tauG1+int64(n-1)*g1Size, z[:n-1], &one, n, scaleG1); err != nil {
		return err
	}
	parallelize(n-1, func(start, end int) {
		for i := start; i < end; i++ {
			z[i].Sub(&z[i], &basis[i])
		}
	})
	bitReverse(z)
	if err := lagrangeG1(basis, twiddles, &domain.CardinalityInv); err != nil {
		return err
	}

	sums := make([]curve.G1Affine, nWires)
	for _, side := range []func(*constraint.R1C) constraint.LinearExpression{left, right} {
		if err := sum(r1cs, side, basis, sums, scaleG1); err != nil {
			return err
		}
		if err := enc.Encode(sums); err != nil {
			return err
		}
		clear(sums)
	}

	// gnark only uses β·A + α·B + C, so one sum replaces its three.
	if err := sum(r1cs, output, basis, sums, scaleG1); err != nil {
		return err
	}
	for _, part := range []struct {
		offset int64
		factor *fr.Element
		side   func(*constraint.R1C) constraint.LinearExpression
	}{{phase1.betaTau, &phase1.beta, left}, {phase1.alphaTau, &phase1.alpha, right}} {
		if err := readSealed(&phase1, part.offset, basis, part.factor, 0, scaleG1); err != nil {
			return err
		}
		if err := lagrangeG1(basis, twiddles, &domain.CardinalityInv); err != nil {
			return err
		}
		if err := sum(r1cs, part.side, basis, sums, scaleG1); err != nil {
			return err
		}
	}

	var p mpcsetup.Phase2
	p.Parameters.G1.Delta = g1
	p.Parameters.G2.Delta = g2
	p.Parameters.G1.Z = z[:n-1]
	p.Sigmas = make([]cryptompcsetup.UpdateProof, len(commitments))
	p.Parameters.G1.SigmaCKK = make([][]curve.G1Affine, len(commitments))
	p.Parameters.G2.Sigma = make([]curve.G2Affine, len(commitments))
	ckk := make([][]curve.G1Affine, len(commitments))
	for j := range commitments {
		ckk[j] = make([]curve.G1Affine, 0, len(commitments[j].PrivateCommitted))
		p.Parameters.G2.Sigma[j] = g2
	}

	committedTo := make(map[int]int)
	for j, wires := range commitments.GetPrivateCommitted() {
		for _, w := range wires {
			committedTo[w] = j
		}
	}
	p.Parameters.G1.PKK = sums[:0]
	vkk := make([]curve.G1Affine, 0, nbPublic+len(commitments))
	nbCommitmentsSeen := 0
	for j := range nWires {
		isCommitment := nbCommitmentsSeen < len(commitments) && commitments[nbCommitmentsSeen].CommitmentIndex == j
		if c, ok := committedTo[j]; ok {
			ckk[c] = append(ckk[c], sums[j])
		} else if j < nbPublic || isCommitment {
			vkk = append(vkk, sums[j])
		} else {
			p.Parameters.G1.PKK = append(p.Parameters.G1.PKK, sums[j])
		}
		if isCommitment {
			nbCommitmentsSeen++
		}
	}
	for j := range commitments {
		p.Parameters.G1.SigmaCKK[j] = slices.Clone(ckk[j])
	}
	if _, err := p.WriteTo(phase2Out); err != nil {
		return err
	}
	if err := enc.Encode(vkk); err != nil {
		return err
	}
	if err := binary.Write(evalsOut, binary.BigEndian, uint32(len(ckk))); err != nil {
		return err
	}
	for j := range ckk {
		if err := enc.Encode(ckk[j]); err != nil {
			return err
		}
	}

	// The G1 points above are no longer in use, and the G2 points take as much memory again.
	debug.FreeOSMemory()
	tau2 := make([]curve.G2Affine, n)
	tau2[0] = g2
	if err := readSealed(&phase1, phase1.tauG2, tau2[1:], &one, 1, scaleG2); err != nil {
		return err
	}
	if err := lagrangeG2(tau2, twiddles, &domain.CardinalityInv); err != nil {
		return err
	}
	b2 := make([]curve.G2Affine, nWires)
	if err := sum(r1cs, right, tau2, b2, scaleG2); err != nil {
		return err
	}
	if err := enc.Encode(b2); err != nil {
		return err
	}

	committed := commitments.GetPublicAndCommitmentCommitted(commitments.CommitmentIndexes(), nbPublic)
	if err := binary.Write(evalsOut, binary.BigEndian, uint32(len(committed))); err != nil {
		return err
	}
	for _, wires := range committed {
		if err := binary.Write(evalsOut, binary.BigEndian, uint32(len(wires))); err != nil {
			return err
		}
		for _, w := range wires {
			if err := binary.Write(evalsOut, binary.BigEndian, int32(w)); err != nil {
				return err
			}
		}
	}
	return nil
}

// WriteKeys writes the keys that gnark's Phase2.Seal gives for the sealed phase 1 and what InitializePhase2 wrote to evalsOut.
func WriteKeys(file io.ReaderAt, phase1Beacon []byte, phase2In, evalsIn io.Reader, phase2Beacon []byte, pkOut, vkOut io.Writer) error {
	phase1, err := openPhase1(file, phase1Beacon)
	if err != nil {
		return err
	}
	// gnark's Seal only reads the size and these three points of the sealed phase 1.
	var commons mpcsetup.SrsCommons
	commons.G1.AlphaTau = make([]curve.G1Affine, 1)
	commons.G1.BetaTau = make([]curve.G1Affine, 1)
	if err := curve.NewDecoder(io.NewSectionReader(file, phase1.alphaTau, g1Size)).Decode(&commons.G1.AlphaTau[0]); err != nil {
		return err
	}
	if err := curve.NewDecoder(io.NewSectionReader(file, phase1.betaTau, g1Size)).Decode(&commons.G1.BetaTau[0]); err != nil {
		return err
	}
	var alpha, beta big.Int
	commons.G1.AlphaTau[0].ScalarMultiplication(&commons.G1.AlphaTau[0], phase1.alpha.BigInt(&alpha))
	commons.G1.BetaTau[0].ScalarMultiplication(&commons.G1.BetaTau[0], phase1.beta.BigInt(&beta))
	commons.G2.Beta.ScalarMultiplication(&phase1.g2Beta, &beta)

	var phase2 mpcsetup.Phase2
	if _, err := phase2.ReadFrom(phase2In); err != nil {
		return err
	}

	// gnark's Seal copies A and B, so it gets the evaluations without them.
	var evals mpcsetup.Phase2Evaluations
	var a, b []curve.G1Affine
	var b2 []curve.G2Affine
	dec := curve.NewDecoder(evalsIn)
	if err := dec.Decode(&a); err != nil {
		return err
	}
	if err := dec.Decode(&b); err != nil {
		return err
	}
	if err := dec.Decode(&evals.G1.VKK); err != nil {
		return err
	}
	var count uint32
	if err := binary.Read(evalsIn, binary.BigEndian, &count); err != nil {
		return err
	}
	evals.G1.CKK = make([][]curve.G1Affine, count)
	for i := range evals.G1.CKK {
		if err := dec.Decode(&evals.G1.CKK[i]); err != nil {
			return err
		}
	}
	if err := dec.Decode(&b2); err != nil {
		return err
	}
	if err := binary.Read(evalsIn, binary.BigEndian, &count); err != nil {
		return err
	}
	evals.PublicAndCommitmentCommitted = make([][]int, count)
	for i := range evals.PublicAndCommitmentCommitted {
		if err := binary.Read(evalsIn, binary.BigEndian, &count); err != nil {
			return err
		}
		wires := make([]int32, count)
		if err := binary.Read(evalsIn, binary.BigEndian, wires); err != nil {
			return err
		}
		evals.PublicAndCommitmentCommitted[i] = make([]int, count)
		for j, w := range wires {
			evals.PublicAndCommitmentCommitted[i][j] = int(w)
		}
	}

	sealedPk, vk := phase2.Seal(&commons, &evals, phase2Beacon)
	pk := sealedPk.(*groth16.ProvingKey)
	// gnark writes these fields of the domain and not its tables, which take 2 GB for 2^24 constraints.
	domain := fft.NewDomain(uint64(len(phase2.Parameters.G1.Z)+1), fft.WithoutPrecompute())
	pk.Domain.Cardinality, pk.Domain.CardinalityInv = domain.Cardinality, domain.CardinalityInv
	pk.Domain.Generator, pk.Domain.GeneratorInv = domain.Generator, domain.GeneratorInv
	pk.G1.A, pk.InfinityA = compact(a)
	pk.G1.B, pk.InfinityB = compact(b)
	pk.G2.B, _ = compact(b2)
	pk.NbInfinityA = uint64(len(a) - len(pk.G1.A))
	pk.NbInfinityB = uint64(len(b) - len(pk.G1.B))
	if err := pk.WriteDump(pkOut); err != nil {
		return err
	}
	_, err = vk.WriteTo(vkOut)
	return err
}

// VerifyContribution checks what gnark's Phase2.Verify checks.
func VerifyContribution(prev, next *mpcsetup.Phase2, progress func(checkedBytes, totalBytes int64)) error {
	sha := sha256.New()
	if _, err := prev.WriteTo(sha); err != nil {
		return err
	}
	challenge := sha.Sum(nil)
	if len(next.Challenge) != 0 && !bytes.Equal(next.Challenge, challenge) {
		return errors.New("the challenge does not match the previous contribution's hash")
	}
	next.Challenge = challenge

	if len(next.Parameters.G1.Z) != len(prev.Parameters.G1.Z) ||
		len(next.Parameters.G1.PKK) != len(prev.Parameters.G1.PKK) ||
		len(next.Parameters.G1.SigmaCKK) != len(prev.Parameters.G1.SigmaCKK) ||
		len(next.Parameters.G2.Sigma) != len(prev.Parameters.G2.Sigma) {
		return errors.New("contribution size mismatch")
	}

	for i := range prev.Sigmas {
		if err := next.Sigmas[i].Verify(challenge, mpcsetup.DST_SIGMA+byte(i),
			cryptompcsetup.ValueUpdate{Previous: prev.Parameters.G1.SigmaCKK[i], Next: next.Parameters.G1.SigmaCKK[i]},
			cryptompcsetup.ValueUpdate{Previous: &prev.Parameters.G2.Sigma[i], Next: &next.Parameters.G2.Sigma[i]}); err != nil {
			return fmt.Errorf("failed to verify contribution to σ[%d]: %w", i, err)
		}
	}

	if err := next.Delta.Verify(challenge, mpcsetup.DST_DELTA,
		cryptompcsetup.ValueUpdate{Previous: &prev.Parameters.G1.Delta, Next: &next.Parameters.G1.Delta},
		cryptompcsetup.ValueUpdate{Previous: &prev.Parameters.G2.Delta, Next: &next.Parameters.G2.Delta}); err != nil {
		return fmt.Errorf("failed to verify contribution to δ: %w", err)
	}
	var checked int64
	// gnark checks Z and PKK in the call above, which copies them all. They have δ in the denominator, so they go backwards.
	for _, points := range [][2][]curve.G1Affine{
		{next.Parameters.G1.Z, prev.Parameters.G1.Z},
		{next.Parameters.G1.PKK, prev.Parameters.G1.PKK},
	} {
		chunk := len(points[0])/8 + 1
		for start := 0; start < len(points[0]); start += chunk {
			end := min(start+chunk, len(points[0]))
			update := cryptompcsetup.ValueUpdate{Previous: points[0][start:end], Next: points[1][start:end]}
			if err := next.Delta.Verify(challenge, mpcsetup.DST_DELTA, update); err != nil {
				return fmt.Errorf("failed to verify contribution to δ: %w", err)
			}
			checked += int64(end-start) * g1Size
			progress(checked, int64(len(next.Parameters.G1.Z)+len(next.Parameters.G1.PKK))*g1Size)
		}
	}
	return nil
}

// ContributePhase1 writes what gnark's Phase1.Contribute gives for the phase 1 in prev.
func ContributePhase1(prev io.ReaderAt, next io.Writer, progress func(writtenBytes, totalBytes int64)) error {
	p, err := readPhase1(prev)
	if err != nil {
		return err
	}
	p.proofs[0] = cryptompcsetup.UpdateValues(&p.tau, p.hash, mpcsetup.DST_TAU)
	p.proofs[1] = cryptompcsetup.UpdateValues(&p.alpha, p.hash, mpcsetup.DST_ALPHA)
	p.proofs[2] = cryptompcsetup.UpdateValues(&p.beta, p.hash, mpcsetup.DST_BETA)
	for i := range p.proofs {
		if _, err := p.proofs[i].WriteTo(next); err != nil {
			return err
		}
	}
	if err := binary.Write(next, binary.BigEndian, uint64(p.n)); err != nil {
		return err
	}
	var beta big.Int
	p.g2Beta.ScalarMultiplication(&p.g2Beta, p.beta.BigInt(&beta))
	if err := curve.NewEncoder(next).Encode(&p.g2Beta); err != nil {
		return err
	}
	one := fr.One()
	var done int64
	written := func(bytes int64) {
		done += bytes
		progress(done, int64(4*p.n-2)*g1Size+int64(p.n-1)*g2Size)
	}
	if err := contribute(&p, next, p.tauG1, 2*p.n-2, g1Size, &one, 1, scaleG1, written); err != nil {
		return err
	}
	if err := contribute(&p, next, p.tauG2, p.n-1, g2Size, &one, 1, scaleG2, written); err != nil {
		return err
	}
	if err := contribute(&p, next, p.betaTau, p.n, g1Size, &p.beta, 0, scaleG1, written); err != nil {
		return err
	}
	if err := contribute(&p, next, p.alphaTau, p.n, g1Size, &p.alpha, 0, scaleG1, written); err != nil {
		return err
	}
	_, err = gnarkio.WriteBytesShort(p.hash, next)
	return err
}

// FinishedPhase1 returns the hash of next if next is a whole contribution to prev.
func FinishedPhase1(prevFile, nextFile io.ReaderAt) ([]byte, error) {
	next, err := readPhase1(nextFile)
	if err != nil {
		return nil, err
	}
	prev, err := readPhase1(prevFile)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(next.challenge, prev.hash) {
		return nil, errors.New("the challenge does not match the previous contribution's hash")
	}
	return next.hash, nil
}

// VerifyPhase1 checks what gnark's Phase1.Verify checks, and that next carries the hash of prev.
func VerifyPhase1(prevFile, nextFile io.ReaderAt, progress func(checkedBytes, totalBytes int64)) error {
	prev, err := readPhase1(prevFile)
	if err != nil {
		return err
	}
	next, err := readPhase1(nextFile)
	if err != nil {
		return err
	}
	if !bytes.Equal(next.challenge, prev.hash) {
		return errors.New("the challenge does not match the previous contribution's hash")
	}
	if next.n != prev.n || next.n < 2 {
		return errors.New("domain size mismatch")
	}

	var tau, alpha, beta [2]curve.G1Affine
	var tauG2 curve.G2Affine
	for _, read := range []struct {
		file   io.ReaderAt
		offset int64
		point  any
	}{
		{prevFile, prev.tauG1, &tau[0]}, {nextFile, next.tauG1, &tau[1]},
		{prevFile, prev.alphaTau, &alpha[0]}, {nextFile, next.alphaTau, &alpha[1]},
		{prevFile, prev.betaTau, &beta[0]}, {nextFile, next.betaTau, &beta[1]},
		{nextFile, next.tauG2, &tauG2},
	} {
		if err := curve.NewDecoder(io.NewSectionReader(read.file, read.offset, g2Size)).Decode(read.point); err != nil {
			return err
		}
	}
	if err := next.proofs[0].Verify(prev.hash, mpcsetup.DST_TAU, cryptompcsetup.ValueUpdate{Previous: &tau[0], Next: &tau[1]}); err != nil {
		return fmt.Errorf("failed to verify contribution to τ: %w", err)
	}
	if err := next.proofs[1].Verify(prev.hash, mpcsetup.DST_ALPHA, cryptompcsetup.ValueUpdate{Previous: &alpha[0], Next: &alpha[1]}); err != nil {
		return fmt.Errorf("failed to verify contribution to α: %w", err)
	}
	if err := next.proofs[2].Verify(prev.hash, mpcsetup.DST_BETA,
		cryptompcsetup.ValueUpdate{Previous: &beta[0], Next: &beta[1]},
		cryptompcsetup.ValueUpdate{Previous: &prev.g2Beta, Next: &next.g2Beta}); err != nil {
		return fmt.Errorf("failed to verify contribution to β: %w", err)
	}

	_, _, g1, g2 := curve.Generators()
	inG1, inG2 := []curve.G1Affine{g1, tau[1]}, []curve.G2Affine{g2, tauG2}
	n := next.n
	var done int64
	checked := func(bytes int64) {
		done += bytes
		progress(done, int64(n-1)*(4*g1Size+g2Size))
	}
	if err := sameRatio(nextFile, next.tauG1, 2*n-2, g1Size, g1, inG2, checked); err != nil {
		return fmt.Errorf("τ in G1: %w", err)
	}
	if err := sameRatio(nextFile, next.tauG2, n-1, g2Size, g2, inG1, checked); err != nil {
		return fmt.Errorf("τ in G2: %w", err)
	}
	if err := sameRatio(nextFile, next.betaTau+g1Size, n-1, g1Size, beta[1], inG2, checked); err != nil {
		return fmt.Errorf("βτ: %w", err)
	}
	if err := sameRatio(nextFile, next.alphaTau+g1Size, n-1, g1Size, alpha[1], inG2, checked); err != nil {
		return fmt.Errorf("ατ: %w", err)
	}
	return nil
}

// KzgSrs checks the first size G1 powers of tau of a phase 1 and returns them as a gnark KZG SRS for PLONK.
func KzgSrs(file io.ReaderAt, size int) (*kzg.SRS, error) {
	p, err := readPhase1(file)
	if err != nil {
		return nil, err
	}
	if size < 2 || size > 2*p.n-1 {
		return nil, fmt.Errorf("the phase 1 has %d G1 powers, so the size must be between 2 and %d", 2*p.n-1, 2*p.n-1)
	}
	var srs kzg.SRS
	srs.Pk.G1 = make([]curve.G1Affine, size)
	_, _, srs.Pk.G1[0], srs.Vk.G2[0] = curve.Generators()
	if err := decodeSlice(bufio.NewReader(io.NewSectionReader(file, p.tauG1, math.MaxInt64)), srs.Pk.G1[1:]); err != nil {
		return nil, err
	}
	if err := curve.NewDecoder(io.NewSectionReader(file, p.tauG2, g2Size)).Decode(&srs.Vk.G2[1]); err != nil {
		return nil, err
	}
	if err := cryptompcsetup.SameRatioMany(srs.Pk.G1, srs.Vk.G2[:]); err != nil {
		return nil, fmt.Errorf("the powers do not share one tau: %w", err)
	}
	srs.Vk.G1 = srs.Pk.G1[0]
	srs.Vk.Lines[0] = curve.PrecomputeLines(srs.Vk.G2[0])
	srs.Vk.Lines[1] = curve.PrecomputeLines(srs.Vk.G2[1])
	return &srs, nil
}

type phase1 struct {
	file                            io.ReaderAt
	n                               int
	tauG1, tauG2, betaTau, alphaTau int64 // offsets of the first stored point
	g2Beta                          curve.G2Affine
	proofs                          [3]cryptompcsetup.UpdateProof // for tau, alpha and beta
	challenge, hash                 []byte
	tau, alpha, beta                fr.Element // next contribution
}

func openPhase1(file io.ReaderAt, beacon []byte) (p phase1, err error) {
	if p, err = readPhase1(file); err != nil {
		return p, err
	}
	contributions := cryptompcsetup.BeaconContributions(p.hash, []byte("Groth16 MPC Setup - Phase 1"), beacon, 3)
	p.tau, p.alpha, p.beta = contributions[0], contributions[1], contributions[2]
	return p, nil
}

func readPhase1(file io.ReaderAt) (p phase1, err error) {
	sha := sha256.New()
	r := io.TeeReader(bufio.NewReaderSize(io.NewSectionReader(file, 0, math.MaxInt64), 1<<20), sha)
	for i := range p.proofs {
		read, err := p.proofs[i].ReadFrom(r)
		if err != nil {
			return p, err
		}
		p.tauG1 += read
	}
	var n uint64
	if err = binary.Read(r, binary.BigEndian, &n); err != nil {
		return p, err
	}
	if n == 0 {
		return p, errors.New("phase 1 has no powers")
	}
	if err = curve.NewDecoder(r).Decode(&p.g2Beta); err != nil {
		return p, err
	}
	p.file, p.n = file, int(n)
	p.tauG1 += 8 + g2Size
	p.tauG2 = p.tauG1 + int64(2*n-2)*g1Size
	p.betaTau = p.tauG2 + int64(n-1)*g2Size
	p.alphaTau = p.betaTau + int64(n)*g1Size
	if _, err = io.CopyN(io.Discard, r, p.alphaTau+int64(n)*g1Size-p.tauG1); err != nil {
		return p, err
	}
	if p.challenge, _, err = gnarkio.ReadBytesShort(r); err != nil {
		return p, err
	}
	p.hash = sha.Sum(nil)
	return p, nil
}

// contribute writes the count points at offset after it multiplies point i by factor·tau^(first+i).
func contribute[T any](p *phase1, w io.Writer, offset int64, count, size int, factor *fr.Element, first int, scale func([]T, []fr.Element) error, written func(bytes int64)) error {
	enc := curve.NewEncoder(w)
	points := make([]T, min(count, phase1Chunk))
	for start := 0; start < count; start += len(points) {
		chunk := points[:min(len(points), count-start)]
		if err := readSealed(p, offset+int64(start)*int64(size), chunk, factor, first+start, scale); err != nil {
			return err
		}
		for i := range chunk {
			if err := enc.Encode(&chunk[i]); err != nil {
				return err
			}
		}
		written(int64(len(chunk)) * int64(size))
	}
	return nil
}

// sameRatio checks that before and the count points at offset are a geometric sequence with the ratio of pair.
func sameRatio[T any](file io.ReaderAt, offset int64, count, size int, before T, pair any, checked func(bytes int64)) error {
	points := make([]T, min(count, phase1Chunk)+1)
	points[0] = before
	for start := 0; start < count; start += len(points) - 1 {
		chunk := points[:min(len(points)-1, count-start)+1]
		if err := decodeSlice(bufio.NewReader(io.NewSectionReader(file, offset+int64(start)*int64(size), math.MaxInt64)), chunk[1:]); err != nil {
			return err
		}
		if err := cryptompcsetup.SameRatioMany(chunk, pair); err != nil {
			return err
		}
		chunk[0] = chunk[len(chunk)-1]
		checked(int64(len(chunk)-1) * int64(size))
	}
	return nil
}

// readSealed multiplies the points at offset as gnark's Phase1.Seal does: point i by factor·tau^(first+i).
func readSealed[T any](p *phase1, offset int64, points []T, factor *fr.Element, first int, scale func([]T, []fr.Element) error) error {
	if err := decodeSlice(bufio.NewReader(io.NewSectionReader(p.file, offset, math.MaxInt64)), points); err != nil {
		return err
	}
	return scale(points, powers(factor, &p.tau, first, len(points)))
}

// powers returns factor·x^(first+i) for each i below n.
func powers(factor, x *fr.Element, first, n int) []fr.Element {
	out := make([]fr.Element, n)
	parallelize(n, func(start, end int) {
		out[start].Exp(*x, big.NewInt(int64(first+start))).Mul(&out[start], factor)
		for i := start + 1; i < end; i++ {
			out[i].Mul(&out[i-1], x)
		}
	})
	return out
}

func left(c *constraint.R1C) constraint.LinearExpression   { return c.L }
func right(c *constraint.R1C) constraint.LinearExpression  { return c.R }
func output(c *constraint.R1C) constraint.LinearExpression { return c.O }

// sum adds coeff·basis[i] to the sum of its wire, for each term on one side of constraint i.
func sum[T any, P point[T]](r1cs *cs.R1CS, side func(*constraint.R1C) constraint.LinearExpression, basis, sums []T, scale func([]T, []fr.Element) error) error {
	var terms []term[T]
	it := r1cs.GetR1CIterator()
	for i, c := 0, it.Next(); c != nil; i, c = i+1, it.Next() {
		for _, t := range side(c) {
			terms = appendTerm(terms, sums, t, &basis[i])
		}
		if len(terms) >= 1<<17 {
			if err := accumulate[T, P](terms, r1cs.Coefficients, scale); err != nil {
				return err
			}
			terms = terms[:0]
		}
	}
	return accumulate[T, P](terms, r1cs.Coefficients, scale)
}

type point[T any] interface {
	*T
	Add(a, b *T) *T
	Sub(a, b *T) *T
	Neg(a *T) *T
	Double(a *T) *T
	ScalarMultiplication(a *T, s *big.Int) *T
	IsInfinity() bool
}

type term[T any] struct {
	sum   *T
	wire  uint32
	base  *T
	coeff uint32
}

func appendTerm[T any](terms []term[T], sums []T, t constraint.Term, base *T) []term[T] {
	if t.CID == constraint.CoeffIdZero {
		return terms
	}
	return append(terms, term[T]{&sums[t.VID], t.VID, base, t.CID})
}

// accumulate adds coeff·base to each term's sum.
func accumulate[T any, P point[T]](terms []term[T], coefficients []fr.Element, scale func([]T, []fr.Element) error) error {
	// The constant wire is in most constraints, so multiply on all CPUs before each CPU adds to its own wires.
	products := make([]T, len(terms))
	parallelize(len(terms), func(start, end int) {
		for i := start; i < end; i++ {
			t := &terms[i]
			switch t.coeff {
			case constraint.CoeffIdMinusOne:
				P(&products[i]).Neg(t.base)
			case constraint.CoeffIdTwo:
				P(&products[i]).Double(t.base)
			default:
				products[i] = *t.base
			}
		}
	})
	var general []int
	for i := range terms {
		if t := terms[i].coeff; t != constraint.CoeffIdOne && t != constraint.CoeffIdMinusOne && t != constraint.CoeffIdTwo {
			general = append(general, i)
		}
	}
	bases := make([]T, len(general))
	scalars := make([]fr.Element, len(general))
	parallelize(len(general), func(start, end int) {
		for j := start; j < end; j++ {
			bases[j] = products[general[j]]
			scalars[j] = coefficients[terms[general[j]].coeff]
		}
	})
	if err := scale(bases, scalars); err != nil {
		return err
	}
	parallelize(len(general), func(start, end int) {
		for j := start; j < end; j++ {
			products[general[j]] = bases[j]
		}
	})
	workers := uint32(runtime.GOMAXPROCS(0))
	var wg sync.WaitGroup
	for w := range workers {
		wg.Go(func() {
			for i := range terms {
				if terms[i].wire%workers == w {
					P(terms[i].sum).Add(terms[i].sum, &products[i])
				}
			}
		})
	}
	wg.Wait()
	return nil
}

func scale[T any, P point[T]](points []T, scalars []fr.Element) {
	parallelize(len(points), func(start, end int) {
		var b big.Int
		for i := start; i < end; i++ {
			P(&points[i]).ScalarMultiplication(&points[i], scalars[i].BigInt(&b))
		}
	})
}

// lagrange turns the powers of τ into the Lagrange basis at τ, as gnark's lagrangeCoeffsG1 does.
func lagrange[T any, P point[T]](a []T, twiddles []fr.Element, nInv *fr.Element) {
	n := len(a)
	for stage, m := 0, n/2; m > 0; stage, m = stage+1, m/2 {
		parallelize(n/2, func(start, end int) {
			var w big.Int
			for k := start; k < end; k++ {
				i := k % m
				lo, hi := &a[k/m*2*m+i], &a[k/m*2*m+i+m]
				t := *lo
				P(lo).Add(lo, hi)
				P(hi).Sub(&t, hi)
				if i != 0 {
					P(hi).ScalarMultiplication(hi, twiddles[i<<stage].BigInt(&w))
				}
			}
		})
	}
	bitReverse(a)
	var inverse big.Int
	nInv.BigInt(&inverse)
	parallelize(n, func(start, end int) {
		for i := start; i < end; i++ {
			P(&a[i]).ScalarMultiplication(&a[i], &inverse)
		}
	})
}

func compact[T any, P point[T]](points []T) (kept []T, infinity []bool) {
	infinity = make([]bool, len(points))
	kept = points[:0]
	for i := range points {
		if infinity[i] = P(&points[i]).IsInfinity(); !infinity[i] {
			kept = append(kept, points[i])
		}
	}
	return kept, infinity
}

// decodeSlice adds the length prefix that gnark leaves out, so gnark-crypto decodes s in parallel.
func decodeSlice[T any](r io.Reader, s []T) error {
	var length [4]byte
	binary.BigEndian.PutUint32(length[:], uint32(len(s)))
	return curve.NewDecoder(io.MultiReader(bytes.NewReader(length[:]), r)).Decode(&s)
}

func bitReverse[T any](a []T) {
	n := uint64(len(a))
	shift := uint64(64 - bits.TrailingZeros64(n))
	for i := range n {
		j := bits.Reverse64(i) >> shift
		if j > i {
			a[i], a[j] = a[j], a[i]
		}
	}
}

func parallelize(n int, f func(start, end int)) {
	const chunk = 1 << 10
	var next atomic.Int64
	var wg sync.WaitGroup
	for range runtime.GOMAXPROCS(0) {
		wg.Go(func() {
			for {
				start := int(next.Add(chunk)) - chunk
				if start >= n {
					return
				}
				f(start, min(start+chunk, n))
			}
		})
	}
	wg.Wait()
}
