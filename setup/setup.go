// Package setup runs the slow steps of gnark's Groth16 MPC setup on all CPUs.
package setup

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"math/big"
	"math/bits"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"

	curve "github.com/consensys/gnark-crypto/ecc/bls12-381"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	"github.com/consensys/gnark-crypto/ecc/bls12-381/fr/fft"
	cryptompcsetup "github.com/consensys/gnark-crypto/ecc/bls12-381/mpcsetup"
	"github.com/consensys/gnark/backend/groth16/bls12-381/mpcsetup"
	"github.com/consensys/gnark/constraint"
	cs "github.com/consensys/gnark/constraint/bls12-381"
	gnarkio "github.com/consensys/gnark/io"
)

// ReadPhase1 reads what gnark's Phase1.WriteTo wrote and returns the parameters and the phase 1 hash.
func ReadPhase1(r io.Reader) (commons mpcsetup.SrsCommons, hash []byte, err error) {
	sha := sha256.New()
	r = io.TeeReader(r, sha)
	var proof cryptompcsetup.UpdateProof
	for range 3 {
		if _, err = proof.ReadFrom(r); err != nil {
			return
		}
	}
	var n uint64
	if err = binary.Read(r, binary.BigEndian, &n); err != nil {
		return
	}
	if n == 0 {
		return commons, nil, errors.New("phase 1 has no powers")
	}
	commons.G1.Tau = make([]curve.G1Affine, 2*n-1)
	commons.G2.Tau = make([]curve.G2Affine, n)
	commons.G1.AlphaTau = make([]curve.G1Affine, n)
	commons.G1.BetaTau = make([]curve.G1Affine, n)
	_, _, commons.G1.Tau[0], commons.G2.Tau[0] = curve.Generators()
	if err = curve.NewDecoder(r).Decode(&commons.G2.Beta); err != nil {
		return
	}
	if err = decodeSlice(r, commons.G1.Tau[1:]); err != nil {
		return
	}
	if err = decodeSlice(r, commons.G2.Tau[1:]); err != nil {
		return
	}
	if err = decodeSlice(r, commons.G1.BetaTau); err != nil {
		return
	}
	if err = decodeSlice(r, commons.G1.AlphaTau); err != nil {
		return
	}
	if _, _, err = gnarkio.ReadBytesShort(r); err != nil {
		return
	}
	return commons, sha.Sum(nil), nil
}

// SealPhase1 applies the beacon contribution of gnark's Phase1.Seal.
func SealPhase1(commons *mpcsetup.SrsCommons, hash, beacon []byte) error {
	contributions := cryptompcsetup.BeaconContributions(hash, []byte("Groth16 MPC Setup - Phase 1"), beacon, 3)
	tau, alpha, beta := &contributions[0], &contributions[1], &contributions[2]
	var b big.Int
	commons.G2.Beta.ScalarMultiplication(&commons.G2.Beta, beta.BigInt(&b))
	n := len(commons.G2.Tau)
	tauPowers := make([]fr.Element, len(commons.G1.Tau))
	alphaTau := make([]fr.Element, n)
	betaTau := make([]fr.Element, n)
	parallelize(len(tauPowers), func(start, end int) {
		tauPowers[start].Exp(*tau, big.NewInt(int64(start)))
		for i := start; i < end; i++ {
			if i > start {
				tauPowers[i].Mul(&tauPowers[i-1], tau)
			}
			if i < n {
				alphaTau[i].Mul(&tauPowers[i], alpha)
				betaTau[i].Mul(&tauPowers[i], beta)
			}
		}
	})
	if err := scaleG1(commons.G1.Tau, tauPowers); err != nil {
		return err
	}
	if err := scaleG2(commons.G2.Tau, tauPowers[:n]); err != nil {
		return err
	}
	if err := scaleG1(commons.G1.AlphaTau, alphaTau); err != nil {
		return err
	}
	return scaleG1(commons.G1.BetaTau, betaTau)
}

// InitializePhase2 returns what gnark's Phase2.Initialize returns.
func InitializePhase2(r1cs *cs.R1CS, commons *mpcsetup.SrsCommons) (p mpcsetup.Phase2, evals mpcsetup.Phase2Evaluations, err error) {
	n := len(commons.G1.AlphaTau)
	if n < r1cs.GetNbConstraints() {
		return p, evals, errors.New("the circuit has more constraints than the phase 1 has powers")
	}
	domain := fft.NewDomain(uint64(n))
	tau1, err := lagrangeG1(domain, commons.G1.Tau[:n])
	if err != nil {
		return p, evals, err
	}
	tau2, err := lagrangeG2(domain, commons.G2.Tau)
	if err != nil {
		return p, evals, err
	}
	alphaTau1, err := lagrangeG1(domain, commons.G1.AlphaTau)
	if err != nil {
		return p, evals, err
	}
	betaTau1, err := lagrangeG1(domain, commons.G1.BetaTau)
	if err != nil {
		return p, evals, err
	}

	nbInternal, nbSecret, nbPublic := r1cs.GetNbVariables()
	nWires := nbInternal + nbSecret + nbPublic
	commitments := r1cs.CommitmentInfo.(constraint.Groth16Commitments)
	evals.PublicAndCommitmentCommitted = commitments.GetPublicAndCommitmentCommitted(commitments.CommitmentIndexes(), nbPublic)
	evals.G1.A = make([]curve.G1Affine, nWires)
	evals.G1.B = make([]curve.G1Affine, nWires)
	evals.G2.B = make([]curve.G2Affine, nWires)
	// gnark only uses β·A + α·B + C, so one sum replaces its three.
	k := make([]curve.G1Affine, nWires)

	var g1Terms []term[curve.G1Affine]
	var g2Terms []term[curve.G2Affine]
	flush := func() error {
		if err := accumulate(g1Terms, r1cs.Coefficients, scaleG1); err != nil {
			return err
		}
		if err := accumulate(g2Terms, r1cs.Coefficients, scaleG2); err != nil {
			return err
		}
		g1Terms, g2Terms = g1Terms[:0], g2Terms[:0]
		return nil
	}
	it := r1cs.GetR1CIterator()
	for i, c := 0, it.Next(); c != nil; i, c = i+1, it.Next() {
		for _, t := range c.L {
			g1Terms = appendTerm(g1Terms, evals.G1.A, t, &tau1[i])
			g1Terms = appendTerm(g1Terms, k, t, &betaTau1[i])
		}
		for _, t := range c.R {
			g1Terms = appendTerm(g1Terms, evals.G1.B, t, &tau1[i])
			g2Terms = appendTerm(g2Terms, evals.G2.B, t, &tau2[i])
			g1Terms = appendTerm(g1Terms, k, t, &alphaTau1[i])
		}
		for _, t := range c.O {
			g1Terms = appendTerm(g1Terms, k, t, &tau1[i])
		}
		if (i+1)%(1<<12) == 0 {
			if err := flush(); err != nil {
				return p, evals, err
			}
		}
	}
	if err := flush(); err != nil {
		return p, evals, err
	}

	_, _, g1, g2 := curve.Generators()
	p.Parameters.G1.Delta = g1
	p.Parameters.G2.Delta = g2

	p.Parameters.G1.Z = make([]curve.G1Affine, n)
	parallelize(n-1, func(start, end int) {
		for i := start; i < end; i++ {
			p.Parameters.G1.Z[i].Sub(&commons.G1.Tau[i+n], &commons.G1.Tau[i])
		}
	})
	bitReverse(p.Parameters.G1.Z)
	p.Parameters.G1.Z = p.Parameters.G1.Z[:n-1]

	evals.G1.CKK = make([][]curve.G1Affine, len(commitments))
	p.Sigmas = make([]cryptompcsetup.UpdateProof, len(commitments))
	p.Parameters.G1.SigmaCKK = make([][]curve.G1Affine, len(commitments))
	p.Parameters.G2.Sigma = make([]curve.G2Affine, len(commitments))
	for j := range commitments {
		evals.G1.CKK[j] = make([]curve.G1Affine, 0, len(commitments[j].PrivateCommitted))
		p.Parameters.G2.Sigma[j] = g2
	}

	committedTo := make(map[int]int)
	for j, wires := range commitments.GetPrivateCommitted() {
		for _, w := range wires {
			committedTo[w] = j
		}
	}
	p.Parameters.G1.PKK = make([]curve.G1Affine, 0, nbInternal+nbSecret-len(committedTo)-len(commitments))
	evals.G1.VKK = make([]curve.G1Affine, 0, nbPublic+len(commitments))
	nbCommitmentsSeen := 0
	for j := range nWires {
		isCommitment := nbCommitmentsSeen < len(commitments) && commitments[nbCommitmentsSeen].CommitmentIndex == j
		if c, ok := committedTo[j]; ok {
			evals.G1.CKK[c] = append(evals.G1.CKK[c], k[j])
		} else if j < nbPublic || isCommitment {
			evals.G1.VKK = append(evals.G1.VKK, k[j])
		} else {
			p.Parameters.G1.PKK = append(p.Parameters.G1.PKK, k[j])
		}
		if isCommitment {
			nbCommitmentsSeen++
		}
	}

	for j := range commitments {
		p.Parameters.G1.SigmaCKK[j] = slices.Clone(evals.G1.CKK[j])
	}
	return p, evals, nil
}

type point[T any] interface {
	*T
	Add(a, b *T) *T
	Sub(a, b *T) *T
	Neg(a *T) *T
	Double(a *T) *T
	ScalarMultiplication(a *T, s *big.Int) *T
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

// lagrange returns the Lagrange basis at τ from the powers of τ, as gnark's lagrangeCoeffsG1 does.
func lagrange[T any, P point[T]](domain *fft.Domain, powers []T) []T {
	a := slices.Clone(powers)
	n := len(a)
	twiddles, err := domain.TwiddlesInv()
	if err != nil {
		panic(err)
	}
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
					P(hi).ScalarMultiplication(hi, twiddles[stage][i].BigInt(&w))
				}
			}
		})
	}
	bitReverse(a)
	var nInv big.Int
	domain.CardinalityInv.BigInt(&nInv)
	parallelize(n, func(start, end int) {
		for i := start; i < end; i++ {
			P(&a[i]).ScalarMultiplication(&a[i], &nInv)
		}
	})
	return a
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
