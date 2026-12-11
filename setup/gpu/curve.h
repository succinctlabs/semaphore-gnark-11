// BLS12-381 arithmetic shared by the CUDA and Metal kernels. Field elements use gnark-crypto's memory
// layout: little-endian limbs in Montgomery form with R = 2^384, so Go slices go to the GPU as they are.

#ifdef __METAL_VERSION__
#include <metal_stdlib>
typedef uint u32;
typedef ulong u64;
#define FN inline
#define CALL __attribute__((noinline))
// Apple's GPU compiler loses stack data after a call that returns a point, so no call returns one.
#define INLINE inline __attribute__((always_inline))
#define LOCAL thread
#else
typedef unsigned int u32;
typedef unsigned long long u64;
#define FN __device__ __forceinline__
#define CALL __device__ __noinline__
#define INLINE FN
#define LOCAL
#endif

struct Fp {
  u32 l[12];
};

struct Fp2 {
  Fp c0, c1;
};

// A scalar in canonical form, little-endian.
struct Scalar {
  u32 l[8];
};

template <typename F>
struct Affine {
  F x, y;
};

// Jacobian coordinates; z = 0 is the point at infinity.
template <typename F>
struct Jacobian {
  F x, y, z;
};

FN u32 modulus(int i) {
  const u32 p[12] = {0xffffaaab, 0xb9feffff, 0xb153ffff, 0x1eabfffe, 0xf6b0f624, 0x6730d2a0,
                     0xf38512bf, 0x64774b84, 0x434bacd7, 0x4b1ba7b6, 0x397fe69a, 0x1a0111ea};
  return p[i];
}

FN Fp f_zero(Fp) {
  Fp r;
#pragma unroll
  for (int i = 0; i < 12; i++) r.l[i] = 0;
  return r;
}

FN Fp f_one(Fp) {
  const u32 one[12] = {0x0002fffd, 0x76090000, 0xc40c0002, 0xebf4000b, 0x53c758ba, 0x5f489857,
                       0x70525745, 0x77ce5853, 0xa256ec6d, 0x5c071a97, 0xfa80e493, 0x15f65ec3};
  Fp r;
#pragma unroll
  for (int i = 0; i < 12; i++) r.l[i] = one[i];
  return r;
}

FN bool f_is_zero(Fp a) {
  u32 any = 0;
#pragma unroll
  for (int i = 0; i < 12; i++) any |= a.l[i];
  return any == 0;
}

#ifdef __METAL_VERSION__

// Subtracts the modulus once if a is not below it.
FN Fp f_reduce(Fp a) {
  Fp t;
  u64 borrow = 0;
#pragma unroll
  for (int i = 0; i < 12; i++) {
    u64 d = (u64)a.l[i] - modulus(i) - borrow;
    t.l[i] = (u32)d;
    borrow = d >> 63;
  }
  return borrow ? a : t;
}

FN Fp f_add(Fp a, Fp b) {
  Fp r;
  u64 carry = 0;
#pragma unroll
  for (int i = 0; i < 12; i++) {
    carry += (u64)a.l[i] + b.l[i];
    r.l[i] = (u32)carry;
    carry >>= 32;
  }
  return f_reduce(r);
}

FN Fp f_sub(Fp a, Fp b) {
  Fp r;
  u64 borrow = 0;
#pragma unroll
  for (int i = 0; i < 12; i++) {
    u64 d = (u64)a.l[i] - b.l[i] - borrow;
    r.l[i] = (u32)d;
    borrow = d >> 63;
  }
  u32 mask = 0u - (u32)borrow;
  u64 carry = 0;
#pragma unroll
  for (int i = 0; i < 12; i++) {
    carry += (u64)r.l[i] + (modulus(i) & mask);
    r.l[i] = (u32)carry;
    carry >>= 32;
  }
  return r;
}

// Montgomery multiplication (CIOS).
FN Fp f_mul(Fp a, Fp b) {
  u32 t[14];
#pragma unroll
  for (int j = 0; j < 14; j++) t[j] = 0;
#pragma unroll
  for (int i = 0; i < 12; i++) {
    u64 c = 0;
#pragma unroll
    for (int j = 0; j < 12; j++) {
      c += (u64)a.l[j] * b.l[i] + t[j];
      t[j] = (u32)c;
      c >>= 32;
    }
    c += t[12];
    t[12] = (u32)c;
    t[13] = (u32)(c >> 32);
    u32 m = t[0] * 0xfffcfffdu;
    c = ((u64)m * modulus(0) + t[0]) >> 32;
#pragma unroll
    for (int j = 1; j < 12; j++) {
      c += (u64)m * modulus(j) + t[j];
      t[j - 1] = (u32)c;
      c >>= 32;
    }
    c += t[12];
    t[11] = (u32)c;
    t[12] = t[13] + (u32)(c >> 32);
  }
  Fp r;
#pragma unroll
  for (int j = 0; j < 12; j++) r.l[j] = t[j];
  return f_reduce(r);
}

#else

// The carry flag of one asm statement feeds the next: volatile keeps every statement, in order.
FN void add_limbs(u32* r, const u32* x, const u32* y) {
  asm volatile("add.cc.u32 %0, %1, %2;" : "=r"(r[0]) : "r"(x[0]), "r"(y[0]));
#pragma unroll
  for (int i = 1; i < 11; i++) asm volatile("addc.cc.u32 %0, %1, %2;" : "=r"(r[i]) : "r"(x[i]), "r"(y[i]));
  asm volatile("addc.u32 %0, %1, %2;" : "=r"(r[11]) : "r"(x[11]), "r"(y[11]));
}

// Returns whether x < y.
FN u32 sub_limbs(u32* r, const u32* x, const u32* y) {
  u32 borrow;
  asm volatile("sub.cc.u32 %0, %1, %2;" : "=r"(r[0]) : "r"(x[0]), "r"(y[0]));
#pragma unroll
  for (int i = 1; i < 12; i++) asm volatile("subc.cc.u32 %0, %1, %2;" : "=r"(r[i]) : "r"(x[i]), "r"(y[i]));
  asm volatile("subc.u32 %0, 0, 0;" : "=r"(borrow));
  return borrow;
}

FN bool at_least_modulus(const u32* t) {
#pragma unroll
  for (int i = 11; i >= 0; i--) {
    if (t[i] != modulus(i)) return t[i] > modulus(i);
  }
  return true;
}

FN Fp f_add(Fp a, Fp b) {
  Fp r;
  u32 q[12];
#pragma unroll
  for (int i = 0; i < 12; i++) q[i] = modulus(i);
  add_limbs(r.l, a.l, b.l);
  if (at_least_modulus(r.l)) sub_limbs(r.l, r.l, q);
  return r;
}

FN Fp f_sub(Fp a, Fp b) {
  Fp r;
  u32 q[12];
#pragma unroll
  for (int i = 0; i < 12; i++) q[i] = modulus(i);
  if (sub_limbs(r.l, a.l, b.l)) add_limbs(r.l, r.l, q);
  return r;
}

// Multiply-accumulates (a[0], a[2], ...) * b into acc as lo/hi pairs in one carry chain, so that ptxas
// fuses each pair into IMAD.WIDE; the carry lands in acc[12] and acc[13].
FN void mad_pairs(u32* acc, const u32* a, u32 b) {
  asm volatile("mad.lo.cc.u32 %0, %2, %3, %0;\n\tmadc.hi.cc.u32 %1, %2, %3, %1;"
               : "+r"(acc[0]), "+r"(acc[1])
               : "r"(a[0]), "r"(b));
#pragma unroll
  for (int j = 2; j < 12; j += 2) {
    asm volatile("madc.lo.cc.u32 %0, %2, %3, %0;\n\tmadc.hi.cc.u32 %1, %2, %3, %1;"
                 : "+r"(acc[j]), "+r"(acc[j + 1])
                 : "r"(a[j]), "r"(b));
  }
  asm volatile("addc.cc.u32 %0, %0, 0;\n\taddc.u32 %1, %1, 0;" : "+r"(acc[12]), "+r"(acc[13]));
}

// Montgomery multiplication (CIOS) with the even and odd limb products in separate accumulators.
FN Fp f_mul(Fp a, Fp b) {
  u32 q[12], x[14] = {}, y[15] = {};
#pragma unroll
  for (int i = 0; i < 12; i++) q[i] = modulus(i);
#pragma unroll
  for (int i = 0; i < 12; i++) {
    mad_pairs(x, a.l, b.l[i]);
    mad_pairs(y + 1, a.l + 1, b.l[i]);
    u32 m = (x[0] + y[0]) * 0xfffcfffdu;
    mad_pairs(x, q, m);
    mad_pairs(y + 1, q + 1, m);
    u32 low;
    asm volatile("add.cc.u32 %0, %1, %2;" : "=r"(low) : "r"(x[0]), "r"(y[0]));
#pragma unroll
    for (int j = 1; j <= 12; j++) asm volatile("addc.cc.u32 %0, %0, 0;" : "+r"(x[j]));
    asm volatile("addc.u32 %0, %0, 0;" : "+r"(x[13]));
#pragma unroll
    for (int j = 0; j <= 12; j++) x[j] = x[j + 1], y[j] = y[j + 1];
    x[13] = y[13] = 0;
  }
  Fp r;
  add_limbs(r.l, x, y);
  if (at_least_modulus(r.l)) sub_limbs(r.l, r.l, q);
  return r;
}

#endif

FN Fp f_sqr(Fp a) { return f_mul(a, a); }

FN Fp f_neg(Fp a) { return f_sub(f_zero(a), a); }

// Fermat inversion: a^(p-2).
CALL Fp f_inv(Fp a) {
  Fp r = f_one(a);
  for (int i = 11; i >= 0; i--) {
    u32 e = modulus(i) - (i == 0 ? 2u : 0u);
    for (int b = 31; b >= 0; b--) {
      r = f_sqr(r);
      if ((e >> b) & 1) r = f_mul(r, a);
    }
  }
  return r;
}

FN Fp2 f_zero(Fp2) { return Fp2{f_zero(Fp()), f_zero(Fp())}; }
FN Fp2 f_one(Fp2) { return Fp2{f_one(Fp()), f_zero(Fp())}; }
FN bool f_is_zero(Fp2 a) { return f_is_zero(a.c0) && f_is_zero(a.c1); }
FN Fp2 f_add(Fp2 a, Fp2 b) { return Fp2{f_add(a.c0, b.c0), f_add(a.c1, b.c1)}; }
FN Fp2 f_sub(Fp2 a, Fp2 b) { return Fp2{f_sub(a.c0, b.c0), f_sub(a.c1, b.c1)}; }
FN Fp2 f_neg(Fp2 a) { return Fp2{f_neg(a.c0), f_neg(a.c1)}; }

// Fp2 = Fp[u] / (u^2 + 1), as in gnark-crypto's E2.
FN Fp2 f_mul(Fp2 a, Fp2 b) {
  Fp t0 = f_mul(a.c0, b.c0), t1 = f_mul(a.c1, b.c1);
  Fp t2 = f_mul(f_add(a.c0, a.c1), f_add(b.c0, b.c1));
  return Fp2{f_sub(t0, t1), f_sub(t2, f_add(t0, t1))};
}

FN Fp2 f_sqr(Fp2 a) {
  Fp t = f_mul(a.c0, a.c1);
  return Fp2{f_mul(f_add(a.c0, a.c1), f_sub(a.c0, a.c1)), f_add(t, t)};
}

FN Fp2 f_inv(Fp2 a) {
  Fp t = f_inv(f_add(f_sqr(a.c0), f_sqr(a.c1)));
  return Fp2{f_mul(a.c0, t), f_neg(f_mul(a.c1, t))};
}

template <typename F>
INLINE Jacobian<F> infinity() {
  return Jacobian<F>{f_one(F()), f_one(F()), f_zero(F())};
}

template <typename F>
INLINE Jacobian<F> from_affine(Affine<F> a) {
  if (f_is_zero(a.x) && f_is_zero(a.y)) return infinity<F>();
  return Jacobian<F>{a.x, a.y, f_one(F())};
}

template <typename F>
INLINE Affine<F> to_affine(Jacobian<F> p) {
  if (f_is_zero(p.z)) return Affine<F>{f_zero(F()), f_zero(F())};
  F zi = f_inv(p.z);
  F zi2 = f_sqr(zi);
  return Affine<F>{f_mul(p.x, zi2), f_mul(p.y, f_mul(zi2, zi))};
}

template <typename F>
INLINE Jacobian<F> neg(Jacobian<F> p) {
  return Jacobian<F>{p.x, f_neg(p.y), p.z};
}

// dbl-2009-l for a = 0.
template <typename F>
INLINE Jacobian<F> dbl(Jacobian<F> p) {
  if (f_is_zero(p.z)) return p;
  F a = f_sqr(p.x), b = f_sqr(p.y);
  F c = f_sqr(b);
  F d = f_sub(f_sqr(f_add(p.x, b)), f_add(a, c));
  d = f_add(d, d);
  F e = f_add(f_add(a, a), a);
  Jacobian<F> r;
  r.x = f_sub(f_sqr(e), f_add(d, d));
  F c8 = f_add(c, c);
  c8 = f_add(c8, c8);
  c8 = f_add(c8, c8);
  r.y = f_sub(f_mul(e, f_sub(d, r.x)), c8);
  F yz = f_mul(p.y, p.z);
  r.z = f_add(yz, yz);
  return r;
}

// add-2007-bl.
template <typename F>
INLINE Jacobian<F> add(Jacobian<F> p, Jacobian<F> q) {
  if (f_is_zero(p.z)) return q;
  if (f_is_zero(q.z)) return p;
  F z1z1 = f_sqr(p.z), z2z2 = f_sqr(q.z);
  F u1 = f_mul(p.x, z2z2), u2 = f_mul(q.x, z1z1);
  F s1 = f_mul(f_mul(p.y, q.z), z2z2), s2 = f_mul(f_mul(q.y, p.z), z1z1);
  F h = f_sub(u2, u1), r = f_sub(s2, s1);
  if (f_is_zero(h)) return f_is_zero(r) ? dbl(p) : infinity<F>();
  F i = f_sqr(f_add(h, h));
  F j = f_mul(h, i);
  r = f_add(r, r);
  F v = f_mul(u1, i);
  Jacobian<F> o;
  o.x = f_sub(f_sub(f_sqr(r), j), f_add(v, v));
  F s1j = f_mul(s1, j);
  o.y = f_sub(f_mul(r, f_sub(v, o.x)), f_add(s1j, s1j));
  o.z = f_mul(f_sub(f_sqr(f_add(p.z, q.z)), f_add(z1z1, z2z2)), h);
  return o;
}

template <typename F>
CALL void add_call(LOCAL Jacobian<F>& out, const LOCAL Jacobian<F>& p, const LOCAL Jacobian<F>& q) {
  out = add(p, q);
}

template <typename F>
CALL void mul(LOCAL Jacobian<F>& out, const LOCAL Jacobian<F>& p, Scalar s) {
  Jacobian<F> table[16];
  table[0] = infinity<F>();
  table[1] = p;
#pragma unroll 1
  for (int i = 2; i < 16; i++) table[i] = add(table[i - 1], p);
  Jacobian<F> r = infinity<F>();
#pragma unroll 1
  for (int i = 63; i >= 0; i--) {
#pragma unroll 1
    for (int k = 0; k < 4; k++) r = dbl(r);
    u32 window = (s.l[i >> 3] >> ((i & 7) * 4)) & 15;
    if (window != 0) r = add(r, table[window]);
  }
  out = r;
}
