// Metal kernels. The host compiles them at run time after curve.h. Each kernel reads the first index of its
// chunk from args[0] and the number of items from args[1], then any other parameters.

template <typename F>
void to_jacobian(device const Affine<F>* in, device Jacobian<F>* out, constant uint* args, uint gid) {
  uint i = args[0] + gid;
  if (i >= args[1]) return;
  Affine<F> a = in[i];
  out[i] = from_affine(a);
}

// One stage of the decimation-in-frequency FFT in gnark's lagrangeCoeffsG1. Thread k handles one butterfly.
template <typename F>
void stage(device Jacobian<F>* a, constant uint* args, uint gid) {
  uint k = args[0] + gid;
  if (k >= args[1]) return;
  uint m = args[2];
  uint i = k & (m - 1), j = 2 * k - i;
  Jacobian<F> lo = a[j], hi = a[j + m], r;
  add_call(r, lo, hi);
  a[j] = r;
  add_call(r, lo, neg(hi));
  a[j + m] = r;
}

// Multiplies the second output of each butterfly by its twiddle. Metal gave wrong G2 results with one kernel.
template <typename F>
void twist(device Jacobian<F>* a, device const Scalar* twiddles, constant uint* args, uint gid) {
  uint k = args[0] + gid;
  if (k >= args[1]) return;
  uint m = args[2], shift = args[3];
  uint i = k & (m - 1), j = 2 * k - i;
  if (i == 0) return;
  Jacobian<F> p = a[j + m];
  Scalar twiddle = twiddles[i << shift];
  mul(p, p, twiddle);
  a[j + m] = p;
}

// Undoes the bit reversal of the FFT and divides by the domain size.
template <typename F>
void finish(device const Jacobian<F>* a, device Affine<F>* out, device const Scalar* n_inv, constant uint* args,
            uint gid) {
  uint i = args[0] + gid;
  if (i >= args[1]) return;
  uint log_n = args[2];
  uint r = log_n == 0 ? 0 : metal::reverse_bits(i) >> (32 - log_n);
  Jacobian<F> p = a[i];
  Scalar s = *n_inv;
  mul(p, p, s);
  out[r] = to_affine(p);
}

template <typename F>
void scale(device Affine<F>* points, device const Scalar* scalars, constant uint* args, uint gid) {
  uint i = args[0] + gid;
  if (i >= args[1]) return;
  Affine<F> p = points[i];
  Scalar s = scalars[i];
  Jacobian<F> q = from_affine(p);
  mul(q, q, s);
  points[i] = to_affine(q);
}

#define ARGS constant uint *args [[buffer(7)]], uint gid [[thread_position_in_grid]]

kernel void to_jacobian_g1(device const Affine<Fp>* in [[buffer(0)]], device Jacobian<Fp>* out [[buffer(1)]], ARGS) {
  to_jacobian(in, out, args, gid);
}
kernel void to_jacobian_g2(device const Affine<Fp2>* in [[buffer(0)]], device Jacobian<Fp2>* out [[buffer(1)]], ARGS) {
  to_jacobian(in, out, args, gid);
}
kernel void stage_g1(device Jacobian<Fp>* a [[buffer(0)]], ARGS) { stage(a, args, gid); }
kernel void stage_g2(device Jacobian<Fp2>* a [[buffer(0)]], ARGS) { stage(a, args, gid); }
kernel void twist_g1(device Jacobian<Fp>* a [[buffer(0)]], device const Scalar* twiddles [[buffer(1)]], ARGS) {
  twist(a, twiddles, args, gid);
}
kernel void twist_g2(device Jacobian<Fp2>* a [[buffer(0)]], device const Scalar* twiddles [[buffer(1)]], ARGS) {
  twist(a, twiddles, args, gid);
}
kernel void finish_g1(device const Jacobian<Fp>* a [[buffer(0)]], device Affine<Fp>* out [[buffer(1)]],
                      device const Scalar* n_inv [[buffer(2)]], ARGS) {
  finish(a, out, n_inv, args, gid);
}
kernel void finish_g2(device const Jacobian<Fp2>* a [[buffer(0)]], device Affine<Fp2>* out [[buffer(1)]],
                      device const Scalar* n_inv [[buffer(2)]], ARGS) {
  finish(a, out, n_inv, args, gid);
}
kernel void scale_g1(device Affine<Fp>* points [[buffer(0)]], device const Scalar* scalars [[buffer(1)]], ARGS) {
  scale(points, scalars, args, gid);
}
kernel void scale_g2(device Affine<Fp2>* points [[buffer(0)]], device const Scalar* scalars [[buffer(1)]], ARGS) {
  scale(points, scalars, args, gid);
}
