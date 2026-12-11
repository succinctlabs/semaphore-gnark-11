// CUDA kernels. The host compiles them with NVRTC after curve.h.

__device__ __forceinline__ u32 thread_index(u32 offset) { return offset + blockIdx.x * blockDim.x + threadIdx.x; }

template <typename F>
__device__ void to_jacobian(const Affine<F>* in, Jacobian<F>* out, u32 offset, u32 n) {
  u32 i = thread_index(offset);
  if (i < n) out[i] = from_affine(in[i]);
}

// One stage of the decimation-in-frequency FFT in gnark's lagrangeCoeffsG1. Thread k handles one butterfly.
template <typename F>
__device__ void stage(Jacobian<F>* a, u32 m, u32 offset, u32 butterflies) {
  u32 k = thread_index(offset);
  if (k >= butterflies) return;
  u32 i = k & (m - 1), j = 2 * k - i;
  Jacobian<F> lo = a[j], hi = a[j + m];
  add_call(a[j], lo, hi);
  add_call(a[j + m], lo, neg(hi));
}

// Multiplies the second output of each butterfly by its twiddle.
template <typename F>
__device__ void twist(Jacobian<F>* a, const Scalar* twiddles, u32 m, u32 shift, u32 offset, u32 butterflies) {
  u32 k = thread_index(offset);
  if (k >= butterflies) return;
  u32 i = k & (m - 1), j = 2 * k - i;
  if (i != 0) mul(a[j + m], a[j + m], twiddles[i << shift]);
}

// Undoes the bit reversal of the FFT and divides by the domain size.
template <typename F>
__device__ void finish(const Jacobian<F>* a, Affine<F>* out, const Scalar* n_inv, u32 log_n, u32 offset, u32 n) {
  u32 i = thread_index(offset);
  if (i >= n) return;
  u32 r = log_n == 0 ? 0 : __brev(i) >> (32 - log_n);
  Jacobian<F> p;
  mul(p, a[i], *n_inv);
  out[r] = to_affine(p);
}

template <typename F>
__device__ void scale(Affine<F>* points, const Scalar* scalars, u32 offset, u32 n) {
  u32 i = thread_index(offset);
  if (i >= n) return;
  Jacobian<F> p = from_affine(points[i]);
  mul(p, p, scalars[i]);
  points[i] = to_affine(p);
}

extern "C" {
__global__ void to_jacobian_g1(const Affine<Fp>* in, Jacobian<Fp>* out, u32 offset, u32 n) { to_jacobian(in, out, offset, n); }
__global__ void to_jacobian_g2(const Affine<Fp2>* in, Jacobian<Fp2>* out, u32 offset, u32 n) { to_jacobian(in, out, offset, n); }
__global__ void stage_g1(Jacobian<Fp>* a, u32 m, u32 offset, u32 butterflies) { stage(a, m, offset, butterflies); }
__global__ void stage_g2(Jacobian<Fp2>* a, u32 m, u32 offset, u32 butterflies) { stage(a, m, offset, butterflies); }
__global__ void twist_g1(Jacobian<Fp>* a, const Scalar* twiddles, u32 m, u32 shift, u32 offset, u32 butterflies) {
  twist(a, twiddles, m, shift, offset, butterflies);
}
__global__ void twist_g2(Jacobian<Fp2>* a, const Scalar* twiddles, u32 m, u32 shift, u32 offset, u32 butterflies) {
  twist(a, twiddles, m, shift, offset, butterflies);
}
__global__ void finish_g1(const Jacobian<Fp>* a, Affine<Fp>* out, const Scalar* n_inv, u32 log_n, u32 offset, u32 n) {
  finish(a, out, n_inv, log_n, offset, n);
}
__global__ void finish_g2(const Jacobian<Fp2>* a, Affine<Fp2>* out, const Scalar* n_inv, u32 log_n, u32 offset, u32 n) {
  finish(a, out, n_inv, log_n, offset, n);
}
__global__ void scale_g1(Affine<Fp>* points, const Scalar* scalars, u32 offset, u32 n) { scale(points, scalars, offset, n); }
__global__ void scale_g2(Affine<Fp2>* points, const Scalar* scalars, u32 offset, u32 n) { scale(points, scalars, offset, n); }
}
