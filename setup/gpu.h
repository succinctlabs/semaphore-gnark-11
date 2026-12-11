// The GPU backends, CUDA in gpu_cuda.c and Metal in gpu_metal.m, implement these functions. Each returns 0 on
// success, and gpu_error describes the last failure. The g2 flag selects G2 points over G1 points.

// gpu_init compiles the kernels. The CUDA backend caches the binary in files that start with cache_prefix.
int gpu_init(const char *source, const char *cache_prefix);
const char *gpu_error(void);

// gpu_lagrange replaces n points in the monomial basis with the Lagrange basis, given n / 2 inverse twiddles
// and the inverse of n as canonical scalars.
int gpu_lagrange(int g2, void *points, unsigned n, const void *twiddles, const void *n_inv);

// gpu_scale multiplies each of n points by its canonical scalar.
int gpu_scale(int g2, void *points, const void *scalars, unsigned n);
