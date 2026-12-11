//go:build cuda

#include <cuda.h>
#include <nvrtc.h>
#include <stdio.h>
#include <stdlib.h>

#include "gpu.h"

enum { TO_JACOBIAN, STAGE, TWIST, FINISH, SCALE, KERNELS };
static const char *names[KERNELS][2] = {
    {"to_jacobian_g1", "to_jacobian_g2"},
    {"stage_g1", "stage_g2"},
    {"twist_g1", "twist_g2"},
    {"finish_g1", "finish_g2"},
    {"scale_g1", "scale_g2"},
};

static CUcontext context;
static CUfunction kernels[KERNELS][2];
static char message[1 << 16];

#define CHECK(call)                                                    \
  do {                                                                 \
    CUresult result = (call);                                          \
    if (result != CUDA_SUCCESS) {                                      \
      const char *text = "unknown error";                              \
      cuGetErrorString(result, &text);                                 \
      snprintf(message, sizeof message, "%s: %s", #call, text);        \
      status = 1;                                                      \
      goto done;                                                       \
    }                                                                  \
  } while (0)

const char *gpu_error(void) { return message; }

static int compile(const char *source, int major, int minor, char **cubin, size_t *size) {
  char arch[64];
  snprintf(arch, sizeof arch, "--gpu-architecture=sm_%d%d", major, minor);
  const char *options[] = {arch};
  nvrtcProgram program = NULL;
  int status = 0;
  if (nvrtcCreateProgram(&program, source, "setup.cu", 0, NULL, NULL) != NVRTC_SUCCESS ||
      nvrtcCompileProgram(program, 1, options) != NVRTC_SUCCESS) {
    size_t length = 0;
    if (program != NULL && nvrtcGetProgramLogSize(program, &length) == NVRTC_SUCCESS && length < sizeof message) {
      nvrtcGetProgramLog(program, message);
    } else {
      snprintf(message, sizeof message, "NVRTC failed to compile the kernels");
    }
    status = 1;
  } else {
    nvrtcGetCUBINSize(program, size);
    *cubin = malloc(*size);
    nvrtcGetCUBIN(program, *cubin);
  }
  if (program != NULL) nvrtcDestroyProgram(&program);
  return status;
}

static char *read_file(const char *path, size_t *size) {
  FILE *file = fopen(path, "rb");
  if (file == NULL) return NULL;
  fseek(file, 0, SEEK_END);
  long length = ftell(file);
  fseek(file, 0, SEEK_SET);
  char *data = length > 0 ? malloc(length) : NULL;
  if (data != NULL && fread(data, 1, length, file) != (size_t)length) {
    free(data);
    data = NULL;
  }
  fclose(file);
  *size = length;
  return data;
}

int gpu_init(const char *source, const char *cache_prefix) {
  int status = 0, major, minor;
  char *cubin = NULL, path[4096];
  size_t size = 0;
  CUdevice device;
  CUmodule module;
  CHECK(cuInit(0));
  CHECK(cuDeviceGet(&device, 0));
  CHECK(cuDevicePrimaryCtxRetain(&context, device));
  CHECK(cuCtxSetCurrent(context));
  CHECK(cuDeviceGetAttribute(&major, CU_DEVICE_ATTRIBUTE_COMPUTE_CAPABILITY_MAJOR, device));
  CHECK(cuDeviceGetAttribute(&minor, CU_DEVICE_ATTRIBUTE_COMPUTE_CAPABILITY_MINOR, device));
  snprintf(path, sizeof path, "%s-sm_%d%d.cubin", cache_prefix, major, minor);
  cubin = read_file(path, &size);
  if (cubin == NULL || cuModuleLoadData(&module, cubin) != CUDA_SUCCESS) {
    free(cubin);
    cubin = NULL;
    if (compile(source, major, minor, &cubin, &size) != 0) {
      status = 1;
      goto done;
    }
    CHECK(cuModuleLoadData(&module, cubin));
    FILE *file = fopen(path, "wb");
    if (file != NULL) {
      fwrite(cubin, 1, size, file);
      fclose(file);
    }
  }
  for (int k = 0; k < KERNELS; k++) {
    for (int g2 = 0; g2 < 2; g2++) CHECK(cuModuleGetFunction(&kernels[k][g2], module, names[k][g2]));
  }
done:
  free(cubin);
  return status;
}

// Launches a kernel over [0, n) in chunks, so that no single launch runs long enough to trip a display watchdog.
// The kernel takes the chunk offset and n as its last two parameters.
static CUresult launch(CUfunction kernel, unsigned n, void **args, int nargs) {
  const unsigned chunk = 1 << 18, block = 128;
  unsigned offset;
  args[nargs] = &offset;
  args[nargs + 1] = &n;
  for (offset = 0; offset < n; offset += chunk) {
    unsigned threads = n - offset < chunk ? n - offset : chunk;
    CUresult result = cuLaunchKernel(kernel, (threads + block - 1) / block, 1, 1, block, 1, 1, 0, NULL, args, NULL);
    if (result != CUDA_SUCCESS) return result;
  }
  return cuCtxSynchronize();
}

int gpu_lagrange(int g2, void *points, unsigned n, const void *twiddles, const void *n_inv) {
  int status = 0;
  size_t affine = g2 ? 192 : 96, jacobian = g2 ? 288 : 144;
  unsigned half = n / 2, log_n = 0;
  while ((1u << log_n) < n) log_n++;
  CUdeviceptr d_affine = 0, d_jacobian = 0, d_twiddles = 0, d_n_inv = 0;
  CHECK(cuCtxSetCurrent(context));
  CHECK(cuMemAlloc(&d_affine, n * affine));
  CHECK(cuMemAlloc(&d_jacobian, n * jacobian));
  CHECK(cuMemAlloc(&d_twiddles, (half > 0 ? half : 1) * 32));
  CHECK(cuMemAlloc(&d_n_inv, 32));
  CHECK(cuMemcpyHtoD(d_affine, points, n * affine));
  if (half > 0) CHECK(cuMemcpyHtoD(d_twiddles, twiddles, half * 32));
  CHECK(cuMemcpyHtoD(d_n_inv, n_inv, 32));

  void *args[8] = {&d_affine, &d_jacobian};
  CHECK(launch(kernels[TO_JACOBIAN][g2], n, args, 2));
  for (unsigned shift = 0, m = half; m > 0; shift++, m /= 2) {
    void *stage_args[8] = {&d_jacobian, &m};
    CHECK(launch(kernels[STAGE][g2], half, stage_args, 2));
    void *twist_args[8] = {&d_jacobian, &d_twiddles, &m, &shift};
    CHECK(launch(kernels[TWIST][g2], half, twist_args, 4));
  }
  void *finish_args[8] = {&d_jacobian, &d_affine, &d_n_inv, &log_n};
  CHECK(launch(kernels[FINISH][g2], n, finish_args, 4));
  CHECK(cuMemcpyDtoH(points, d_affine, n * affine));
done:
  cuMemFree(d_affine);
  cuMemFree(d_jacobian);
  cuMemFree(d_twiddles);
  cuMemFree(d_n_inv);
  return status;
}

int gpu_scale(int g2, void *points, const void *scalars, unsigned n) {
  int status = 0;
  size_t affine = g2 ? 192 : 96;
  CUdeviceptr d_points = 0, d_scalars = 0;
  CHECK(cuCtxSetCurrent(context));
  CHECK(cuMemAlloc(&d_points, n * affine));
  CHECK(cuMemAlloc(&d_scalars, n * 32));
  CHECK(cuMemcpyHtoD(d_points, points, n * affine));
  CHECK(cuMemcpyHtoD(d_scalars, scalars, n * 32));
  void *args[4] = {&d_points, &d_scalars};
  CHECK(launch(kernels[SCALE][g2], n, args, 2));
  CHECK(cuMemcpyDtoH(points, d_points, n * affine));
done:
  cuMemFree(d_points);
  cuMemFree(d_scalars);
  return status;
}
