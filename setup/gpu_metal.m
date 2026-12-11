//go:build metal

#import <Metal/Metal.h>
#include <stdio.h>
#include <string.h>

#include "gpu.h"

enum { TO_JACOBIAN, STAGE, TWIST, FINISH, SCALE, KERNELS };
static const char *names[KERNELS][2] = {
    {"to_jacobian_g1", "to_jacobian_g2"},
    {"stage_g1", "stage_g2"},
    {"twist_g1", "twist_g2"},
    {"finish_g1", "finish_g2"},
    {"scale_g1", "scale_g2"},
};

static id<MTLDevice> device;
static id<MTLCommandQueue> queue;
static id<MTLComputePipelineState> pipelines[KERNELS][2];
static char message[1 << 16];

const char *gpu_error(void) { return message; }

static int fail(const char *what, NSError *error) {
  snprintf(message, sizeof message, "%s%s%s", what, error != nil ? ": " : "",
           error != nil ? error.localizedDescription.UTF8String : "");
  return 1;
}

int gpu_init(const char *source, const char *cache_prefix) {
  @autoreleasepool {
    device = MTLCreateSystemDefaultDevice();
    if (device == nil) return fail("no Metal device", nil);
    NSError *error = nil;
    id<MTLLibrary> library = [device newLibraryWithSource:[NSString stringWithUTF8String:source]
                                                  options:[[MTLCompileOptions new] autorelease]
                                                    error:&error];
    if (library == nil) return fail("compiling the Metal kernels", error);
    for (int k = 0; k < KERNELS; k++) {
      for (int g2 = 0; g2 < 2; g2++) {
        id<MTLFunction> function = [[library newFunctionWithName:@(names[k][g2])] autorelease];
        pipelines[k][g2] = [device newComputePipelineStateWithFunction:function error:&error];
        if (pipelines[k][g2] == nil) return fail("creating a Metal pipeline", error);
      }
    }
    [library release];
    queue = [device newCommandQueue];
  }
  return 0;
}

static id<MTLBuffer> buffer(const void *data, size_t size) {
  if (data == NULL) return [device newBufferWithLength:size options:MTLResourceStorageModeShared];
  return [device newBufferWithBytes:data length:size options:MTLResourceStorageModeShared];
}

// Runs a kernel over [0, n) in short command buffers, so that macOS does not stop a long one.
static int run(int kernel, int g2, unsigned n, id<MTLBuffer> *buffers, int nbuffers, unsigned *args, int nargs) {
  id<MTLComputePipelineState> pipeline = pipelines[kernel][g2];
  const unsigned chunk = 1 << 16;
  NSUInteger group = pipeline.maxTotalThreadsPerThreadgroup < 64 ? pipeline.maxTotalThreadsPerThreadgroup : 64;
  for (unsigned offset = 0; offset < n; offset += chunk) {
    @autoreleasepool {
      unsigned threads = n - offset < chunk ? n - offset : chunk;
      args[0] = offset;
      args[1] = n;
      id<MTLCommandBuffer> commands = [queue commandBuffer];
      id<MTLComputeCommandEncoder> encoder = [commands computeCommandEncoder];
      [encoder setComputePipelineState:pipeline];
      for (int b = 0; b < nbuffers; b++) [encoder setBuffer:buffers[b] offset:0 atIndex:b];
      [encoder setBytes:args length:nargs * sizeof(unsigned) atIndex:7];
      [encoder dispatchThreads:MTLSizeMake(threads, 1, 1) threadsPerThreadgroup:MTLSizeMake(group, 1, 1)];
      [encoder endEncoding];
      [commands commit];
      [commands waitUntilCompleted];
      if (commands.status == MTLCommandBufferStatusError) return fail("running a Metal kernel", commands.error);
    }
  }
  return 0;
}

int gpu_lagrange(int g2, void *points, unsigned n, const void *twiddles, const void *n_inv) {
  int status = 0;
  size_t affine = g2 ? 192 : 96, jacobian = g2 ? 288 : 144;
  unsigned half = n / 2, log_n = 0, args[4];
  while ((1u << log_n) < n) log_n++;
  id<MTLBuffer> d_affine = buffer(points, n * affine), d_jacobian = buffer(NULL, n * jacobian),
                d_twiddles = buffer(half > 0 ? twiddles : NULL, (half > 0 ? half : 1) * 32), d_n_inv = buffer(n_inv, 32);
  if (d_affine == nil || d_jacobian == nil || d_twiddles == nil || d_n_inv == nil) {
    status = fail("allocating Metal buffers", nil);
    goto done;
  }
  id<MTLBuffer> to_jacobian[] = {d_affine, d_jacobian};
  if ((status = run(TO_JACOBIAN, g2, n, to_jacobian, 2, args, 2)) != 0) goto done;
  for (unsigned shift = 0, m = half; m > 0; shift++, m /= 2) {
    id<MTLBuffer> buffers[] = {d_jacobian, d_twiddles};
    args[2] = m;
    args[3] = shift;
    if ((status = run(STAGE, g2, half, buffers, 1, args, 3)) != 0) goto done;
    if ((status = run(TWIST, g2, half, buffers, 2, args, 4)) != 0) goto done;
  }
  id<MTLBuffer> finish[] = {d_jacobian, d_affine, d_n_inv};
  args[2] = log_n;
  if ((status = run(FINISH, g2, n, finish, 3, args, 3)) != 0) goto done;
  memcpy(points, d_affine.contents, n * affine);
done:
  [d_affine release];
  [d_jacobian release];
  [d_twiddles release];
  [d_n_inv release];
  return status;
}

int gpu_scale(int g2, void *points, const void *scalars, unsigned n) {
  int status = 0;
  size_t affine = g2 ? 192 : 96;
  unsigned args[2];
  id<MTLBuffer> d_points = buffer(points, n * affine), d_scalars = buffer(scalars, n * 32);
  if (d_points == nil || d_scalars == nil) {
    status = fail("allocating Metal buffers", nil);
    goto done;
  }
  id<MTLBuffer> buffers[] = {d_points, d_scalars};
  if ((status = run(SCALE, g2, n, buffers, 2, args, 2)) != 0) goto done;
  memcpy(points, d_points.contents, n * affine);
done:
  [d_points release];
  [d_scalars release];
  return status;
}
