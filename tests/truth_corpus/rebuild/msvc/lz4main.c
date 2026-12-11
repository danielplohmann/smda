#include <stdlib.h>
#include "lz4.h"
#include "lz4hc.h"
#include "lz4frame.h"
static char src[8192], dst[16384], back[8192];
volatile int g_sink;
int mainCRTStartup(void) {
  for (int i = 0; i < (int)sizeof src; i++) src[i] = (char)(i * 7 % 61 + g_sink);
  int n = LZ4_compress_default(src, dst, sizeof src, sizeof dst);
  int h = LZ4_compress_HC(src, dst, sizeof src, sizeof dst, 9);
  size_t f = LZ4F_compressFrame(dst, sizeof dst, src, sizeof src, 0);
  if (n <= 0 || h <= 0 || LZ4F_isError(f)) abort();
  int m = LZ4_decompress_safe(dst, back, h, sizeof back);
  return m + n + (int)f;
}
