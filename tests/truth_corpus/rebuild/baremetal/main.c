#include <stdlib.h>
#include "lz4.h"
static char src[4096], dst[8192], back[4096];
volatile int sink;
int main(void) {
  for (int i = 0; i < (int)sizeof src; i++) src[i] = (char)(i * 7 % 61);
  int n = LZ4_compress_default(src, dst, sizeof src, sizeof dst);
  if (n <= 0) abort();
  int m = LZ4_decompress_safe(dst, back, n, sizeof back);
  if (m != (int)sizeof src || memcmp(src, back, sizeof src)) abort();
  sink = n;
  for (;;) {}
}
