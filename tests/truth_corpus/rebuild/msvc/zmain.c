#include <stdlib.h>
#include "zlib.h"
static unsigned char src[8192], dst[16384], back[8192];
volatile int g_sink;
int mainCRTStartup(void) {
  for (int i = 0; i < (int)sizeof src; i++) src[i] = (unsigned char)(i * 7 % 61 + g_sink);
  uLongf dl = sizeof dst, bl = sizeof back;
  if (compress2(dst, &dl, src, sizeof src, 9) != Z_OK) abort();
  if (uncompress(back, &bl, dst, dl) != Z_OK) abort();
  return (int)(dl + bl + crc32(0, back, bl) + adler32(1, src, sizeof src));
}
