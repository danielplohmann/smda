/* minimal freestanding runtime so clang-cl/lld-link builds link without the MSVC CRT */
#include <stdlib.h>
#pragma function(memcpy, memset, memcmp, strlen, memmove)
static unsigned char heap[1 << 20];
static size_t top;
void *memcpy(void *d, const void *s, size_t n) { volatile unsigned char *a = d; const unsigned char *b = s; while (n--) *a++ = *b++; return d; }
void *memmove(void *d, const void *s, size_t n) { volatile unsigned char *a = d; const unsigned char *b = s; if ((void *)a < (const void *)b) while (n--) *a++ = *b++; else { a += n; b += n; while (n--) *--a = *--b; } return d; }
void *memset(void *d, int c, size_t n) { volatile unsigned char *a = d; while (n--) *a++ = (unsigned char)c; return d; }
int memcmp(const void *x, const void *y, size_t n) { const unsigned char *a = x, *b = y; for (; n; n--, a++, b++) if (*a != *b) return *a - *b; return 0; }
size_t strlen(const char *s) { size_t n = 0; while (s[n]) n++; return n; }
char *strcpy(char *d, const char *s) { char *r = d; while ((*d++ = *s++)) {} return r; }
void *malloc(size_t n) { n = (n + 15) & ~(size_t)15; if (top + n > sizeof heap) return 0; void *p = heap + top; top += n; return p; }
void *calloc(size_t n, size_t m) { void *p = malloc(n * m); if (p) memset(p, 0, n * m); return p; }
void free(void *p) { (void)p; }
static volatile int crt_spin;
__declspec(noreturn) void abort(void) { for (;;) __debugbreak(); }
__declspec(noreturn) void exit(int c) { (void)c; abort(); }
int _fltused = 1;
#ifdef _M_IX86
int __cdecl _except_handler3(void *a, void *b, void *c, void *d) { (void)a; (void)b; (void)c; (void)d; return 1; }
int __cdecl _except_handler4(void *a, void *b, void *c, void *d) { (void)a; (void)b; (void)c; (void)d; return 1; }
void __cdecl _local_unwind2(void *a, int b) { (void)a; (void)b; }
void __cdecl _local_unwind4(void *a, void *b, int c) { (void)a; (void)b; (void)c; }
int __cdecl __CxxFrameHandler3(void *a, void *b, void *c, void *d) { (void)a; (void)b; (void)c; (void)d; return 1; }
#else
int __C_specific_handler(void *a, void *b, void *c, void *d) { (void)a; (void)b; (void)c; (void)d; return 1; }
int __CxxFrameHandler3(void *a, void *b, void *c, void *d) { (void)a; (void)b; (void)c; (void)d; return 1; }
int __GSHandlerCheck(void *a, void *b, void *c, void *d) { (void)a; (void)b; (void)c; (void)d; return 1; }
#endif
unsigned long long __security_cookie = 0x2B992DDFA232ull;
#ifdef _M_IX86
void __fastcall __security_check_cookie(unsigned int c) { if (c != (unsigned int)__security_cookie) abort(); }
#else
void __security_check_cookie(unsigned long long c) { if (c != __security_cookie) abort(); }
#endif
__declspec(noreturn) void __stdcall _CxxThrowException(void *o, void *t) { (void)o; (void)t; abort(); }
__declspec(noreturn) void __std_terminate(void) { abort(); }
int _purecall(void) { abort(); }
void *__cdecl operator_new(size_t n) __asm__(
#ifdef _M_IX86
    "??2@YAPAXI@Z"
#else
    "??2@YAPEAX_K@Z"
#endif
);
void *__cdecl operator_new(size_t n) { return malloc(n); }
void __cdecl operator_delete(void *p, size_t n) __asm__(
#ifdef _M_IX86
    "??3@YAXPAXI@Z"
#else
    "??3@YAXPEAX_K@Z"
#endif
);
void __cdecl operator_delete(void *p, size_t n) { (void)n; free(p); }
void __cdecl operator_delete1(void *p) __asm__(
#ifdef _M_IX86
    "??3@YAXPAX@Z"
#else
    "??3@YAXPEAX@Z"
#endif
);
void __cdecl operator_delete1(void *p) { free(p); }
const void *type_info_vft[2] __asm__("??_7type_info@@6B@") = {0, 0};
/* stack probe: no paging here, only the x86 calling convention matters (eax = size, adjusts esp) */
#ifdef _M_IX86
__asm__(".globl __chkstk\n__chkstk:\n  mov %esp, %ecx\n  add $4, %ecx\n  sub %eax, %ecx\n  mov %esp, %eax\n  mov %ecx, %esp\n  push (%eax)\n  ret\n");
#else
__asm__(".globl __chkstk\n__chkstk:\n  ret\n");
#endif
#ifdef _M_IX86
/* 64-bit division helpers (callee pops 16 bytes, result in edx:eax) */
static unsigned long long udivmod64(unsigned long long n, unsigned long long d, unsigned long long *rem) {
  unsigned long long q = 0, r = 0;
  for (int i = 63; i >= 0; i--) { r = (r << 1) | ((n >> i) & 1); if (r >= d) { r -= d; q |= 1ull << i; } }
  if (rem) *rem = r;
  return q;
}
unsigned long long __stdcall aulldiv(unsigned long long a, unsigned long long b) __asm__("__aulldiv");
unsigned long long __stdcall aulldiv(unsigned long long a, unsigned long long b) { return udivmod64(a, b, 0); }
unsigned long long __stdcall aullrem(unsigned long long a, unsigned long long b) __asm__("__aullrem");
unsigned long long __stdcall aullrem(unsigned long long a, unsigned long long b) { unsigned long long r; udivmod64(a, b, &r); return r; }
long long __stdcall alldiv(long long a, long long b) __asm__("__alldiv");
long long __stdcall alldiv(long long a, long long b) { int neg = (a < 0) ^ (b < 0); long long q = (long long)udivmod64(a < 0 ? -a : a, b < 0 ? -b : b, 0); return neg ? -q : q; }
long long __stdcall allrem(long long a, long long b) __asm__("__allrem");
long long __stdcall allrem(long long a, long long b) { unsigned long long r; udivmod64(a < 0 ? -a : a, b < 0 ? -b : b, &r); return a < 0 ? -(long long)r : (long long)r; }
#endif
