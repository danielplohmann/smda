/* SEH, switch tables, noreturn helpers, function pointer tables, big stack frames */
#include <stdlib.h>
#include <excpt.h>
typedef int (*op_fn)(int, int);
static int add(int a, int b) { return a + b; }
static int sub(int a, int b) { return a - b; }
static int mul(int a, int b) { return a * b; }
static int dvd(int a, int b) { if (!b) abort(); return a / b; }
static op_fn ops[] = {add, sub, mul, dvd};
volatile int g_sink;
__declspec(noreturn) static void fatal(int code) { g_sink = code; abort(); }
__declspec(noinline) int classify(int c) {
  switch (c) {
    case 'a': return 1; case 'b': return 2; case 'c': return 3; case 'd': return 5; case 'e': return 8;
    case 'f': return 13; case 'g': return 21; case 'h': return 34; case 'i': return 55; case 'j': return 89;
    default: return -1;
  }
}
__declspec(noinline) int sparse(int c) {
  switch (c) { case 1: return 7; case 100: return 8; case 1000: return 9; case 10000: return 10; case -5: return 11; }
  fatal(c);
}
__declspec(noinline) int guarded_div(int a, int b) {
  int r = 0;
  __try { r = a / b; }
  __except (GetExceptionCode() == 0xC0000094 ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) { r = -1; }
  return r;
}
__declspec(noinline) int with_finally(int *p) {
  int r = 1;
  __try { if (!p) return 0; r = *p * 2; }
  __finally { g_sink += r; }
  return r;
}
__declspec(noinline) int bigframe(int n) {
  char buf[16384];
  for (int i = 0; i < (int)sizeof buf; i++) buf[i] = (char)(i * n);
  int s = 0;
  for (int i = 0; i < (int)sizeof buf; i += 97) s += buf[i];
  return s;
}
__declspec(noinline) int interp(const unsigned char *code, int n) {
  int st[16], sp = 0, pc = 0;
  while (pc < n) {
    switch (code[pc++]) {
      case 0: st[sp++] = code[pc++]; break;
      case 1: sp--; st[sp - 1] = ops[0](st[sp - 1], st[sp]); break;
      case 2: sp--; st[sp - 1] = ops[1](st[sp - 1], st[sp]); break;
      case 3: sp--; st[sp - 1] = ops[2](st[sp - 1], st[sp]); break;
      case 4: sp--; st[sp - 1] = ops[3](st[sp - 1], st[sp]); break;
      case 5: st[sp] = st[sp - 1]; sp++; break;
      case 6: if (!st[--sp]) pc = code[pc]; else pc++; break;
      case 7: return st[sp - 1];
      default: fatal(code[pc - 1]);
    }
  }
  return sp ? st[sp - 1] : 0;
}
int mainCRTStartup(void) {
  static const unsigned char prog[] = {0, 6, 0, 7, 3, 5, 0, 2, 4, 7};
  int x = interp(prog, sizeof prog) + classify(g_sink + 'a') + sparse(g_sink ? 100 : 1);
  x += guarded_div(x, g_sink) + with_finally(&x) + bigframe(x);
  return x;
}
