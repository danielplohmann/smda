// C++ without the STL: virtuals, multiple inheritance, EH with unwinding, templates
extern "C" void *malloc(decltype(sizeof 0));
extern "C" __declspec(noreturn) void abort();
volatile int g_sink;
struct Err { int code; };
struct Shape { virtual ~Shape() {} virtual int area() const = 0; virtual const char *name() const { return "shape"; } };
struct Named { virtual const char *tag() const { return "named"; } virtual ~Named() {} };
struct Sq : Shape, Named { int s; explicit Sq(int s) : s(s) {} int area() const override { return s * s; } const char *tag() const override { return "sq"; } };
struct Rect : Shape { int w, h; Rect(int w, int h) : w(w), h(h) {} int area() const override { if (w < 0) throw Err{1}; return w * h; } };
struct Tri : Rect { Tri(int b, int h) : Rect(b, h) {} int area() const override { return Rect::area() / 2; } const char *name() const override { return "tri"; } };
struct Guard { int n; explicit Guard(int n) : n(n) {} ~Guard() { g_sink += n; } };
template <typename T, int N> struct Ring {
  T buf[N]; int head = 0, size = 0;
  void push(T v) { buf[(head + size) % N] = v; if (size < N) size++; else head = (head + 1) % N; }
  T sum() const { T s{}; for (int i = 0; i < size; i++) s += buf[(head + i) % N]; return s; }
};
__declspec(noinline) int risky(int n) {
  Guard g(n);
  if (n > 3) throw Err{n};
  return n * 3;
}
__declspec(noinline) int dispatch(int k, Shape *s) {
  switch (k & 7) {
    case 0: return s->area(); case 1: return s->area() + 1; case 2: return risky(k);
    case 3: return (int)s->name()[0]; case 4: return k * 11; case 5: return k ^ 0x55;
    case 6: { Guard g(k); return risky(k + 1); }
    default: throw Err{k};
  }
}
__declspec(noinline) int total(Shape **v, int n) {
  int t = 0;
  for (int i = 0; i < n; i++) {
    try { t += dispatch(i + g_sink, v[i]); }
    catch (const Err &e) { t -= e.code; }
    catch (...) { t = -t; }
  }
  return t;
}
extern "C" int mainCRTStartup() {
  Shape *v[4] = {new Sq(3), new Rect(2, 5), new Tri(4, 6), new Rect(-1, 2)};
  Ring<int, 5> r;
  for (int i = 0; i < 9; i++) r.push(i * g_sink);
  int t = 0;
  try { t = total(v, 4) + r.sum(); } catch (...) { abort(); }
  for (auto *s : v) delete s;
  return t;
}
