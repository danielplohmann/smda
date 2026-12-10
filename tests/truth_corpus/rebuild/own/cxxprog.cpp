// EH, virtuals, switches, noreturn, templates, lambdas, static ctors
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>
#include <functional>
#include <algorithm>

[[noreturn]] void die(const char* m) { std::fprintf(stderr, "%s\n", m); std::abort(); }
[[noreturn]] void fail(int code) { throw std::runtime_error("fail " + std::to_string(code)); }

struct Shape {
  virtual ~Shape() {}
  virtual double area() const = 0;
  virtual const char* name() const { return "shape"; }
};
struct Sq : Shape { double s; explicit Sq(double s) : s(s) {} double area() const override { return s * s; } const char* name() const override { return "sq"; } };
struct Ci : Shape { double r; explicit Ci(double r) : r(r) {} double area() const override { return 3.14159 * r * r; } };
struct Tri : Shape { double b, h; Tri(double b, double h) : b(b), h(h) {} double area() const override { if (b < 0) fail(3); return b * h / 2; } };

int pick(int k) {
  switch (k) { case 0: return 3; case 1: return 5; case 2: return 8; case 3: return 13; case 4: return 21; case 5: return 34; case 6: return 55; default: return -1; }
}
const char* opname(char c) {
  switch (c) {
    case '+': return "add"; case '-': return "sub"; case '*': return "mul"; case '/': return "div";
    case '%': return "mod"; case '^': return "xor"; case '&': return "and"; case '|': return "or";
    case '<': return "lt"; case '>': return "gt"; case '=': return "eq"; case '!': return "not";
    default: die("bad op");
  }
}
long eval(const char* s) {
  long acc = 0; char op = '+';
  for (; *s; ++s) {
    if (*s >= '0' && *s <= '9') {
      long v = *s - '0';
      switch (op) { case '+': acc += v; break; case '-': acc -= v; break; case '*': acc *= v; break;
                    case '/': if (!v) fail(1); acc /= v; break; case '%': if (!v) fail(2); acc %= v; break;
                    case '^': acc ^= v; break; case '&': acc &= v; break; case '|': acc |= v; break; default: die("op"); }
    } else op = *s;
  }
  return acc;
}
double total(const std::vector<std::unique_ptr<Shape>>& v) {
  double t = 0;
  for (auto& s : v) { if (!s) die("null"); t += s->area(); }
  return t;
}
int checked(const std::map<std::string, int>& m, const std::string& k) {
  auto it = m.find(k);
  if (it == m.end()) throw std::out_of_range(k);
  return it->second;
}
template <typename T> T clampsum(const std::vector<T>& v, T lo, T hi) {
  T s{}; for (auto x : v) s += std::min(std::max(x, lo), hi); return s;
}
struct Registry {
  std::vector<std::function<int(int)>> fns;
  Registry() { fns.push_back([](int x) { return x * 2; }); fns.push_back([](int x) { return x + 7; }); }
  int run(int x) const { for (auto& f : fns) x = f(x); return x; }
};
static Registry g_reg;
struct Guard { const char* n; explicit Guard(const char* n) : n(n) {} ~Guard() { std::printf("leave %s\n", n); } };
int risky(int n) {
  Guard g("risky");
  std::vector<int> v(n);
  if (n > 5) throw std::length_error("too long");
  return (int)v.size();
}
int main(int argc, char** argv) {
  std::vector<std::unique_ptr<Shape>> v;
  std::map<std::string, int> m;
  for (int i = 1; i < argc; i++) {
    m[argv[i]] = i;
    switch (i % 3) { case 0: v.emplace_back(new Sq(i)); break; case 1: v.emplace_back(new Ci(i)); break; default: v.emplace_back(new Tri(i, i)); }
  }
  try {
    std::printf("%f %d %d %ld %s\n", total(v), checked(m, "x"), pick(argc % 8), eval(argc > 1 ? argv[1] : "1+2"), opname(argc > 2 ? argv[2][0] : '+'));
    std::printf("%d %d\n", risky(argc), g_reg.run(argc));
  } catch (const std::out_of_range& e) {
    std::printf("oor %s\n", e.what());
  } catch (const std::exception& e) {
    std::printf("ex %s\n", e.what());
  }
  std::vector<double> d{1.5, -2.0, 9.0};
  std::printf("%f %d\n", clampsum(d, 0.0, 5.0), clampsum(std::vector<int>{1, 2, 30}, 0, 10));
  for (auto& s : v) std::printf("%s\n", s->name());
  if (argc > 7) die("argc");
  return 0;
}
