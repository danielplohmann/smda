module prog;
import core.stdc.stdio : printf;
import core.stdc.stdlib : exit;

class Animal {
    string name;
    this(string n) { name = n; }
    abstract int legs();
    string speak() { return "..."; }
    override string toString() const { return name; }
}

class Dog : Animal {
    this(string n) { super(n); }
    override int legs() { return 4; }
    override string speak() { return "woof"; }
}

class Bird : Animal {
    bool flies;
    this(string n, bool f) { super(n); flies = f; }
    override int legs() { return 2; }
    override string speak() { return flies ? "tweet" : "squawk"; }
}

class MyError : Exception {
    int code;
    this(string msg, int c, string file = __FILE__, size_t line = __LINE__) {
        super(msg, file, line);
        code = c;
    }
}

T maxOf(T)(T a, T b) { return a > b ? a : b; }

struct Stack(T) {
    T[] items;
    void push(T x) { items ~= x; }
    T pop() {
        if (items.length == 0) throw new MyError("empty stack", 3);
        T r = items[$ - 1];
        items.length = items.length - 1;
        return r;
    }
    @property size_t length() const { return items.length; }
}

U fold(T, U)(T[] xs, U init, U function(U, T) f) {
    U acc = init;
    foreach (x; xs) acc = f(acc, x);
    return acc;
}

int classify(int n) {
    switch (n) {
        case 0: return 10;
        case 1: .. case 5: return 20;
        case 6: return 30;
        case 7, 8, 9: return 40;
        case 10: return 50;
        default: return -1;
    }
}

string weekday(int d) {
    switch (d % 7) {
        case 0: return "sun";
        case 1: return "mon";
        case 2: return "tue";
        case 3: return "wed";
        case 4: return "thu";
        case 5: return "fri";
        default: return "sat";
    }
}

int risky(int x) {
    if (x > 100) throw new MyError("too big", x);
    if (x < 0) throw new Exception("negative");
    return x * 2;
}

long factorial(int n) { return n <= 1 ? 1 : n * factorial(n - 1); }

int main(string[] args) {
    Animal[] zoo = [new Dog("rex"), new Bird("tweety", true), new Bird("pingu", false)];
    foreach (a; zoo)
        printf("%.*s legs=%d says %.*s\n", cast(int) a.name.length, a.name.ptr, a.legs(),
               cast(int) a.speak().length, a.speak().ptr);

    printf("%d %f\n", maxOf(3, cast(int) args.length), maxOf(2.5, 1.5));

    Stack!int st;
    foreach (i; 0 .. 5) st.push(cast(int)(i * i));
    int total = fold(st.items, 0, (int a, int b) => a + b);
    printf("total=%d len=%d\n", total, cast(int) st.length);

    foreach (v; [5, 50, 500, -5]) {
        try {
            printf("risky(%d)=%d\n", v, risky(v));
        } catch (MyError e) {
            printf("MyError code=%d\n", e.code);
        } catch (Exception e) {
            printf("Exception %.*s\n", cast(int) e.msg.length, e.msg.ptr);
        } finally {
            printf("done %d\n", v);
        }
    }
    foreach (i; 0 .. 12) printf("%d ", classify(i));
    printf("\n%.*s %lld\n", cast(int) weekday(cast(int) args.length).length, weekday(cast(int) args.length).ptr, factorial(15));
    try {
        while (true) st.pop();
    } catch (MyError e) {
        printf("drained: %d\n", e.code);
    }
    return 0;
}
