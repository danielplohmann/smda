import Foundation

protocol Shape {
    var name: String { get }
    func area() -> Double
    func scaled(by k: Double) -> Shape
}

class Base: Shape {
    let name: String
    init(name: String) { self.name = name }
    func area() -> Double { return 0 }
    func scaled(by k: Double) -> Shape { return self }
    func describe() -> String { return "\(name) area=\(area())" }
}

final class Circle: Base {
    let r: Double
    init(r: Double) { self.r = r; super.init(name: "circle") }
    override func area() -> Double { return 3.14159 * r * r }
    override func scaled(by k: Double) -> Shape { return Circle(r: r * k) }
}

class Rect: Base {
    let w: Double, h: Double
    init(w: Double, h: Double, name: String = "rect") { self.w = w; self.h = h; super.init(name: name) }
    override func area() -> Double { return w * h }
    override func scaled(by k: Double) -> Shape { return Rect(w: w * k, h: h * k) }
}

final class Square: Rect {
    init(s: Double) { super.init(w: s, h: s, name: "square") }
    override func describe() -> String { return "SQUARE " + super.describe() }
}

enum Token {
    case number(Int)
    case op(Character)
    case ident(String)
    case paren(open: Bool)
    case end
}

enum ParseError: Error {
    case unexpected(Character)
    case divideByZero
    case unknownIdent(String)
}

func tokenize(_ s: String) throws -> [Token] {
    var out: [Token] = []
    var num = ""
    var id = ""
    func flush() {
        if !num.isEmpty { out.append(.number(Int(num)!)); num = "" }
        if !id.isEmpty { out.append(.ident(id)); id = "" }
    }
    for c in s {
        switch c {
        case "0"..."9": num.append(c)
        case "a"..."z", "A"..."Z": id.append(c)
        case "+", "-", "*", "/": flush(); out.append(.op(c))
        case "(": flush(); out.append(.paren(open: true))
        case ")": flush(); out.append(.paren(open: false))
        case " ": flush()
        default: throw ParseError.unexpected(c)
        }
    }
    flush()
    out.append(.end)
    return out
}

func evaluate(_ toks: [Token], env: [String: Int]) throws -> Int {
    var stack: [Int] = []
    var pending: Character? = nil
    for t in toks {
        switch t {
        case .number(let n):
            if let p = pending, let l = stack.popLast() {
                stack.append(try apply(p, l, n)); pending = nil
            } else { stack.append(n) }
        case .ident(let name):
            guard let v = env[name] else { throw ParseError.unknownIdent(name) }
            stack.append(v)
        case .op(let c): pending = c
        case .paren(let open): if open { pending = nil }
        case .end: break
        }
    }
    return stack.last ?? 0
}

func apply(_ op: Character, _ a: Int, _ b: Int) throws -> Int {
    switch op {
    case "+": return a + b
    case "-": return a - b
    case "*": return a * b
    case "/":
        if b == 0 { throw ParseError.divideByZero }
        return a / b
    default: throw ParseError.unexpected(op)
    }
}

struct Stack<T> {
    private var items: [T] = []
    mutating func push(_ x: T) { items.append(x) }
    mutating func pop() -> T? { return items.popLast() }
    var count: Int { return items.count }
    func map<U>(_ f: (T) -> U) -> Stack<U> {
        var s = Stack<U>(); for i in items { s.push(f(i)) }; return s
    }
}

func largest<T: Comparable>(_ xs: [T]) -> T? {
    var best: T? = nil
    for x in xs { if best == nil || x > best! { best = x } }
    return best
}

func makeCounter() -> () -> Int {
    var n = 0
    return { n += 1; return n }
}

let args = CommandLine.arguments.count
let shapes: [Base] = [Circle(r: Double(args)), Rect(w: 2, h: 3), Square(s: Double(args + 1))]
for s in shapes { print(s.describe(), s.scaled(by: 2).area()) }

var st = Stack<Int>()
for i in 0..<(args + 4) { st.push(i * i) }
print(st.map { "v\($0)" }.count, largest([3, 9, 2]) ?? -1, largest(["b", "z", "a"]) ?? "")

let counter = makeCounter()
_ = counter(); print("counter", counter())

for src in ["1 + 2 * 3", "x * 4", "8 / 0", "7 $ 2", "y + 1"] {
    do {
        let v = try evaluate(try tokenize(src), env: ["x": args])
        print(src, "=", v)
    } catch ParseError.divideByZero {
        print(src, "divide by zero")
    } catch let e {
        print(src, "error:", e)
    }
}

if args > 5 { fatalError("too many arguments") }
let sorted = [5, 3, 8, 1].sorted { $0 > $1 }
print(sorted)
if sorted.count != 4 { fatalError("unreachable") }
