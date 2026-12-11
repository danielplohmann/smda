use std::collections::HashMap;
use std::fmt;

#[derive(Debug, Clone)]
enum Tok { Num(i64), Op(char), LParen, RParen }

#[derive(Debug)]
enum ParseError { Unexpected(char), Empty, DivZero }

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self { ParseError::Unexpected(c) => write!(f, "unexpected {}", c), ParseError::Empty => write!(f, "empty"), ParseError::DivZero => write!(f, "div0") }
    }
}

trait Shape { fn area(&self) -> f64; fn name(&self) -> String { "shape".into() } }
struct Sq(f64);
struct Ci(f64);
impl Shape for Sq { fn area(&self) -> f64 { self.0 * self.0 } fn name(&self) -> String { format!("sq{}", self.0) } }
impl Shape for Ci { fn area(&self) -> f64 { 3.14159 * self.0 * self.0 } }

fn lex(s: &str) -> Result<Vec<Tok>, ParseError> {
    let mut out = Vec::new();
    let mut it = s.chars().peekable();
    while let Some(&c) = it.peek() {
        match c {
            '0'..='9' => { let mut n = 0i64; while let Some(&d) = it.peek() { if let Some(v) = d.to_digit(10) { n = n * 10 + v as i64; it.next(); } else { break; } } out.push(Tok::Num(n)); }
            '+' | '-' | '*' | '/' | '%' => { out.push(Tok::Op(c)); it.next(); }
            '(' => { out.push(Tok::LParen); it.next(); }
            ')' => { out.push(Tok::RParen); it.next(); }
            ' ' => { it.next(); }
            _ => return Err(ParseError::Unexpected(c)),
        }
    }
    if out.is_empty() { Err(ParseError::Empty) } else { Ok(out) }
}

fn eval(toks: &[Tok]) -> Result<i64, ParseError> {
    let mut acc = 0i64; let mut op = '+';
    for t in toks {
        match t {
            Tok::Num(v) => { acc = match op { '+' => acc + v, '-' => acc - v, '*' => acc * v, '/' => { if *v == 0 { return Err(ParseError::DivZero); } acc / v }, '%' => acc.checked_rem(*v).ok_or(ParseError::DivZero)?, _ => unreachable!() }; }
            Tok::Op(c) => op = *c,
            _ => {}
        }
    }
    Ok(acc)
}

#[inline(never)]
fn classify(n: u32) -> &'static str {
    match n % 9 { 0 => "zero", 1 => "one", 2 => "two", 3 => "three", 4 => "four", 5 => "five", 6 => "six", 7 => "seven", _ => "eight" }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mut counts: HashMap<String, usize> = HashMap::new();
    let mut shapes: Vec<Box<dyn Shape>> = Vec::new();
    for (i, a) in args.iter().enumerate() {
        *counts.entry(a.clone()).or_default() += 1;
        if i % 2 == 0 { shapes.push(Box::new(Sq(i as f64))) } else { shapes.push(Box::new(Ci(i as f64))) }
    }
    let total: f64 = shapes.iter().map(|s| s.area()).sum();
    for s in &shapes { println!("{}", s.name()); }
    let expr = args.get(1).cloned().unwrap_or_else(|| "1+2*3".to_string());
    match lex(&expr).and_then(|t| eval(&t)) { Ok(v) => println!("{} {}", v, classify(v as u32)), Err(e) => println!("err {}", e) }
    let r = std::panic::catch_unwind(|| { let v: Vec<u8> = Vec::new(); v[args.len()] });
    println!("{:?} {} {}", r.is_err(), total, counts.len());
    if args.len() > 6 { panic!("too many args"); }
    if args.len() > 5 { std::process::exit(3); }
}
