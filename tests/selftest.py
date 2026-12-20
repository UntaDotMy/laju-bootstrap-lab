# Prototype unit vectors. Not part of any blessed input or builder mount.
# Offline separate test namespace only. Never mounted into application candidate.
import importlib.util
import re

def check(value, message):
    if not value:
        raise AssertionError(message)

def load_translator():
    spec = importlib.util.spec_from_file_location("subset", "/src/translate.py")
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m

M = None
hdr = "pub fn compile_standalone(src: &[u8], tmp: &mut [u8], out: &mut [u8]) i32 "
def body(s):
    return hdr + "{ " + s + " }"
def trans(s):
    return M.Lower(M.Parser(s.encode("ascii")).unit()).unit()

def cases():
    # This exercises intentional internal parser APIs with distinct benign
    # mini-inputs, not the CLI pin. No execution or fabricated Stage 0 output.
    n = 0
    def reject(source, why):
        nonlocal n
        try: trans(source)
        except M.Reject as ex:
            check(why in str(ex), f"wrong error: {ex}")
        else: raise AssertionError("accepted invalid input: " + why)
        n += 1
    reject(body("return 0 @ 1;"), "unrecognised token")
    reject("struct A { z: usize, z: usize, } " + body("return 0;"), "duplicate parameter/field")
    reject(body("let small: u8 = 256; return 0;"), "literal out of range")
    reject(body("if 1 { return 0; } return 0;"), "literal out of range")
    reject(body("return absent;"), "unbound name")
    reject(body("src[0] = 9; return 1;"), "immutable")
    reject(body("let i: i32 = 0; out[i] = 9; return 1;"), "expected usize")
    reject(body("let x: u8 = 1; x = 2; return 1;"), "immutable")
    reject(body("out.len = 1; return 1;"), "slice metadata")
    reject(body("let x: i32 = 1;"), "fallthrough")
    reject(body("return 0;") + " fn g(w: &mut [u8]) { return w; }", "value in void")
    reject("struct Pair { x: u8, y: u8 } " + body("var v: Pair = Pair { x: 1 }; return 0;"), "record field mismatch")
    reject("struct Pair { x: u8 } " + body("let v: Pair = Pair { x: 1 }; v.x = 2; return 0;"), "immutable")
    reject("fn f(a: &mut [u8], b: &[u8]) { } " + body("f(tmp,tmp); return 0;"), "overlapping call borrow")
    reject("fn f(a: &mut [u8]) { } " + body("f(src); return 0;"), "expected &mut [u8]")
    reject("fn f(a: u8) bool { return true; } " + body("if f() { return 1; } return 0;"), "wrong arity")
    reject(body("return 2 << 2;"), "signed shift")
    reject(body("return 0;") + " use other;", "expected fn")
    def good(source, probes):
        nonlocal n
        out = trans(source)
        for pat in probes: check(re.search(pat, out), "missing C shape " + pat)
        check(out == trans(source), "generation not deterministic")
        n += 1
    good(body("let a: usize = 257; out[0] = a as u8; return 1;"),
         [r"uint8_t t_\d+ = \(\(uint8_t\)", r"if \(t_\d+ >= t_\d+\.n\) br_fail\(\);"])
    good("struct P { s: usize, b: bool } " + body("var p: P = P { b: false, s: src.len }; return p.s as i32;"),
         [r"struct R_P", r"\.m_b\s*=", r"\.m_s\s*=", r"br_bits_i32"])
    good("fn side(a: &mut [u8]) bool { a[0] = 1; return true; } " +
         body("if false && side(tmp) { return 0; } return 1;"),
         [r"(?s)if \(t_\d+\) \{\n[^}]*= F_side\(t_\d+\);"])
    good("fn side(a: &mut [u8]) bool { a[0] = 1; return true; } " +
         body("if true || side(tmp) { return 0; } return 1;"),
         [r"(?s)if \(!t_\d+\) \{\n[^}]*= F_side\(t_\d+\);"])
    good("fn get(a: &mut [u8]) u8 { a[0] = 2; return 1; } " +
         body("out[0] = get(tmp); return 1;"),
         [r"(?s)if \(t_\d+ >= t_\d+\.n\) br_fail\(\);\n[^{}]*= F_get\(t_\d+\);\n[^{}]*\.p\[t_\d+\] ="])
    good(body("let x: i64 = -1 as i64; return x as i32;"), [r"br_sub_i32", r"br_bits_i64", r"br_bits_i32"])
    print(str(n) + " translator unit/structure vectors passed; no native semantic claim")

if __name__ == "__main__":
    M = load_translator()
    cases()
