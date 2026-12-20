# Prototype outside Laju: exact-pinned Stage 0 source to C for isolated review.
import hashlib
import re
import sys

SOURCE_SHA = "302be15f48df4662bcae473435897c08f62b5af1a774e5ded990eb9f8cf09bfd"
SOURCE_SIZE = 50622
RO, RW = "&[u8]", "&mut [u8]"
WORDS = set("fn let var as return struct while if else true false pub mut const for match use break continue unsafe in enum".split())
NUM = {"u8", "u32", "usize", "i32", "i64"}
SCALAR = NUM | {"bool"}
CTYPE = {"u8": "uint8_t", "u32": "uint32_t", "i32": "int32_t",
         "i64": "int64_t", "usize": "size_t", "bool": "bool",
         "void": "void", RO: "LRead", RW: "LWrite"}
MAX = {"u8": 255, "u32": 2**32 - 1, "usize": 2**64 - 1,
       "i32": 2**31 - 1, "i64": 2**63 - 1}
PREC = {"||": 1, "&&": 2, "|": 3, "&": 4, "==": 5, "!=": 5,
        "<": 6, "<=": 6, ">": 6, ">=": 6, "<<": 7, ">>": 7,
        "+": 8, "-": 8, "*": 9, "/": 9, "%": 9}
CMP = {"==", "!=", "<", "<=", ">", ">="}
NAME = re.compile(r"[A-Za-z_][A-Za-z_0-9]*\Z", re.ASCII)
LEX = re.compile(r'(?P<skip>[ \t\r\n]+|//[^\n]*)|(?P<string>"[A-Za-z_][A-Za-z_0-9]*")'
                 r'|(?P<number>0x[0-9a-fA-F]+|0|[1-9][0-9]*)|(?P<name>[a-zA-Z_][a-zA-Z_0-9]*)'
                 r'|(?P<punc>==|!=|<=|>=|<<|>>|&&|\|\||[(){}\[\],;:!+*%=/&|<>.\-])', re.ASCII)

class Reject(Exception):
    pass

def require(ok, msg):
    if not ok:
        raise Reject(msg)

def lex(data):
    require(len(data) <= 65536, "source too large")
    try:
        s = data.decode("ascii")
    except UnicodeError as ex:
        raise Reject("non-ASCII source") from ex
    # No holes: every byte is either consumed by one rule or rejected.
    tokens, i = [], 0
    while i < len(s):
        m = LEX.match(s, i)
        require(m is not None, "unrecognised token at byte " + str(i))
        if m.lastgroup != "skip":
            tokens.append((m.group(), i))
        i = m.end()
    tokens.append(("<EOF>", i))
    return tokens

def scalar_type(t):
    return t in SCALAR

def rec_type(t):
    return t.removeprefix("&mut ").removeprefix("&")

def ctype(t):
    if t in CTYPE:
        return CTYPE[t]
    if t.startswith("&mut "):
        return "struct R_" + t[5:] + " *"
    if t.startswith("&"):
        return "const struct R_" + t[1:] + " *"
    return "struct R_" + t

class Parser:
    def __init__(self, data):
        self.t = lex(data)
        self.i = 0
        self.records, self.funcs = {}, {}

    @property
    def tok(self):
        return self.t[self.i][0]

    def bad(self, reason):
        raise Reject(f"{reason} at byte {self.t[self.i][1]} (got {self.tok})")

    def take(self, token):
        if self.tok == token:
            self.i += 1
            return True
        return False

    def need(self, token):
        if not self.take(token):
            self.bad("expected " + token)

    def name(self):
        n = self.tok
        if not NAME.fullmatch(n) or n in WORDS or n in SCALAR:
            self.bad("expected non-keyword identifier")
        self.i += 1
        return n

    def typ(self):
        if self.take("&"):
            mutable = self.take("mut")
            if self.take("["):
                self.need("u8"); self.need("]")
                return RW if mutable else RO
            n = self.name()
            require(n in self.records, "unknown reference type " + n)
            return ("&mut " if mutable else "&") + n
        n = self.tok
        if n in SCALAR or n in self.records:
            self.i += 1
            return n
        self.bad("unknown type")

    def names_types(self, stop):
        members = {}
        if self.take(stop):
            return members
        while True:
            n = self.name(); self.need(":")
            require(n not in members, "duplicate parameter/field " + n)
            members[n] = self.typ()
            if self.take(stop):
                return members
            self.need(",")
            if self.take(stop):
                return members

    def unit(self):
        while self.tok != "<EOF>":
            pub = self.take("pub")
            if self.take("struct"):
                require(not pub, "public data outside subset")
                n = self.name(); self.need("{")
                require(n not in self.records and n not in self.funcs, "duplicate type")
                fs = self.names_types("}")
                require(fs and all(scalar_type(x) for x in fs.values()), "non-scalar record in subset")
                self.records[n] = fs
            else:
                self.need("fn"); n = self.name(); self.need("(")
                require(n not in self.funcs and n not in self.records, "duplicate name " + n)
                args = self.names_types(")")
                require(all(t in SCALAR or t.startswith("&") for t in args.values()), "record moves outside subset")
                ret = "void" if self.tok == "{" else self.typ()
                require(ret in SCALAR or ret == "void", "borrow or aggregate return outside subset")
                self.funcs[n] = (pub, args, ret, self.block())
        exports = [n for n, (pub, a, r, b) in self.funcs.items() if pub]
        require(exports == ["compile_standalone"], "missing or extra public exports")
        _, args, ret, _ = self.funcs["compile_standalone"]
        require(list(args.values()) == [RO, RW, RW] and ret == "i32", "invalid host interface")
        return self

    def block(self):
        self.need("{")
        statements = []
        while not self.take("}"):
            statements.append(self.statement())
        return statements

    def statement(self):
        if self.tok in ("let", "var"):
            mutable = self.take("var")
            if not mutable: self.need("let")
            n = self.name(); self.need(":"); t = self.typ(); self.need("=")
            value = self.expr(); self.need(";")
            require(not t.startswith("&"), "stored references outside subset")
            return ("bind", n, t, mutable, value)
        if self.take("return"):
            v = None if self.tok == ";" else self.expr()
            self.need(";")
            return ("ret", v)
        if self.take("if"):
            cond = self.expr()
            yes = self.block()
            no = self.block() if self.take("else") else []
            return ("if", cond, yes, no)
        if self.take("while"):
            cond = self.expr()
            return ("while", cond, self.block())
        x = self.expr()
        if self.take("="):
            y = self.expr(); self.need(";")
            return ("set", x, y)
        self.need(";")
        require(x[0] == "call", "only calls may stand as expressions")
        return ("do", x)

    def seq_expr(self, final, keyed):
        words = []
        if self.take(final):
            return words
        while True:
            if keyed:
                name = self.name(); self.need(":"); words.append((name, self.expr()))
            else:
                words.append(self.expr())
            if self.take(final):
                return words
            self.need(",")
            if self.take(final):
                return words

    def prefix(self):
        t = self.tok
        if self.take("!"): return ("not", self.prefix())
        if self.take("-"): return ("neg", self.prefix())
        if self.take("&"):
            mutable = self.take("mut")
            return ("ref", self.name(), mutable)
        if self.take("("):
            node = self.expr(); self.need(")")
        elif self.take("true"): node = ("bool", True)
        elif self.take("false"): node = ("bool", False)
        elif t.startswith('"'):
            self.i += 1; node = ("str", t[1:-1])
        elif t[:1] in "0123456789" and t != "<EOF>":
            self.i += 1; node = ("int", int(t, 16 if t.startswith("0x") else 10))
        else:
            n = self.name()
            if n in self.records and self.take("{"):
                node = ("rec", n, self.seq_expr("}", True))
            elif self.take("("):
                node = ("call", n, self.seq_expr(")", False))
            else:
                node = ("var", n)
        while True:
            if self.take("."): node = ("field", node, self.name())
            elif self.take("["):
                idx = self.expr(); self.need("]")
                node = ("idx", node, idx)
            else: return node

    def expr(self, prec=1):
        left = self.prefix()
        while self.take("as"):
            t = self.typ(); require(t in NUM, "noninteger cast target")
            left = ("cast", left, t)
        while PREC.get(self.tok, 0) >= prec:
            op = self.tok; self.i += 1
            right = self.expr(PREC[op] + 1)
            left = ("bin", op, left, right)
        return left

# Check types while lowering. Each expression is materialised in left-to-right
# order; the RHS of &&/|| lives *inside* the generated branch. No C expression
# contains two unsequenced source calls, a mutable field reload or a hidden index.
class Lower:
    def __init__(self, p):
        self.p, self.records, self.funcs = p, p.records, p.funcs
        self.code = ['#include "bridge.h"', '#include "checked.h"', '']
        self.depth = 0
        self.counter = 0

    def line(self, text):
        self.code.append("    " * self.depth + text)

    def unique(self, stem="t"):
        self.counter += 1
        return f"{stem}_{self.counter}"

    def bindval(self, typ, src):
        require(typ != "void", "void value used")
        n = self.unique()
        self.line(f"{ctype(typ)} {n} = {src};")
        return n

    def lookup(self, name):
        for scope in reversed(self.scopes):
            if name in scope: return scope[name]
        raise Reject("unbound name " + name)

    def field(self, base, field):
        t = self.hint(base)
        if t in (RO, RW):
            require(field == "len", "unknown slice field")
            return "usize"
        record = rec_type(t or "")
        require(record in self.records and field in self.records[record], "unknown field " + field)
        return self.records[record][field]

    def hint(self, node):
        k = node[0]
        if k == "int": return None
        if k in ("bool", "not"): return "bool"
        if k == "str": return RO
        if k == "var": return self.lookup(node[1])[0]
        if k == "ref":
            t, mutable, _ = self.lookup(node[1])
            require(t in self.records and (mutable or not node[2]), "invalid record borrow")
            return ("&mut " if node[2] else "&") + t
        if k == "rec": return node[1]
        if k == "field": return self.field(node[1], node[2])
        if k == "idx": return "u8"
        if k == "call":
            require(node[1] in self.funcs, "unknown function " + node[1])
            return self.funcs[node[1]][2]
        if k == "cast": return node[2]
        if k == "neg": return self.hint(node[1])
        if k == "bin":
            if node[1] in CMP | {"&&", "||"}: return "bool"
            return self.hint(node[2]) or self.hint(node[3])
        raise Reject("unknown expression")

    def place(self, n):
        # All references are parameters or ephemeral borrows of live scalar-only
        # record locals. No mutable or shared references are stored in records.
        k = n[0]
        if k == "var":
            t, mutable, spelling = self.lookup(n[1])
            return t, mutable, spelling
        if k == "field":
            require(n[1][0] == "var", "nested destinations outside subset")
            bt, writable, v = self.lookup(n[1][1])
            ft = self.field(n[1], n[2])
            require(bt not in (RO, RW), "slice metadata not assignable")
            if bt.startswith("&"):
                writable = bt.startswith("&mut ")
                return ft, writable, f"{v}->m_{n[2]}"
            return ft, writable, f"{v}.m_{n[2]}"
        if k == "idx":
            require(n[1][0] == "var", "computed slice base outside subset")
            bt, _, v = self.lookup(n[1][1])
            require(bt in (RO, RW), "indexing non-slice")
            snap = self.bindval(bt, v)
            i = self.val(n[2], "usize")
            self.line(f"if ({i} >= {snap}.n) br_fail();")
            return "u8", bt == RW, f"{snap}.p[{i}]"
        raise Reject("not an assignable place")

    def val(self, node, expect=None):
        typ = self.hint(node) or expect or "i32"
        k = node[0]
        if k == "int":
            require(typ in NUM and 0 <= node[1] <= MAX[typ], "literal out of range for " + typ)
            src = f"(({ctype(typ)})UINT64_C({node[1]}))"
        elif k == "bool": src = "true" if node[1] else "false"
        elif k == "str":
            # The accepted literal grammar permits only ASCII identifiers.
            value = node[1]
            src = f'(LRead){{(const uint8_t *)"{value}", {len(value)}u}}'
        elif k == "var": src = self.lookup(node[1])[2]
        elif k == "idx": src = self.place(node)[2]
        elif k == "ref":
            src = "&" + self.lookup(node[1])[2]
        elif k == "field":
            require(node[1][0] == "var", "computed field base outside subset")
            bt, _, var = self.lookup(node[1][1])
            if bt in (RO, RW): src = f"{var}.n"
            else: src = var + ("->" if bt.startswith("&") else ".") + "m_" + node[2]
        elif k == "rec":
            fields = self.records[node[1]]
            keys = [f for f, _ in node[2]]
            require(len(keys) == len(set(keys)) and set(keys) == set(fields), "record field mismatch")
            assigned = [f".m_{f} = {self.val(x, fields[f])}" for f, x in node[2]]
            src = "(" + ctype(typ) + "){ " + ", ".join(assigned) + " }"
        elif k == "cast":
            old = self.hint(node[1]) or "i32"
            require(old in NUM and typ in NUM, "numeric casts only")
            v = self.val(node[1], old)
            if typ in ("i32", "i64"):
                src = f"br_bits_{typ}((uint64_t){v})"
            else:
                src = f"(({ctype(typ)})({v}))"
        elif k == "not": src = "!" + self.val(node[1], "bool")
        elif k == "neg":
            require(typ in ("i32", "i64"), "negation must be signed")
            v = self.val(node[1], typ)
            src = f"br_sub_{typ}(0, {v})"
        elif k == "bin":
            op, a, b = node[1:]
            if op in ("&&", "||"):
                x = self.val(a, "bool")
                out = self.bindval("bool", x)
                self.line(f"if ({'' if op == '&&' else '!'}{out}) {{")
                self.depth += 1
                y = self.val(b, "bool")
                self.line(f"{out} = {y};")
                self.depth -= 1; self.line("}")
                src = out
            else:
                operand = self.hint(a) or self.hint(b) or ("i32" if op in CMP else typ)
                if op in CMP:
                    require(operand in NUM or (operand == "bool" and op in ("==", "!=")), "unsupported comparison")
                else:
                    require(operand in NUM and operand == typ, "arithmetic type mismatch")
                x = self.val(a, operand); y = self.val(b, operand)
                if op in CMP: src = f"({x} {op} {y})"
                elif op in ("&", "|"):
                    require(typ in ("u8", "u32", "usize"), "bit operation must be unsigned")
                    src = f"(({ctype(typ)})({x} {op} {y}))"
                elif op in ("<<", ">>"):
                    require(typ in ("u8", "u32", "usize"), "signed shift outside subset")
                    self.line(f"if ({y} >= {MAX[typ].bit_length()}) br_fail();")
                    src = f"(({ctype(typ)})((uint64_t){x} {op} {y}))"
                else:
                    ops = {"+":"add", "-":"sub", "*":"mul", "/":"div", "%":"rem"}
                    require(op in ops, "unsupported operation")
                    src = f"br_{ops[op]}_{typ}({x}, {y})"
        elif k == "call":
            _, params, ret, _ = self.funcs[node[1]]
            require(len(node[2]) == len(params), "wrong arity for " + node[1])
            args, borrows = [], {}
            for item, param in zip(node[2], params.values()):
                if param.startswith("&") and item[0] != "str":
                    require(item[0] in ("var", "ref"), "non-place call borrow")
                    origin = self.lookup(item[1])[2]
                    exclusive = param.startswith("&mut ")
                    require(origin not in borrows or not (borrows[origin] or exclusive), "overlapping call borrow")
                    borrows[origin] = exclusive
                args.append(self.val(item, param))
            src = f"F_{node[1]}({', '.join(args)})"
            if ret == "void":
                require(expect == "void", "void call as value")
                self.line(src + ";")
                return None
        else: raise Reject("unhandled expression")
        val = self.bindval(typ, src)
        if expect is None or expect == typ:
            return val
        # Read-only reborrow only when callee/caller demands the same pointee.
        # The actual caller owns three disjoint backed arrays. Never drop const.
        if typ == RW and expect == RO:
            return self.bindval(RO, f"(LRead){{{val}.p, {val}.n}}")
        if typ.startswith("&mut ") and typ != RW and expect == "&" + typ[5:]:
            return self.bindval(expect, val)
        raise Reject(f"expected {expect}, got {typ}")

    def block(self, ss):
        self.scopes.append({})
        for s in ss:
            k = s[0]
            if k == "bind":
                _, n, t, writable, expr = s
                require(n not in self.scopes[-1], "duplicate local " + n)
                value = self.val(expr, t)
                v = self.unique("v_" + n)
                self.line(f"{ctype(t)} {v} = {value};")
                self.scopes[-1][n] = (t, writable, v)
            elif k == "set":
                t, writable, dst = self.place(s[1])
                require(writable and t in SCALAR, "assignment through immutable name or reference")
                rhs = self.val(s[2], t)
                self.line(f"{dst} = {rhs};")
            elif k == "ret":
                if s[1] is None:
                    require(self.ret == "void", "unvalued return"); self.line("return;")
                else:
                    require(self.ret != "void", "value in void return")
                    r = self.val(s[1], self.ret); self.line(f"return {r};")
            elif k == "do":
                t = self.hint(s[1]); v = self.val(s[1], t)
                if v is not None: self.line(f"(void){v};")
            elif k == "if":
                c = self.val(s[1], "bool")
                self.line(f"if ({c}) {{"); self.depth += 1
                self.block(s[2]); self.depth -= 1
                if s[3]:
                    self.line("} else {"); self.depth += 1
                    self.block(s[3]); self.depth -= 1
                self.line("}")
            elif k == "while":
                self.line("for (;;) {"); self.depth += 1
                c = self.val(s[1], "bool")
                self.line(f"if (!{c}) break;")
                self.block(s[2]); self.depth -= 1; self.line("}")
            else: raise Reject("unhandled statement")
        self.scopes.pop()

    @staticmethod
    def returns(ss):
        return any((s[0] == "ret" or
                   (s[0] == "if" and Lower.returns(s[2]) and Lower.returns(s[3]))) for s in ss)

    def sig(self, n):
        pub, args, ret, _ = self.funcs[n]
        ps = ", ".join(ctype(t) + " v_" + x for x, t in args.items()) or "void"
        return f"{'' if pub else 'static '}{ctype(ret)} F_{n}({ps})"

    def unit(self):
        for n, fields in self.records.items():
            self.line(f"struct R_{n} {{")
            for f, t in fields.items(): self.line(f"    {ctype(t)} m_{f};")
            self.line("};")
        for n in self.funcs: self.line(self.sig(n) + ";")
        for n, (_, args, self.ret, body) in self.funcs.items():
            require(self.ret == "void" or self.returns(body), "nonvoid fallthrough in " + n)
            self.scopes = [{k:(t,False,"v_" + k) for k,t in args.items()}]
            self.counter = 0
            self.line(self.sig(n) + " {"); self.depth = 1
            self.block(body); self.depth = 0; self.line("}")
        return "\n".join(self.code) + "\n"

def main():
    # Only the source prescribed for this separate experiment can be translated.
    # Verify before text decoding; never read the target program or its expected bytes.
    src = sys.stdin.buffer.read(SOURCE_SIZE + 1)
    require(len(src) == SOURCE_SIZE and hashlib.sha256(src).hexdigest() == SOURCE_SHA,
            "not the exact pinned public compiler source")
    result = Lower(Parser(src).unit()).unit()
    # Emit only once after complete validation. Caller owns exclusive output.
    sys.stdout.buffer.write(result.encode("ascii"))

if __name__ == "__main__":
    try:
        main()
    except (Reject, RecursionError) as ex:
        print("subset translation rejected:", ex, file=sys.stderr)
        raise SystemExit(65)
