"""Switch dispatches that only the def-use evaluation resolves, on small static images.

All three images are built from the same source, kept here zlib-compressed and base64-encoded:

`A64_PIE_ELF`: `clang --target=aarch64-linux-gnu -O2 -fPIE -pie -nostdlib -fuse-ld=lld -Wl,--strip-all`
`A32_ELF`: `arm-linux-gnueabihf-gcc -marm -O2 -fno-pic -nostdlib -static -s`
`THUMB_ELF`: `arm-linux-gnueabihf-gcc -mthumb -O2 -fno-pic -nostdlib -static -s`

    int sink;
    __attribute__((noinline)) int h0(int x){ sink += x; return x * 3 + 1; }
    __attribute__((noinline)) int h1(int x){ sink ^= x; return x ^ 0x55; }

    /* threaded dispatch: the table base lives in one register for the whole loop and the index
       is bounded by a mask only */
    __attribute__((noinline)) int threaded(const unsigned char *pc, int acc){
        static const void *const ops[8] = { &&o0, &&o1, &&o2, &&o3, &&o4, &&o5, &&o6, &&o7 };
        goto *ops[*pc++ & 7];
    o0: acc = h0(acc); goto *ops[*pc++ & 7];
    o1: acc = h1(acc); goto *ops[*pc++ & 7];
    o2: acc += 11; goto *ops[*pc++ & 7];
    o3: acc -= 7; goto *ops[*pc++ & 7];
    o4: acc <<= 2; goto *ops[*pc++ & 7];
    o5: acc = h0(acc) + h1(acc); goto *ops[*pc++ & 7];
    o6: acc = -acc; goto *ops[*pc++ & 7];
    o7: return acc;
    }

    /* a switch whose bound check is folded into a conditional compare */
    __attribute__((noinline)) int guarded(unsigned a, int b, int x){
        if (b != 0 || a > 6) return -1;
        switch (a) {
        case 0: return h0(x);
        case 1: return h1(x);
        case 2: return h0(x) + 2;
        case 3: return h1(x) - 9;
        case 4: return x * 77;
        case 5: return h0(x) ^ h1(x);
        default: return x / 3;
        }
    }

    /* two tables: a byte class per character, then a label per class */
    __attribute__((noinline)) int classed(const unsigned char *s, int acc){
        static const unsigned char cls[32] = { 0,1,2,3,4,5,1,2,3,4,5,0,0,1,1,2,2,3,3,4,4,5,5,0,1,2,3,4,5,0,1,2 };
        static const void *const step[6] = { &&c0, &&c1, &&c2, &&c3, &&c4, &&c5 };
        for (;;) {
            unsigned c = *s++ - 32u;
            if (c > 31) return acc;
            goto *step[cls[c]];
    c0:     acc = h0(acc); continue;
    c1:     acc = h1(acc); continue;
    c2:     acc += 5; continue;
    c3:     acc *= 9; continue;
    c4:     acc = h0(acc) - h1(acc); continue;
    c5:     return acc;
        }
    }

    void _start(void){
        volatile int r = threaded((const unsigned char *)"\1\2\7", 1) + guarded(1, 0, 2) + classed((const unsigned char *)"ab", 3);
        for(;;);
    }

`SHORT_TABLE_ELF`: `clang --target=armv7a-linux-gnueabihf -mthumb -O1 -fno-pic -nostdlib -static
-fuse-ld=lld -Wl,--strip-all`, from:

    int g;
    __attribute__((noinline)) int e0(int a){ return a + g; }
    __attribute__((noinline)) int e1(int a){ return a - g; }
    __attribute__((noinline)) int e2(int a){ return a * g; }

    /* the compare allows ten values, the table has six: the rest was promised not to happen
       (the compare ends up in an IT block, which leaves this one to the pattern resolver) */
    __attribute__((noinline)) int checked(unsigned x){
        if (x > 9) return e0(1);
        g++;
        switch (x) {
        case 0: g += e0(3); break;
        case 1: g ^= e1(5); e2(g); break;
        case 2: g -= e2(7); break;
        case 3: g = e0(g) + e1(g); break;
        case 4: g *= 3; e0(g); break;
        case 5: g |= e2(2); e1(g); break;
        default: __builtin_unreachable();
        }
        return g;
    }

    /* the same under a mask of sixteen */
    __attribute__((noinline)) int masked(unsigned x){
        x &= 15;
        g += 2;
        switch (x) {
        case 0: g += e0(3); break;
        case 1: g ^= e1(5); e2(g); break;
        case 2: g -= e2(7); break;
        case 3: g = e0(g) + e1(g); break;
        case 4: g *= 3; e0(g); break;
        case 5: g |= e2(2); e1(g); break;
        default: __builtin_unreachable();
        }
        return g;
    }

    void _start(void){ checked(g); masked(g); for(;;); }
"""

import base64
import os
import tempfile
import unittest
import zlib
from unittest import mock

from smda.common.slicing import SliceEvaluator
from smda.Disassembler import Disassembler
from smda.SmdaConfig import SmdaConfig

A64_PIE_ELF = (
    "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"
)

A32_ELF = (
    "eNqNVF1IFFEUPnd+XH8ClzBKERtsHwzcadS1RHyYRc0KDSvspR7cdZcUdBV3FnqIWmuzCARhMXuRRqK36CmiSCHIfh6FCIReZmec"
    "Wg1iix6j7dy7MymrQhe+OT/fd8+9cy/33OjuPUkIAXdw0AA0GuUJBNB+EPAjgBgACU0DlIIHttSEoRY1FCJNeQtZlqsiDMBKAJQ4"
    "PPWfMRAGH/o+R0NxztYisMsoKUxnmioEj+g5OwBP7frYpfer2Zngo8WVl22vep5Ut9UGiEUU1Up6kwZIaRukmwaBKROkW3Zd/ljG"
    "5UHSMwMgmeBN20SqN1w+F/RvrAyBRQZRo6za0K9niKpnPApv8k33v/I5PSOAnslNLWeJ8skGNWKS/ttmMU9zn/P5bzBRiA3qM/0d"
    "Y7uW1hCCBX1x3qN2mbvlK9TUnmu++7fOzj1T/vkefAn0W3gD6SMANV7Vv8EhL9Lcj4fzEsDmMEdAQyQRswgdcQrBYd1FVrOwBo/z"
    "HmMsgGR4k8tZr7qcpZoH+fym6y+gT20adRwkTaqj8TzGZaCyuE/RrTQHrAaAYdG7udgqWgOt3Vba98ZYqexk3ATu1b0jPJt1Sek0"
    "D8MFqxLgnnuPvDJttCkfbb5p2pByaZvuU6N7LpqDulnUzaFuFnVzVDeBa6SCKeMX7lnEc/+JluZHnfnfnXiw6AwijO8yvlDe8NvE"
    "q1tLPO4HVGvfap9JeU7SLVoDkMMTtRacGryaMnjMvXb0b1mtlCGoM/YfrEc4D4TCADl8v6uIFwgdcRdxGdGF6ED8xvvpoO8Z0Yjo"
    "RfgQQDheENkHfcJxPC8IolhI47ens7NdahgIJ2JaQmpqkVtkxX88wcLm680BWQnIzUcdAoLN+BpD0VB4BEgDuuIJfxBKyj3BUlLG"
    "lQv7hSpygBzkD5FqUsPVkjqunoAcH45rkxr+gxwb16LylVhCDidGRiP+kQjIWvSqBvLkeCSkhUAOx+MgD42PjUVjmA2e75NDmjY5"
    "Ek5o0Tj8/6hAeFifc/tPofe4Q3BsndPdaM9ZQ28N7Tq3U+dzdJRawjPFu4XBXeo1IkqdnsX6orDFbdc1OfUUJ6Y6/zYdcdBeqDXh"
    "5k+jrqVI51p+W/4a6s7sovsLI8uqcg=="
)

THUMB_ELF = (
    "eNqNVF9IU2EUP9/97t38U3AxxT8NmzpkVt6mmyXqw6bzLkQNE33NrY1m6pTtLiyiDKOHQAgK6ikCe+hRSOlprAelIKEiCH2QXpQp"
    "ixiLcCB0O9/dvWnlQx/8vnPO7/y+w/cd7rm3u3tlQggYiwM7sGiOI+BC+4HixoPgAisaOxSAGfbVRIMNNQwCo8Q8q3HHiAbQSgCY"
    "9DzzFzUQDTam1zUMA1tKEA5ZpvxxTVOKYFfz9Q/Bi/vOM5eehdd733FbztWXjzfmF8o9WZvzdZZQSLtJVZjznrdUjUz5IGnwnDyT"
    "GYLK8IC7UuNzS+7saj1mTHRakI/INGOmw7k6R1eG0AqfVVZ3P6tj0/xvnrQYmVyCZd+oZpnZ96jqqDBU6dTYtLnDiDYxKnYZ0UaK"
    "6V/9UfUTKp6DEa1iFOw0opWUyf4kCQ0nP4pLpbJgb1j7sg2ZoyXllhoqYqV7KsUbWNCbU0fcYiKxLboZfyNpeHeSbI+qnENMMO+6"
    "WtgqJvrq6B6XERMXMqpjytedHR5cyQ4Nzu7xdfPpzSkxwXrDOlKWI+3W9hOnKteMTjm9D3OtDlN6lh6/ut+nTr0TPWpHlXFmZ531"
    "iU8v8z9Sguu79vI2lZe/aV4DejspSMISqXFnl61YG2YX1N0WlavlZaghVrw7vs7ipZh/q+XV3UWV95JHP/Ec4czgDwDU43d8ExFB"
    "jCAeILyIpwg3Yga/6WuIKGIc0Y8II4BwlBe0DX3CcZTyvCDkadx9XV1tVvtQIB5R4tYmp+SUHI1n41rYfKvZJTlcUnODngBPM36V"
    "/pA/MArEjq5wrtEDpiKzp4AUckV8CV9Kykg5rSCVpIqzkGquloAUC8eUqIJvkCKTSki6EolLgfjoeLBxNAiSEppWQIpOBv2KH6RA"
    "LAbS5cmJiVAEWc/FPsmvKNHRQFwJxeD/VzHCrM27MYf5GTQWr9tqfcrZ7K2ht4b2K/lXZ9N1rN4y9nQZnZFD6p1GFOizq/0f6H7u"
    "oK5Jr+cw6qOu8YCO6GjL15oy+AEMnH/pDEsP8Hcx6DlE9wvDtSJp"
)

SHORT_TABLE_ELF = (
    "eNqVU01v00AQnbUd5wMBKgRIowALhCqgYhKaQ9oDSkhIODhIgHpPnFiN1daxEhvlRsW5RUj8AQ78BDiiQBESf4ADB0QvFZW4VL3k"
    "gjCz9kZxo1w60tuZnfc0b2WNXzxUq4QQGIcAGWC3dUGAPGZVxEOCUB4ohJGL4CljK++BeNjDes+T+ZhMIx7amBgk3mNdvyd4SGHN"
    "EArwWwKD6AH4XJnzT/btNswImWemjRMG4iGB98Tx91mLeCwix1DAXiHAM0QQzLn2eBV2TtUPnrXmfxb42+7zXOFZ5fk9zxeJn9M8"
    "F4+2rn06Ekm0E6lYtcmtmAzeHpWtGgxjmfSQUHe0P7Q+ILeAnJzrqKl849cBHIqXT5+P3hCR/+7SSrZhfZT+VIDlMPZ+uDTJalp1"
    "R1/dUJXlb27G04WQ33UbRVYLWH9xaZnVQZdtdIHDs3Dc6e0Mp3cBp9fc6U3AaSfg9Io7oU8afSTacUfbLjs/u/9+w6rmmLZDWxtN"
    "c40+13t9o2vSXEHJKUs0k3M8NncLVMNc13srlMtVtcJFUFrGT9zUm5oB5C6W5XtKdhnkWLgUIVEhJp2BOXJOipMLcElMkHmSFFLk"
    "CrlOFggoZtfWlTXTUTTH2GjfMdqglJ7WFX1gtAeg2PrABkXr90FpdTc3ddP26aZt9wzNsXUk+p2+3bObGpwg2E6EvX9tvKP+fkJg"
    "f1nE+a6+hPGu+nsqTumu8pkyjP8p/3+annczsNf+vzXhgrrbfF6W35nuwdT7GZb8Wda4v4u6lSkdi3LgzSz+oq4+Q/cfiLnQpQ=="
)


def _disassemble(blob):
    with tempfile.TemporaryDirectory() as directory:
        path = os.path.join(directory, "image.elf")
        with open(path, "wb") as handle:
            handle.write(zlib.decompress(base64.b64decode("".join(blob))))
        disassembler = Disassembler(SmdaConfig())
        report = disassembler.disassembleFile(path)
    return disassembler, report


def _dispatches(function, mnemonic):
    """Successors of every block of the function that ends in the given instruction."""
    found = {}
    for block in function.getBlocks():
        last = list(block.getInstructions())[-1]
        if f"{last.mnemonic} {last.operands}".startswith(mnemonic):
            found[last.offset] = sorted(function.blockrefs.get(block.offset, []))
    return found


class AArch64SliceJumpTableTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.disassembler, cls.report = _disassemble(A64_PIE_ELF)

    def test_threaded_dispatch_through_a_kept_base_and_relocated_table(self):
        # threaded: adr x22, ops once in the prologue, then eight `and x8, x8, #7;
        # ldr x8, [x22, x8, lsl #3]; br x8`. lld leaves the table zero on disk, the labels
        # are the addends of its R_AARCH64_RELATIVE relocations
        disassembly = self.disassembler.disassembler.disassembly
        self.assertEqual(disassembly.getBytes(0x208E0, 64), bytes(64))
        labels = [0x1064C, 0x10660, 0x10674, 0x10688, 0x1069C, 0x106B0, 0x106D8, 0x106EC]
        dispatches = _dispatches(self.report.getFunction(0x1061C), "br")
        self.assertEqual(len(dispatches), 8)
        for targets in dispatches.values():
            self.assertEqual(targets, labels)

    def test_two_level_table_with_the_bases_set_before_the_loop(self):
        # classed: `ldrb w8, [x22, w8, uxtw]; ldr x8, [x23, x8, lsl #3]; br x8` under
        # `cmp w8, #0x1f; b.hi`, x22 and x23 set in the prologue
        function = self.report.getFunction(0x107E0)
        self.assertEqual(_dispatches(function, "br"), {0x10864: [0x10834, 0x10868, 0x10870, 0x10878, 0x10880, 0x10888]})
        self.assertEqual(function.num_instructions, 43)


class A32SliceJumpTableTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        _, cls.report = _disassemble(A32_ELF)
        cls.functions = {function.offset for function in cls.report.getFunctions()}

    def test_every_threaded_dispatch_is_resolved(self):
        dispatches = _dispatches(self.report.getFunction(0x10118), "mov pc")
        self.assertEqual(len(dispatches), 8)
        labels = [0x1013C, 0x10144, 0x1015C, 0x10188, 0x101A0, 0x101B8, 0x101D0, 0x101F0]
        for targets in dispatches.values():
            self.assertEqual(targets, labels)

    def test_two_level_table_keeps_its_cases_in_the_function(self):
        # classed: `ldrb r3, [r3, #56]; add r3, r6, r3, lsl #2; ldr pc, [r3, #32]` under
        # `cmp r3, #31; bhi`; unresolved, the cases behind the epilogue become functions
        function = self.report.getFunction(0x102C8)
        self.assertEqual(
            _dispatches(function, "ldr pc"), {0x102F8: [0x102FC, 0x10324, 0x1032C, 0x10334, 0x1033C, 0x1034C]}
        )
        self.assertFalse(self.functions & {0x1032C, 0x10334, 0x1033C, 0x1034C})


class ThumbSliceJumpTableTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        _, cls.report = _disassemble(THUMB_ELF)
        cls.functions = {function.offset for function in cls.report.getFunctions()}

    def test_every_threaded_dispatch_is_resolved(self):
        labels = [0x10126, 0x10140, 0x10144, 0x10160, 0x1016E, 0x1017C, 0x10190, 0x1019E]
        self.assertEqual(_dispatches(self.report.getFunction(0x10108), "bx"), {0x10124: labels, 0x1013E: labels})

    def test_two_level_table_keeps_its_cases_in_the_function(self):
        function = self.report.getFunction(0x10224)
        self.assertEqual(_dispatches(function, "bx"), {0x1024C: [0x1024E, 0x10268, 0x1026C, 0x10272, 0x10276, 0x10280]})
        self.assertFalse(self.functions & {0x1026C, 0x10272, 0x10276, 0x10280})


class ShortTableTest(unittest.TestCase):
    def test_a_table_shorter_than_its_bound_ends_at_its_first_case(self):
        # masked: `and r0, r0, #15` in front of a `tbb` with six entries, the cases right behind them
        results = {}
        resolve = SliceEvaluator.resolve

        def recording(evaluator, jump_instruction, *arguments):
            result = resolve(evaluator, jump_instruction, *arguments)
            results[jump_instruction[0]] = result[0]
            return result

        with mock.patch.object(SliceEvaluator, "resolve", recording):
            _disassemble(SHORT_TABLE_ELF)
        self.assertEqual(results[0x20214], [0x2021E, 0x2022A, 0x20232, 0x2023E, 0x20252, 0x2025E])


if __name__ == "__main__":
    unittest.main()
