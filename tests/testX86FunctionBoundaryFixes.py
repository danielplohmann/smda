"""Function boundaries on x86/x64 images that clang, lld and mingw-w64 gcc built.

The images are kept zlib-compressed and base64-encoded.

`trap.elf`, `clang -O2 -fno-pic -nostdlib -static -fuse-ld=lld -Wl,--strip-all`:

    __attribute__((noinline)) int checked_div(int a, int b) { if (b == 0) __builtin_trap(); return a / b; }
    __attribute__((noinline)) int after_trap(int x) { return x * 7 + 3; }
    void _start(void) { volatile int r = checked_div(10, 2); r += after_trap(r); for (;;); }

`lea_tail.elf`, `clang -c` and `ld.lld -static --strip-all`:

    .intel_syntax noprefix
    .text
    .globl _start
    _start:
        call dispatch
        call tail
        jmp _start
    .p2align 4
    dispatch:
        cmp rcx, 32
        ja 1f
        lea rax, [rip + call32]
        jmp rax
    1:  cmp rcx, 64
        ja 2f
        lea rax, [rip + call64]
        jmp rax
    2:  ud2
    .p2align 4
    call32:
        sub rsp, 40
        mov qword ptr [rsp + 32], rbp
        lea rbp, [rsp + 32]
        mov rbp, qword ptr [rsp + 32]
        add rsp, 40
        ret
    .p2align 4
    call64:
        sub rsp, 72
        mov qword ptr [rsp + 64], rbp
        lea rbp, [rsp + 64]
        mov rbp, qword ptr [rsp + 64]
        add rsp, 72
        ret
    .p2align 4
    tail:
        xor eax, eax
        ret

`noreturn.exe`, `x86_64-w64-mingw32-gcc -O2 -nostdlib -Wl,--entry=start -Wl,-s`:

    __attribute__((noreturn, noinline)) void die(int code) { for (;;) { __asm__ volatile("" :: "r"(code)); } }
    __attribute__((noinline)) int checked(int x) { if (x < 0) die(x); return x * 2; }
    __attribute__((noinline)) void fail_hard(int x) { die(x + 1); }
    __attribute__((noinline)) int answer(void) { return 42; }
    void start(void) { volatile int r = checked(3) + answer(); fail_hard(r); }

`slot_call.exe`, built like `noreturn.exe`:

    typedef int (*fn)(int);
    __attribute__((noinline)) int f0(int x){ return x * 3 + 1; }
    __attribute__((noinline)) int f1(int x){ return x ^ 0x55; }
    __attribute__((noinline)) int f2(int x){ return x - 7; }
    __attribute__((noinline)) int f3(int x){ return x << 2; }
    fn table[4] = { f0, f1, f2, f3 };
    /* a call through a table of function pointers: nothing bounds the index */
    __attribute__((noinline)) int call_any(unsigned long i, int x){ return table[i](x); }
    void start(void){ volatile int r = call_any(1, 2); for(;;); }
"""

import base64
import os
import tempfile
import unittest
import zlib

from smda.Disassembler import Disassembler
from smda.SmdaConfig import SmdaConfig

TRAP_ELF = (
    "eNqrd/VxY2JkZIABJgY7BhAvQEgBzHeAigsww5UAxSwY2IAkO5BkA/JZkNQ5MCig0AFQo2E0B1QdI1QfAiig0DpMDCg0"
    "gwBCHysQG0DFDaDuhNFBUOUwGqYv4GlJCsi+FVB3rGBUQKFVoMphNMxtgUB9bAykAxYongC1bwLUHhgtAVUngWYfCzSM"
    "QMHt7hfKsI1XxJRF+rYxozSztQpUvEMAEt4zgHQIyA9AOgOqXwQWvlVBDIwVAozSPOwcIDeAgkEGFC9ABg9S0BgAsQ2Q"
    "wYuk3wWILYBiRiABRz4BZH+1fith6/wx8/u/w/zc/PIODL0sf0HCmj+aDzAf5pdnCNjPBeTuA8XOiwv////vdFFh6a5R"
    "YXlxGchhBHLSwECPX74FbN7rfwyhSaV5JaUKyTmJeekKZalFxZn5eQqGFnqGesYKGoalYFlDTQafzLzs1CIrBahyHx8X"
    "qCIGBr28/JJUvfS8Ur2k0sycFN3MFAa91Iz4tKLE3NT4jJQiBI9BryS1ooRBLzk/Nzc1D8goziguKSpJTGKgEgBFNzs4"
    "H6HHO2p8M6DFOwNS+DMi6UekU9T0iUu/Epr+C1D9F6D6Y9DUc6DxdaD6YWkenr+Y0PIVavaCAyOofgM08Saofics4YVM"
    "W0PTODo4AtXvikM/DAAAG6pvTg=="
)

LEA_TAIL_ELF = (
    "eNqrd/VxY2JkZIABJgY7BhBPQVABzHeAip9AKAGKWTCwAEkWBmYGNiCfBUmdA4MCCv0AKg6jOaA0I1QfAiig0ApQ+2A0"
    "gwBCHyuyPNSdMLoYqhxGw/QFPi1JYWMgHbzgBhFpQOLlx////0/waP6pUM7p0csqDBT6/wDIdQBzVcBcfm6P5jcaHp05"
    "KgoevSCiG0Q0H9E4zC/fAjYPKO8BkncAyTuA5B2A8h5wecMDh30y87JTi6wUQpNK80pKFXx8XBQMLfQM9YwZGPRKUitK"
    "GPSS83NzU/OAjOKM4pKiksQkBooBIxTDwggeroxo4YkarHDADtVvgCY+GapfCot9yDTIPGYs7lpLQD8MAAAyLEW5"
)

NORETURN_EXE = (
    "eNrzjZrAwMzAwMACxP//MzDsYIAABwbCoAGI+eR38TFs4TyruIPR56xiSEZmsUJBUX56UWKuQnJiXl5+iUJSqkJRaZ5C"
    "Zp6Ci3+wQm5+SqoeLy+XCtSMAFcGhpQ2Voa0RKFsmLkfGPSYuJmYNBmYgBwOqDoBICEAcRojA5TNBHE3CLCCFQNBAsQz"
    "X5kZgf5KACpVgIgLwEwXQOOjMIEWMTBIIPMNGBhsGGgP9EpSK0qA9AIkv8E9BwVAnyToFaUkliRCfaUAVceGqg4Ydw56"
    "BRB1NlA/IIcliroKJPMcoOq4sKjLhKiTgIYRWB0PhroDDKNgSIHX/9LS9PjlW8AcfnkGj+Y3Gq0nKzh6WTg9mo9oHH5x"
    "+////xMQSkDyzQcZXxwBCQPV79ACCh5GkbfYCSpQXmwCqug8BNbPeKgzREWn20dF58UekD4k8B8KYO5B548C2gJ3Z2cr"
    "BQ13v1BNBUNj3fLMPGOj0UAZSQBY1zAJQApvASCtBsQsQLYBkLYFYh5Q4Q+k3YBYxAFSD5cCsYTDaNANBwBqSzGyMDKw"
    "OCHRMLGk0fAZBaNgOAMAgUuBZQ=="
)

SLOT_CALL_EXE = (
    "eNrzjZrAwMzAwMACxP//MzDsYIAABwbCoAGI+eR38TFs4TyruIPR56xiSEZmsUJBUX56UWKuQnJiXl5+iUJSqkJRaZ5C"
    "Zp6Ci3+wQm5+SqoeLy+XCtSMAFcGhpQ2doaHCULZMHM/MOgxcTMxaTIwATk8UHUCQEIA4jRGBiibCeJuEGAFK4Y6Ciio"
    "3cgA9FcCUKkCRFwAZroAGh+FycCQwMAggcwHBoQHMr8ATT2VgF5JakUJkJ6A5De456AA6JMEvZTEkkQGqK8UoOrYUNUB"
    "nXxArwiiEKzOAKqOA0Odg14BRJ0HLNJB6riwqKuAqJMBRwZUHQ8WdZkQdRLQsASr48PmvtSc/GRoWBZA1QlgqHNiGAU0"
    "Bb0unoyH09L0+OVbwPzOE80fQg8j+L2OP5GlJ/Sy9ILowwj1nRc9ekW38gOT0H+VQxM8mt9Y7ALF5U5QLn1x9////50u"
    "Kjqv/02AgP9QALMfnT8K6AwEIOWpAJRWgNIGUHoUDG/g7uxspaDh7heqqWBorFuemWdsNBooIyv/M7AKQOp0YBnAIAbE"
    "LAHgcoBBBYg5AsBlAYMFEPMA2Q5A2h+IBQIgbbJMIBYJGA3GoQoYsWEWRgaWpNGwGQWjYNgDBWi3awHHAoEFEgtGA2Rk"
    "AQBk7nvM"
)


def _disassemble(blob):
    with tempfile.TemporaryDirectory() as directory:
        path = os.path.join(directory, "image")
        with open(path, "wb") as handle:
            handle.write(zlib.decompress(base64.b64decode("".join(blob))))
        disassembler = Disassembler(SmdaConfig())
        report = disassembler.disassembleFile(path)
    blocks = {function.offset: sorted(function.blocks) for function in report.getFunctions()}
    return disassembler.disassembly, blocks


class TrapEndsTheFunctionTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.disassembly, cls.functions = _disassemble(TRAP_ELF)

    def test_the_function_after_a_ud2_is_its_own(self):
        # checked_div ends in ud2 at 0x20123a; after_trap follows the nop padding at 0x201240
        self.assertEqual(self.functions[0x201230], [0x201230, 0x201234, 0x20123A])
        self.assertEqual(self.functions.get(0x201240), [0x201240])

    def test_every_decoded_instruction_sits_in_a_block(self):
        # traversal ran on past the ud2 that block building stopped at, so the bytes it decoded
        # were booked to a function without being in any of its blocks
        in_blocks = {
            instruction[0]
            for blocks in self.disassembly.functions.values()
            for block in blocks
            for instruction in block
        }
        self.assertEqual(sorted(set(self.disassembly.instructions) - in_blocks), [])


class UnresolvedDispatchBooksNoDataTest(unittest.TestCase):
    def test_a_bounded_lea_and_jump_leaves_its_targets_whole(self):
        # dispatch: cmp rcx, N; ja; lea rax, [rip + callN]; jmp rax - the lea was read as a table
        # base and its first entry booked as data although no table resolved, so call32 was lost
        # and call64 started four bytes late
        _, functions = _disassemble(LEA_TAIL_ELF)
        self.assertEqual(functions.get(0x201150), [0x201150])
        self.assertEqual(functions.get(0x201170), [0x201170])
        self.assertNotIn(0x201174, functions)


class PaddingAfterNoreturnCallTest(unittest.TestCase):
    def test_a_candidate_behind_the_padding_ends_the_function(self):
        # fail_hard (0x140001030) ends in call die; nop; nopl, then answer at 0x140001040, a
        # prologue-less called function; checked (0x140001010) ends the same way before fail_hard
        _, functions = _disassemble(NORETURN_EXE)
        self.assertEqual(functions[0x140001010], [0x140001010, 0x140001018, 0x140001020])
        self.assertEqual(functions.get(0x140001030), [0x140001030])
        self.assertEqual(functions.get(0x140001040), [0x140001040])


class UnboundedPointerTableTest(unittest.TestCase):
    def test_a_call_through_a_function_pointer_table_is_no_switch(self):
        # call_any: lea rdx, [rip + table]; jmp qword ptr [rdx + rax*8], nothing bounds rax
        _, functions = _disassemble(SLOT_CALL_EXE)
        self.assertEqual(functions[0x140001040], [0x140001040])
        for start in (0x140001000, 0x140001010, 0x140001020, 0x140001030):
            self.assertEqual(functions.get(start), [start])


if __name__ == "__main__":
    unittest.main()
