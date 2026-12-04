"""Function boundaries on x86/x64 images that clang and lld built.

The images are kept zlib-compressed and base64-encoded.

`trap.elf`, `clang -O2 -fno-pic -nostdlib -static -fuse-ld=lld -Wl,--strip-all`:

    __attribute__((noinline)) int checked_div(int a, int b) { if (b == 0) __builtin_trap(); return a / b; }
    __attribute__((noinline)) int after_trap(int x) { return x * 7 + 3; }
    void _start(void) { volatile int r = checked_div(10, 2); r += after_trap(r); for (;;); }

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


if __name__ == "__main__":
    unittest.main()
