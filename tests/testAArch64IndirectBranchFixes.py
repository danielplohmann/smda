"""AArch64 indirect branches and call fall-throughs, on images clang and lld built.

Both images are small static ELFs, kept here zlib-compressed and base64-encoded.

`slots.elf`, from `clang --target=aarch64-linux-gnu -O2 -fno-pic -nostdlib -static
-fuse-ld=lld -Wl,--strip-all`:

    typedef int (*fn)(int);
    __attribute__((noinline)) int f0(int x){ return x * 3 + 1; }
    __attribute__((noinline)) int f1(int x){ return x ^ 0x55; }
    __attribute__((noinline)) int f2(int x){ return x - 7; }
    __attribute__((noinline)) int f3(int x){ return x << 2; }
    /* a writable slot array, like a vtable or a callback table, at the start of its page */
    fn slots[4] __attribute__((aligned(4096))) = { f0, f1, f2, f3 };
    __attribute__((noinline)) int through_slot(int x){ return slots[0](x); }
    void _start(void){ volatile int r = through_slot(2); for(;;); }

`nop_start.elf`, from `clang --target=aarch64-linux-gnu -c` and `ld.lld -static`:

    .text
    .globl _start
    .type _start,%function
    _start:
        bl caller
        b .
    .globl caller
    .type caller,%function
    caller:
        stp x29, x30, [sp, #-16]!
        mov x29, sp
        bl helper
        nop
        nop
        ldp x29, x30, [sp], #16
        ret
    .globl helper
    .type helper,%function
    helper:
        mov x0, #1
        ret
    .globl dies
    .type dies,%function
    dies:
        stp x29, x30, [sp, #-16]!
        bl helper
        nop
    .p2align 4
    .globl nop_first
    .type nop_first,%function
    nop_first:
        nop
        mov x0, #42
        ret
    .data
    .p2align 3
    mid_pointer: .quad caller+16
"""

import base64
import os
import tempfile
import unittest
import zlib

from capstone import CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN, Cs

from smda.aarch64.analyzers import AArch64JumpTableAnalyzer
from smda.Disassembler import Disassembler
from smda.SmdaConfig import SmdaConfig

SLOTS_ELF = (
    "eNrtWE1oE0EUfrOJ7aJBIlQoVJtpTwp1NXoJ2kPU+oMGSVMLgoeQdNcmmGxksytFIwZE6FFPXlQ8eNCbNz14ELzkKkhP"
    "PfQiePTgpWCJbzZvmt2xPQieZD6Y/fa9fd+8N7NzmffwQuGiwRhIGPAehPXDmArtPPnfpbdD0JeDUXya+BxBOxmJywOP"
    "8SpNLdmkOEa6IXiMPxoQ44Fi8NwT+z4V4yJFF+FPnagV5DrS0zHmShVSV/zm26LODap/g/EYz1K0ZLmmedSNwN8jSaNH"
    "+XqUR/I4xY0r+ZK0twkcl64twsHjDxZulhuP2UTizCytfR3XdB35O3IN+SdyB/kX8hMxB56D12JLkD/IbZK7ca8ErDPJ"
    "JlKZ0Cfyd1GXisTN4FhRfOJc3EGfGfGJGmzFJ+q5EdEewtEJ/yML32FuP7+cOpx+abzYPjZmEvbhYTjwKVFee7O3W0LP"
    "FfGOgvmQ/ckFwat4fBnLb3LIrPUfwZet++zt1nl4moduabPff/bqc0Ysdww0NDQ0NDQ0NDQ0NDT+Y8h7c4/4K/E6MSxW"
    "A9cP+FKj4i7zu47Xrrdcns1ZWesUP5INwq/Zo1Cou7cd7zSn8EJhjoIALLflO9ayG1jVoN6wj9VtsJxa+ZZXaTrlmu0N"
    "LbB8Z8UHy674FbCWWs2m46LZrrV9z69U/8V6xbV6NOxzqPfr+L0alPu1xBjNIfXDfkC8D7CbflrRc4MTD+znSryp2DPR"
    "Xkas/6H2PXbOf5L0CVD7IGr/Q2kAEHKkP6GEcYo7t8N+R/lsNHcEVdJf3UUv8RsN7oJh"
)

NOP_START_ELF = (
    "eNqrd/VxY2JkZIABJobtDCBeAqMimO8AFVdghisBilkwsAJJdiDJBuSzIKlzYFBAoSWgRsNoDqg6Rqg+BFBAoSOg6iPg"
    "TmOEk6xg90FEYe6E0T5Q1T4MmPpAbt0A1beBUQmFhrmLA01f4NOSFDYG8gETA8MUICXyt3r/yr/MDBOBbp8ir8B8FYT/"
    "Vh9ccYA5/poCQ8MlEA1W8///dJg8DDuwQuRB5lXA/JmZl51aZKUQmlSaV1Kq4OPjomBooWeoZ0zAPbDQgIUXDLBBXQsL"
    "DxgQwiEuDpbDNEcOKp6BJq4KFW9BE9eBivegiRtCxRegiTPolaRWlDDopSSWJDLoJefn5qbmAbnFlbkliUlAOqO4pAjC"
    "gtAMKhV6Bgy5mSnxBfmZeSWpRQwqKXqGDPHFJYlFJQzJiTk5QKGM1JwCIJWSmVrMkJdfEJ+WWVRcwkAVwIiU9lDTK3o6"
    "hQABND47VD8s+yHSLXp6xc7nheo3QBPfAdUvhTV9IGgxSBrGADegCm4gpR8WJPslkNIDMxb9G6CGGuCwHwY0cOh/ANVv"
    "TUA/APJzZUU="
)


def _disassemble(blob):
    with tempfile.TemporaryDirectory() as directory:
        path = os.path.join(directory, "image.elf")
        with open(path, "wb") as handle:
            handle.write(zlib.decompress(base64.b64decode("".join(blob))))
        disassembler = Disassembler(SmdaConfig())
        report = disassembler.disassembleFile(path)
    return disassembler, report


class _State:
    def __init__(self, instructions):
        self.instructions = instructions
        self.data_refs = []

    def backtrackInstructions(self, addr_from, num_instructions):
        return [ins for ins in self.instructions if ins[0] < addr_from][-num_instructions:]

    def addDataRef(self, from_addr, to_addr, size=1, is_table=False):
        self.data_refs.append((from_addr, to_addr))


class UnindexedSlotLoadTest(unittest.TestCase):
    """`ldr x1, [x8, #off]; br x1` reads one pointer: a slot, not a table to walk."""

    @classmethod
    def setUpClass(cls):
        cls.disassembler, cls.report = _disassemble(SLOTS_ELF)

    def test_a_branch_through_one_slot_has_no_table_targets(self):
        # through_slot: adrp x8, slots; ldr x1, [x8]; br x1 - the slot array holds f0..f3,
        # which a table walk reads as four cases of through_slot
        backend = self.disassembler.disassembler
        capstone = Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)
        code = self.report.getFunction(0x2102E4)
        self.assertIsNotNone(code)
        raw = backend.disassembly.getRawBytes(0x2102E4 - backend.disassembly.binary_info.base_addr, 12)
        instructions = [(i.address, i.size, i.mnemonic, i.op_str, i.bytes) for i in capstone.disasm(raw, 0x2102E4)]
        self.assertEqual([i[2] for i in instructions], ["adrp", "ldr", "br"])
        analyzer = AArch64JumpTableAnalyzer(backend)
        self.assertEqual(analyzer._contextTargets(instructions[-1], _State(instructions)), [])


class NopPrefixedFunctionStartTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        _, report = _disassemble(NOP_START_ELF)
        cls.report = report
        cls.functions = {f.offset: sorted(f.blocks) for f in report.getFunctions()}

    def test_a_symbol_that_starts_with_a_nop_ends_the_padding_walk(self):
        # dies: bl helper; nop; nop; nop, then nop_first at 0x2101a0 starts with a nop of
        # its own; walking every nop lands past its entry and leaves it inside dies
        self.assertIn(0x2101A0, self.functions)
        self.assertEqual(self.functions[0x21018C], [0x21018C])

    def test_a_data_pointer_at_a_nop_does_not_split_the_caller(self):
        # mid_pointer holds caller+16, the second nop after bl helper, which is a candidate
        # but no symbol: caller keeps running to its ret
        # (a guard: master already gets this right, a stop on any candidate would not)
        self.assertNotIn(0x210178, self.functions)
        self.assertEqual(self.functions[0x210168], [0x210168])
        # stp, mov, bl, nop, nop, ldp, ret
        self.assertEqual(self.report.getFunction(0x210168).num_instructions, 7)


if __name__ == "__main__":
    unittest.main()
