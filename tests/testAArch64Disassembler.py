#!/usr/bin/python
"""Golden tests for the AArch64 backend (issue #2: arch-agnostic CFG engine).

Two synthetic functions exercise the full pipeline without committing a binary
fixture:

    f1 @ 0x401000:  stp x29, x30, [sp, #-16]!   ; frame-record prologue
                    bl  0x401010                ; direct call into f2
                    ldp x29, x30, [sp], #16
                    ret
    f2 @ 0x401010:  cbz x0, 0x401018            ; conditional branch
                    mov x0, #1
                    ret

Encodings were verified against capstone (CS_ARCH_ARM64). The ELF case is built
in-memory and exercised through FileLoader(map_file=True) per the repo's ELF
metadata testing convention.
"""

import hashlib
import struct
import unittest
from pathlib import Path
from types import SimpleNamespace

import lief
from capstone.arm64 import ARM64_OP_IMM, ARM64_OP_MEM

from smda.aarch64.AArch64Backend import AArch64Backend, _dataRefImmediatesFromWord
from smda.aarch64.AArch64CapstoneVerification import is_control_flow_mnemonic
from smda.aarch64.AArch64InstructionEscaper import AArch64InstructionEscaper
from smda.aarch64.definitions import (
    EXCEPTION_RETURN_INS,
    adr_pc_value,
    adrp_page_value,
    is_conditional_branch,
    is_trap,
)
from smda.aarch64.FunctionCandidateManager import FunctionCandidateManager
from smda.common.BinaryInfo import BinaryInfo
from smda.common.SmdaReport import SmdaReport
from smda.Disassembler import Disassembler
from smda.DisassemblyResult import DisassemblyResult
from smda.SmdaConfig import SmdaConfig
from smda.utility.ElfFileLoader import ElfFileLoader
from smda.utility.FileLoader import FileLoader

BASE = 0x401000
AARCH64_STATIC_FIXTURE = "aarch64_static_xored"
AARCH64_STATIC_SHA256 = "90e3b997161e33c6485b48182073a864dd3d0775ab96cadbf1b7c9dd4821c6d1"
AARCH64_SWITCH_MACHO_O0_FIXTURE = "aarch64_switch_macho_O0_xored"
AARCH64_SWITCH_MACHO_O0_SHA256 = "88c572af2cf9373d897162cb984bded1deb647639453144b4b103fb9c3a91cca"
AARCH64_SWITCH_MACHO_O0_SIZE = 33648


def _load_xored_fixture(fixture_name):
    data = (Path(__file__).resolve().parent / fixture_name).read_bytes()
    return bytes(byte ^ (index % 256) for index, byte in enumerate(data))


# little-endian 32-bit AArch64 encodings (verified via capstone disasm)
FIXTURE_WORDS = [
    0xA9BF7BFD,  # 0x401000  stp x29, x30, [sp, #-16]!
    0x94000003,  # 0x401004  bl  0x401010
    0xA8C17BFD,  # 0x401008  ldp x29, x30, [sp], #16
    0xD65F03C0,  # 0x40100c  ret
    0xB4000040,  # 0x401010  cbz x0, 0x401018
    0xD2800020,  # 0x401014  mov x0, #1
    0xD65F03C0,  # 0x401018  ret
]


def _fixture_code():
    return b"".join(w.to_bytes(4, "little") for w in FIXTURE_WORDS)


def _encode_b(source, target):
    return 0x14000000 | (((target - source) // 4) & 0x03FFFFFF)


def _encode_bl(source, target):
    return 0x94000000 | (((target - source) // 4) & 0x03FFFFFF)


def _build_aarch64_elf(code, base=0x400000, vaddr=0x401000):
    """Minimal little-endian ELF64/AArch64 object with one R+X PT_LOAD segment and sections."""
    em_aarch64, ehsize, phentsize, shentsize = 183, 64, 56, 64
    shstrtab = b"\x00.text\x00.shstrtab\x00"
    name_text = shstrtab.index(b".text")
    name_str = shstrtab.index(b".shstrtab")

    text_off = ehsize + phentsize
    shstr_off = text_off + len(code)
    sh_off = shstr_off + len(shstrtab)

    ehdr = struct.pack(
        "<16sHHIQQQIHHHHHH",
        b"\x7fELF\x02\x01\x01" + b"\x00" * 9,  # ELFCLASS64, ELFDATA2LSB, EV_CURRENT
        2,  # e_type = ET_EXEC
        em_aarch64,  # e_machine = EM_AARCH64
        1,  # e_version
        vaddr,  # e_entry
        ehsize,  # e_phoff
        sh_off,  # e_shoff
        0,  # e_flags
        ehsize,  # e_ehsize
        phentsize,  # e_phentsize
        1,  # e_phnum
        shentsize,  # e_shentsize
        3,  # e_shnum
        2,  # e_shstrndx
    )
    phdr = struct.pack(
        "<IIQQQQQQ",
        1,  # p_type = PT_LOAD
        5,  # p_flags = R+X
        0,  # p_offset
        base,  # p_vaddr
        base,  # p_paddr
        sh_off,  # p_filesz
        sh_off,  # p_memsz
        0x1000,  # p_align
    )

    def shdr(name, sh_type, flags, addr, offset, size, align, entsize):
        return struct.pack("<IIQQQQIIQQ", name, sh_type, flags, addr, offset, size, 0, 0, align, entsize)

    section_headers = (
        shdr(0, 0, 0, 0, 0, 0, 0, 0)  # SHT_NULL
        + shdr(name_text, 1, 0x6, vaddr, text_off, len(code), 4, 0)  # PROGBITS, ALLOC|EXECINSTR
        + shdr(name_str, 3, 0, 0, shstr_off, len(shstrtab), 1, 0)  # STRTAB
    )
    return ehdr + phdr + code + shstrtab + section_headers


def _build_aarch64_elf_with_init_array(text, init_pointers, base=0x400000, text_va=0x401000, declared_init_size=None):
    """ELF64/AArch64 object carrying an .init_array of function pointers.

    Builds a section header table (.text exec + .init_array + .shstrtab) plus a
    single covering PT_LOAD, so the loader exposes sections and the candidate
    manager can read the .init_array entries. `declared_init_size` overrides the
    section header's sh_size without changing the bytes actually present, which is
    how a damaged or hostile container describes an extent the image does not hold.
    """
    em_aarch64, ehsize, phentsize, shentsize = 183, 64, 56, 64
    shstrtab = b"\x00.text\x00.init_array\x00.shstrtab\x00"
    name_text = shstrtab.index(b".text")
    name_init = shstrtab.index(b".init_array")
    name_str = shstrtab.index(b".shstrtab")
    init_data = b"".join(struct.pack("<Q", p) for p in init_pointers)

    text_off = ehsize + phentsize
    init_off = text_off + len(text)
    shstr_off = init_off + len(init_data)
    sh_off = shstr_off + len(shstrtab)
    init_va = text_va + len(text)

    ehdr = struct.pack(
        "<16sHHIQQQIHHHHHH",
        b"\x7fELF\x02\x01\x01" + b"\x00" * 9,
        2,  # ET_EXEC
        em_aarch64,
        1,
        text_va,  # e_entry
        ehsize,  # e_phoff
        sh_off,  # e_shoff
        0,
        ehsize,
        phentsize,
        1,  # e_phnum
        shentsize,
        4,  # e_shnum
        3,  # e_shstrndx
    )
    phdr = struct.pack("<IIQQQQQQ", 1, 5, 0, base, base, sh_off, sh_off, 0x1000)

    def shdr(name, sh_type, flags, addr, offset, size, align, entsize):
        return struct.pack("<IIQQQQIIQQ", name, sh_type, flags, addr, offset, size, 0, 0, align, entsize)

    section_headers = (
        shdr(0, 0, 0, 0, 0, 0, 0, 0)  # SHT_NULL
        + shdr(name_text, 1, 0x6, text_va, text_off, len(text), 4, 0)  # PROGBITS, ALLOC|EXECINSTR
        + shdr(  # INIT_ARRAY, ALLOC|WRITE
            name_init,
            14,
            0x3,
            init_va,
            init_off,
            len(init_data) if declared_init_size is None else declared_init_size,
            8,
            8,
        )
        + shdr(name_str, 3, 0, 0, shstr_off, len(shstrtab), 1, 0)  # STRTAB
    )
    return ehdr + phdr + text + init_data + shstrtab + section_headers


class TestAArch64Disassembler(unittest.TestCase):
    def _disassemble_fixture(self):
        config = SmdaConfig()
        config.WITH_STRINGS = False
        code = _fixture_code()
        disasm = Disassembler(config, backend="aarch64")
        return disasm.disassembleBuffer(
            code,
            base_addr=BASE,
            bitness=64,
            code_areas=[[BASE, BASE + len(code)]],
            architecture="aarch64",
        )

    def test_recovers_both_functions(self):
        report = self._disassemble_fixture()
        self.assertEqual(report.status, "ok")
        self.assertEqual(report.architecture, "aarch64")
        self.assertEqual(report.bitness, 64)
        self.assertEqual({f.offset for f in report.getFunctions()}, {0x401000, 0x401010})

    def test_call_does_not_split_block_and_records_edge(self):
        report = self._disassemble_fixture()
        f1 = report.getFunction(0x401000)
        # the bl must NOT terminate the basic block: f1 is a single block of 4 ins
        self.assertEqual(f1.num_blocks, 1)
        self.assertEqual(f1.num_instructions, 4)
        # the call edge 0x401004 -> 0x401010 is recorded
        self.assertIn(0x401010, f1.outrefs[0x401004])
        # ... and f2 sees the inbound reference
        self.assertIn(0x401004, report.getFunction(0x401010).inrefs)

    def test_conditional_branch_has_two_successors(self):
        report = self._disassemble_fixture()
        f2 = report.getFunction(0x401010)
        self.assertEqual(f2.num_blocks, 3)
        blocks = {b.offset: b for b in f2.getBlocks()}
        self.assertEqual(set(blocks), {0x401010, 0x401014, 0x401018})
        # cbz x0, 0x401018 -> taken (0x401018) + fall-through (0x401014)
        self.assertEqual(set(blocks[0x401010].getSuccessors()), {0x401014, 0x401018})

    def test_returns_terminate_functions(self):
        report = self._disassemble_fixture()
        mnemonics = {ins.offset: ins.mnemonic for f in report.getFunctions() for ins in f.getInstructions()}
        self.assertEqual(mnemonics[0x40100C], "ret")
        self.assertEqual(mnemonics[0x401018], "ret")


class TestAArch64AuthenticatedReturns(unittest.TestCase):
    def _disassemble_words(self, words):
        config = SmdaConfig()
        config.WITH_STRINGS = False
        code = b"".join(w.to_bytes(4, "little") for w in words)
        return Disassembler(config, backend="aarch64").disassembleBuffer(
            code,
            base_addr=BASE,
            bitness=64,
            code_areas=[[BASE, BASE + len(code)]],
            architecture="aarch64",
        )

    def _assert_pac_return_terminates_before_next_prologue(self, return_word, return_mnemonic):
        report = self._disassemble_words(
            [
                0xD503233F,  # paciasp
                0xD2800020,  # mov x0, #1
                return_word,
                0xD503233F,  # paciasp
                0xD2800040,  # mov x0, #2
                0xD65F03C0,  # ret
            ]
        )
        self.assertEqual(report.status, "ok")
        self.assertEqual({f.offset for f in report.getFunctions()}, {BASE, BASE + 0xC})

        first_function = report.getFunction(BASE)
        second_function = report.getFunction(BASE + 0xC)
        self.assertEqual(
            [ins.mnemonic for ins in first_function.getInstructions()], ["paciasp", "mov", return_mnemonic]
        )
        self.assertEqual([ins.mnemonic for ins in second_function.getInstructions()], ["paciasp", "mov", "ret"])

    def test_retaa_terminates_before_next_pac_prologue(self):
        self._assert_pac_return_terminates_before_next_prologue(0xD65F0BFF, "retaa")

    def test_retab_terminates_before_next_pac_prologue(self):
        self._assert_pac_return_terminates_before_next_prologue(0xD65F0FFF, "retab")

    def test_svc_remains_sequential(self):
        report = self._disassemble_words(
            [
                0xD503233F,  # paciasp
                0xD4000001,  # svc #0
                0xD2800020,  # mov x0, #1
                0xD65F03C0,  # ret
            ]
        )
        self.assertEqual(report.status, "ok")
        function = report.getFunction(BASE)
        self.assertEqual(function.num_blocks, 1)
        self.assertEqual([ins.mnemonic for ins in function.getInstructions()], ["paciasp", "svc", "mov", "ret"])


class TestAArch64PacAndAlwaysBranches(unittest.TestCase):
    """PAC branch families and always-true conditional branches.

    Verified live against capstone 5.0.7: braa/brab/braaz/brabz are indirect jumps
    (must end a block), blraa/blrab/blraaz/blrabz are indirect calls (must fall
    through), b.al/b.nv always branch (no live fall-through), and eret returns from
    an exception level (must terminate)."""

    def _disassemble_words(self, words):
        config = SmdaConfig()
        config.WITH_STRINGS = False
        code = b"".join(w.to_bytes(4, "little") for w in words)
        return Disassembler(config, backend="aarch64").disassembleBuffer(
            code,
            base_addr=BASE,
            bitness=64,
            code_areas=[[BASE, BASE + len(code)]],
            architecture="aarch64",
        )

    def test_pac_indirect_branch_terminates_block(self):
        # braa x1, x0 is an indirect jump: it ends the function, so the paciasp that
        # follows is recovered as a separate function (not booked into the first).
        report = self._disassemble_words(
            [
                0xD503233F,  # paciasp
                0xD2800020,  # mov x0, #1
                0xD71F0820,  # braa x1, x0   (indirect jump)
                0xD503233F,  # paciasp
                0xD2800040,  # mov x0, #2
                0xD65F03C0,  # ret
            ]
        )
        self.assertEqual(report.status, "ok")
        self.assertEqual({f.offset for f in report.getFunctions()}, {BASE, BASE + 0xC})
        self.assertEqual(
            [ins.mnemonic for ins in report.getFunction(BASE).getInstructions()],
            ["paciasp", "mov", "braa"],
        )

    def test_pac_indirect_call_falls_through(self):
        # blraa x1, x0 is an indirect call: it must NOT end the block, so the whole
        # routine stays a single function with the post-call instructions booked.
        report = self._disassemble_words(
            [
                0xD503233F,  # paciasp
                0xD73F0820,  # blraa x1, x0  (indirect call)
                0xD2800020,  # mov x0, #1
                0xD65F03C0,  # ret
            ]
        )
        self.assertEqual(report.status, "ok")
        self.assertEqual({f.offset for f in report.getFunctions()}, {BASE})
        function = report.getFunction(BASE)
        self.assertEqual(function.num_blocks, 1)
        self.assertEqual(
            [ins.mnemonic for ins in function.getInstructions()],
            ["paciasp", "blraa", "mov", "ret"],
        )

    def test_always_branch_has_no_fallthrough(self):
        # b.al is spelled b.<cond> but always branches: the instruction it skips over
        # (the would-be fall-through) must NOT be booked into the function.
        report = self._disassemble_words(
            [
                0xD503233F,  # 0x401000 paciasp
                0x5400004E,  # 0x401004 b.al 0x40100c
                0xD2800060,  # 0x401008 mov x0, #3  (unreachable fall-through)
                0xD65F03C0,  # 0x40100c ret
            ]
        )
        self.assertEqual(report.status, "ok")
        instruction_offsets = [ins.offset for ins in report.getFunction(BASE).getInstructions()]
        self.assertEqual(instruction_offsets, [BASE, BASE + 0x4, BASE + 0xC])
        self.assertNotIn(BASE + 0x8, instruction_offsets)

    def test_exception_return_terminates_block(self):
        # eret returns from an exception level and carries no capstone groups; it must
        # still terminate the function like ret.
        report = self._disassemble_words(
            [
                0xD503233F,  # paciasp
                0xD2800020,  # mov x0, #1
                0xD69F03E0,  # eret
                0xD503233F,  # paciasp
                0xD2800040,  # mov x0, #2
                0xD65F03C0,  # ret
            ]
        )
        self.assertEqual(report.status, "ok")
        self.assertEqual({f.offset for f in report.getFunctions()}, {BASE, BASE + 0xC})
        self.assertEqual(
            [ins.mnemonic for ins in report.getFunction(BASE).getInstructions()],
            ["paciasp", "mov", "eret"],
        )


class TestAArch64HintedConditionalBranch(unittest.TestCase):
    """FEAT_HBC's hinted conditional branch bc.<cond> (ARMv8.8/9.3).

    Capstone decodes bc.eq/bc.ne/... distinctly from b.eq/b.ne/... (mnemonic
    prefix "bc." instead of "b."), with the encoding differing only in bit 4
    (o1/hint bit). Every "is this a conditional branch" check in the AArch64
    backend must recognize both prefixes, and the raw-encoding gap-scan mask
    must match bit 4 set or unset. Verified live against capstone 5.0.7:
    bytes 10 00 00 54 decode to mnemonic 'bc.eq', op_str '#0x401000', groups [].
    """

    @staticmethod
    def _encode_bc_cond(source, target, cond, hint=1):
        imm19 = ((target - source) // 4) & 0x7FFFF
        return 0x54000000 | (imm19 << 5) | (hint << 4) | cond

    def _disassemble_words(self, words, oep=None):
        config = SmdaConfig()
        config.WITH_STRINGS = False
        code = b"".join(w.to_bytes(4, "little") for w in words)
        return Disassembler(config, backend="aarch64").disassembleBuffer(
            code,
            base_addr=BASE,
            bitness=64,
            code_areas=[[BASE, BASE + len(code)]],
            oep=oep,
            architecture="aarch64",
        )

    def test_is_control_flow_mnemonic_recognizes_bc_cond_forms(self):
        for mnemonic in ("bc.eq", "bc.ne", "bc.al", "bc.nv", "bc.gt"):
            self.assertTrue(is_control_flow_mnemonic(mnemonic), mnemonic)

    def test_is_conditional_branch_matches_hinted_encoding(self):
        # bc.eq: bit 4 (hint/o1) is set, distinguishing it from plain b.eq.
        word = self._encode_bc_cond(BASE, BASE + 0xC, cond=0x0, hint=1)
        self.assertEqual(word, 0x54000070)
        self.assertTrue(is_conditional_branch(word))
        # This is exactly the bit-4-set case the pre-fix BCOND_MASK (0xFF000010,
        # which required bit 4 clear) excluded: confirm the bit really is set,
        # i.e. the old mask would have missed this word.
        self.assertNotEqual(word & 0xFF000010, 0x54000000)
        self.assertEqual(word & 0x10, 0x10)

    def test_conditional_branch_has_two_successors(self):
        # mirrors TestAArch64Disassembler.test_conditional_branch_has_two_successors,
        # substituting bc.eq (hinted) for cbz.
        target = BASE + 0xC
        report = self._disassemble_words(
            [
                self._encode_bc_cond(BASE, target, cond=0x0),  # bc.eq 0x40100c
                0xD2800020,  # 0x401004 mov x0, #1
                0xD65F03C0,  # 0x401008 ret
                0xD65F03C0,  # 0x40100c ret
            ],
            oep=0,
        )
        self.assertEqual(report.status, "ok")
        function = report.getFunction(BASE)
        self.assertEqual(function.num_blocks, 3)
        blocks = {b.offset: b for b in function.getBlocks()}
        self.assertEqual(set(blocks), {BASE, BASE + 0x4, target})
        # bc.eq #0x40100c -> taken (target) + fall-through (BASE + 0x4)
        self.assertEqual(set(blocks[BASE].getSuccessors()), {BASE + 0x4, target})

    def test_bc_always_branch_has_no_fallthrough(self):
        # bc.al always branches (like b.al): the skipped-over fall-through
        # instruction must NOT be booked into the function.
        report = self._disassemble_words(
            [
                0xD503233F,  # 0x401000 paciasp
                self._encode_bc_cond(BASE + 0x4, BASE + 0xC, cond=0xE),  # 0x401004 bc.al 0x40100c
                0xD2800060,  # 0x401008 mov x0, #3  (unreachable fall-through)
                0xD65F03C0,  # 0x40100c ret
            ]
        )
        self.assertEqual(report.status, "ok")
        instruction_offsets = [ins.offset for ins in report.getFunction(BASE).getInstructions()]
        self.assertEqual(instruction_offsets, [BASE, BASE + 0x4, BASE + 0xC])
        self.assertNotIn(BASE + 0x8, instruction_offsets)

    def test_escaper_classifies_bc_cond_as_control_flow(self):
        target = BASE + 0xC
        report = self._disassemble_words(
            [
                self._encode_bc_cond(BASE, target, cond=0x0),  # bc.eq 0x40100c
                0xD2800020,  # mov x0, #1
                0xD65F03C0,  # ret
                0xD65F03C0,  # ret
            ],
            oep=0,
        )
        self.assertEqual(report.status, "ok")
        instruction = next(iter(report.getFunction(BASE).getInstructions()))
        self.assertEqual(instruction.mnemonic, "bc.eq")
        self.assertEqual(AArch64InstructionEscaper.escapeMnemonicForInstruction(instruction), "C")


class TestAArch64DrpsExceptionReturn(unittest.TestCase):
    """drps (Debug Restore PState) carries no capstone groups and 0 operands,
    same class as eret/brk/hlt/udf: it must be special-cased by mnemonic since
    capstone gives no group signal, and it transfers control to ELR_ELx."""

    def _disassemble_words(self, words):
        config = SmdaConfig()
        config.WITH_STRINGS = False
        code = b"".join(w.to_bytes(4, "little") for w in words)
        return Disassembler(config, backend="aarch64").disassembleBuffer(
            code,
            base_addr=BASE,
            bitness=64,
            code_areas=[[BASE, BASE + len(code)]],
            architecture="aarch64",
        )

    def test_drps_in_exception_return_ins(self):
        self.assertIn("drps", EXCEPTION_RETURN_INS)

    def test_is_control_flow_mnemonic_recognizes_drps(self):
        self.assertTrue(is_control_flow_mnemonic("drps"))

    def test_drps_terminates_block(self):
        # mirrors TestAArch64PacAndAlwaysBranches.test_exception_return_terminates_block,
        # substituting drps for eret.
        report = self._disassemble_words(
            [
                0xD503233F,  # paciasp
                0xD2800020,  # mov x0, #1
                0xD6BF03E0,  # drps
                0xD503233F,  # paciasp
                0xD2800040,  # mov x0, #2
                0xD65F03C0,  # ret
            ]
        )
        self.assertEqual(report.status, "ok")
        self.assertEqual({f.offset for f in report.getFunctions()}, {BASE, BASE + 0xC})
        self.assertEqual(
            [ins.mnemonic for ins in report.getFunction(BASE).getInstructions()],
            ["paciasp", "mov", "drps"],
        )


class TestAArch64BranchTarget(unittest.TestCase):
    """The branch destination is the LAST immediate operand (tbz/tbnz trap)."""

    def test_single_immediate_target(self):
        self.assertEqual(AArch64Backend._branchTarget("x0, #0x401018"), 0x401018)

    def test_last_immediate_wins_for_test_and_branch(self):
        # tbz <reg>, #<bit>, <target>: capstone renders the bit position before the
        # destination; taking the first immediate would mis-resolve the target.
        self.assertEqual(AArch64Backend._branchTarget("w0, #1, #0x401234"), 0x401234)
        self.assertEqual(AArch64Backend._branchTarget("w0, #0x1, #0x401234"), 0x401234)

    def test_indirect_branch_has_no_immediate_target(self):
        self.assertIsNone(AArch64Backend._branchTarget("x8"))


class TestAArch64PltResolution(unittest.TestCase):
    def _build_disassembler(self, prefixes=None):
        base = 0x400000
        plt = 0x402000
        got_slot = 0x403018
        mapped = bytearray(got_slot - base + 8)
        prefixes = prefixes or []
        plt_words = prefixes + [
            0xB0000010,  # adrp x16, #0x403000
            0xF9400E11,  # ldr x17, [x16, #0x18]
            0x91006210,  # add x16, x16, #0x18
            0xD61F0220,  # br x17
        ]
        for index, word in enumerate(plt_words):
            offset = plt - base + index * 4
            mapped[offset : offset + 4] = word.to_bytes(4, "little")

        binary_info = BinaryInfo(bytes(mapped))
        binary_info.base_addr = base
        binary_info.raw_data = b""
        binary_info._lief_binary = SimpleNamespace(
            sections=[SimpleNamespace(name=".plt", virtual_address=plt, size=len(plt_words) * 4)]
        )

        disassembly = DisassemblyResult()
        disassembly.binary_info = binary_info

        class FakeDisassembler:
            def __init__(self, disassembly_result):
                self.disassembly = disassembly_result
                self.api_targets = []
                self.call_targets = []

            def _handleApiTarget(self, from_addr, to_addr, dereferenced, slot=None):
                self.api_targets.append((from_addr, to_addr, dereferenced))
                self.disassembly.addImportSlot(slot, "GLIBC_2.2.5", "puts")
                return ("GLIBC_2.2.5", "puts")

            def _handleCallTarget(self, state, from_addr, to_addr):
                self.call_targets.append((from_addr, to_addr))

        return FakeDisassembler(disassembly), plt, got_slot

    def test_elf_loader_reports_plt_ranges(self):
        fake_elf = SimpleNamespace(
            sections=[
                SimpleNamespace(name=".text", virtual_address=0x401000, size=0x100),
                SimpleNamespace(name=".plt", virtual_address=0x402000, size=0x40),
            ]
        )
        self.assertEqual(ElfFileLoader.getPltRanges(b"", parsed=fake_elf), [(0x402000, 0x402040)])

    def test_aarch64_plt_stub_resolves_got_slot(self):
        fake_disassembler, plt, got_slot = self._build_disassembler()

        self.assertEqual(AArch64Backend._resolvePltGotSlot(fake_disassembler, plt), got_slot)

    def test_aarch64_plt_stub_resolves_after_bti_and_nop_prefixes(self):
        fake_disassembler, plt, got_slot = self._build_disassembler(
            prefixes=[
                0xD503245F,  # bti c
                0xD503201F,  # nop
            ]
        )

        self.assertEqual(AArch64Backend._resolvePltGotSlot(fake_disassembler, plt), got_slot)

    def test_bl_to_plt_stub_records_api_reference(self):
        fake_disassembler, plt, got_slot = self._build_disassembler()

        class FakeState:
            def __init__(self):
                self.leaf = True
                self.code_refs = []

            def setLeaf(self, value):
                self.leaf = value

            def addCodeRef(self, from_addr, to_addr, by_jump=False):
                self.code_refs.append((from_addr, to_addr, by_jump))

        state = FakeState()
        call_addr = BASE
        backend = AArch64Backend()
        backend.analyzeInstruction(fake_disassembler, (call_addr, 4, "bl", f"#0x{plt:x}"), state, None, call_addr)

        self.assertFalse(state.leaf)
        self.assertEqual(fake_disassembler.api_targets, [(call_addr, got_slot, got_slot)])
        self.assertEqual(fake_disassembler.call_targets, [])
        self.assertEqual(state.code_refs, [(call_addr, plt, False)])

    def test_analyzing_plt_stub_as_function_records_api_on_br(self):
        # When the PLT entry itself is recovered as a function, the terminal br
        # must attribute the GOT import (so isApiThunk can see the apiref).
        fake_disassembler, plt, got_slot = self._build_disassembler()
        br_addr = plt + 12  # adrp; ldr; add; br

        class FakeState:
            def __init__(self, start_addr):
                self.start_addr = start_addr
                self.sanely_ending = False
                self.next_reachable = True
                self.block_ending = False
                self.queue = []
                self.code_refs = []
                self.is_thunk_call = False

            def setSanelyEnding(self, value=True):
                self.sanely_ending = value

            def setNextInstructionReachable(self, value):
                self.next_reachable = value

            def setBlockEndingInstruction(self, value=True):
                self.block_ending = value

            def addBlockToQueue(self, addr):
                self.queue.append(addr)

            def addCodeRef(self, from_addr, to_addr, by_jump=False):
                self.code_refs.append((from_addr, to_addr, by_jump))

            def setThunkCall(self, value):
                self.is_thunk_call = value

        state = FakeState(plt)
        backend = AArch64Backend()
        backend.analyzeInstruction(fake_disassembler, (br_addr, 4, "br", "x17"), state, None, plt)

        self.assertEqual(fake_disassembler.api_targets, [(br_addr, got_slot, got_slot)])
        self.assertTrue(state.sanely_ending)
        self.assertFalse(state.next_reachable)
        self.assertTrue(state.block_ending)
        self.assertEqual(state.queue, [])
        self.assertEqual(state.code_refs, [])

    def test_uncond_branch_tailcall_to_plt_stub_records_api_reference(self):
        # A thin wrapper that tail-calls an import via a bare unconditional branch
        # (instead of "bl") must resolve through the same PLT/Mach-O-stub decode as
        # the bl-call case (sibling of PAT-SMDA-004, caught by the mandatory sweep).
        fake_disassembler, plt, got_slot = self._build_disassembler()
        fake_disassembler.tailcall_analyzer = SimpleNamespace(addJump=lambda *args, **kwargs: None)
        fake_disassembler.fc_manager = SimpleNamespace(getFunctionStartCandidates=lambda: set())

        class FakeState:
            def __init__(self, start_addr):
                self.start_addr = start_addr
                self.num_blocks_analyzed = 1
                self.sanely_ending = False
                self.code_refs = []

            def setSanelyEnding(self, value):
                self.sanely_ending = value

            def setNextInstructionReachable(self, value):
                pass

            def setBlockEndingInstruction(self, value):
                pass

            def addCodeRef(self, from_addr, to_addr, by_jump=False):
                self.code_refs.append((from_addr, to_addr, by_jump))

        branch_addr = BASE
        state = FakeState(branch_addr)
        backend = AArch64Backend()
        backend.analyzeInstruction(fake_disassembler, (branch_addr, 4, "b", f"#0x{plt:x}"), state, None, branch_addr)

        self.assertTrue(state.sanely_ending)
        self.assertEqual(fake_disassembler.api_targets, [(branch_addr, got_slot, got_slot)])
        self.assertEqual(state.code_refs, [(branch_addr, plt, True)])


class TestAArch64ApiThunkDetection(unittest.TestCase):
    """danielplohmann/smda#172: a function whose entire body is the canonical
    adrp; [add;] ldr; br GOT/API-import thunk (optionally nop/bti-prefixed) is
    flagged via state.setThunkCall(True), landing in disassembly.thunk_functions."""

    def _disassemble_words(self, words, oep=0):
        config = SmdaConfig()
        config.WITH_STRINGS = False
        code = b"".join(w.to_bytes(4, "little") for w in words)
        disassembler = Disassembler(config, backend="aarch64")
        report = disassembler.disassembleBuffer(
            code,
            base_addr=BASE,
            bitness=64,
            code_areas=[[BASE, BASE + len(code)]],
            oep=oep,
            architecture="aarch64",
        )
        return report, disassembler.disassembly

    def test_walk_got_thunk_three_instructions(self):
        words = [
            0x90000010,  # adrp x16, #0
            0xF9400210,  # ldr x16, [x16]
            0xD61F0200,  # br x16
        ]
        code = b"".join(w.to_bytes(4, "little") for w in words)
        binary_info = BinaryInfo(code)
        binary_info.base_addr = BASE
        fake_disassembler = SimpleNamespace(disassembly=SimpleNamespace(binary_info=binary_info))
        fake_disassembler.disassembly.isAddrWithinMemoryImage = lambda addr: BASE <= addr < BASE + len(code)

        result = AArch64Backend._walkGotThunk(fake_disassembler, BASE)

        self.assertIsNotNone(result)
        end_addr, _target = result
        self.assertEqual(end_addr, BASE + len(words) * 4)

    def test_three_instruction_thunk_is_flagged(self):
        report, disassembly = self._disassemble_words(
            [
                0x90000010,  # adrp x16, #0
                0xF9400210,  # ldr x16, [x16]
                0xD61F0200,  # br x16
            ]
        )
        self.assertEqual(report.status, "ok")
        self.assertIn(BASE, disassembly.thunk_functions)

    def test_four_instruction_thunk_with_add_is_flagged(self):
        report, disassembly = self._disassemble_words(
            [
                0x90000010,  # adrp x16, #0
                0x91000210,  # add x16, x16, #0
                0xF9400210,  # ldr x16, [x16]
                0xD61F0200,  # br x16
            ]
        )
        self.assertEqual(report.status, "ok")
        self.assertIn(BASE, disassembly.thunk_functions)

    def test_bti_prefixed_thunk_is_flagged(self):
        report, disassembly = self._disassemble_words(
            [
                0xD503245F,  # bti c
                0x90000010,  # adrp x16, #0
                0xF9400210,  # ldr x16, [x16]
                0xD61F0200,  # br x16
            ]
        )
        self.assertEqual(report.status, "ok")
        self.assertIn(BASE, disassembly.thunk_functions)

    def test_normal_function_with_more_than_thunk_body_is_not_flagged(self):
        # a real prologue precedes the adrp/ldr/br shape: not a thunk.
        report, disassembly = self._disassemble_words(
            [
                0xA9BF7BFD,  # stp x29, x30, [sp, #-16]!
                0x90000010,  # adrp x16, #0
                0xF9400210,  # ldr x16, [x16]
                0xD61F0200,  # br x16
            ]
        )
        self.assertEqual(report.status, "ok")
        self.assertNotIn(BASE, disassembly.thunk_functions)


class TestAArch64PrologueDiscovery(unittest.TestCase):
    """Frame-less prologues are discovered with no inbound call reference.

    Beyond the frame-record store (stp x29,x30) the scanner recognizes the
    callee-saved GPR-pair save (stp x{19..28},x{19..28},[sp,#-imm]!) and the
    link-register save (str x30,[sp,#-imm]!) — verified against capstone 5.0.7.
    Both functions below are reachable only via the prologue scan (no BL targets
    them), mirroring functions reached through pointer tables in real binaries.
    """

    def _disassemble_words(self, words):
        config = SmdaConfig()
        config.WITH_STRINGS = False
        code = b"".join(w.to_bytes(4, "little") for w in words)
        return Disassembler(config, backend="aarch64").disassembleBuffer(
            code,
            base_addr=BASE,
            bitness=64,
            code_areas=[[BASE, BASE + len(code)]],
            architecture="aarch64",
        )

    def test_calleesaved_and_lr_save_prologues_are_function_starts(self):
        report = self._disassemble_words(
            [
                0xA9BE53F3,  # 0x401000 stp x19, x20, [sp, #-0x20]!   (callee-saved pair)
                0x52800000,  # 0x401004 mov w0, #0
                0xA8C253F3,  # 0x401008 ldp x19, x20, [sp], #0x20
                0xD65F03C0,  # 0x40100c ret
                0xF81F0FFE,  # 0x401010 str x30, [sp, #-0x10]!        (link-register save)
                0x52800020,  # 0x401014 mov w0, #1
                0xF84107FE,  # 0x401018 ldr x30, [sp], #0x10
                0xD65F03C0,  # 0x40101c ret
            ]
        )
        self.assertEqual(report.status, "ok")
        self.assertEqual({f.offset for f in report.getFunctions()}, {BASE, BASE + 0x10})

    def test_pac_and_bti_entries_are_function_starts(self):
        report = self._disassemble_words(
            [
                0xD503231F,  # 0x401000 paciaz
                0x52800000,  # 0x401004 mov w0, #0
                0xD65F03C0,  # 0x401008 ret
                0xD503245F,  # 0x40100c bti c
                0x52800020,  # 0x401010 mov w0, #1
                0xD65F03C0,  # 0x401014 ret
                0xD503237F,  # 0x401018 pacibsp
                0x52800040,  # 0x40101c mov w0, #2
                0xD65F03C0,  # 0x401020 ret
            ]
        )
        self.assertEqual(report.status, "ok")
        self.assertEqual({f.offset for f in report.getFunctions()}, {BASE, BASE + 0xC, BASE + 0x18})

    def _btiPadOnly(self, pad, **overrides):
        """A landing pad reached only by an unresolved `br`, which is the corpus shape.

        A pad the engine can reach from inside a function is absorbed by the analysis whatever
        the prologue scan did, so it cannot show this rule doing anything. The pads that became
        false positives are the ones behind an indirect branch nothing resolves: no analysis
        covers them, and both the prologue scan and the gap scan then get a turn at booking
        them, which is why the rule lives in the predicate they share.
        """
        config = SmdaConfig()
        config.WITH_STRINGS = False
        for name, value in overrides.items():
            setattr(config, name, value)
        words = [
            0xD503233F,  # 0x401000 paciasp
            0xD61F0020,  # 0x401004 br x1        -- target unresolved
            pad,  # 0x401008 the landing pad under test
            0x52800020,  # 0x40100c mov w0, #1
            0xD65F03C0,  # 0x401010 ret
        ]
        code = b"".join(word.to_bytes(4, "little") for word in words)
        report = Disassembler(config, backend="aarch64").disassembleBuffer(
            code, base_addr=BASE, bitness=64, code_areas=[[BASE, BASE + len(code)]]
        )
        self.assertEqual(report.status, "ok")
        return {function.offset for function in report.getFunctions()}

    def test_a_jump_only_bti_pad_is_not_an_entry(self):
        """`bti j` permits a target reached by `br`, never by `blr`, so a call cannot land here.

        Asserted against the whole recovered set rather than the pad's absence. The first
        version of this checked only that `BASE + 0x8` was gone, and passed while the false
        positive moved four bytes to `BASE + 0xc` -- the scan refused the pad and then met its
        first body instruction, which is ordinary code and passes every remaining guard.
        """
        self.assertEqual({BASE}, self._btiPadOnly(0xD503249F))  # bti j

    def test_a_call_target_bti_pad_in_the_same_place_is_an_entry(self):
        # the other arm, so the pair fails if the rule is widened to every BTI form: the only
        # difference from the case above is C for J
        self.assertEqual({BASE, BASE + 0x8}, self._btiPadOnly(0xD503245F))  # bti c

    def test_a_call_and_jump_bti_pad_is_still_an_entry(self):
        # `bti jc` permits a call as well as a jump, so it says nothing against an entry
        self.assertEqual({BASE, BASE + 0x8}, self._btiPadOnly(0xD50324DF))  # bti jc

    def test_the_jump_only_pad_is_booked_again_with_the_flag_off(self):
        # the flag is what refuses it, not some other guard reached along the way, so deleting
        # the check makes the first test above fail rather than silently passing
        self.assertEqual({BASE, BASE + 0x8}, self._btiPadOnly(0xD503249F, USE_AARCH64_BTI_TARGET_TYPE=False))

    def test_the_body_of_a_refused_pad_is_not_promoted_in_its_place(self):
        """Refusing a pad has to move the scan past the block it labels, not past the pad.

        Pinned separately from the assertions above because it is the part that a
        set-equality check happens to cover rather than states: the pad's body is ordinary
        code, so one step past a refused pad puts the scan on an address every remaining
        guard accepts.
        """
        config = SmdaConfig()
        config.WITH_STRINGS = False
        manager = FunctionCandidateManager(config)
        words = [
            0xD503249F,  # 0x401000 bti j        -- the refused pad
            0x52800020,  # 0x401004 mov w0, #1   -- its body, which must not be reconsidered
            0x52800041,  # 0x401008 mov w1, #2
            0xD65F03C0,  # 0x40100c ret          -- the block ends here
            0xD503233F,  # 0x401010 paciasp      -- the next thing the scan may look at
        ]
        binary = b"".join(word.to_bytes(4, "little") for word in words)
        binary_info = BinaryInfo(binary)
        binary_info.base_addr = BASE
        binary_info.binary_size = len(binary)
        manager.disassembly = SimpleNamespace(binary_info=binary_info, code_map={}, functions={})

        self.assertEqual(BASE + 0x10, manager._endOfRefusedLandingPadRun(BASE))

    def test_a_trap_ends_the_pad_run_like_any_other_terminator(self):
        """`brk`, `hlt` and `udf` end a function in the backend, so they end this walk.

        Without them the skip reads past the trap to the next `ret` and swallows whatever
        lies between -- and what lies after a trap is exactly the unreferenced, gap-only
        routine this scan exists to reach, so the cost of getting it wrong is recall.
        """
        for name, trap in (("brk #1", 0xD4200020), ("hlt #1", 0xD4400020), ("udf #0x36", 0x00000036)):
            with self.subTest(terminator=name):
                config = SmdaConfig()
                config.WITH_STRINGS = False
                manager = FunctionCandidateManager(config)
                words = [
                    0xD503249F,  # 0x401000 bti j       -- the refused pad
                    0x52800020,  # 0x401004 mov w0, #1
                    trap,  # ......  0x401008 the trap, which ends the block
                    0xD503233F,  # 0x40100c paciasp     -- a gap-only routine the scan must reach
                    0x52800040,  # 0x401010 mov w0, #2
                    0xD65F03C0,  # 0x401014 ret
                ]
                binary = b"".join(word.to_bytes(4, "little") for word in words)
                binary_info = BinaryInfo(binary)
                binary_info.base_addr = BASE
                binary_info.binary_size = len(binary)
                manager.disassembly = SimpleNamespace(binary_info=binary_info, code_map={}, functions={})

                self.assertEqual(BASE + 0xC, manager._endOfRefusedLandingPadRun(BASE))

    def test_a_pad_run_with_no_terminator_in_reach_falls_back_to_one_step(self):
        # an unbounded skip on undecodable bytes would cost every function after it, which is
        # the failure mode a bad extent had in the x64 exception-directory rule
        config = SmdaConfig()
        config.WITH_STRINGS = False
        manager = FunctionCandidateManager(config)
        binary = b"".join((0x52800020).to_bytes(4, "little") for _ in range(0x200))
        binary_info = BinaryInfo(binary)
        binary_info.base_addr = BASE
        binary_info.binary_size = len(binary)
        manager.disassembly = SimpleNamespace(binary_info=binary_info, code_map={}, functions={})

        self.assertEqual(BASE + 4, manager._endOfRefusedLandingPadRun(BASE))

    def test_both_passes_that_book_a_pad_consult_the_same_rule(self):
        """The gap scan reaches these addresses too, and refuses them for the same reason.

        Asserted on the predicate rather than through a second fixture because the two callers
        differ only in which address they are standing on: a rule that lived in one of them
        would leave the other booking exactly what the first refused.
        """
        binary = b"".join(word.to_bytes(4, "little") for word in [0xD65F03C0, 0xD503249F])
        binary_info = BinaryInfo(binary)
        binary_info.base_addr = BASE
        manager = FunctionCandidateManager(SmdaConfig())
        manager.disassembly = SimpleNamespace(binary_info=binary_info, code_map={}, functions={})
        manager._candidate_offsets = set()

        # preceded by a `ret`, the boundary shape the surrounding checks read as an entry
        self.assertTrue(manager._isLikelyInteriorBtiCandidate(BASE + 4, 0xD503249F))
        self.assertFalse(manager._isLikelyInteriorBtiCandidate(BASE + 4, 0xD503245F))

    def test_the_flag_is_on_by_default(self):
        self.assertTrue(SmdaConfig().USE_AARCH64_BTI_TARGET_TYPE)

    def test_prologue_scan_skips_addresses_outside_code_areas(self):
        prologue = 0xA9BF7BFD.to_bytes(4, "little")
        binary_info = BinaryInfo(prologue * 2)
        binary_info.base_addr = BASE
        manager = FunctionCandidateManager(SmdaConfig())
        manager.disassembly = SimpleNamespace(
            binary_info=binary_info,
            analysis_timeout=False,
            code_map={},
        )
        manager.bitness = 64
        manager._code_areas = [[BASE + 4, BASE + 8]]
        manager.locatePrologueCandidates()
        self.assertNotIn(BASE, manager.candidates)
        self.assertIn(BASE + 4, manager.candidates)


class TestAArch64FunctionBoundaries(unittest.TestCase):
    def _disassemble_words(self, words, oep=None):
        config = SmdaConfig()
        config.WITH_STRINGS = False
        code = b"".join(w.to_bytes(4, "little") for w in words)
        return Disassembler(config, backend="aarch64").disassembleBuffer(
            code,
            base_addr=BASE,
            bitness=64,
            code_areas=[[BASE, BASE + len(code)]],
            oep=oep,
            architecture="aarch64",
        )

    def test_backward_direct_branch_is_tailcall_candidate(self):
        wrapper = BASE + 0x10
        report = self._disassemble_words(
            [
                0xD2800020,  # mov x0, #1
                0xD65F03C0,  # ret
                0xD503201F,  # nop
                0xD503201F,  # nop
                0xA9BF7BFD,  # stp x29, x30, [sp, #-16]!
                0x910003FD,  # mov x29, sp
                _encode_b(wrapper + 0x8, BASE),  # b 0x401000
            ]
        )
        self.assertEqual(report.status, "ok")
        self.assertEqual({f.offset for f in report.getFunctions()}, {BASE, wrapper})
        self.assertEqual([ins.offset for ins in report.getFunction(BASE).getInstructions()], [BASE, BASE + 4])
        self.assertEqual(
            [ins.offset for ins in report.getFunction(wrapper).getInstructions()], [wrapper, wrapper + 4, wrapper + 8]
        )

    def test_conditional_branch_to_prologue_like_block_stays_in_function(self):
        report = self._disassemble_words(
            [
                0xA9BF7BFD,  # stp x29, x30, [sp, #-16]!
                0x35000060,  # cbnz w0, 0x401010
                0x52800000,  # mov w0, #0
                0xD65F03C0,  # ret
                0xA9BF7BFD,  # stp x29, x30, [sp, #-16]!
                0x910003FD,  # mov x29, sp
                0xA8C17BFD,  # ldp x29, x30, [sp], #16
                0xD65F03C0,  # ret
            ]
        )
        self.assertEqual(report.status, "ok")
        self.assertEqual({f.offset for f in report.getFunctions()}, {BASE})
        function = report.getFunction(BASE)
        self.assertEqual(function.num_blocks, 3)
        self.assertEqual(
            {block.offset for block in function.getBlocks()},
            {BASE, BASE + 0x8, BASE + 0x10},
        )

    def test_bti_landing_pad_inside_function_does_not_split(self):
        report = self._disassemble_words(
            [
                0xD503233F,  # 0x401000 paciasp
                0x35000060,  # 0x401004 cbnz w0, 0x401010
                0x52800021,  # 0x401008 mov w1, #1
                0xD503245F,  # 0x40100c bti c
                0x52800000,  # 0x401010 mov w0, #0
                0xD65F03C0,  # 0x401014 ret
            ]
        )
        self.assertEqual(report.status, "ok")
        self.assertEqual({f.offset for f in report.getFunctions()}, {BASE})
        function = report.getFunction(BASE)
        self.assertEqual(function.num_blocks, 3)
        self.assertEqual(
            {block.offset for block in function.getBlocks()},
            {BASE, BASE + 0x8, BASE + 0x10},
        )
        self.assertIsNone(report.getFunction(BASE + 0xC))

    def test_short_no_frame_branch_stub_promotes_target(self):
        target = BASE + 0x80
        report = self._disassemble_words(
            [
                0x52800001,  # mov w1, #0
                _encode_b(BASE + 4, target),  # b 0x401080
                *([0xD503201F] * 30),  # alignment / padding gap
                0xD2800020,  # mov x0, #1
                0xD65F03C0,  # ret
            ],
            oep=0,
        )
        self.assertEqual(report.status, "ok")
        self.assertEqual({f.offset for f in report.getFunctions()}, {BASE, target})
        self.assertEqual([ins.offset for ins in report.getFunction(BASE).getInstructions()], [BASE, BASE + 4])
        self.assertEqual([ins.offset for ins in report.getFunction(target).getInstructions()], [target, target + 4])

    def test_nearby_no_frame_branch_stays_in_function(self):
        target = BASE + 0x10
        report = self._disassemble_words(
            [
                0x52800001,  # mov w1, #0
                _encode_b(BASE + 4, target),  # b 0x401010
                0xD503201F,  # nop
                0xD503201F,  # nop
                0xA9005013,  # stp x19, x20, [x0]
                0xD2800020,  # mov x0, #1
                0xD65F03C0,  # ret
            ],
            oep=0,
        )
        self.assertEqual(report.status, "ok")
        self.assertEqual({f.offset for f in report.getFunctions()}, {BASE})
        self.assertEqual(
            [block.offset for block in report.getFunction(BASE).getBlocks()],
            [BASE, target],
        )

    def test_call_fallthrough_padding_before_prologue_terminates_function(self):
        second = BASE + 0x10
        report = self._disassemble_words(
            [
                0xA9BF7BFD,  # stp x29, x30, [sp, #-16]!
                _encode_bl(BASE + 4, BASE),  # bl 0x401000
                0xD503201F,  # nop
                0xD503201F,  # nop
                0xA9BF7BFD,  # stp x29, x30, [sp, #-16]!
                0x910003FD,  # mov x29, sp
                0xA8C17BFD,  # ldp x29, x30, [sp], #16
                0xD65F03C0,  # ret
            ]
        )
        self.assertEqual(report.status, "ok")
        self.assertEqual({f.offset for f in report.getFunctions()}, {BASE, second})
        self.assertEqual([ins.offset for ins in report.getFunction(BASE).getInstructions()], [BASE, BASE + 4])
        self.assertEqual(
            [ins.offset for ins in report.getFunction(second).getInstructions()],
            [second, second + 4, second + 8, second + 0xC],
        )

    def test_call_fallthrough_padding_before_aligned_non_frame_function(self):
        second = BASE + 0x10
        report = self._disassemble_words(
            [
                0xA9BF7BFD,  # stp x29, x30, [sp, #-16]!
                _encode_bl(BASE + 4, BASE),  # bl 0x401000
                0xD503201F,  # nop
                0xD503201F,  # nop
                0xA9BC53F3,  # stp x19, x20, [sp, #-64]!
                0xD2800020,  # mov x0, #1
                0xD65F03C0,  # ret
            ]
        )
        self.assertEqual(report.status, "ok")
        self.assertEqual({f.offset for f in report.getFunctions()}, {BASE, second})
        self.assertEqual([ins.offset for ins in report.getFunction(BASE).getInstructions()], [BASE, BASE + 4])
        self.assertEqual(
            [ins.offset for ins in report.getFunction(second).getInstructions()],
            [second, second + 4, second + 8],
        )

    def test_call_fallthrough_alignment_cut_is_format_scoped_not_prologue_scoped(self):
        # Control case for the PE-only prologue/BTI gate in _callFallthroughFunctionStart:
        # a plain mapped buffer (not a PE image) keeps the old unconditional alignment cut
        # even when the aligned word is definitely NOT a function entry (a mid-body ldr).
        second = BASE + 0x10
        report = self._disassemble_words(
            [
                0xA9BF7BFD,  # stp x29, x30, [sp, #-16]!
                _encode_bl(BASE + 4, BASE),  # bl 0x401000
                0xD503201F,  # nop
                0xD503201F,  # nop
                0xF94013A0,  # ldr x0, [x29, #0x20]  -- NOT a recognized function prologue
                0xD2800020,  # mov x0, #1
                0xD65F03C0,  # ret
            ]
        )
        self.assertEqual(report.status, "ok")
        self.assertEqual({f.offset for f in report.getFunctions()}, {BASE, second})
        self.assertEqual([ins.offset for ins in report.getFunction(BASE).getInstructions()], [BASE, BASE + 4])
        self.assertEqual(
            [ins.offset for ins in report.getFunction(second).getInstructions()],
            [second, second + 4, second + 8],
        )

    def test_call_fallthrough_directly_before_prologue_terminates_function(self):
        second = BASE + 0x8
        report = self._disassemble_words(
            [
                0xA9BF7BFD,  # stp x29, x30, [sp, #-16]!
                _encode_bl(BASE + 4, BASE),  # bl 0x401000
                0xA9BF7BFD,  # stp x29, x30, [sp, #-16]!
                0x910003FD,  # mov x29, sp
                0xA8C17BFD,  # ldp x29, x30, [sp], #16
                0xD65F03C0,  # ret
            ]
        )
        self.assertEqual(report.status, "ok")
        self.assertEqual({f.offset for f in report.getFunctions()}, {BASE, second})
        self.assertEqual([ins.offset for ins in report.getFunction(BASE).getInstructions()], [BASE, BASE + 4])
        self.assertEqual(
            [ins.offset for ins in report.getFunction(second).getInstructions()],
            [second, second + 4, second + 8, second + 0xC],
        )


class TestAArch64ElfLoader(unittest.TestCase):
    """Issue #2 core bug: getBitness returned 0 for AArch64 (machine type unmapped)."""

    def setUp(self):
        self.blob = _build_aarch64_elf(_fixture_code())

    def test_machine_type_is_aarch64(self):
        parsed = lief.parse(self.blob)
        self.assertEqual(parsed.header.machine_type, lief.ELF.ARCH.AARCH64)

    def test_loader_reports_aarch64_and_64bit(self):
        loader = FileLoader("/", map_file=True)
        loader._loadFile(self.blob)
        self.assertEqual(loader.getArchitecture(), "aarch64")
        self.assertEqual(loader.getBitness(), 64)

    def test_static_loader_accessors(self):
        self.assertEqual(ElfFileLoader.getArchitecture(self.blob), "aarch64")
        self.assertEqual(ElfFileLoader.getBitness(self.blob), 64)
        code_areas = ElfFileLoader.getCodeAreas(self.blob)
        self.assertTrue(any(start <= 0x401000 < end for start, end in code_areas))


class TestAArch64DataPointerRecovery(unittest.TestCase):
    """Functions reachable only through stored pointers are recovered.

    The constructor below has no recognized prologue and no inbound BL; it is
    discoverable only via its .init_array entry, so its recovery proves the
    data-pointer pass works end to end through FileLoader(map_file=True).
    """

    def test_init_array_pointer_is_recovered(self):
        text_va = 0x401000
        ctor_va = text_va + 0x10
        text = b"".join(
            w.to_bytes(4, "little")
            for w in [
                0xA9BF7BFD,  # 0x401000 main: stp x29, x30, [sp, #-16]!
                0x52800000,  # 0x401004      mov w0, #0
                0xA8C17BFD,  # 0x401008      ldp x29, x30, [sp], #16
                0xD65F03C0,  # 0x40100c      ret
                0xD2800020,  # 0x401010 ctor: mov x0, #1   (no prologue, no BL target)
                0xD65F03C0,  # 0x401014      ret
                0xD503201F,  # 0x401018      nop
                0xD503201F,  # 0x40101c      nop
            ]
        )
        blob = _build_aarch64_elf_with_init_array(text, [ctor_va], text_va=text_va)

        loader = FileLoader("/", map_file=True)
        loader._loadFile(blob)
        self.assertEqual(loader.getArchitecture(), "aarch64")

        config = SmdaConfig()
        config.WITH_STRINGS = False
        report = Disassembler(config).disassembleUnmappedBuffer(blob)
        self.assertEqual(report.status, "ok")
        self.assertIsNotNone(report.getFunction(text_va))
        self.assertIsNotNone(report.getFunction(ctor_va))


class TestAArch64DataPointerScanExtent(unittest.TestCase):
    """A section header describes an extent; the mapped image decides what can be read.

    The stored-pointer scan strides over the declared extent, and every address outside the
    image reads back None, so a section claiming a gigabyte of pointers costs a hundred
    million iterations to produce nothing. The timeout is not the bound that matters here -
    the scan does poll it - but spending the whole budget on addresses that cannot match
    returns an empty function set for an image that analyses in milliseconds. A memory dump
    is where this arrives: the bytes parse as an ELF while the section table describes the
    file the dump was taken from, not the region captured.
    """

    BASE = 0x400000
    TEXT_VA = BASE + 0x78  # section VAs equal file offsets, as in a dump of the whole image
    DECLARED_INIT_SIZE = 0x40000000
    # 36 reads cover the clamped scan and everything else candidate discovery does here;
    # the scan over the declared extent alone would be DECLARED_INIT_SIZE // 8 of them
    READ_BUDGET = 1000

    class _TooManyReads(AssertionError):
        pass

    def _blob(self, declared_init_size=None):
        text = b"".join(
            w.to_bytes(4, "little")
            for w in [
                0xA9BF7BFD,  # main: stp x29, x30, [sp, #-16]!
                0x52800000,  #       mov w0, #0
                0xA8C17BFD,  #       ldp x29, x30, [sp], #16
                0xD65F03C0,  #       ret
                0xD2800020,  # ctor: mov x0, #1   (no prologue, no BL target)
                0xD65F03C0,  #       ret
                0xD503201F,  #       nop
                0xD503201F,  #       nop
            ]
        )
        return _build_aarch64_elf_with_init_array(
            text,
            [self.TEXT_VA + 0x10],
            base=self.BASE,
            text_va=self.TEXT_VA,
            declared_init_size=declared_init_size,
        )

    def _candidates(self, blob, read_budget=READ_BUDGET):
        binary_info = BinaryInfo(blob)
        binary_info.base_addr = self.BASE
        binary_info.bitness = 64
        binary_info.architecture = "aarch64"
        disassembly = DisassemblyResult()
        disassembly.setBinaryInfo(binary_info)

        reads = {"n": 0}
        underlying = disassembly.getBytes
        too_many = self._TooManyReads

        def counted(addr, num_bytes):
            reads["n"] += 1
            if reads["n"] > read_budget:
                raise too_many(f"the scan read past {read_budget} addresses")
            return underlying(addr, num_bytes)

        disassembly.getBytes = counted
        config = SmdaConfig()
        config.WITH_STRINGS = False
        manager = FunctionCandidateManager(config)
        manager.init(disassembly, None)
        return set(manager.candidates)

    def test_a_section_claiming_more_than_the_image_is_not_scanned_past_it(self):
        candidates = self._candidates(self._blob(declared_init_size=self.DECLARED_INIT_SIZE))

        self.assertIn(self.TEXT_VA + 0x10, candidates)

    def test_an_honestly_sized_section_finds_the_same_pointer(self):
        """Positive control: the pointer is found because the scan still covers the bytes
        that are there, not because the clamp turned the scan off."""
        self.assertIn(self.TEXT_VA + 0x10, self._candidates(self._blob()))

    def test_a_section_declaring_no_pointers_leaves_the_target_unfound(self):
        """Negative control: the stored pointer is the only evidence for that address, so
        the two cases above are reporting the scan rather than the prologue or gap pass."""
        self.assertNotIn(self.TEXT_VA + 0x10, self._candidates(self._blob(declared_init_size=0)))

    def test_the_read_counter_the_other_cases_rely_on_does_fire(self):
        """Instrument control: without this, a counter that was never consulted would make
        every case above pass regardless of how far the scan ran."""
        with self.assertRaises(self._TooManyReads):
            self._candidates(self._blob(), read_budget=0)


class TestAArch64StringExtraction(unittest.TestCase):
    def test_adr_data_reference_recovers_ascii_string(self):
        config = SmdaConfig()
        config.WITH_STRINGS = True
        code = b"".join(
            word.to_bytes(4, "little")
            for word in [
                0x10000080,  # adr x0, #0x401010
                0xD65F03C0,  # ret
            ]
        )
        blob = code + b"\x00" * 8 + b"hello-a64\x00"

        report = Disassembler(config, backend="aarch64").disassembleBuffer(
            blob,
            base_addr=BASE,
            bitness=64,
            code_areas=[[BASE, BASE + len(code)]],
            oep=0,
            architecture="aarch64",
        )

        self.assertEqual(report.status, "ok")
        function = report.getFunction(BASE)
        self.assertEqual(report.data_refs_from[BASE], [BASE + 0x10])
        self.assertEqual(
            function.stringrefs,
            [{"string": "hello-a64", "ins_addr": BASE, "data_addr": BASE + 0x10, "type": "ascii"}],
        )


class TestAArch64StackStringRecovery(unittest.TestCase):
    """danielplohmann/smda#173: strings built byte-by-byte on the stack via
    tracked-register stores (str/strb/strh/stur* and stp) are reconstructed and
    recorded into disassembly.stringrefs / SmdaFunction.stringrefs, same as
    dalvik/cil's own addStringRef-backed (non-buffer) strings."""

    def _disassemble_words(self, words, with_strings=True):
        config = SmdaConfig()
        config.WITH_STRINGS = with_strings
        code = b"".join(w.to_bytes(4, "little") for w in words)
        return Disassembler(config, backend="aarch64").disassembleBuffer(
            code,
            base_addr=BASE,
            bitness=64,
            code_areas=[[BASE, BASE + len(code)]],
            oep=0,
            architecture="aarch64",
        )

    def test_string_built_byte_by_byte_via_strb_is_recovered(self):
        report = self._disassemble_words(
            [
                0x52800908,  # mov w8, #0x48 ('H')
                0x390003E8,  # strb w8, [sp]
                0x52800CA8,  # mov w8, #0x65 ('e')
                0x390007E8,  # strb w8, [sp, #1]
                0x52800D88,  # mov w8, #0x6c ('l')
                0x39000BE8,  # strb w8, [sp, #2]
                0x52800D88,  # mov w8, #0x6c ('l')
                0x39000FE8,  # strb w8, [sp, #3]
                0x52800DE8,  # mov w8, #0x6f ('o')
                0x390013E8,  # strb w8, [sp, #4]
                0xD65F03C0,  # ret
            ]
        )
        self.assertEqual(report.status, "ok")
        self.assertIn(
            {"string": "Hello", "ins_addr": BASE + 4, "data_addr": None, "type": "stack"},
            report.getFunction(BASE).stringrefs,
        )

    def test_string_built_via_stp_register_pair_is_recovered(self):
        report = self._disassemble_words(
            [
                0x528CA908,  # mov w8, #0x6548
                0x72AD8D88,  # movk w8, #0x6c6c, lsl #16   (w8 = 0x6C6C6548 = "Hell", little-endian)
                0x52842DE9,  # mov w9, #0x216f
                0x72A00009,  # movk w9, #0, lsl #16        (w9 = 0x0000216F = "o!\0\0", little-endian)
                0x290027E8,  # stp w8, w9, [sp]
                0xD65F03C0,  # ret
            ]
        )
        self.assertEqual(report.status, "ok")
        self.assertIn(
            {"string": "Hello!", "ins_addr": BASE + 0x10, "data_addr": None, "type": "stack"},
            report.getFunction(BASE).stringrefs,
        )

    def test_gated_by_with_strings_config(self):
        report = self._disassemble_words(
            [
                0x52800908,  # mov w8, #0x48 ('H')
                0x390003E8,  # strb w8, [sp]
                0x52800CA8,  # mov w8, #0x65 ('e')
                0x390007E8,  # strb w8, [sp, #1]
                0x52800D88,  # mov w8, #0x6c ('l')
                0x39000BE8,  # strb w8, [sp, #2]
                0x52800D88,  # mov w8, #0x6c ('l')
                0x39000FE8,  # strb w8, [sp, #3]
                0x52800DE8,  # mov w8, #0x6f ('o')
                0x390013E8,  # strb w8, [sp, #4]
                0xD65F03C0,  # ret
            ],
            with_strings=False,
        )
        self.assertEqual(report.status, "ok")
        self.assertFalse(report.getFunction(BASE).stringrefs)

    def test_stack_pointer_mutation_resets_stale_offsets(self):
        # "Test" is written at offsets 0-3 relative to the ORIGINAL sp; "sub sp,
        # sp, #16" then moves sp, so "Data" at offsets 0-3 afterwards is a
        # PHYSICALLY DIFFERENT stack slot even though the numeric offsets repeat.
        # Without resetting tracked offsets on the sp mutation, "Data"'s writes
        # would silently overwrite the same dict keys "Test" used, losing "Test"
        # entirely (never flushed) instead of producing two separate strings.
        report = self._disassemble_words(
            [
                0x52800A88,  # mov w8, #0x54 ('T')
                0x390003E8,  # strb w8, [sp]
                0x52800CA8,  # mov w8, #0x65 ('e')
                0x390007E8,  # strb w8, [sp, #1]
                0x52800E68,  # mov w8, #0x73 ('s')
                0x39000BE8,  # strb w8, [sp, #2]
                0x52800E88,  # mov w8, #0x74 ('t')
                0x39000FE8,  # strb w8, [sp, #3]
                0xD10043FF,  # sub sp, sp, #0x10
                0x52800888,  # mov w8, #0x44 ('D')
                0x390003E8,  # strb w8, [sp]
                0x52800C28,  # mov w8, #0x61 ('a')
                0x390007E8,  # strb w8, [sp, #1]
                0x52800E88,  # mov w8, #0x74 ('t')
                0x39000BE8,  # strb w8, [sp, #2]
                0x52800C28,  # mov w8, #0x61 ('a')
                0x39000FE8,  # strb w8, [sp, #3]
                0xD65F03C0,  # ret
            ]
        )
        self.assertEqual(report.status, "ok")
        stringrefs = report.getFunction(BASE).stringrefs
        self.assertIn({"string": "Test", "ins_addr": BASE + 4, "data_addr": None, "type": "stack"}, stringrefs)
        self.assertIn({"string": "Data", "ins_addr": BASE + 0x28, "data_addr": None, "type": "stack"}, stringrefs)


class TestAArch64AddressMaterialization(unittest.TestCase):
    """adrp page resolution used by the address-reference recovery pass."""

    def test_adrp_page_value_matches_capstone(self):
        # real .text adrp encodings from the fixture, cross-checked vs capstone 5.0.7
        self.assertEqual(adrp_page_value(0xF00000E0, 0x400630), 0x41F000)  # adrp x0, #0x41f000
        self.assertEqual(adrp_page_value(0x900000E0, 0x400644), 0x41C000)  # adrp x0, #0x41c000

    def test_adrp_page_value_rounds_to_pc_page(self):
        # the page is relative to the PC's 4 KiB page (low 12 bits cleared)
        self.assertEqual(adrp_page_value(0xF00000E0, 0x400630) & 0xFFF, 0)
        # a zero immediate yields the PC's own page regardless of PC offset within it
        self.assertEqual(adrp_page_value(0x90000000, 0x401ABC), 0x401000)

    def test_adr_pc_value_is_pc_plus_signed_imm(self):
        self.assertEqual(adr_pc_value(0x10000000, 0x401000), 0x401000)
        self.assertEqual(_dataRefImmediatesFromWord((0x90000000).to_bytes(4, "little"), 0x401ABC), (0x401000,))
        self.assertEqual(_dataRefImmediatesFromWord((0x91000400).to_bytes(4, "little"), 0x401000), (1,))
        self.assertEqual(_dataRefImmediatesFromWord((0x91000000).to_bytes(4, "little"), 0x401000), (0,))
        self.assertIsNone(_dataRefImmediatesFromWord((0xD503201F).to_bytes(4, "little"), 0x401000))
        self.assertEqual(_dataRefImmediatesFromWord((0xD2800020).to_bytes(4, "little"), 0x401000), (1,))
        self.assertEqual(_dataRefImmediatesFromWord((0xF2800020).to_bytes(4, "little"), 0x401000), (1,))
        self.assertEqual(_dataRefImmediatesFromWord((0x12800008).to_bytes(4, "little"), 0x401000), (-1,))
        self.assertEqual(_dataRefImmediatesFromWord((0x7140069F).to_bytes(4, "little"), 0x401000), (1,))
        self.assertIsNone(_dataRefImmediatesFromWord(b"\x00", 0x401000))
        self.assertIsNone(_dataRefImmediatesFromWord((0x52C00000).to_bytes(4, "little"), 0x401000))
        self.assertEqual(adr_pc_value(0x10800000, 0x401000), 0x301000)
        self.assertEqual(_dataRefImmediatesFromWord((0x10000000).to_bytes(4, "little"), 0x401000), (0x401000,))
        self.assertEqual(_dataRefImmediatesFromWord((0x12B00008).to_bytes(4, "little"), 0x401000), (0x7FFFFFFF,))

    def test_data_ref_word_skips_register_relative_loads(self):
        unsigned_ldr = 0xF9400820  # ldr x0, [x1, #0x10]
        unsigned_str = 0xF9000000  # str x0, [x0]
        ldur = 0xF8400000  # ldur x0, [x0]
        ldr_reg = 0xF8616800  # ldr x0, [x0, x1]
        ldr_pre = 0xF8408C20  # ldr x0, [x1, #8]!
        ldtr = 0xF85F0820  # ldtr x0, [x1, #-0x10]
        ldraa = 0xF8616C20  # ldraa x0, [x1, #-0xf50]!
        ldp_signed = 0xA9400400  # ldp x0, x1, [x0]
        ldp_pre = 0xA9C17BFD  # ldp x29, x30, [sp, #0x10]!
        ldnp = 0xA8400400  # ldnp x0, x1, [x0]
        ldp_post = 0xA8C17BFD  # ldp x29, x30, [sp], #0x10
        str_post = 0xF8008409  # str x9, [x0], #8
        self.assertEqual(_dataRefImmediatesFromWord(unsigned_ldr.to_bytes(4, "little"), 0), ())
        self.assertEqual(_dataRefImmediatesFromWord(unsigned_str.to_bytes(4, "little"), 0), ())
        self.assertEqual(_dataRefImmediatesFromWord(ldur.to_bytes(4, "little"), 0), ())
        self.assertEqual(_dataRefImmediatesFromWord(ldr_reg.to_bytes(4, "little"), 0), ())
        self.assertEqual(_dataRefImmediatesFromWord(ldr_pre.to_bytes(4, "little"), 0), ())
        self.assertEqual(_dataRefImmediatesFromWord(ldtr.to_bytes(4, "little"), 0), ())
        self.assertEqual(_dataRefImmediatesFromWord(ldraa.to_bytes(4, "little"), 0), ())
        self.assertEqual(_dataRefImmediatesFromWord(ldp_signed.to_bytes(4, "little"), 0), ())
        self.assertEqual(_dataRefImmediatesFromWord(ldp_pre.to_bytes(4, "little"), 0), ())
        self.assertEqual(_dataRefImmediatesFromWord(ldnp.to_bytes(4, "little"), 0), ())
        self.assertIsNone(_dataRefImmediatesFromWord(ldp_post.to_bytes(4, "little"), 0))
        self.assertIsNone(_dataRefImmediatesFromWord(str_post.to_bytes(4, "little"), 0))

    def test_record_data_refs_capstone_fallback_handles_empty_decode_and_abs_mem(self):
        nop = (0xD503201F).to_bytes(4, "little")

        class _Mem:
            def __init__(self, base, disp):
                self.base = base
                self.disp = disp

        class _Operand:
            def __init__(self, op_type, imm=None, mem=None):
                self.type = op_type
                self.imm = imm
                self.mem = mem

        class _Insn:
            def __init__(self, operands):
                self.operands = operands

        class _Capstone:
            def __init__(self, insns):
                self._insns = insns

            def disasm(self, *_args, **_kwargs):
                yield from self._insns

        class _State:
            def __init__(self):
                self.refs = []

            def addDataRef(self, addr_from, addr_to, size=1, is_table=False):
                del size
                self.refs.append((addr_from, addr_to))

        def _disassembler(insns, raw=nop, size=0x4000, areas=None):
            binary_info = BinaryInfo(raw)
            binary_info.base_addr = 0
            binary_info.binary_size = size
            binary_info.code_areas = areas or [[0x1000, 0x2000]]
            disassembly = SimpleNamespace(
                binary_info=binary_info,
                getBytes=lambda _addr, _size: raw,
                isAddrWithinMemoryImage=lambda value: 0 <= value < size,
            )
            return SimpleNamespace(disassembly=disassembly, capstone=_Capstone(insns))

        empty_state = _State()
        AArch64Backend._recordDataRefs(_disassembler([]), (0, 4, "nop", "#0x10"), empty_state)
        self.assertEqual(empty_state.refs, [])

        short_state = _State()
        AArch64Backend._recordDataRefs(_disassembler([], raw=b"\x00"), (0, 4, "nop", "#0x10"), short_state)
        self.assertEqual(short_state.refs, [])

        mem_state = _State()
        AArch64Backend._recordDataRefs(
            _disassembler(
                [
                    _Insn(
                        [
                            _Operand(ARM64_OP_MEM, mem=_Mem(0, 0x3000)),
                            _Operand(ARM64_OP_IMM, imm=1),
                            _Operand(0, imm=None, mem=None),
                        ]
                    )
                ]
            ),
            (0, 4, "ldr", "#0x3000"),
            mem_state,
        )
        self.assertEqual(mem_state.refs, [(0, 0x3000), (0, 1)])

        word_state = _State()
        adrp = (0x90000000).to_bytes(4, "little")
        AArch64Backend._recordDataRefs(
            _disassembler([], raw=adrp, size=0x500000, areas=[[0x1000, 0x2000]]),
            (0x401ABC, 4, "adrp", "#0x401000"),
            word_state,
        )
        self.assertEqual(word_state.refs, [(0x401ABC, 0x401000)])

        cf_state = _State()
        AArch64Backend._recordDataRefs(_disassembler([]), (0, 4, "bl", "#0x10"), cf_state)
        self.assertEqual(cf_state.refs, [])

        in_code_state = _State()
        AArch64Backend._recordDataRefs(
            _disassembler([], raw=adrp, size=0x500000, areas=[[0x401000, 0x402000]]),
            (0x401ABC, 4, "adrp", "#0x401000"),
            in_code_state,
        )
        self.assertEqual(in_code_state.refs, [])

        dup_state = _State()
        import smda.aarch64.AArch64Backend as ab_mod

        original = ab_mod._dataRefImmediatesFromWord
        ab_mod._dataRefImmediatesFromWord = lambda *_args, **_kwargs: (0x3000, 0x3000)
        try:
            AArch64Backend._recordDataRefs(_disassembler([], raw=nop), (0, 4, "nop", "#0x3000"), dup_state)
        finally:
            ab_mod._dataRefImmediatesFromWord = original
        self.assertEqual(dup_state.refs, [(0, 0x3000)])

        class _BoomCapstone:
            def disasm(self, *_args, **_kwargs):
                raise AssertionError("capstone detail should not run for a word-path encoding")

        def _boom_disassembler(raw, size=0x4000, areas=None):
            binary_info = BinaryInfo(raw)
            binary_info.base_addr = 0
            binary_info.binary_size = size
            binary_info.code_areas = areas or [[0x1000, 0x2000]]
            disassembly = SimpleNamespace(
                binary_info=binary_info,
                getBytes=lambda _addr, _size: raw,
                isAddrWithinMemoryImage=lambda value: 0 <= value < size,
            )
            return SimpleNamespace(disassembly=disassembly, capstone=_BoomCapstone())

        add0_state = _State()
        add0 = (0x91000000).to_bytes(4, "little")
        AArch64Backend._recordDataRefs(_boom_disassembler(add0), (0, 4, "add", "x0, x0, #0"), add0_state)
        self.assertEqual(add0_state.refs, [(0, 0)])

        unsigned_state = _State()
        unsigned_ldr = (0xF9400820).to_bytes(4, "little")
        AArch64Backend._recordDataRefs(
            _boom_disassembler(unsigned_ldr),
            (0, 4, "ldr", "x0, [x1, #0x10]"),
            unsigned_state,
        )
        self.assertEqual(unsigned_state.refs, [])

        pre_state = _State()
        ldr_pre = (0xF8408C20).to_bytes(4, "little")
        AArch64Backend._recordDataRefs(
            _boom_disassembler(ldr_pre),
            (0, 4, "ldr", "x0, [x1, #8]!"),
            pre_state,
        )
        self.assertEqual(pre_state.refs, [])

        pair_pre_state = _State()
        ldp_pre = (0xA9C17BFD).to_bytes(4, "little")
        AArch64Backend._recordDataRefs(
            _boom_disassembler(ldp_pre),
            (0, 4, "ldp", "x29, x30, [sp, #0x10]!"),
            pair_pre_state,
        )
        self.assertEqual(pair_pre_state.refs, [])

    def test_adrp_ldr_ref_recovery(self):
        base = 0x400000
        words = [
            0x90000008,  # adrp x8, #0x401000
            0xF9400909,  # ldr x9, [x8, #0x10]
        ]
        code = b"".join(w.to_bytes(4, "little") for w in words)
        code_padded = code + b"\x00" * 8 + struct.pack("<Q", 0x402000)
        code_padded = code_padded + b"\x00" * (0x2000 - len(code_padded))
        elf_bytes = _build_aarch64_elf(code_padded, base=base, vaddr=0x401000)

        loader = FileLoader("/", map_file=True)
        loader._loadFile(elf_bytes)
        disassembly = DisassemblyResult()
        disassembly.binary_info = Disassembler()._populateBinaryInfo(loader)

        fcm = FunctionCandidateManager(SmdaConfig())
        fcm.init(disassembly)
        fcm.locateAddressRefCandidates()

        self.assertIn(0x402000, fcm.candidates)


class TestAArch64GapScan(unittest.TestCase):
    """A function reached by nothing else is recovered by the gap scan.

    f2 below has no recognized prologue, no inbound BL, and no stored pointer; it
    sits in the gap after f1 and is discoverable only by the linear gap sweep.
    """

    def test_unreferenced_function_recovered_in_gap(self):
        config = SmdaConfig()
        config.WITH_STRINGS = False
        code = b"".join(
            w.to_bytes(4, "little")
            for w in [
                0xA9BF7BFD,  # 0x401000 f1: stp x29, x30, [sp, #-16]!  (prologue -> found)
                0x52800000,  # 0x401004     mov w0, #0
                0xA8C17BFD,  # 0x401008     ldp x29, x30, [sp], #16
                0xD65F03C0,  # 0x40100c     ret
                0xD503201F,  # 0x401010     nop  (inter-function padding)
                0xD2800CE0,  # 0x401014 f2: mov x0, #0x67   (no prologue / ref / pointer)
                0xD65F03C0,  # 0x401018     ret
            ]
        )
        report = Disassembler(config, backend="aarch64").disassembleBuffer(
            code,
            base_addr=BASE,
            bitness=64,
            code_areas=[[BASE, BASE + len(code)]],
            architecture="aarch64",
        )
        self.assertEqual(report.status, "ok")
        self.assertEqual({f.offset for f in report.getFunctions()}, {BASE, BASE + 0x14})

    def _gap_scan_skips_leading_trap_word(self, trap_word):
        # A gap that opens with a trap encoding (udf/brk/hlt) must never be promoted
        # to a function: such words are embedded data or filler, not code entries.
        # The real function f3 immediately after the trap word is still recovered by
        # the gap scan, proving the sweep continues past the trap rather than stalling.
        config = SmdaConfig()
        config.WITH_STRINGS = False
        code = b"".join(
            w.to_bytes(4, "little")
            for w in [
                0xA9BF7BFD,  # 0x401000 f1: stp x29, x30, [sp, #-16]!  (prologue -> found)
                0x52800000,  # 0x401004     mov w0, #0
                0xA8C17BFD,  # 0x401008     ldp x29, x30, [sp], #16
                0xD65F03C0,  # 0x40100c     ret
                0xD503201F,  # 0x401010     nop  (inter-function padding)
                trap_word,  # 0x401014     trap / data word (must NOT become a function)
                0xA9BF7BFD,  # 0x401018 f3: stp x29, x30, [sp, #-16]!  (prologue -> found)
                0x52800020,  # 0x40101c     mov w0, #1
                0xA8C17BFD,  # 0x401020     ldp x29, x30, [sp], #16
                0xD65F03C0,  # 0x401024     ret
            ]
        )
        report = Disassembler(config, backend="aarch64").disassembleBuffer(
            code,
            base_addr=BASE,
            bitness=64,
            code_areas=[[BASE, BASE + len(code)]],
            architecture="aarch64",
        )
        self.assertEqual(report.status, "ok")
        offsets = {f.offset for f in report.getFunctions()}
        self.assertNotIn(BASE + 0x14, offsets)
        self.assertEqual(offsets, {BASE, BASE + 0x18})

    def test_gap_scan_skips_leading_udf_trap_word(self):
        self._gap_scan_skips_leading_trap_word(0x00000036)  # udf #0x36

    def test_gap_scan_skips_leading_brk_trap_word(self):
        self._gap_scan_skips_leading_trap_word(0xD4200020)  # brk #1

    def test_is_trap_recognizes_udf_brk_hlt_and_rejects_ordinary_code(self):
        self.assertTrue(is_trap(0x00000036))  # udf #0x36
        self.assertTrue(is_trap(0x00000000))  # udf #0 (also the all-zero encoding)
        self.assertTrue(is_trap(0xD4200020))  # brk #1
        self.assertTrue(is_trap(0xD4400020))  # hlt #1
        self.assertFalse(is_trap(0xD503201F))  # nop
        self.assertFalse(is_trap(0xD65F03C0))  # ret
        self.assertFalse(is_trap(0xA9BF7BFD))  # stp x29, x30, [sp, #-16]!  (prologue)

    def test_bti_after_authenticated_return_is_not_suppressed_as_interior(self):
        binary = b"".join(
            word.to_bytes(4, "little")
            for word in [
                0xD65F0BFF,  # retaa
                0xD503245F,  # bti c
            ]
        )
        binary_info = BinaryInfo(binary)
        binary_info.base_addr = BASE
        manager = FunctionCandidateManager(SmdaConfig())
        manager.disassembly = SimpleNamespace(binary_info=binary_info, code_map={})
        manager._candidate_offsets = set()

        self.assertFalse(manager._isLikelyInteriorBtiCandidate(BASE + 4, 0xD503245F))

    def test_bti_after_trap_is_not_suppressed_as_interior(self):
        # a trap (brk/udf/hlt) ends control flow like ret/b, so a BTI right after a
        # trap-terminated body (or trap filler) is a legitimate entry landing pad.
        for trap_word in (0xD4200020, 0x00000036, 0xD4400020):  # brk #1, udf #0x36, hlt #1
            binary = b"".join(
                word.to_bytes(4, "little")
                for word in [
                    trap_word,
                    0xD503245F,  # bti c
                ]
            )
            binary_info = BinaryInfo(binary)
            binary_info.base_addr = BASE
            manager = FunctionCandidateManager(SmdaConfig())
            manager.disassembly = SimpleNamespace(binary_info=binary_info, code_map={})
            manager._candidate_offsets = set()

            self.assertFalse(manager._isLikelyInteriorBtiCandidate(BASE + 4, 0xD503245F))

    def test_bti_after_drps_is_not_suppressed_as_interior(self):
        # drps (Debug Restore PState) transfers control to ELR_ELx like eret*, so a BTI
        # right after it is a legitimate landing pad, not fragmentation of straight-line code.
        binary = b"".join(
            word.to_bytes(4, "little")
            for word in [
                0xD6BF03E0,  # drps
                0xD503245F,  # bti c
            ]
        )
        binary_info = BinaryInfo(binary)
        binary_info.base_addr = BASE
        manager = FunctionCandidateManager(SmdaConfig())
        manager.disassembly = SimpleNamespace(binary_info=binary_info, code_map={})
        manager._candidate_offsets = set()

        self.assertFalse(manager._isLikelyInteriorBtiCandidate(BASE + 4, 0xD503245F))

    def test_prologue_scan_stops_when_the_analysis_timeout_is_already_tripped(self):
        binary_info = BinaryInfo(b"\x00" * 8)
        binary_info.base_addr = BASE
        manager = FunctionCandidateManager(SmdaConfig())
        manager.disassembly = SimpleNamespace(
            binary_info=binary_info,
            analysis_timeout=True,
            code_map={},
        )
        manager.bitness = 64
        manager.locatePrologueCandidates()
        self.assertEqual(manager.candidates, {})


class TestAArch64StaticFixture(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fixture_path = Path(__file__).resolve().parent / AARCH64_STATIC_FIXTURE
        cls.xored_binary = cls.fixture_path.read_bytes()
        cls.binary = _load_xored_fixture(AARCH64_STATIC_FIXTURE)
        cls.loader = FileLoader("/", map_file=True)
        cls.loader._loadFile(cls.binary)

        config = SmdaConfig()
        config.TIMEOUT = 20
        config.WITH_STRINGS = False
        config.STORE_BUFFER = False
        cls.report = Disassembler(config).disassembleUnmappedBuffer(cls.binary)

    def test_fixture_is_xored_aarch64_elf(self):
        self.assertNotEqual(self.xored_binary[:4], b"\x7fELF")
        self.assertEqual(self.binary[:4], b"\x7fELF")
        self.assertEqual(len(self.binary), 128592)
        self.assertEqual(hashlib.sha256(self.binary).hexdigest(), AARCH64_STATIC_SHA256)

    def test_real_fixture_loader_metadata(self):
        self.assertEqual(self.loader.getArchitecture(), "aarch64")
        self.assertEqual(self.loader.getBitness(), 64)
        self.assertEqual(self.loader.getBaseAddress(), 0x400000)
        self.assertEqual(self.loader.getAbi(), "SYSTEMV")
        self.assertEqual(len(self.loader.getData()), 151552)
        self.assertTrue(any(start <= 0x400534 < end for start, end in self.loader.getCodeAreas()))

    def test_real_fixture_disassembly_summary(self):
        self.assertEqual(self.report.status, "ok")
        self.assertEqual(self.report.architecture, "aarch64")
        self.assertEqual(self.report.bitness, 64)
        self.assertEqual(self.report.base_addr, 0x400000)
        self.assertEqual(self.report.oep, 0x534)
        # 279 since .eh_frame FDE starts seed candidates by default: 0x40caec (a syscall
        # wrapper behind a ret), 0x411f50 and 0x411f70 (setjmp's entries) each open an FDE
        self.assertEqual(len(self.report.xcfg), 279)
        self.assertEqual(sum(1 for f in self.report.getFunctions() for _ in f.getInstructions()), 19737)
        self.assertEqual(sum(1 for f in self.report.getFunctions() for _ in f.getBlocks()), 3477)
        self.assertIsNotNone(self.report.getFunction(0x400534))

    def test_real_fixture_gap_scan_recovery(self):
        # Functions recovered only by the gap scan (#3): unreferenced / indirect-only
        # routines that no BL, prologue, or stored pointer reaches.
        for function_start in (0x40CFE0, 0x40DD78, 0x40F370, 0x410B24, 0x41150C, 0x411590, 0x4134D0):
            self.assertIsNotNone(self.report.getFunction(function_start), f"missing 0x{function_start:x}")

        # The two starts #300 costs this fixture, which is the whole of its 278 -> 276. Both
        # are refused by USE_ELF_FDE_INTERIOR_GAPS, and both are mid-function instructions
        # rather than anything that reads as an entry:
        #   0x400350 is `ldr w3, [sp, #0x90]`, inside the FDE at [0x400180, 0x400534)
        #   0x40DF30 is `cbz x14, ...`,        inside the FDE at [0x40DDC0, 0x40DFCC)
        # 0x40DF30 is where the gap scan puts a routine Binary Ninja puts one instruction on
        # at 0x40DF34, since #311 stopped skipping a word that opens on a conditional branch.
        # That reading is refused too and is asserted below, but it is not one of the two the
        # fixture lost: 0x40DF34 was never recovered here in the first place. The FDE really
        # is one unwind range -- 0x40DF34 repeats its opening minus the `prfm` prefetch, so it
        # is an alternate entry sharing one frame rather than a routine of its own. The
        # unwinder and Binary Ninja disagree about whether that counts as a function and the
        # rule follows the unwinder. Asserted rather than dropped from the list above so the
        # disagreement stays visible.
        self.assertIsNone(self.report.getFunction(0x400350))
        self.assertIsNone(self.report.getFunction(0x40DF30))
        self.assertIsNone(self.report.getFunction(0x40DF34))

    def test_real_fixture_data_pointer_recovery(self):
        # init_array / data pointer-table functions recovered by #2, none of which
        # is reachable via a direct BL or a recognized prologue.
        for function_start in (0x400180, 0x400630, 0x401600, 0x401670):
            self.assertIsNotNone(self.report.getFunction(function_start), f"missing 0x{function_start:x}")
        # the .init_array pointer anchors _INIT_0's true entry (0x400630), so the
        # prologue scan no longer mislabels its inner frame-record block (0x40063c).
        self.assertIsNone(self.report.getFunction(0x40063C))

    def test_real_fixture_binja_boundary_regressions(self):
        expected_function_starts = {
            0x400570,
            0x4005A0,
            0x402740,
            0x401F60,
            0x4108DC,
            0x412200,
            0x412230,
            0x412260,
            0x412384,
            0x413758,
        }
        for function_start in expected_function_starts:
            self.assertIsNotNone(self.report.getFunction(function_start), f"missing 0x{function_start:x}")

        self.assertIsNone(self.report.getFunction(0x40CA70))
        self.assertIsNone(self.report.getFunction(0x410218))

        entry_instructions = {ins.offset for ins in self.report.getFunction(0x400534).getInstructions()}
        self.assertNotIn(0x400570, entry_instructions)

        caller_instructions = {ins.offset for ins in self.report.getFunction(0x4031E0).getInstructions()}
        self.assertNotIn(0x402740, caller_instructions)

    def test_real_fixture_report_roundtrip(self):
        roundtrip = SmdaReport.fromDict(self.report.toDict())
        self.assertEqual(roundtrip.status, "ok")
        self.assertEqual(roundtrip.architecture, "aarch64")
        self.assertEqual(roundtrip.bitness, 64)
        self.assertEqual(roundtrip.oep, 0x534)
        self.assertEqual(len(roundtrip.xcfg), 279)


class TestAArch64Analyzers(unittest.TestCase):
    def test_aarch64_jump_table_resolution(self):
        from capstone import CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN, Cs

        from smda.aarch64.analyzers import AArch64JumpTableAnalyzer

        base = 0x400000
        words = [
            0x90000093,  # adrp x19, #0x411000
            0x91040273,  # add x19, x19, #0x100 (x19 = 0x411100)
            0xF8617A73,  # ldr x19, [x19, x1, lsl #3]
            0xD61F0260,  # br x19
        ]

        mapped = bytearray(0x15000)
        for i, w in enumerate(words):
            addr = 0x401000 + i * 4
            mapped[addr - base : addr - base + 4] = w.to_bytes(4, "little")

        struct.pack_into("<Q", mapped, 0x411100 - base, 0x411120)
        struct.pack_into("<Q", mapped, 0x411108 - base, 0x411140)
        struct.pack_into("<Q", mapped, 0x411110 - base, 0x4110E0)

        binary_info = BinaryInfo(bytes(mapped))
        binary_info.base_addr = base
        binary_info.binary_size = len(mapped)
        binary_info.isInCodeAreas = lambda addr: 0x400000 <= addr < 0x415000

        disassembly = DisassemblyResult()
        disassembly.binary_info = binary_info

        capstone = Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)
        capstone.detail = True

        class FakeDisassembler:
            def __init__(self, disassembly_result, capstone):
                self.disassembly = disassembly_result
                self.capstone = capstone

            def getBitMask(self):
                return 0xFFFFFFFFFFFFFFFF

        fake_disassembler = FakeDisassembler(disassembly, capstone)

        class FakeState:
            def __init__(self, instructions):
                self.instructions = instructions
                self.data_refs = []

            def backtrackInstructions(self, addr_from, num_instructions):
                return self.instructions

            def addDataRef(self, from_addr, to_addr, size=1, is_table=False):
                self.data_refs.append((from_addr, to_addr, size))

        instructions = []
        for i, w in enumerate(words):
            addr = 0x401000 + i * 4
            inst = next(capstone.disasm(w.to_bytes(4, "little"), addr))
            instructions.append((addr, 4, inst.mnemonic, inst.op_str, inst.bytes))

        fake_state = FakeState(instructions)
        analyzer = AArch64JumpTableAnalyzer(fake_disassembler)

        targets = analyzer._contextTargets(instructions[-1], fake_state)
        self.assertEqual(targets[:3], [0x411120, 0x411140, 0x4110E0])

    def test_aarch64_indirect_call_resolution(self):
        from capstone import CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN, Cs

        from smda.aarch64.analyzers import AArch64IndirectCallAnalyzer

        base = 0x400000
        words = [
            0x90000008,  # adrp x8, #0x401000
            0xF9400908,  # ldr x8, [x8, #0x10]
            0xD63F0100,  # blr x8
            0xD65F03C0,  # ret
        ]

        mapped = bytearray(0x5000)
        for i, w in enumerate(words):
            addr = 0x401000 + i * 4
            mapped[addr - base : addr - base + 4] = w.to_bytes(4, "little")

        struct.pack_into("<Q", mapped, 0x401010 - base, 0x401020)

        binary_info = BinaryInfo(bytes(mapped))
        binary_info.base_addr = base
        binary_info.binary_size = len(mapped)

        disassembly = DisassemblyResult()
        disassembly.binary_info = binary_info
        disassembly.apis = {}

        capstone = Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)
        capstone.detail = True

        class FakeDisassembler:
            def __init__(self, disassembly_result, capstone):
                self.disassembly = disassembly_result
                self.capstone = capstone
                self.config = SimpleNamespace(WITH_STRINGS=False)

            def resolveApi(self, to_addr, api_addr):
                if to_addr == 0x401020:
                    return ("GLIBC_2.2.5", "puts")
                return ("", "")

            @property
            def fc_manager(self):
                class FakeFC:
                    def addCandidate(self, addr, reference_source=None):
                        pass

                return FakeFC()

        fake_disassembler = FakeDisassembler(disassembly, capstone)

        class FakeState:
            def __init__(self, instructions):
                self.instructions = instructions
                self.call_register_ins = [0x401008]
                self.start_addr = 0x401000
                self.leaf = True

            def getBlocks(self):
                return [self.instructions]

            def setLeaf(self, leaf):
                self.leaf = leaf

        instructions = []
        for i, w in enumerate(words):
            addr = 0x401000 + i * 4
            inst = next(capstone.disasm(w.to_bytes(4, "little"), addr))
            instructions.append((addr, 4, inst.mnemonic, inst.op_str, inst.bytes))

        fake_state = FakeState(instructions)
        analyzer = AArch64IndirectCallAnalyzer(fake_disassembler)

        analyzer.resolveRegisterCalls(fake_state)
        self.assertIn(0x401020, disassembly.apis)
        self.assertEqual(disassembly.apis[0x401020]["api_name"], "puts")
        self.assertFalse(fake_state.leaf)
        # the slot the pointer was loaded from is what reaches imported_functions
        self.assertEqual(disassembly.import_slots, {0x401010: ("GLIBC_2.2.5", "puts")})

    def test_aarch64_indexed_load_reports_no_single_import_slot(self):
        from capstone import CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN, Cs

        from smda.aarch64.analyzers import AArch64IndirectCallAnalyzer

        capstone = Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)
        capstone.detail = True
        # ldr x8, [x9, x10] addresses a table, not one slot, so there is nothing to record
        decoded = [next(capstone.disasm(w.to_bytes(4, "little"), 0x401000 + i * 4)) for i, w in enumerate([0xF86A6928])]
        analyzer = AArch64IndirectCallAnalyzer(SimpleNamespace(disassembly=None, capstone=capstone))

        self.assertIsNone(analyzer._loadSlotFor(decoded, "x8"))

    def test_aarch64_indirect_call_clears_stale_register_after_unknown_mov(self):
        from capstone import CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN, Cs

        from smda.aarch64.analyzers import AArch64IndirectCallAnalyzer

        base = 0x400000
        words = [
            0x90000008,  # adrp x8, #0x401000
            0xF9400908,  # ldr x8, [x8, #0x10]
            0xAA0003F0,  # mov x16, x0
            0xD63F0200,  # blr x16
            0xD65F03C0,  # ret
        ]

        mapped = bytearray(0x5000)
        for i, w in enumerate(words):
            addr = 0x401000 + i * 4
            mapped[addr - base : addr - base + 4] = w.to_bytes(4, "little")

        struct.pack_into("<Q", mapped, 0x401010 - base, 0x401020)

        binary_info = BinaryInfo(bytes(mapped))
        binary_info.base_addr = base
        binary_info.binary_size = len(mapped)

        disassembly = DisassemblyResult()
        disassembly.binary_info = binary_info
        disassembly.apis = {}

        capstone = Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)
        capstone.detail = True

        class FakeDisassembler:
            def __init__(self, disassembly_result, capstone):
                self.disassembly = disassembly_result
                self.capstone = capstone
                self.config = SimpleNamespace(WITH_STRINGS=False)

            def resolveApi(self, to_addr, api_addr):
                if to_addr == 0x401020:
                    return ("GLIBC_2.2.5", "puts")
                return ("", "")

            @property
            def fc_manager(self):
                class FakeFC:
                    def addCandidate(self, addr, reference_source=None):
                        pass

                return FakeFC()

        fake_disassembler = FakeDisassembler(disassembly, capstone)

        class FakeState:
            def __init__(self, instructions):
                self.instructions = instructions
                self.call_register_ins = [0x40100C]
                self.start_addr = 0x401000
                self.leaf = True

            def getBlocks(self):
                return [self.instructions]

            def setLeaf(self, leaf):
                self.leaf = leaf

        instructions = []
        for i, w in enumerate(words):
            addr = 0x401000 + i * 4
            inst = next(capstone.disasm(w.to_bytes(4, "little"), addr))
            instructions.append((addr, 4, inst.mnemonic, inst.op_str, inst.bytes))

        fake_state = FakeState(instructions)
        analyzer = AArch64IndirectCallAnalyzer(fake_disassembler)

        analyzer.resolveRegisterCalls(fake_state)
        self.assertNotIn(0x401020, disassembly.apis)
        self.assertTrue(fake_state.leaf)

    def test_aarch64_ldrsw_jump_table_resolution(self):
        from capstone import CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN, Cs

        from smda.aarch64.analyzers import AArch64JumpTableAnalyzer

        base = 0x400000
        words = [
            0x90000089,  # adrp x9, #0x411000
            0x91040129,  # add x9, x9, #0x100
            0xB8A1D92A,  # ldrsw x10, [x9, w1, sxtw #2]
            0x8B0A012A,  # add x10, x9, x10
            0xD61F0140,  # br x10
        ]

        mapped = bytearray(0x15000)
        for i, w in enumerate(words):
            addr = 0x401000 + i * 4
            mapped[addr - base : addr - base + 4] = w.to_bytes(4, "little")

        struct.pack_into("<i", mapped, 0x411100 - base, 0x20)
        struct.pack_into("<i", mapped, 0x411104 - base, 0x40)
        struct.pack_into("<i", mapped, 0x411108 - base, -0x20)

        binary_info = BinaryInfo(bytes(mapped))
        binary_info.base_addr = base
        binary_info.binary_size = len(mapped)
        binary_info.isInCodeAreas = lambda addr: 0x400000 <= addr < 0x415000

        disassembly = DisassemblyResult()
        disassembly.binary_info = binary_info

        capstone = Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)
        capstone.detail = True

        class FakeDisassembler:
            def __init__(self, disassembly_result, capstone):
                self.disassembly = disassembly_result
                self.capstone = capstone

            def getBitMask(self):
                return 0xFFFFFFFFFFFFFFFF

        fake_disassembler = FakeDisassembler(disassembly, capstone)

        class FakeState:
            def __init__(self, instructions):
                self.instructions = instructions
                self.data_refs = []

            def backtrackInstructions(self, addr_from, num_instructions):
                return self.instructions

            def addDataRef(self, from_addr, to_addr, size=1, is_table=False):
                self.data_refs.append((from_addr, to_addr, size))

        instructions = []
        for i, w in enumerate(words):
            addr = 0x401000 + i * 4
            inst = next(capstone.disasm(w.to_bytes(4, "little"), addr))
            instructions.append((addr, 4, inst.mnemonic, inst.op_str, inst.bytes))

        fake_state = FakeState(instructions)
        analyzer = AArch64JumpTableAnalyzer(fake_disassembler)

        targets = analyzer._contextTargets(instructions[-1], fake_state)
        self.assertEqual(targets[:3], [0x411120, 0x411140, 0x4110E0])

    def _buildIndirectCallCrossBlockFixture(self):
        from capstone import CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN, Cs

        base = 0x400000
        # Block B0 (predecessor): resolves x8 -> 0x401020, then unconditionally
        # branches into B1. Block B1: the register call itself, in an entirely
        # different block from the adrp/add that defines its target.
        words = [
            (0x401000, 0x90000008),  # adrp x8, #0x401000
            (0x401004, 0x91008108),  # add x8, x8, #0x20   (x8 = 0x401020)
            (0x401008, 0x14000002),  # b 0x401010
            (0x401010, 0xD63F0100),  # blr x8
            (0x401014, 0xD65F03C0),  # ret
        ]

        mapped = bytearray(0x5000)
        for addr, w in words:
            mapped[addr - base : addr - base + 4] = w.to_bytes(4, "little")

        binary_info = BinaryInfo(bytes(mapped))
        binary_info.base_addr = base
        binary_info.binary_size = len(mapped)

        disassembly = DisassemblyResult()
        disassembly.binary_info = binary_info
        disassembly.apis = {}

        capstone = Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)
        capstone.detail = True

        added_candidates = []

        class FakeDisassembler:
            def __init__(self, disassembly_result, capstone):
                self.disassembly = disassembly_result
                self.capstone = capstone
                self.config = SimpleNamespace(WITH_STRINGS=False)

            def resolveApi(self, to_addr, api_addr):
                del to_addr, api_addr
                return ("", "")

            @property
            def fc_manager(self):
                class FakeFC:
                    def addCandidate(self, addr, reference_source=None):
                        del reference_source
                        added_candidates.append(addr)

                return FakeFC()

        fake_disassembler = FakeDisassembler(disassembly, capstone)

        instructions = [(addr, 4, "", "", b"") for addr, _w in words]
        block0 = instructions[:3]
        block1 = instructions[3:]

        class FakeState:
            def __init__(self):
                self.call_register_ins = [0x401010]
                self.start_addr = 0x401000
                self.code_refs_to = {0x401010: {0x401008}}
                self.leaf = True

            def getBlocks(self):
                return [block0, block1]

            def setLeaf(self, leaf):
                self.leaf = leaf

        return fake_disassembler, FakeState(), added_candidates

    def test_aarch64_indirect_call_resolves_across_predecessor_block(self):
        from smda.aarch64.analyzers import AArch64IndirectCallAnalyzer

        fake_disassembler, fake_state, added_candidates = self._buildIndirectCallCrossBlockFixture()
        analyzer = AArch64IndirectCallAnalyzer(fake_disassembler)

        analyzer.resolveRegisterCalls(fake_state, block_depth=3)
        self.assertEqual(added_candidates, [0x401020])
        self.assertFalse(fake_state.leaf)

    def test_aarch64_indirect_call_depth_cap_prevents_resolution(self):
        from smda.aarch64.analyzers import AArch64IndirectCallAnalyzer

        fake_disassembler, fake_state, added_candidates = self._buildIndirectCallCrossBlockFixture()
        analyzer = AArch64IndirectCallAnalyzer(fake_disassembler)

        # the target's definition lives exactly one predecessor block away; a depth
        # of 0 must not cross into that block, so the register call stays unresolved.
        analyzer.resolveRegisterCalls(fake_state, block_depth=0)
        self.assertEqual(added_candidates, [])
        self.assertTrue(fake_state.leaf)

    def test_aarch64_jump_table_resolves_base_from_predecessor_block(self):
        from capstone import CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN, Cs

        from smda.aarch64.analyzers import AArch64JumpTableAnalyzer

        base = 0x400000
        # Block B0 computes the table base and unconditionally branches into B1;
        # B1 (the ldr + br) never itself contains the adrp/add - only reachable via
        # the predecessor-block hop through code_refs_to/jump_targets.
        words = [
            (0x401000, 0x90000093),  # adrp x19, #0x411000
            (0x401004, 0x91040273),  # add x19, x19, #0x100 (x19 = 0x411100)
            (0x401008, 0x14000002),  # b 0x401010
            (0x401010, 0xF8617A73),  # ldr x19, [x19, x1, lsl #3]
            (0x401014, 0xD61F0260),  # br x19
        ]

        mapped = bytearray(0x15000)
        for addr, w in words:
            mapped[addr - base : addr - base + 4] = w.to_bytes(4, "little")

        struct.pack_into("<Q", mapped, 0x411100 - base, 0x411120)
        struct.pack_into("<Q", mapped, 0x411108 - base, 0x411140)
        struct.pack_into("<Q", mapped, 0x411110 - base, 0x4110E0)

        binary_info = BinaryInfo(bytes(mapped))
        binary_info.base_addr = base
        binary_info.binary_size = len(mapped)
        binary_info.isInCodeAreas = lambda addr: 0x400000 <= addr < 0x415000

        disassembly = DisassemblyResult()
        disassembly.binary_info = binary_info

        capstone = Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)
        capstone.detail = True

        class FakeDisassembler:
            def __init__(self, disassembly_result, capstone):
                self.disassembly = disassembly_result
                self.capstone = capstone

            def getBitMask(self):
                return 0xFFFFFFFFFFFFFFFF

        fake_disassembler = FakeDisassembler(disassembly, capstone)

        instructions = [(addr, 4, "", "", b"") for addr, _w in words]

        class FakeState:
            def __init__(self, instructions):
                self.instructions = instructions
                self.start_addr = 0x401000
                self.jump_targets = {0x401010}
                self.code_refs_to = {0x401010: {0x401008}}
                self.data_refs = []

            def backtrackInstructions(self, addr_from, num_instructions):
                del num_instructions
                return [ins for ins in self.instructions if ins[0] < addr_from]

            def addDataRef(self, from_addr, to_addr, size=1, is_table=False):
                self.data_refs.append((from_addr, to_addr, size))

        fake_state = FakeState(instructions)
        analyzer = AArch64JumpTableAnalyzer(fake_disassembler)

        targets = analyzer._contextTargets(instructions[-1], fake_state)
        self.assertEqual(targets[:3], [0x411120, 0x411140, 0x4110E0])

    def test_aarch64_jump_table_sxtw_extend_chain_resolution(self):
        from capstone import CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN, Cs

        from smda.aarch64.analyzers import AArch64JumpTableAnalyzer

        base = 0x400000
        # A plain (unsigned) ldr of a raw 32-bit table entry, explicitly sign-extended
        # via a standalone `sxtw` rather than folded into a `ldrsw` - a compiler
        # pattern the old flat forward-pass couldn't chase through at all, since it had
        # no notion of sxtw/uxtw as a continuation of the tracked register chain.
        words = [
            0x90000089,  # adrp x9, #0x411000
            0x91040129,  # add x9, x9, #0x100      (x9 = table_base = 0x411100)
            0x8B01092B,  # add x11, x9, x1, lsl #2  (x11 = &entry, x1 = runtime index)
            0xB940016A,  # ldr w10, [x11]           (w10 = raw entry)
            0x93407D4A,  # sxtw x10, w10            (x10 = sign-extended entry)
            0x8B0A0120,  # add x0, x9, x10          (x0 = table_base + entry)
            0xD61F0000,  # br x0
        ]

        mapped = bytearray(0x15000)
        for i, w in enumerate(words):
            addr = 0x401000 + i * 4
            mapped[addr - base : addr - base + 4] = w.to_bytes(4, "little")

        struct.pack_into("<i", mapped, 0x411100 - base, 0x20)
        struct.pack_into("<i", mapped, 0x411104 - base, 0x40)
        struct.pack_into("<i", mapped, 0x411108 - base, -0x20)

        binary_info = BinaryInfo(bytes(mapped))
        binary_info.base_addr = base
        binary_info.binary_size = len(mapped)
        binary_info.isInCodeAreas = lambda addr: 0x400000 <= addr < 0x415000

        disassembly = DisassemblyResult()
        disassembly.binary_info = binary_info

        capstone = Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)
        capstone.detail = True

        class FakeDisassembler:
            def __init__(self, disassembly_result, capstone):
                self.disassembly = disassembly_result
                self.capstone = capstone

            def getBitMask(self):
                return 0xFFFFFFFFFFFFFFFF

        fake_disassembler = FakeDisassembler(disassembly, capstone)

        class FakeState:
            def __init__(self, instructions):
                self.instructions = instructions
                self.data_refs = []

            def backtrackInstructions(self, addr_from, num_instructions):
                del num_instructions
                return [ins for ins in self.instructions if ins[0] < addr_from]

            def addDataRef(self, from_addr, to_addr, size=1, is_table=False):
                self.data_refs.append((from_addr, to_addr, size))

        instructions = []
        for i, w in enumerate(words):
            addr = 0x401000 + i * 4
            inst = next(capstone.disasm(w.to_bytes(4, "little"), addr))
            instructions.append((addr, 4, inst.mnemonic, inst.op_str, inst.bytes))

        fake_state = FakeState(instructions)
        analyzer = AArch64JumpTableAnalyzer(fake_disassembler)

        targets = analyzer._contextTargets(instructions[-1], fake_state)
        self.assertEqual(targets[:3], [0x411120, 0x411140, 0x4110E0])

    def test_aarch64_jump_table_ubfx_uxtw_extend_chain_resolution(self):
        from capstone import CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN, Cs

        from smda.aarch64.analyzers import AArch64JumpTableAnalyzer

        base = 0x400000
        # Plain 32-bit table load zero-extended via Capstone's UXTW alias form
        # (`ubfx x10, x10, #0, #0x20`) before the final add/br.
        words = [
            0x90000089,  # adrp x9, #0x411000
            0x91040129,  # add x9, x9, #0x100      (x9 = table_base = 0x411100)
            0x8B01092B,  # add x11, x9, x1, lsl #2
            0xB940016A,  # ldr w10, [x11]
            0xD3407D4A,  # ubfx x10, x10, #0, #0x20  (UXTW alias)
            0x8B0A0120,  # add x0, x9, x10
            0xD61F0000,  # br x0
        ]

        mapped = bytearray(0x15000)
        for i, w in enumerate(words):
            addr = 0x401000 + i * 4
            mapped[addr - base : addr - base + 4] = w.to_bytes(4, "little")

        # unsigned relative offsets
        struct.pack_into("<I", mapped, 0x411100 - base, 0x20)
        struct.pack_into("<I", mapped, 0x411104 - base, 0x40)
        struct.pack_into("<I", mapped, 0x411108 - base, 0x60)

        binary_info = BinaryInfo(bytes(mapped))
        binary_info.base_addr = base
        binary_info.binary_size = len(mapped)
        binary_info.isInCodeAreas = lambda addr: 0x400000 <= addr < 0x415000

        disassembly = DisassemblyResult()
        disassembly.binary_info = binary_info

        capstone = Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)
        capstone.detail = True

        class FakeDisassembler:
            def __init__(self, disassembly_result, capstone):
                self.disassembly = disassembly_result
                self.capstone = capstone

            def getBitMask(self):
                return 0xFFFFFFFFFFFFFFFF

        fake_disassembler = FakeDisassembler(disassembly, capstone)

        class FakeState:
            def __init__(self, instructions):
                self.instructions = instructions
                self.data_refs = []

            def backtrackInstructions(self, addr_from, num_instructions):
                del num_instructions
                return [ins for ins in self.instructions if ins[0] < addr_from]

            def addDataRef(self, from_addr, to_addr, size=1, is_table=False):
                self.data_refs.append((from_addr, to_addr, size))

        instructions = []
        for i, w in enumerate(words):
            addr = 0x401000 + i * 4
            inst = next(capstone.disasm(w.to_bytes(4, "little"), addr))
            instructions.append((addr, 4, inst.mnemonic, inst.op_str, inst.bytes))

        fake_state = FakeState(instructions)
        analyzer = AArch64JumpTableAnalyzer(fake_disassembler)

        targets = analyzer._contextTargets(instructions[-1], fake_state)
        self.assertEqual(targets[:3], [0x411120, 0x411140, 0x411160])

    def test_aarch64_movz_movk_indirect_call_resolution(self):
        from capstone import CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN, Cs

        from smda.aarch64.analyzers import AArch64IndirectCallAnalyzer

        base = 0x400000
        # Materialize absolute address 0x401020 via movz+movk (LSL #16) then blr.
        # mov x8, #0x1020; movk x8, #0x40, lsl #16  => 0x401020
        words = [
            0xD2820408,  # mov x8, #0x1020
            0xF2A00808,  # movk x8, #0x40, lsl #16
            0xD63F0100,  # blr x8
            0xD65F03C0,  # ret
        ]

        mapped = bytearray(0x5000)
        for i, w in enumerate(words):
            addr = 0x401000 + i * 4
            mapped[addr - base : addr - base + 4] = w.to_bytes(4, "little")

        binary_info = BinaryInfo(bytes(mapped))
        binary_info.base_addr = base
        binary_info.binary_size = len(mapped)

        disassembly = DisassemblyResult()
        disassembly.binary_info = binary_info
        disassembly.apis = {}

        capstone = Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)
        capstone.detail = True

        added = []

        class FakeDisassembler:
            def __init__(self, disassembly_result, capstone):
                self.disassembly = disassembly_result
                self.capstone = capstone
                self.config = SimpleNamespace(WITH_STRINGS=False)

            def resolveApi(self, to_addr, api_addr):
                del to_addr, api_addr
                return ("", "")

            @property
            def fc_manager(self):
                class FakeFC:
                    def addCandidate(self, addr, reference_source=None):
                        added.append((addr, reference_source))

                return FakeFC()

        fake_disassembler = FakeDisassembler(disassembly, capstone)

        class FakeState:
            def __init__(self, instructions):
                self.instructions = instructions
                self.call_register_ins = [0x401008]
                self.start_addr = 0x401000
                self.leaf = True

            def getBlocks(self):
                return [self.instructions]

            def setLeaf(self, leaf):
                self.leaf = leaf

        instructions = []
        for i, w in enumerate(words):
            addr = 0x401000 + i * 4
            inst = next(capstone.disasm(w.to_bytes(4, "little"), addr))
            instructions.append((addr, 4, inst.mnemonic, inst.op_str, inst.bytes))

        # Sanity: capstone reports raw unshifted movk imm
        movk = next(capstone.disasm(words[1].to_bytes(4, "little"), 0x401004))
        self.assertEqual(movk.mnemonic, "movk")

        fake_state = FakeState(instructions)
        analyzer = AArch64IndirectCallAnalyzer(fake_disassembler)
        analyzer.resolveRegisterCalls(fake_state)
        self.assertIn((0x401020, 0x401008), added)
        self.assertFalse(fake_state.leaf)

    def test_switch_macho_o0_dense_jump_table_fixture(self):
        # Clang -O0 Mach-O emits real ldrsw+br tables for dense_switch; committed as
        # an xored fixture so CI always exercises end-to-end jump-table recovery.
        xored = (Path(__file__).resolve().parent / AARCH64_SWITCH_MACHO_O0_FIXTURE).read_bytes()
        binary = _load_xored_fixture(AARCH64_SWITCH_MACHO_O0_FIXTURE)
        self.assertNotEqual(xored[:4], binary[:4])
        self.assertEqual(len(binary), AARCH64_SWITCH_MACHO_O0_SIZE)
        self.assertEqual(hashlib.sha256(binary).hexdigest(), AARCH64_SWITCH_MACHO_O0_SHA256)

        report = Disassembler(SmdaConfig()).disassembleUnmappedBuffer(binary)
        self.assertEqual(report.status, "ok")
        self.assertEqual(report.architecture, "aarch64")
        multi = []
        for function in report.getFunctions():
            for block_start, succs in (function.blockrefs or {}).items():
                if len(succs) >= 16:
                    multi.append((function.offset, block_start, len(succs)))
                    if function.offset == 0x100000460 and block_start == 0x100000480:
                        # Regression: relative table entries were rebased on the table's
                        # own address instead of the adr anchor, pushing every target
                        # +0xE8 into udf padding / table data. The 16 real case bodies
                        # are spaced 0xC apart starting at the adr anchor target.
                        expected = [0x10000049C + i * 0xC for i in range(16)]
                        self.assertEqual(sorted(succs), expected)
        self.assertGreaterEqual(len(multi), 1, f"expected >=1 16-way JT block, got {multi}")
        self.assertTrue(any(degree == 16 for _, _, degree in multi), multi)

    def test_aarch64_tfidf_and_prologue_confidence(self):
        from collections import Counter

        from smda.aarch64.analyzers import AArch64TfIdf
        from smda.aarch64.FunctionCandidate import FunctionCandidate
        from smda.common.BinaryInfo import BinaryInfo

        scorer = AArch64TfIdf(bitness=64)
        # Typical function shape: common mnemonics should score negative (boost confidence)
        common = Counter({"stp": 1, "mov": 2, "bl": 1, "ldp": 1, "ret": 1})
        rare = Counter({"udf": 3, "brk": 2})
        self.assertLess(scorer.tfidf(common), 0.0)
        self.assertGreater(scorer.tfidf(rare), 0.0)
        self.assertEqual(scorer.getTfIdfFromBlocks({}), 0.0)

        # stp x29, x30, [sp, #-0x10]! is a real AArch64 prologue word
        stp_fp_lr = (0xA9BF7BFD).to_bytes(4, "little")
        binary_info = BinaryInfo(stp_fp_lr + b"\x00" * 16)
        binary_info.base_addr = 0x1000
        binary_info.binary_size = len(binary_info.binary)
        cand = FunctionCandidate(binary_info, 0x1000)
        self.assertTrue(cand.hasCommonFunctionStart())
        # Priority score stays 0 so mid-function frame records do not outrank call refs
        self.assertEqual(cand.getFunctionStartScore(), 0)

        # Prologue + negative TF-IDF must raise gap-candidate confidence above 0.
        cand.setTfIdf(scorer.tfidf(common))
        self.assertLess(cand.getTfIdf(), 0.0)
        self.assertGreater(cand.getConfidence(), 0.298)

        # Random non-prologue bytes must not pick up x86 COMMON_PROLOGUES collisions
        junk = bytes([0x90, 0x90, 0x90, 0x90]) + b"\x00" * 16
        binary_info2 = BinaryInfo(junk)
        binary_info2.base_addr = 0x2000
        binary_info2.binary_size = len(junk)
        cand2 = FunctionCandidate(binary_info2, 0x2000)
        self.assertFalse(cand2.hasCommonFunctionStart())

    def test_aarch64_confidence_threshold_filters_report(self):
        # Default CONFIDENCE_THRESHOLD is 0 (completeness); when raised, low-confidence
        # recovered starts must be omitted from the report. analyzeBuffer used to drop
        # the threshold when allocating a fresh DisassemblyResult.
        binary = _load_xored_fixture(AARCH64_STATIC_FIXTURE)

        baseline = Disassembler(SmdaConfig()).disassembleUnmappedBuffer(binary)
        self.assertEqual(baseline.confidence_threshold, 0.0)
        self.assertEqual(baseline.num_functions, 279)
        self.assertTrue(all(f.tfidf is not None for f in baseline.getFunctions()))
        self.assertTrue(any(f.tfidf < 0 for f in baseline.getFunctions()))
        self.assertTrue(any(f.confidence == 0.0 for f in baseline.getFunctions()))

        filtered_cfg = SmdaConfig()
        filtered_cfg.CONFIDENCE_THRESHOLD = 0.9
        filtered = Disassembler(filtered_cfg).disassembleUnmappedBuffer(binary)
        self.assertEqual(filtered.confidence_threshold, 0.9)
        self.assertLess(filtered.num_functions, baseline.num_functions)
        self.assertGreater(filtered.num_functions, 0)
        self.assertTrue(all(f.confidence >= 0.9 for f in filtered.getFunctions()))
        # Multi-inbound-call starts are forced to confidence 1.0 and must survive.
        self.assertTrue(any(f.confidence == 1.0 for f in filtered.getFunctions()))

    def test_aarch64_jump_table_size_inferred_from_subs_bounds_check(self):
        from capstone import CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN, Cs

        from smda.aarch64.analyzers import AArch64JumpTableAnalyzer

        base = 0x400000
        words = [
            0x90000093,  # adrp x19, #0x411000
            0x91040273,  # add x19, x19, #0x100 (x19 = 0x411100)
            0x71000C22,  # subs w2, w1, #3   (bounds check on the index register w1)
            0xF8617A73,  # ldr x19, [x19, x1, lsl #3]
            0xD61F0260,  # br x19
        ]

        mapped = bytearray(0x15000)
        for i, w in enumerate(words):
            addr = 0x401000 + i * 4
            mapped[addr - base : addr - base + 4] = w.to_bytes(4, "little")

        # only 4 (subs imm #3 + 1) entries should be read; a 5th, garbage entry sits
        # right after to prove the subs-derived table_size actually bounded the loop.
        struct.pack_into("<Q", mapped, 0x411100 - base, 0x411120)
        struct.pack_into("<Q", mapped, 0x411108 - base, 0x411140)
        struct.pack_into("<Q", mapped, 0x411110 - base, 0x4110E0)
        struct.pack_into("<Q", mapped, 0x411118 - base, 0x411160)
        struct.pack_into("<Q", mapped, 0x411120 - base, 0x411180)

        binary_info = BinaryInfo(bytes(mapped))
        binary_info.base_addr = base
        binary_info.binary_size = len(mapped)
        binary_info.isInCodeAreas = lambda addr: 0x400000 <= addr < 0x415000

        disassembly = DisassemblyResult()
        disassembly.binary_info = binary_info

        capstone = Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)
        capstone.detail = True

        class FakeDisassembler:
            def __init__(self, disassembly_result, capstone):
                self.disassembly = disassembly_result
                self.capstone = capstone

            def getBitMask(self):
                return 0xFFFFFFFFFFFFFFFF

        fake_disassembler = FakeDisassembler(disassembly, capstone)

        class FakeState:
            def __init__(self, instructions):
                self.instructions = instructions
                self.data_refs = []

            def backtrackInstructions(self, addr_from, num_instructions):
                del num_instructions
                return [ins for ins in self.instructions if ins[0] < addr_from]

            def addDataRef(self, from_addr, to_addr, size=1, is_table=False):
                self.data_refs.append((from_addr, to_addr, size))

        instructions = []
        for i, w in enumerate(words):
            addr = 0x401000 + i * 4
            inst = next(capstone.disasm(w.to_bytes(4, "little"), addr))
            instructions.append((addr, 4, inst.mnemonic, inst.op_str, inst.bytes))

        fake_state = FakeState(instructions)
        analyzer = AArch64JumpTableAnalyzer(fake_disassembler)

        targets = analyzer._contextTargets(instructions[-1], fake_state)
        self.assertEqual(targets, [0x411120, 0x411140, 0x4110E0, 0x411160])


class TestAArch64MovMacroSplit(unittest.TestCase):
    """IDA's MOV-macro feature collapses MOVZ+MOVK pairs (materialising a 32-bit
    constant in a Wn register across two 4-byte AArch64 instructions) into one
    logical "head" whose reported size is 8 bytes.  Without splitting,
    Exporter._convertInstruction would feed all 8 bytes to capstone and
    take only ``cache[0]`` (the MOVZ), silently dropping the MOVK and producing
    an exported report that drifted from SMDA's own per-instruction AArch64 output.

    These tests exercise Exporter._splitInstructionBytes directly (no IDA
    mocking required), verifying that an 8-byte macro head from IDA is correctly
    unpacked into two 4-byte sub-instructions.
    """

    def _split(self, offset, instruction_bytes):
        from capstone import CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN, Cs

        from smda.export.Exporter import Exporter

        capstone = Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)
        errors = {}
        return (
            Exporter._splitInstructionBytes(capstone, offset, instruction_bytes, "aarch64", errors),
            errors,
        )

    def test_movz_movk_macro_splits_into_two_4_byte_instructions(self):
        # The IDA export example:
        #   03 20 80 52   MOVZ W3, #0x100 -> capstone: 'mov' w3, #0x100
        #   03 00 A1 72   MOVK W3, #0x800, LSL #16 -> capstone: 'movk' w3, #0x800, lsl #16
        # originally shown by IDA as one 8-byte "MOV W3, #0x8000100" macro at 0x100004838.
        macro_bytes = bytes.fromhex("032080520300A172")
        insns, errors = self._split(0x100004838, macro_bytes)

        self.assertEqual(errors, {})
        self.assertEqual(len(insns), 2)

        addr, size, mnem, ops, raw = insns[0]
        self.assertEqual(addr, 0x100004838)
        self.assertEqual(size, 4)
        self.assertEqual(mnem, "mov")
        self.assertEqual(ops, "w3, #0x100")
        self.assertEqual(raw, bytes.fromhex("03208052"))

        addr, size, mnem, ops, raw = insns[1]
        self.assertEqual(addr, 0x10000483C)
        self.assertEqual(size, 4)
        self.assertEqual(mnem, "movk")
        self.assertEqual(ops, "w3, #0x800, lsl #16")
        self.assertEqual(raw, bytes.fromhex("0300A172"))

    def test_single_4_byte_instruction_still_returns_one_tuple(self):
        # Non-macro AArch64 instructions return exactly 4 bytes from
        # IdaInterface.getInstructionBytes; the split helper must preserve
        # the single-instruction output shape (a one-element list).
        single = bytes.fromhex("200080D2")  # mov x0, #1
        insns, errors = self._split(0x401000, single)

        self.assertEqual(errors, {})
        self.assertEqual(len(insns), 1)
        addr, size, mnem, ops, raw = insns[0]
        self.assertEqual(addr, 0x401000)
        self.assertEqual(size, 4)
        self.assertEqual(mnem, "mov")
        self.assertEqual(ops, "x0, #1")
        self.assertEqual(raw, single)


if __name__ == "__main__":
    unittest.main()
