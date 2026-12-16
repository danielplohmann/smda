"""Mnemonic classes and position-independent byte forms of MIPS instructions.

The escaped forms are written most significant byte first whatever the image's byte order,
so the same code built big and little endian hashes the same.
"""

import re
from typing import Literal

from .definitions import REG_FP, REG_GP, REG_SP, REG_ZERO, flowOf, rs_field, rt_field

# what the kernel or a debugger answers, and the coprocessor 0 plumbing
_SYSTEM = frozenset(
    ("syscall", "break", "sdbbp", "eret", "deret", "wait", "cache", "sync", "di", "ei", "rdhwr", "rdpgpr", "wrpgpr")
    + ("mfc0", "mtc0", "dmfc0", "dmtc0", "tlbp", "tlbr", "tlbwi", "tlbwr")
    + ("teq", "tne", "tge", "tgeu", "tlt", "tltu", "teqi", "tnei", "tgei", "tgeiu", "tlti", "tltiu")
)
_NOP = frozenset(("nop", "ssnop", "ehb", "pause"))
_MEMORY = frozenset(
    ("lb", "lbu", "lh", "lhu", "lw", "lwu", "ld", "lwl", "lwr", "ldl", "ldr", "ll", "lld")
    + ("sb", "sh", "sw", "sd", "swl", "swr", "sdl", "sdr", "sc", "scd", "pref", "prefx")
    + ("lwc1", "ldc1", "swc1", "sdc1", "lwxc1", "ldxc1", "swxc1", "sdxc1", "luxc1", "suxc1")
)
_FLOAT = frozenset(("mfc1", "mtc1", "dmfc1", "dmtc1", "mfhc1", "mthc1", "cfc1", "ctc1"))

_TRANSFER = re.compile(
    r"j|jal|jalx|jr|jalr|j(al)?r\.hb|b|bal|b(eq|ne|ge|gt|le|lt)z?(al)?l?|bc[0-2][ft]l?|bbit[01](32)?|bn?z\.[bhwdv]|bposge32"
)
_IMM16 = 0xFFFF0000
# opcodes whose 16-bit immediate is a displacement off the base register in rs: addiu, daddiu,
# loads and stores
_BASED = frozenset((0x09, 0x19, 0x1A, 0x1B, *range(0x20, 0x40)))
# bases whose displacement does not move with the link order: a constant, a stack slot
_FIXED_BASES = frozenset((REG_ZERO, REG_SP, REG_FP))


def _render(word, keep):
    """`word` as eight hex digits with every digit `keep` clears completely shown as `?` and
    the cleared bits of a partly kept digit as 0."""
    word &= keep
    return "".join(f"{(word >> shift) & 0xF:x}" if (keep >> shift) & 0xF else "?" for shift in range(28, -4, -4))


class MipsInstructionEscaper:
    """For big-endian MIPS reports ("mips"); MipselInstructionEscaper reads the bytes the other way."""

    byteorder: Literal["little", "big"] = "big"

    @staticmethod
    def escapeMnemonic(mnemonic):
        if mnemonic in _SYSTEM:
            return "P"
        if mnemonic in _NOP:
            return "N"
        if mnemonic in _MEMORY:
            return "M"
        if _TRANSFER.fullmatch(mnemonic):
            return "C"
        if "." in mnemonic or mnemonic in _FLOAT:
            return "F"
        return "A"

    @staticmethod
    def escapeField(op_field):
        op_field = op_field.strip()
        if "(" in op_field:
            return "PTR"
        if op_field.startswith("$"):
            return "REG"
        try:
            int(op_field, 0)
        except ValueError:
            return "MISC"
        return "CONST"

    @classmethod
    def escapeOperands(cls, ins, offsets_only=False):
        fields = [field.strip() for field in (ins.operands or "").split(",") if field.strip()]
        if offsets_only:
            return "OFFSET" if cls.escapeMnemonic(ins.mnemonic) == "C" else ", ".join(fields)
        return ", ".join(cls.escapeField(field) for field in fields)

    @classmethod
    def _word(cls, ins):
        if not ins.bytes or len(ins.bytes) != 8:
            return None
        return int.from_bytes(bytes.fromhex(ins.bytes), cls.byteorder)

    @classmethod
    def escapeToOpcodeOnly(cls, ins):
        word = cls._word(ins)
        if word is None:
            return ins.bytes
        opcode = word >> 26
        keep = 0xFC000000
        if opcode in (0x00, 0x1C, 0x1F):
            # SPECIAL, SPECIAL2 and SPECIAL3 name the operation in the function field
            keep |= 0x3F
        elif opcode == 0x01:
            # REGIMM names it in rt
            keep |= 0x001F0000
        elif 0x10 <= opcode <= 0x13:
            # coprocessors: the format in rs, and under a number format the function
            keep |= 0x03E00000 | (0x3F if word & 0x02000000 else 0)
        return _render(word, keep)

    @classmethod
    def escapeBinary(cls, ins, escape_intraprocedural_jumps=False, lower_addr=None, upper_addr=None):
        # what moves with the link order goes whether it stays inside the function or not: jump
        # and branch targets and both halves of an address. The lower half of a `lui` pair is
        # not told from another displacement off a register, so all of those go; the upper
        # half stays where it cannot reach into the image.
        del escape_intraprocedural_jumps
        word = cls._word(ins)
        if word is None:
            return ins.bytes
        opcode = word >> 26
        keep = 0xFFFFFFFF
        if opcode in (0x02, 0x03):
            keep = 0xFC000000
        elif opcode == 0x0F:
            # the upper half of the low 32 bits, whatever lies above them in a 64-bit address
            if (
                lower_addr is None
                or upper_addr is None
                or rt_field(word) == REG_GP
                or (((word & 0xFFFF) << 16) - lower_addr + 0x8000) & 0xFFFFFFFF <= upper_addr - lower_addr + 0x10000
            ):
                keep = _IMM16
        elif (flowOf(word) and opcode) or (opcode in _BASED and rs_field(word) not in _FIXED_BASES):
            keep = _IMM16
        return _render(word, keep)


class MipselInstructionEscaper(MipsInstructionEscaper):
    byteorder = "little"
