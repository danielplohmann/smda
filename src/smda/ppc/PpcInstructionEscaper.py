"""Mnemonic classes and position-independent byte forms of PowerPC instructions.

The escaped forms are written most significant byte first whatever the image's byte order,
so the same code built big and little endian hashes the same.
"""

import re
from typing import Literal

from .definitions import NOT_BRANCHES, REG_FP, REG_SP, ra_field

_SYSTEM = re.compile(
    r"sc|trap|tw\w*|td\w*|rfi|rfid|hrfid|rfci|rfmci|rfdi|m[tf]msrd?|sync|isync|eieio|wait|wrteei?"
    r"|dcb\w*|icb\w*|tlb\w*|slb\w*|m[tf]sr(in)?|m[tf]dcr|attn"
)
_NOP = frozenset(("nop", "xnop"))
_MEMORY = re.compile(
    r"l(bz|ha|hz|wz|wa|d|fs|fd)u?x?|l(hbr|wbr|dbr|war|dar|bar|har|swi?)x?|lmw|lq|l[vx]\w+"
    r"|st(b|h|w|d|fs|fd)u?x?|st(hbr|wbr|dbr|fiw|swi?)x?|st(wcx|dcx|bcx|hcx)\.|stmw|stq|st[vx]\w+"
)
_IMM16 = 0xFFFF0000
# opcodes whose 16-bit immediate is a displacement off the base register in ra: addi, loads, stores
_BASED = frozenset((14, *range(32, 56)))
# the same with the two low bits naming the operation
_BASED_DS = frozenset((58, 62))
# bases whose displacement does not move with the link order: a constant, a stack slot
_FIXED_BASES = frozenset((0, REG_SP, REG_FP))


def _render(word, keep):
    """`word` as eight hex digits with every digit `keep` clears completely shown as `?` and
    the cleared bits of a partly kept digit as 0."""
    word &= keep
    return "".join(f"{(word >> shift) & 0xF:x}" if (keep >> shift) & 0xF else "?" for shift in range(28, -4, -4))


class PpcInstructionEscaper:
    """For big-endian PowerPC reports ("ppc"); PpcleInstructionEscaper reads the bytes the other way."""

    byteorder: Literal["little", "big"] = "big"

    @staticmethod
    def escapeMnemonic(mnemonic):
        if mnemonic in _NOP:
            return "N"
        if _SYSTEM.fullmatch(mnemonic):
            return "P"
        if mnemonic[0] == "b" and mnemonic not in NOT_BRANCHES:
            return "C"
        if _MEMORY.fullmatch(mnemonic):
            return "M"
        if mnemonic[0] in "fvx" and not mnemonic.startswith("xor"):
            return "F"
        return "A"

    @staticmethod
    def escapeField(op_field):
        op_field = op_field.strip()
        if "(" in op_field:
            return "PTR"
        if re.fullmatch(r"(r|f|v|vs|cr)\d+|lr|ctr|xer", op_field):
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
        if opcode in (19, 31, 59, 63, 4, 60):
            # the operation is named in the extended opcode
            keep |= 0x7FE
        elif opcode == 30:
            keep |= 0x1C
        elif opcode in (58, 62) or opcode in (16, 18):
            keep |= 0x3
        return _render(word, keep)

    @classmethod
    def escapeBinary(cls, ins, escape_intraprocedural_jumps=False, lower_addr=None, upper_addr=None):
        # what moves with the link order goes whether it stays inside the function or not:
        # branch targets and both halves of an address. The lower half of a `lis` pair is not
        # told from another displacement off a register, so all of those go; the upper half
        # stays where it cannot reach into the image.
        del escape_intraprocedural_jumps
        word = cls._word(ins)
        if word is None:
            return ins.bytes
        opcode = word >> 26
        keep = 0xFFFFFFFF
        if opcode == 18:
            keep = 0xFC000003
        elif opcode == 16:
            keep = 0xFFFF0003
        elif opcode == 15:
            if (
                ra_field(word)
                or lower_addr is None
                or upper_addr is None
                or (((word & 0xFFFF) << 16) - lower_addr + 0x8000) & 0xFFFFFFFF <= upper_addr - lower_addr + 0x10000
            ):
                keep = _IMM16
        elif opcode in _BASED and ra_field(word) not in _FIXED_BASES:
            keep = _IMM16
        elif opcode in _BASED_DS and ra_field(word) not in _FIXED_BASES:
            keep = _IMM16 | 0x3
        return _render(word, keep)


class PpcleInstructionEscaper(PpcInstructionEscaper):
    byteorder = "little"
