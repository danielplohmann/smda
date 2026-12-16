"""Jump tables behind a byte table, dispatched through a register (`mov eax, [eax*4 + table]; jmp eax`).

glibc's printf reads a case number per character from a byte table and jumps through a table of
30 labels. The compare bounds the character (91 values), not the case number, and behind the
labels lie zero words and then `_IO_helper_jumps`, a table of function pointers. Read 91 entries
deep, those functions became blocks of printf.
"""

import unittest

from smda.Disassembler import Disassembler
from smda.SmdaConfig import SmdaConfig

BASE = 0x400000
HOST = 0x40
OTHER = (0x140, 0x150)  # functions only a pointer table names
TABLE = 0x100
INDEX = 0x180
VALUES = 16
RETURN_1 = b"\xb8\x01\x00\x00\x00\xc3"


def _le32(value):
    return value.to_bytes(4, "little")


def _functions(image, bitness):
    config = SmdaConfig()
    config.WITH_STRINGS = False
    report = Disassembler(config).disassembleBuffer(bytes(image), BASE, bitness=bitness)
    return {function.offset - BASE: function for function in report.getFunctions()}


def _image(dispatch, entry_size, bias=0, junk=0x7F):
    """`dispatch` ends in the register jump; three cases and the default follow it."""
    image = bytearray(b"\xcc" * 0x200)
    image[0:6] = b"\xe8" + _le32(HOST - 5) + b"\xc3"
    cases = [HOST + len(dispatch) + 6 * case for case in range(3)]
    image[HOST : HOST + len(dispatch)] = dispatch
    for case in cases + [cases[-1] + 6]:
        image[case : case + 6] = RETURN_1
    for other in OTHER:
        image[other : other + 6] = RETURN_1
    # the labels, an empty slot, then pointers to other functions
    for slot, target in enumerate(cases + [None] + list(OTHER)):
        value = 0 if target is None else BASE + target
        image[TABLE + entry_size * slot : TABLE + entry_size * (slot + 1)] = value.to_bytes(entry_size, "little")
    # what lies in front of a biased table is no case number
    image[INDEX - bias : INDEX] = bytes([junk]) * bias
    image[INDEX : INDEX + VALUES] = bytes(value % 3 for value in range(VALUES))
    return image, cases


class RegisterDispatchCaseTableTest(unittest.TestCase):
    def _assertTableEndsAtItsCases(self, image, cases, bitness):
        functions = _functions(image, bitness)
        for other in OTHER:
            self.assertIn(other, functions)
        host = {instruction.offset - BASE for instruction in functions[HOST].getInstructions()}
        self.assertTrue(set(cases) <= host)
        self.assertFalse(set(OTHER) & host)

    def testTheBoundTookABiasOffAnotherRegister(self):
        default = 21 + 3 * 6
        dispatch = (
            b"\x0f\xb6\x54\x24\x04"  # movzx edx, byte ptr [esp + 4]
            b"\x83\xea\x20"  # sub edx, 0x20
            b"\x80\xfa"
            + bytes([VALUES - 1])  # cmp dl, VALUES - 1
            + b"\x77"
            + bytes([default])  # ja default
            + b"\x0f\xbe\x44\x24\x04"  # movsx eax, byte ptr [esp + 4]
            + b"\x0f\xb6\x80"
            + _le32(BASE + INDEX - 0x20)  # movzx eax, byte ptr [eax + index - 0x20]
            + b"\x8b\x04\x85"
            + _le32(BASE + TABLE)  # mov eax, dword ptr [eax*4 + table]
            + b"\xff\xe0"  # jmp eax
        )
        self._assertTableEndsAtItsCases(*_image(dispatch, 4, bias=0x20), bitness=32)

    def testAnAbsoluteByteTableIn64BitCode(self):
        default = 19 + 3 * 6
        dispatch = (
            b"\x83\xff"
            + bytes([VALUES - 1])  # cmp edi, VALUES - 1
            + b"\x77"
            + bytes([default])  # ja default
            + b"\x89\xf8"  # mov eax, edi
            + b"\x0f\xb6\x80"
            + _le32(BASE + INDEX)  # movzx eax, byte ptr [rax + index]
            + b"\x48\x8b\x04\xc5"
            + _le32(BASE + TABLE)  # mov rax, qword ptr [rax*8 + table]
            + b"\xff\xe0"  # jmp rax
        )
        self._assertTableEndsAtItsCases(*_image(dispatch, 8), bitness=64)

    def testABoundNoByteCanReachLeavesTheTableUnbounded(self):
        # the walk back from the dispatch took a compare from another path
        dispatch = (
            b"\x81\xff\xff\xff\xff\x7f"  # cmp edi, 0x7fffffff
            + b"\x77"
            + bytes([19 + 3 * 6])  # ja default
            + b"\x89\xf8"  # mov eax, edi
            + b"\x0f\xb6\x80"
            + _le32(BASE + INDEX)  # movzx eax, byte ptr [rax + index]
            + b"\x48\x8b\x04\xc5"
            + _le32(BASE + TABLE)  # mov rax, qword ptr [rax*8 + table]
            + b"\xff\xe0"  # jmp rax
        )
        self._assertTableEndsAtItsCases(*_image(dispatch, 8), bitness=64)

    def testABiasFoldedByLeaIsTakenOffTheTableAddress(self):
        dispatch = (
            b"\x8b\x44\x24\x04"  # mov eax, dword ptr [esp + 4]
            b"\x8d\x50\xe0"  # lea edx, [eax - 0x20]
            b"\x83\xfa"
            + bytes([VALUES - 1])  # cmp edx, VALUES - 1
            + b"\x77"
            + bytes([14 + 3 * 6])  # ja default
            + b"\x0f\xb6\x80"
            + _le32(BASE + INDEX - 0x20)  # movzx eax, byte ptr [eax + index - 0x20]
            + b"\xff\x24\x85"
            + _le32(BASE + TABLE)  # jmp dword ptr [eax*4 + table]
        )
        self._assertTableEndsAtItsCases(*_image(dispatch, 4, bias=0x20, junk=0), bitness=32)

    def testAByteComparedAfterItIsReadIsTheSwitchValue(self):
        dispatch = (
            b"\x0f\xb6\x81"
            + _le32(BASE + INDEX)  # movzx eax, byte ptr [ecx + values]
            + b"\x83\xf8\x02"  # cmp eax, 2
            + b"\x77"
            + bytes([7 + 3 * 6])  # ja default
            + b"\xff\x24\x85"
            + _le32(BASE + TABLE)  # jmp dword ptr [eax*4 + table]
        )
        image, cases = _image(dispatch, 4)
        # the values the switch runs over, not case numbers: all zero says nothing of the table
        image[INDEX : INDEX + VALUES] = bytes(VALUES)
        self._assertTableEndsAtItsCases(image, cases, bitness=32)

    def testADataArraySwitchedOnDirectlyKeepsTheComparedBound(self):
        dispatch = (
            b"\x83\xff"
            + bytes([VALUES - 1])  # cmp edi, VALUES - 1
            + b"\x77"
            + bytes([14 + 3 * 6])  # ja default
            + b"\x0f\xb6\x87"
            + _le32(BASE + INDEX)  # movzx eax, byte ptr [rdi + values]
            + b"\xff\x24\xc5"
            + _le32(BASE + TABLE)  # jmp qword ptr [rax*8 + table]
        )
        image, cases = _image(dispatch, 8)
        # values the program fills in later: as case numbers they would end the table at its first entry
        image[INDEX : INDEX + VALUES] = bytes(VALUES)
        self._assertTableEndsAtItsCases(image, cases, bitness=64)

    def testAJumpToTheNextInstructionKeepsTheCompareOnThePath(self):
        dispatch = (
            b"\x8b\x44\x24\x04"  # mov eax, dword ptr [esp + 4]
            b"\x83\xf8"
            + bytes([VALUES - 1])  # cmp eax, VALUES - 1
            + b"\x77"
            + bytes([16 + 3 * 6])  # ja default
            + b"\xeb\x00"  # jmp to the next instruction
            + b"\x0f\xb6\x80"
            + _le32(BASE + INDEX)  # movzx eax, byte ptr [eax + index]
            + b"\xff\x24\x85"
            + _le32(BASE + TABLE)  # jmp dword ptr [eax*4 + table]
        )
        image, cases = _image(dispatch, 4)
        # function pointers right behind the last label
        image[TABLE + 12 : TABLE + 20] = b"".join(_le32(BASE + other) for other in OTHER)
        self._assertTableEndsAtItsCases(image, cases, bitness=32)

    def testAJumpInFrontOfAMemoryDispatchLeavesItsCountAlone(self):
        dispatch = (
            b"\x8b\x44\x24\x04"  # mov eax, dword ptr [esp + 4]
            b"\x83\xf8"
            + bytes([VALUES - 1])  # cmp eax, VALUES - 1
            + b"\x77\x02"  # ja to the jmp default
            + b"\xeb\x02"  # jmp over it
            + b"\xeb"
            + bytes([14 + 3 * 6])  # jmp default
            + b"\x0f\xb6\x80"
            + _le32(BASE + INDEX)  # movzx eax, byte ptr [eax + index]
            + b"\xff\x24\x85"
            + _le32(BASE + TABLE)  # jmp dword ptr [eax*4 + table]
        )
        image, cases = _image(dispatch, 4)
        image[TABLE + 12 : TABLE + 20] = b"".join(_le32(BASE + other) for other in OTHER)
        self._assertTableEndsAtItsCases(image, cases, bitness=32)

    def testANullCheckedSlotIsAFunctionPointer(self):
        dispatch = (
            b"\x83\xfe\x02\x77\x14"  # cmp esi, 2; ja ret
            + b"\x48\x8d\x05"
            + _le32(TABLE - (HOST + 12))  # lea rax, [rip + table]
            + b"\x89\xf6\x48\x8b\x04\xf0"  # mov esi, esi; mov rax, qword ptr [rax + rsi*8]
            + b"\x48\x85\xc0\x74\x02\xff\xe0\xc3"  # test rax, rax; je ret; jmp rax; ret
        )
        image, handlers = _image(dispatch, 8)
        # the handlers are called elsewhere too
        image[6:22] = (
            b"".join(b"\xe8" + _le32(handler - (6 + 5 * slot) - 5) for slot, handler in enumerate(handlers)) + b"\xc3"
        )
        functions = _functions(image, 64)
        host = {instruction.offset - BASE for instruction in functions[HOST].getInstructions()}
        self.assertFalse(set(handlers) & host)
        self.assertTrue(set(handlers) <= set(functions))


if __name__ == "__main__":
    unittest.main()
