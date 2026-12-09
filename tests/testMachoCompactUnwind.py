"""Mach-O compact unwind: the LSDAs `__unwind_info` names, and the landing pads they declare.

A macOS C++ binary keeps its LSDAs in `__unwind_info`, not in `.eh_frame`, so on Mach-O this is
the only place the landing pads are declared. Nothing branches to a pad: left to the gap scan,
each one reads as a function of its own.
"""

import os
import struct
import unittest

from smda.common.EhFrameDecoder import decodeCompactUnwind, decodeCompactUnwindLandingPads
from smda.common.noreturn import is_noreturn_api
from smda.Disassembler import Disassembler

TEXT_BASE = 0x100000000


def _unwindInfo(index, lsdas, pages=()):
    """version 1, no common encodings or personalities, `index` as (function, page, lsda)."""
    header_size = 28
    index_offset = header_size
    lsda_offset = index_offset + 12 * len(index)
    page_offset = lsda_offset + 8 * len(lsdas)
    body = b"".join(struct.pack("<III", function, page, lsda) for function, page, lsda in index)
    body += b"".join(struct.pack("<II", function, lsda) for function, lsda in lsdas)
    body += b"".join(pages)
    header = struct.pack("<IIIIIII", 1, header_size, 0, header_size, 0, index_offset, len(index))
    return header + body, lsda_offset, page_offset


class CompactUnwindDecodeTest(unittest.TestCase):
    def testTheLsdaArrayIsReadBetweenTheFirstAndTheSentinelIndexEntry(self):
        lsdas = [(0x1000, 0x5000), (0x1200, 0x5020)]
        _, lsda_offset, _ = _unwindInfo([(0, 0, 0), (0, 0, 0)], lsdas)
        data, _, _ = _unwindInfo([(0x1000, 0, lsda_offset), (0x2000, 0, lsda_offset + 16)], lsdas)
        _starts, decoded = decodeCompactUnwind(data, TEXT_BASE)
        self.assertEqual(decoded, [(TEXT_BASE + 0x1000, TEXT_BASE + 0x5000), (TEXT_BASE + 0x1200, TEXT_BASE + 0x5020)])

    def testACompressedPageNamesStartsRelativeToItsIndexEntry(self):
        page = struct.pack("<IHH", 3, 8, 2) + struct.pack("<II", 0x00000000, 0x00000040)
        _, _, page_offset = _unwindInfo([(0, 0, 0), (0, 0, 0)], [])
        data, lsda_offset, _ = _unwindInfo([(0x1000, page_offset, 0), (0x2000, 0, 0)], [], [page])
        starts, decoded = decodeCompactUnwind(data, TEXT_BASE)
        self.assertEqual(starts, {TEXT_BASE + 0x1000, TEXT_BASE + 0x1040})
        self.assertEqual(decoded, [])

    def testAnotherVersionOrTruncatedSectionDecodesNothing(self):
        self.assertEqual(decodeCompactUnwind(b"\x02" + b"\x00" * 40, TEXT_BASE), (set(), []))
        self.assertEqual(decodeCompactUnwind(b"\x01\x00\x00\x00", TEXT_BASE), (set(), []))

    def testAnLsdaDeclaresItsPadsFromTheFunctionStart(self):
        # LPStart omitted, TType omitted, udata4 call sites: one site with a pad at +0x40
        lsda = bytes([0xFF, 0xFF, 0x03, 13]) + struct.pack("<III", 0x10, 0x8, 0x40) + b"\x00"
        pads = decodeCompactUnwindLandingPads([(0x1000, 0x5000)], lambda addr, length: lsda[:length])
        self.assertEqual(pads, {0x1040})


class MachoUnderscoreNoreturnTest(unittest.TestCase):
    def testMachoNamesCarryOneMoreUnderscore(self):
        for name in ("__Unwind_Resume", "___stack_chk_fail", "___assert_rtn", "_abort", "__ZSt9terminatev"):
            with self.subTest(name=name):
                self.assertTrue(is_noreturn_api(name))

    def testOrdinaryNamesStayReturning(self):
        for name in ("_malloc", "__Znwm", "_objc_storeStrong", "_"):
            with self.subTest(name=name):
                self.assertFalse(is_noreturn_api(name))


class KomplexLandingPadTest(unittest.TestCase):
    """Komplex is a clang-built x86_64 Mach-O with C++ exception handling."""

    @classmethod
    def setUpClass(cls):
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "komplex_xored")
        with open(path, "rb") as handle:
            raw = handle.read()
        cls.report = Disassembler().disassembleUnmappedBuffer(bytes(b ^ (i % 256) for i, b in enumerate(raw)))

    def testAPadIsABlockOfItsFunctionAndNoFunctionOfItsOwn(self):
        # 0x100003f8f is the resume block `mov rdi, [rbp-0x2f0]; call __Unwind_Resume`, reached
        # from the pads of the function at 0x100003470
        function = self.report.getFunction(0x100003470)
        self.assertIn(0x100003F8F, {block.offset for block in function.getBlocks()})
        self.assertIsNone(self.report.getFunction(0x100003F8F))

    def testAStartTheImageListsIsNotAbsorbedByTheFunctionBeforeIt(self):
        # 0x100006c80 ends on `jne 0x100006dad`, into the nop ahead of 0x100006db0
        self.assertIsNotNone(self.report.getFunction(0x100006DB0))


if __name__ == "__main__":
    unittest.main()
