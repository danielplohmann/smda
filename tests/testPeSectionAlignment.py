"""PE images whose SectionAlignment is not the page size, and raw data that overruns its section.

``PE_ALIGN`` is real linker output (clang/lld-link 18.1.3); the code bytes of the two hand-built
images in the second suite are the ones clang emitted for ``mainCRTStartup`` below::

    // pe_a.c
    const unsigned char rodata_blob[] = {0x55,0x48,0x89,0xe5,0xb8,0x07,0,0,0,0x5d,0xc3,0xcc,0xcc,0xcc,0xcc,0xcc,
     0x55,0x48,0x89,0xe5,0xb8,0x08,0,0,0,0x5d,0xc3};
    int mainCRTStartup(void){ return rodata_blob[0]; }

    clang --target=x86_64-pc-windows-msvc -O2 -fno-asynchronous-unwind-tables -c pe_a.c -o pe_a.obj
    lld-link /entry:mainCRTStartup /subsystem:console /nodefaultlib /align:0x200 /filealign:0x200 /fixed \\
        /out:pe_a.exe pe_a.obj

With ``/align:0x200`` ``.text`` is 0x400..0x600 and ``.rdata`` follows at 0x600. The ``.rdata``
bytes happen to be valid x86-64 (two push rbp / mov rbp, rsp prologues).
"""

import base64
import struct
import unittest
import zlib

import lief

from smda.common.BinaryInfo import BinaryInfo
from smda.Disassembler import Disassembler
from smda.SmdaConfig import SmdaConfig
from smda.utility.common import pe_section_alignment
from smda.utility.PeFileLoader import PeFileLoader

lief.logging.disable()

PE_ALIGN = zlib.decompress(
    base64.b64decode(
        "eNrzjapgYGRgYGBhQAUODIRBBRDzye/iY9jCeVZxB6PPWcWQjMxihYKi/PSixFyF5MS8vPwShaRUhaLSPIXMPAUX/2CF3PyUVD0V"
        "BoYAVwaGlDYmhosJQtkw8z4wKDNwM/ExMDAxQDAD1GEQxzmA3AmTY4NKw2gGDoQnmBkUGhkYBCAcAZgCdD4Kc8CAXklqRQnMHyxQ"
        "/6FFhgIDQ4JeUUpiSSIDgzTM00zInofHmQPDKBgFJIAdoUDi8JlRMEJBqEfn0x3swDQQexjB5wDzRzPHCAAAQ7PAOw=="
    )
)

IMAGE_BASE = 0x140000000
CODE = 0x60000020
DATA = 0xC0000040
#: clang's machine code for mainCRTStartup in PE_ALIGN's .text
CODE_BYTES = PE_ALIGN[0x400:0x406]


def buildPe(sections, file_align=0x200, size_of_headers=None):
    """Minimal PE32+ with SectionAlignment 0x1000; sections are (name, va, vsize, rawptr, raw, chars)."""
    sec_align = 0x1000
    opt_size = 240
    header_end = 0x40 + 24 + opt_size + len(sections) * 40
    if size_of_headers is None:
        size_of_headers = (header_end + file_align - 1) // file_align * file_align
    image_end = max(va + max(vsize, len(raw)) for _name, va, vsize, _ptr, raw, _chars in sections)
    size_of_image = (image_end + sec_align - 1) // sec_align * sec_align
    dos = bytearray(0x40)
    dos[0:2] = b"MZ"
    dos[0x3C:0x40] = struct.pack("<I", 0x40)
    coff = struct.pack("<HHIIIHH", 0x8664, len(sections), 0, 0, 0, opt_size, 0x2022)
    optional = struct.pack(
        "<HBBIIIIIQIIHHHHHHIIIIHHQQQQII",
        *(0x20B, 14, 0, 0, 0, 0, 0, 0, IMAGE_BASE, sec_align, file_align, 6, 0, 0, 0, 6, 0),
        *(0, size_of_image, size_of_headers, 0, 3, 0x8160, 0x100000, 0x1000, 0x100000, 0x1000, 0, 16),
    )
    optional += b"\0" * (opt_size - len(optional))
    table = b"".join(
        struct.pack("<8sIIIIIIHHI", name.encode(), vsize, va, len(raw), ptr if raw else 0, 0, 0, 0, 0, chars)
        for name, va, vsize, ptr, raw, chars in sections
    )
    header = bytes(dos) + b"PE\0\0" + coff + optional + table
    end = max([size_of_headers] + [ptr + len(raw) for _name, _va, _vsize, ptr, raw, _chars in sections if raw])
    image = bytearray(end)
    image[: len(header)] = header
    for _name, _va, _vsize, ptr, raw, _chars in sections:
        image[ptr : ptr + len(raw)] = raw
    return bytes(image)


class PeSectionAlignmentTestSuite(unittest.TestCase):
    def testCodeAreasStopAtTheFollowingSection(self):
        areas = PeFileLoader.getCodeAreas(PE_ALIGN)
        self.assertEqual(areas, [[IMAGE_BASE + 0x400, IMAGE_BASE + 0x600]])

    def testNoFunctionInRdata(self):
        report = Disassembler(SmdaConfig()).disassembleUnmappedBuffer(PE_ALIGN)
        self.assertEqual(report.status, "ok")
        self.assertEqual([function.offset for function in report.getFunctions()], [IMAGE_BASE + 0x400])

    def testSectionRangesUseTheFileAlignment(self):
        binary_info = BinaryInfo(PE_ALIGN)
        binary_info.base_addr = IMAGE_BASE
        sections = {name: (start, end) for name, start, end in binary_info.getSections()}
        self.assertEqual(sections[".text"], (IMAGE_BASE + 0x400, IMAGE_BASE + 0x600))
        self.assertEqual(sections[".rdata"], (IMAGE_BASE + 0x600, IMAGE_BASE + 0x800))


class PeMappingTestSuite(unittest.TestCase):
    def testRawDataBeyondVirtualSizeDoesNotOverwriteTheNextSection(self):
        # .text has VirtualSize 0x10 but SizeOfRawData 0x1200; the tail is junk and the
        # next section (.bss, no raw data) must stay zero.
        raw = (CODE_BYTES + b"\x90" * 0x1200)[:0x1000] + b"\xaa" * 0x200
        image = buildPe(
            [
                (".text", 0x1000, 0x10, 0x400, raw, CODE),
                (".bss", 0x2000, 0x1000, 0, b"", DATA),
            ]
        )
        mapped = PeFileLoader.mapBinary(image)
        self.assertEqual(mapped[0x1000 : 0x1000 + len(CODE_BYTES)], CODE_BYTES)
        self.assertEqual(mapped[0x2000:0x2008], b"\0" * 8)

    def testSectionsBelow0x200DoNotLeakIntoTheHeader(self):
        # FileAlignment 0x10, SizeOfHeaders 0x1c0: .text raw data starts right after the headers.
        text = CODE_BYTES + b"\xbb" * (0x40 - len(CODE_BYTES))
        data = b"\xdd" * 0x40
        image = buildPe(
            [
                (".text", 0x1000, 0x1000, 0x1C0, text, CODE),
                (".data", 0x2000, 0x1000, 0x200, data, DATA),
            ],
            file_align=0x10,
            size_of_headers=0x1C0,
        )
        mapped = PeFileLoader.mapBinary(image)
        self.assertEqual(mapped[0x1C0:0x1D0], b"\0" * 0x10)
        self.assertEqual(mapped[0x1000 : 0x1000 + len(CODE_BYTES)], CODE_BYTES)
        self.assertEqual(mapped[0x2000:0x2040], data)


class PeSectionAlignmentSanityTestSuite(unittest.TestCase):
    def testImplausibleAlignmentFallsBackToThePage(self):
        # a garbage SectionAlignment would otherwise stretch a code area far past the image
        for value in (0, 0x40000000, 0x1234, 0x20000):
            self.assertEqual(pe_section_alignment(value), 0x1000)
        for value in (0x200, 0x1000, 0x10000):
            self.assertEqual(pe_section_alignment(value), value)


if __name__ == "__main__":
    unittest.main()
