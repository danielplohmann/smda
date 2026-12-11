"""Ordinal-only (NONAME) PE exports.

``PE_DLL`` is real linker output (clang/lld-link 18.1.3)::

    // dll.c
    __declspec(noinline) int named_fn(int x){ return x*7+1; }
    __declspec(noinline) int ord_fn(int x){ return x*13+5; }
    __declspec(noinline) int ord_fn2(int x){ return x*17+9; }
    int exported_data = 5; int exported_data2 = 6;
    int _DllMainCRTStartup(void*h,unsigned long r,void*p){ return 1; }

    ; dll.def
    LIBRARY dll
    EXPORTS
      ord_fn @1 NONAME
      named_fn @2
      exported_data @3 DATA
      ord_fn2 @5 NONAME
      fwd = kernel32.Sleep @7
      exported_data2 @8 NONAME DATA

    clang --target=x86_64-pc-windows-msvc -O2 -fno-asynchronous-unwind-tables -c dll.c -o dll.obj
    lld-link /dll /nodefaultlib /noentry /def:dll.def /out:dll.dll dll.obj

The image base is 0x180000000. ``ord_fn`` and ``ord_fn2`` are at RVA 0x1010 and 0x1020 in ``.text``,
``exported_data2`` (ordinal 8) is at RVA 0x3004 in ``.data``.
"""

import base64
import struct
import unittest
import zlib

import lief

from smda.common.labelprovider.PeSymbolProvider import PeSymbolProvider
from smda.Disassembler import Disassembler
from smda.SmdaConfig import SmdaConfig

lief.logging.disable()

PE_DLL = zlib.decompress(
    base64.b64decode(
        "eNrzjapgYGRgYGBhQAUODIRBBRDzye/iY9jCeVZxB6PPWcWQjMxihYKi/PSixFyF5MS8vPwShaRUhaLSPIXMPAUX/2CF3PyUVD0V"
        "BoYAVwaGlDZmhgcJQtkw8z4wKClwM/ExMDChOUgATDYwwthAeTaoFBuyg6F6mBgSGGGaYBQmH8pUYGCYwDBwQK8ktaIESJsh+Q09"
        "MoBOTNArSkksSYS6VQGqjg0jzhz0IMoYOEACBlB1HBjqDjCMglEABL0sZ0GU5on/Bw7zyzsA+Z69LI3NB1gPp/HLuzAwdJ44+ICF"
        "8UTzAc7DYP4OUCY8fGYUDBOAnBY0gOUKKHo5gZgZVHwA+SGgwgeIU3Jy9ICYQUAAWk4ZQMsmpPKUBSjWCFSbBsQlQFyhACp+OIBm"
        "plYU5BeVpKbEg0untPIUhrzEXCA3LY8hO7UoLzXH2EgvOCc1tWA0Q9IZsGJWI6NgBAEA2pC5fQ=="
    )
)

IMAGE_BASE = 0x180000000


class PeOrdinalExportsTestSuite(unittest.TestCase):
    def testOrdinalOnlyExportsGetOrdinalNames(self):
        exports = PeSymbolProvider(SmdaConfig()).parseExports(lief.PE.parse(list(PE_DLL)), IMAGE_BASE)
        self.assertEqual(exports[IMAGE_BASE + 0x1010], "Ordinal_1")
        self.assertEqual(exports[IMAGE_BASE + 0x1020], "Ordinal_5")
        self.assertEqual(exports[IMAGE_BASE + 0x1000], "named_fn")
        # the forwarder (ordinal 9) has no local address and is not named
        self.assertNotIn("fwd", exports.values())
        self.assertNotIn(IMAGE_BASE, exports)

    def testOrdinalFunctionsAreRecovered(self):
        report = Disassembler(SmdaConfig()).disassembleUnmappedBuffer(PE_DLL)
        self.assertEqual(report.status, "ok")
        names = {function.offset: function.function_name for function in report.getFunctions()}
        self.assertEqual(names[IMAGE_BASE + 0x1000], "named_fn")
        self.assertEqual(names[IMAGE_BASE + 0x1010], "Ordinal_1")
        self.assertEqual(names[IMAGE_BASE + 0x1020], "Ordinal_5")

    def testOrdinalDataExportIsNotAFunction(self):
        report = Disassembler(SmdaConfig()).disassembleUnmappedBuffer(PE_DLL)
        offsets = {function.offset for function in report.getFunctions()}
        self.assertNotIn(IMAGE_BASE + 0x3004, offsets)
        self.assertNotIn(IMAGE_BASE + 0x3000, offsets)
        # 0x1030 (`mov eax, 1; ret`) is the last routine in .text, reached only by the tail gap
        self.assertEqual(offsets, {IMAGE_BASE + 0x1000, IMAGE_BASE + 0x1010, IMAGE_BASE + 0x1020, IMAGE_BASE + 0x1030})

    def testOrdinalDataExportIsNotNamed(self):
        exports = PeSymbolProvider(SmdaConfig()).parseExports(lief.PE.parse(list(PE_DLL)), IMAGE_BASE)
        # exported_data2 (@8 NONAME DATA) points into .data
        self.assertNotIn(IMAGE_BASE + 0x3004, exports)

    def testImplausibleExportDirectoryNamesNoOrdinals(self):
        # a dumped or damaged image can carry a garbage export directory; with an ordinal base
        # that leaves no room for 16-bit ordinals, entries without a name are not taken
        binary = lief.PE.parse(list(PE_DLL))
        directory = binary.data_directory(lief.PE.DataDirectory.TYPES.EXPORT_TABLE)
        offset = binary.rva_to_offset(directory.rva) + 0x10
        damaged = bytearray(PE_DLL)
        struct.pack_into("<I", damaged, offset, 0xFFFF0)
        exports = PeSymbolProvider(SmdaConfig()).parseExports(lief.PE.parse(list(damaged)), IMAGE_BASE)
        self.assertEqual(exports.get(IMAGE_BASE + 0x1000), "named_fn")
        self.assertNotIn(IMAGE_BASE + 0x1010, exports)
        self.assertNotIn(IMAGE_BASE + 0x1020, exports)


if __name__ == "__main__":
    unittest.main()
