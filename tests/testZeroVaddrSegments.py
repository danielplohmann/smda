"""ELF and Mach-O images whose first loadable segment starts at address 0.

Both fixtures are real linker output, built with clang/lld 18.1.3 on Linux.

ELF (``ELF_STRIPPED`` is ``ELF_SECTIONS`` after ``llvm-objcopy --strip-sections``, so only the
program headers describe the image)::

    // s.c
    __attribute__((noinline)) int f_add(int a, int b) { return a * 3 + b; }
    __attribute__((noinline)) int f_mix(int a) { return f_add(a, 7) ^ (a << 2); }
    void _start(void) { __asm__ volatile("mov %0, %%edi; mov $60, %%eax; syscall" ::"r"(f_mix(5)) : "rdi", "rax"); }

    clang -O2 -nostdlib -fPIE -pie -fuse-ld=lld -Wl,--no-rosegment -Wl,--build-id=none -Wl,-z,norelro s.c -o s.pie
    llvm-objcopy --strip-sections s.pie s_strip.pie

``--no-rosegment`` leaves a single R+X PT_LOAD at p_vaddr 0 that holds the headers and the code.

Mach-O (a dylib whose ``__TEXT`` is at 0 and which carries a zerofill ``__common`` section, so the
smallest section file offset is 0)::

    // m.c
    int m_state[64];
    __attribute__((visibility("default"), noinline)) int m_add(int a, int b) { return a * 3 + b; }
    __attribute__((visibility("default"), noinline)) int m_mix(int a) { m_state[a & 63] += a; return m_add(a, 7) ^ (a << 2); }

    clang --target=x86_64-apple-macos11 -O2 -c m.c -o m.o
    ld64.lld -arch x86_64 -dylib -platform_version macos 11.0 11.0 -no_uuid -o m.dylib m.o
"""

import base64
import unittest
import zlib

import lief

from smda.Disassembler import Disassembler
from smda.SmdaConfig import SmdaConfig
from smda.utility.ElfFileLoader import ElfFileLoader
from smda.utility.MachoFileLoader import MachoFileLoader

lief.logging.disable()

ELF_STRIPPED = zlib.decompress(
    base64.b64decode(
        "eNqrd/VxY2JkZIABZgY7BhDvAROE78CACRwYLBjYoWw2IGZBUodOdzCi0hxweyD6TkDF0WkZBlSaEYlmZcANfjCh0gwCCH1syPJC"
        "qHQDAyoN08dEoj6Y/wKelqSA/KcA1YdOqzCg0ixQOhCoj42BdKCfk5lkZqKfk6Kbk5lXWqFbYWGma2aiV5yvZ4RXHyMSlsImL81s"
        "rQKNrwnQeF0AxCFAfACIC6DqRGDqq4IYGCsEGKV52DkmMEKCERSHHtBwBAEJIDYAYheYPkc+gWamID4OKN8Hql4CKhfGxwF3Ty9L"
        "PeOHw2l6/PItYH5w5+99oLT44vH///8PPmYyvBF9OC0NIR+wH5RaXlwFynYe7Dy/wwbI42eNOPz7//985CgTRfM3zK0voAmPG8nt"
        "DEhpUAYan1xo6fTrP6j5TNjDHQDgxkzk"
    )
)

ELF_SECTIONS = zlib.decompress(
    base64.b64decode(
        "eNqlVEFrE0EUfjtJk2hrG4tCMAUj9qCHTLtaQrAiRqNEiRLbKkoPYZPdNIvZTUk2knqpoAdzEPoT/AkevagpvXjzJHgsFCFHPShC"
        "wThJ3qSzg2soPph8eW/eN/vmvTdv80b2JlEU4OKDK9DTdslAv4r2Xf/QhdmSEGS/x2AcAkz3C34yvlTcGBp+Z8D7iHYZZ8CNioBj"
        "4C2/iBshfMALiPvTbnwGbuQ8ckgev1/uq6P37hdDnoyz4Eae3nuMF4DDy1zFLCQW5ip6vGLajWa8mUzEEwu0XqUX/slThHXqb/tR"
        "3+Is1msL6/qarRW22myto98J7v90CZRmWIlOBENbyiCNvRpmMI89ibA1z1aa81KT4edkaTKEehb9I7j3YDI0jOeVf1P5tlOiU6df"
        "9PXl1v77IMPOXrfb3d4j6pfVnVLpYD/3odctnc9st7Xd+vT2MtOmxh7u7He7VbFkJ6V781g72HjjQuwg9OAM1vOo1Kc/fuP5xCPx"
        "9wsN22nEihXNXos9MWp1s2rH1CRV6cXYObXR31XPQ9a0Hxu1SzF0z2bT6DSiH5R+T33vyvZ+/CQ07F8Q7jPNXvUb4r7/ONrbxF3n"
        "42jnc4LnBahpO0ZtHai+Ydc3LKBrdoOWtXp5YHFqQI1yvlTTLCNf1gUNqGM0nb6XZplFoMWqZRk2s7BjHK3AsMzog38DhDotQimv"
        "6Tr7tcwm5OuOVnMgn350N3Xn1nX4f+Fvg5fRa06BVH8uRzCHROonjhHh/SvC/IgIef7JenXYRsSNM5I5JH0/im+XSP3KURkR/1np"
        "/l5zDKQ5xkWV+BniRl3yl+NfFGZ3T3h/csxI/mFJTyHXB9L8Ju657Ze+z8+5jd+fl85t4oHXPPLHcdljBLSRv4X6BMYo139ViF2U"
        "HAZsjaif4cF/h/wzI/h/AC62q5A="
    )
)

MACHO = zlib.decompress(
    base64.b64decode(
        "eNrtmc9LG0EUx7+TTZP4iyy2ByuCSwmFXkraUw4pbSBCxCJSUxCKjNFEDLgJtJGmvTRFCgYa8Ni/RhB7N0ePggi9CB6lhcaZzEt3"
        "SFeQHsv7wMvw3bx839s32cMyxz8vfscB4QCIqRhV4SrxBS4091VkBCBlcW6liL/xwvUdCocuS9moNBtB2rDfEiU+s3TU9o2iZUsp"
        "d2rvq7WyrNY26yF+++SXdQMdwc1IWdmSm29LfiW8v+5ds05Z2rF+Pwas2X56bt/6PvlcMRcyLzd8fg6F+NPXRt3367Wgzxv8hD2q"
        "ADF0n7qvQt/n5fziwlx+fnCPabPsDfnuWT621wOglcYt8Ix1hGaX8cz9bXmmxJjea4TP4F+YoNanhq77j8sftqvreErfi8GuqRA0"
        "M0dM4iFtTVolJdT6iHTGu13914X2eSf6SVyuHiVn80YvL7V/ta92T58XOhNfZ1Tt7OcD9czhx3Gv1zs8izw5Kex+T7xZPaK+Zmhe"
        "KfJMkRYQ/W3Qz0YWJjqD/znNbFxl3qMtc8EwDMMwDMMwDMMwzP8IvftDfHwF0XSFOx5P7AueC8MwDMMwDMMw+kVB+hJxOKVyGdPv"
        "GqVGBbN+tYmUg24MDlov1MdpbJDejZlTRX0emRTBuf0I6TXSOiupD1U9oz2oOrqGWrS9Wkwx4hqAFGQe"
    )
)

ELF_FUNCTIONS = {0x2B0, 0x2C0, 0x2E0}


def functionOffsets(data):
    report = Disassembler(SmdaConfig()).disassembleUnmappedBuffer(data)
    return report.status, {function.offset for function in report.getFunctions()}


class ZeroVaddrSegmentsTestSuite(unittest.TestCase):
    def testElfWithoutSectionsMapsItsCode(self):
        mapped = ElfFileLoader.mapBinary(ELF_STRIPPED)
        self.assertTrue(mapped)
        self.assertEqual(mapped[0x2B0:0x2F8], ELF_STRIPPED[0x2B0:0x2F8])

    def testElfWithoutSectionsFindsFunctions(self):
        status, offsets = functionOffsets(ELF_STRIPPED)
        self.assertEqual(status, "ok")
        self.assertEqual(offsets, ELF_FUNCTIONS)

    def testElfWithSectionsIsUnchanged(self):
        self.assertEqual(ElfFileLoader.mapBinary(ELF_SECTIONS)[0x2B0:0x2F8], ELF_SECTIONS[0x2B0:0x2F8])
        status, offsets = functionOffsets(ELF_SECTIONS)
        self.assertEqual(status, "ok")
        self.assertEqual(offsets, ELF_FUNCTIONS)

    def testMachoMapsItsHeader(self):
        mapped = MachoFileLoader.mapBinary(MACHO)
        self.assertEqual(mapped[:0x1000], MACHO[:0x1000])


if __name__ == "__main__":
    unittest.main()
