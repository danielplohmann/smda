import re

FLAT_SEGMENT_OVERRIDE_RE = re.compile(r"\b(?:cs|ds|es|ss):")


def stripFlatSegmentOverride(op_str):
    """Return op_str without a zero-base segment override, leaving fs:/gs: in place.

    CS/DS/ES/SS have a zero base in 64-bit long mode and in the 32-bit flat model every
    supported container uses, so such an operand is an ordinary image address once the
    override is gone. FS/GS carry a thread-local base that is not in the image, so their
    operands stay unresolvable and keep the prefix that marks them so.
    """
    return FLAT_SEGMENT_OVERRIDE_RE.sub("", op_str, count=1)


# some mnemonics as specific to capstone
# (frozensets: membership-tested per instruction on the analysis hot path)
CJMP_INS = frozenset(
    {
        "je",
        "jne",
        "js",
        "jns",
        "jp",
        "jnp",
        "jo",
        "jno",
        "jl",
        "jle",
        "jg",
        "jge",
        "jb",
        "jbe",
        "ja",
        "jae",
        "jcxz",
        "jecxz",
        "jrcxz",
    }
)
LOOP_INS = frozenset({"loop", "loopne", "loope"})
JMP_INS = frozenset({"jmp", "ljmp"})
CALL_INS = frozenset({"call", "lcall"})
RET_INS = frozenset({"ret", "retn", "retf", "retfq", "iret", "iretd", "iretq"})
# A backward def-use walk models a few mnemonics and may only carry a value past one that is
# known to leave the register it is chasing alone. A branch touches rip and the flags, the rest
# compare or read. LOOP_INS is absent deliberately: `loop` decrements rcx.
#
# `push` is the exception to the heading and is here on narrower grounds: it writes rsp. The
# jump-table walk never chases rsp, because a table base arrives from a rip-relative `lea`. The
# indirect-call walk can be handed one, since the slot pattern it starts from accepts any base
# register and a spilled function pointer is called through `[rsp + disp]`; there a `push`
# between the spill and the call is wrongly read as leaving rsp alone. Nothing in that walk
# assigns a value to a destination spelled rsp, so today it can only miss a clobber rather than
# resolve a wrong target. Excluding push here would stop that walk more often, and stopping it
# costs recovered functions rather than API names -- measure before changing it.
VALUE_PRESERVING_MNEMONICS = frozenset({"cmp", "test", "push", "bt", "nop"}) | CJMP_INS | JMP_INS
# capstone puts sysret/sysexit in its own "iret" group: control transfers with no fallthrough
# successor, like the iret forms in RET_INS
SYSTEM_RETURN_INS = frozenset({"sysret", "sysretq", "sysexit", "sysexitq"})
# trap and halt: nothing after them in the same function is reached through them
TRAP_INS = frozenset({"int3", "hlt", "ud0", "ud1", "ud2"})
# Every instruction that ends a function's path. Traversal (X86Backend), block building
# (FunctionAnalysisState.getBlocks) and the gap scan all read their terminators from here; when
# they disagreed, traversal ran past a ud2 that the block builder stopped at, and the run-on
# claimed the next function's bytes without putting them in any block.
END_INS = RET_INS | SYSTEM_RETURN_INS | TRAP_INS
REGS_32BIT = frozenset({"eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp"})
REGS_64BIT = frozenset(
    {
        "rax",
        "rbx",
        "rcx",
        "rdx",
        "rsp",
        "rbp",
        "rsi",
        "rdi",
        "rip",
        "r8",
        "r9",
        "r10",
        "r11",
        "r12",
        "r13",
        "r14",
        "r15",
    }
)
DOUBLE_ZERO = bytearray(b"\x00\x00")


def _buildRegisterAliases():
    aliases = {}
    for spellings in (
        ("rax", "eax", "ax", "ah", "al"),
        ("rbx", "ebx", "bx", "bh", "bl"),
        ("rcx", "ecx", "cx", "ch", "cl"),
        ("rdx", "edx", "dx", "dh", "dl"),
        ("rsi", "esi", "si", "sil"),
        ("rdi", "edi", "di", "dil"),
        ("rbp", "ebp", "bp", "bpl"),
        ("rsp", "esp", "sp", "spl"),
    ):
        for spelling in spellings:
            aliases[spelling] = spellings[0]
    for number in range(8, 16):
        wide = f"r{number}"
        for suffix in ("", "d", "w", "b"):
            aliases[wide + suffix] = wide
    return aliases


REGISTER_ALIASES = _buildRegisterAliases()


def canonicalRegister(name):
    """Map any spelling of a general-purpose register to its widest name, or None.

    "al", "ax" and "eax" all name parts of "rax", so a value written through one is
    readable through the others and a def-use chase has to treat them as one register.
    """
    return REGISTER_ALIASES.get(name.strip().lower())


DEFAULT_PROLOGUES = [
    b"\x8b\xff\x55\x8b\xec",
    b"\x89\xff\x55\x8b\xec",
    b"\x55\x8b\xec",
    b"\x55\x89\xe5",
    b"\x55\x48\x89\xe5",
]

# CET landing pad emitted first by modern GCC/Clang AMD64 toolchains; scanned separately since
# it precedes (not replaces) a function's real prologue.
ENDBR64_BYTES = b"\xf3\x0f\x1e\xfa"

# exact 64-bit-only prologues not otherwise covered by DEFAULT_PROLOGUES: seeded as independent
# FEP candidates (locatePrologueCandidates) and scored via COMMON_PROLOGUES. Fixed-length exact
# byte sequences only -- their trailing imm8 byte falls outside the match window, so "sub rsp,
# imm8" never needs a wildcard. "mov [rsp+disp8], rbx" is intentionally NOT in this seeded list --
# like the generic "sub rsp, imm8" idiom it replaces, it is common enough mid-function (register
# spill to the shadow space, ~73.3% MSVC precision per maintainer stats) that whole-binary-seeding
# it measurably increases false positives with zero recall gain (measured on the Bao x64 MSVC
# corpus: seeding it added 537 FPs corpus-wide and recovered 0 additional true positives). It is
# still scored via COMMON_PROLOGUES for candidates already found by other means.
DEFAULT_PROLOGUES_64 = [
    b"\x41\x57\x41\x56",  # push r15, push r14
    b"\x40\x53\x48\x83\xec",  # push rbx; sub rsp, imm8
    b"\x40\x55\x48\x83\xec",  # push rbp; sub rsp, imm8
]

# these cover 99% of confirmed function starts in the reference data set
COMMON_PROLOGUES = {
    "5": {
        32: {
            b"\x8b\xff\x55\x8b\xec": 50,  # mov edi, edi, push ebp, mov ebp, esp
            b"\x89\xff\x55\x8b\xec": 50,  # mov edi, edi, push ebp, mov ebp, esp
        },
        64: {
            b"\x40\x53\x48\x83\xec": 40,  # push rbx; sub rsp, imm8
            b"\x40\x55\x48\x83\xec": 40,  # push rbp; sub rsp, imm8
        },
    },
    "4": {
        32: {},
        64: {
            b"\x41\x57\x41\x56": 40,  # push r15, push r14
            # mov [rsp+disp8], rbx: scored below the push;sub tier (40) since it is a lower-precision
            # signal on its own (~73.3% vs 100% per maintainer MSVC stats), but above the bare REX.W
            # single-byte fallback (21) so it isn't a regression versus not recognizing it at all.
            b"\x48\x89\x5c\x24": 30,
        },
    },
    "3": {
        32: {
            b"\x55\x8b\xec": 50,  # push ebp, mov ebp, esp
        },
        64: {},
    },
    "1": {
        32: {
            b"\x55": 51,  # 311150 (51.09%) -- cumulative:  51.09%
            b"\x8b": 10,  #  62878 (10.32%) -- cumulative:  61.41%
            b"\x83": 7,  #  46477 (7.63%) -- cumulative:  69.05%
            b"\x53": 6,  #  38773 (6.37%) -- cumulative:  75.41%
            b"\x57": 5,  #  36048 (5.92%) -- cumulative:  81.33%
            b"\x56": 5,  #  31955 (5.25%) -- cumulative:  86.58%
            b"\xff": 4,  #  24444 (4.01%) -- cumulative:  90.59%
            b"\xe9": 2,  #  16420 (2.70%) -- cumulative:  93.29%
            b"\xb8": 1,  #   6577 (1.08%) -- cumulative:  94.37%
            b"\xc3": 1,  #   5638 (0.93%) -- cumulative:  95.29%
            b"\xa1": 1,  #   4168 (0.68%) -- cumulative:  95.98%
            b"\x6a": 1,  #   3815 (0.63%) -- cumulative:  96.60%
            b"\x51": 1,  #   2753 (0.45%) -- cumulative:  97.06%
            b"\x31": 1,  #   2514 (0.41%) -- cumulative:  97.47%
            b"\xf3": 1,  #   2109 (0.35%) -- cumulative:  97.82%
            b"\x33": 1,  #   1279 (0.21%) -- cumulative:  98.03%
            b"\x81": 1,  #   1261 (0.21%) -- cumulative:  98.23%
            b"\x85": 1,  #   1045 (0.17%) -- cumulative:  98.40%
            b"\xe8": 1,  #   1005 (0.17%) -- cumulative:  98.57%
            b"\x8d": 1,  #    896 (0.15%) -- cumulative:  98.72%
            b"\x68": 1,  #    749 (0.12%) -- cumulative:  98.84%
            b"\x80": 1,  #    703 (0.12%) -- cumulative:  98.95%
        },
        64: {
            b"\x55": 33,  # 196922 (33.40%) -- cumulative:  33.40%
            b"\x48": 21,  # 124360 (21.09%) -- cumulative:  54.49%
            b"\x41": 15,  #  91785 (15.57%) -- cumulative:  70.06%
            b"\x53": 6,  #  37559 (6.37%) -- cumulative:  76.43%
            b"\xff": 3,  #  22877 (3.88%) -- cumulative:  80.31%
            b"\x40": 3,  #  18018 (3.06%) -- cumulative:  83.36%
            b"\xe9": 2,  #  15434 (2.62%) -- cumulative:  85.98%
            b"\x50": 1,  #  11713 (1.99%) -- cumulative:  87.97%
            b"\x8b": 1,  #   9130 (1.55%) -- cumulative:  89.52%
            b"\x4c": 1,  #   6737 (1.14%) -- cumulative:  90.66%
            b"\xc3": 1,  #   5978 (1.01%) -- cumulative:  91.67%
            b"\x89": 1,  #   5852 (0.99%) -- cumulative:  92.66%
            b"\xb8": 1,  #   5073 (0.86%) -- cumulative:  93.52%
            b"\x31": 1,  #   4902 (0.83%) -- cumulative:  94.36%
            b"\x44": 1,  #   4504 (0.76%) -- cumulative:  95.12%
            b"\x0f": 1,  #   3196 (0.54%) -- cumulative:  95.66%
            b"\x83": 1,  #   3120 (0.53%) -- cumulative:  96.19%
            b"\xf3": 1,  #   2363 (0.40%) -- cumulative:  96.59%
            b"\xf2": 1,  #   2349 (0.40%) -- cumulative:  96.99%
            b"\x85": 1,  #   1806 (0.31%) -- cumulative:  97.30%
            b"\x33": 1,  #   1605 (0.27%) -- cumulative:  97.57%
            b"\x66": 1,  #   1370 (0.23%) -- cumulative:  97.80%
            b"\xba": 1,  #   1235 (0.21%) -- cumulative:  98.01%
            b"\x45": 1,  #   1227 (0.21%) -- cumulative:  98.22%
            b"\x80": 1,  #   1197 (0.20%) -- cumulative:  98.42%
            b"\xc7": 1,  #   1034 (0.18%) -- cumulative:  98.60%
            b"\xb0": 1,  #    911 (0.15%) -- cumulative:  98.75%
            b"\xbf": 1,  #    894 (0.15%) -- cumulative:  98.90%
        },
    },
}

# https://stackoverflow.com/questions/25545470/long-multi-byte-nops-commonly-understood-macros-or-other-notation
GAP_SEQUENCES = {
    1: frozenset(
        {
            b"\x90",  # NOP1_OVERRIDE_NOP - AMD / nop - INTEL
            b"\xcc",  # int3
            b"\xf4",  # hlt - trap filler, a function never opens with it
            b"\x00",  # pass over sequences of null bytes
        }
    ),
    2: frozenset(
        {
            b"\x66\x90",  # NOP2_OVERRIDE_NOP - AMD / nop - INTEL
            b"\x0f\x0b",  # ud2 - trap filler, a function never opens with it
            b"\x8b\xc0",  # mov eax, eax
            b"\x89\xc0",  # mov eax, eax
            b"\x8b\xff",  # mov edi, edi
            b"\x89\xff",  # mov edi, edi
            b"\x8d\x00",  # lea eax, dword ptr [eax]
            b"\x86\xc0",  # xchg al, al
            b"\x66\x2e",  # NOP2_OVERRIDE_NOP - AMD / nop - INTEL
            b"\xeb\x00",  # jmp $+2 (jumps to next instruction; used as padding by some MSVC versions)
            b"\x8b\xc9",  # mov ecx, ecx
            b"\x8b\xd2",  # mov edx, edx
            b"\x8b\xdb",  # mov ebx, ebx
            b"\x8b\xf6",  # mov esi, esi
        }
    ),
    3: frozenset(
        {
            b"\x0f\x1f\x00",  # NOP3_OVERRIDE_NOP - AMD / nop - INTEL
            b"\x8d\x40\x00",  # lea eax, dword ptr [eax]
            b"\x8d\x00\x00",  # lea eax, dword ptr [eax]
            b"\x8d\x49\x00",  # lea ecx, dword ptr [ecx]
            b"\x8d\x24\x24",  # lea esp, dword ptr [esp]
            b"\x8d\x76\x00",
            b"\x66\x66\x90",
        }
    ),
    4: frozenset(
        {
            b"\x0f\x1f\x40\x00",  # NOP4_OVERRIDE_NOP - AMD / nop - INTEL
            b"\x8d\x74\x26\x00",
            b"\x66\x66\x66\x90",
            b"\x8d\x64\x24\x00",  # lea esp, [esp+0]
        }
    ),
    5: frozenset(
        {
            b"\x0f\x1f\x44\x00\x00",  # NOP5_OVERRIDE_NOP - AMD / nop - INTEL
            b"\x90\x8d\x74\x26\x00",
            b"\x2e\x8d\x74\x26\x00",  # lea esi, cs:[esi] - GCC/binutils 5-byte nop
            b"\x66\x0f\x1f\x40\x00",
        }
    ),
    6: frozenset(
        {
            b"\x66\x0f\x1f\x44\x00\x00",  # NOP6_OVERRIDE_NOP - AMD / nop - INTEL
            b"\x8d\xb6\x00\x00\x00\x00",
            b"\x8d\xbf\x00\x00\x00\x00",  # lea edi, [edi]
            b"\x8d\x9b\x00\x00\x00\x00",  # lea ebx, [ebx] - MASM align
        }
    ),
    7: frozenset(
        {
            b"\x0f\x1f\x80\x00\x00\x00\x00",  # NOP7_OVERRIDE_NOP - AMD / nop - INTEL,
            b"\x8d\xb4\x26\x00\x00\x00\x00",
            b"\x8d\xbc\x27\x00\x00\x00\x00",
            b"\x8d\xa4\x24\x00\x00\x00\x00",  # lea esp, [esp] - MASM align
        }
    ),
    8: frozenset(
        {
            b"\x0f\x1f\x84\x00\x00\x00\x00\x00",  # NOP8_OVERRIDE_NOP - AMD / nop - INTEL
            b"\x90\x8d\xb4\x26\x00\x00\x00\x00",
            b"\x2e\x8d\xb4\x26\x00\x00\x00\x00",  # lea esi, cs:[esi] - GCC/binutils 8-byte nop
        }
    ),
    9: frozenset(
        {
            b"\x66\x0f\x1f\x84\x00\x00\x00\x00\x00",  # NOP9_OVERRIDE_NOP - AMD / nop - INTEL
            b"\x89\xf6\x8d\xbc\x27\x00\x00\x00\x00",
        }
    ),
    10: frozenset(
        {
            b"\x66\x66\x0f\x1f\x84\x00\x00\x00\x00\x00",  # NOP10_OVERRIDE_NOP - AMD
            b"\x8d\x76\x00\x8d\xbc\x27\x00\x00\x00\x00",
            b"\x66\x2e\x0f\x1f\x84\x00\x00\x00\x00\x00",
        }
    ),
    11: frozenset(
        {
            b"\x66\x66\x66\x0f\x1f\x84\x00\x00\x00\x00\x00",  # NOP11_OVERRIDE_NOP - AMD
            b"\x8d\x74\x26\x00\x8d\xbc\x27\x00\x00\x00\x00",
            b"\x66\x66\x2e\x0f\x1f\x84\x00\x00\x00\x00\x00",
        }
    ),
    12: frozenset(
        {
            b"\x8d\xb6\x00\x00\x00\x00\x8d\xbf\x00\x00\x00\x00",
            b"\x66\x66\x66\x2e\x0f\x1f\x84\x00\x00\x00\x00\x00",
        }
    ),
    13: frozenset(
        {
            b"\x8d\xb6\x00\x00\x00\x00\x8d\xbc\x27\x00\x00\x00\x00",
            b"\x66\x66\x66\x66\x2e\x0f\x1f\x84\x00\x00\x00\x00\x00",
        }
    ),
    14: frozenset(
        {
            b"\x8d\xb4\x26\x00\x00\x00\x00\x8d\xbc\x27\x00\x00\x00\x00",
            b"\x66\x66\x66\x66\x66\x2e\x0f\x1f\x84\x00\x00\x00\x00\x00",
        }
    ),
    15: frozenset({b"\x66\x66\x66\x66\x66\x66\x2e\x0f\x1f\x84\x00\x00\x00\x00\x00"}),
}

# Read well beyond the alignment cut: intel/FunctionCandidateManager consults this table in
# five places (the exact-length and any-length filler tests, the candidate scan, and the
# gap-length walk) and X86Backend in two. Adding an encoding here sharpens every one of them,
# so a change to this table is a change to all padding-aware discovery, not to one caller.
GAP_SEQUENCE_FIRST_BYTES = frozenset(sequence[:1] for sequences in GAP_SEQUENCES.values() for sequence in sequences)
#: Longest entry in the table, so a scan over a bounded window does not re-derive it per step.
MAX_GAP_SEQUENCE_LENGTH = max(GAP_SEQUENCES)


COMMON_START_BYTES = {
    "32": {
        "55": 8334,
        "6a": 758,
        "56": 756,
        "51": 312,
        "8d": 566,
        "83": 558,
        "53": 548,
    },
    "64": {
        "48": 1341,
        "40": 349,
        "4c": 59,
        "33": 56,
        "44": 18,
        "45": 17,
        "e9": 16,
    },
}
