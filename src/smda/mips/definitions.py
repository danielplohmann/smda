"""MIPS instruction-word predicates and constants shared by the MIPS backend.

Every classic MIPS instruction is one 32-bit word with its fields in fixed places, so the
backend reads control flow and register effects off the word rather than off capstone's text.
MIPS16 and microMIPS use other encodings and are not decoded.
"""

from smda.common.instruction_set_probe import MIN_RETURN_SITES, hasDenseReturnRun

INSTRUCTION_SIZE = 4
# how far behind an `addiu $sp` the call it makes room for stands
_CALL_AREA_REACH = 12

REG_ZERO = 0
REG_T9 = 25
REG_GP = 28
REG_SP = 29
REG_FP = 30
REG_RA = 31

# registers a callee hands back unchanged (s0-s7, gp, sp, fp); gp is caller-saved under o32
# but abicalls code reloads it after every call, which comes to the same for a reader
CALLEE_SAVED = frozenset((16, 17, 18, 19, 20, 21, 22, 23, REG_GP, REG_SP, REG_FP))

NOP = 0x00000000
# gas writes `or $at, $at, $zero` for a nop under -mfix-loongson2f-nop
NOPS = (NOP, 0x00200825)
# the trap word lld pads with (`sigrie 1`)
LLD_PADDING = 0x04170001
# what fills the space between functions
PADDING = (*NOPS, LLD_PADDING)
JR_RA = 0x03E00008
# `addu $gp, $gp, $t9` / `daddu $gp, $gp, $t9`: the third word of a PIC function's gp setup
ADDU_GP_GP_T9 = 0x0399E021
DADDU_GP_GP_T9 = 0x0399E02D

# what an instruction does to control flow; every one of these but FLOW_END has a delay slot
FLOW_RETURN = 1  # jr $ra
FLOW_JUMP_REG = 2  # jr <reg>
FLOW_JUMP = 3  # j, b
FLOW_COND = 4  # beq, bne, bgez, bc1t, ... and their "likely" forms
FLOW_CALL = 5  # jal, bal, bltzal, bgezal
FLOW_CALL_REG = 6  # jalr
FLOW_END = 7  # break: gcc's trap behind a division by zero or __builtin_trap
# after these (and their delay slot) the next instruction runs only if something branches to it
UNCONDITIONAL = (FLOW_RETURN, FLOW_JUMP, FLOW_JUMP_REG)

# capstone's mnemonics for the calls, for FunctionAnalysisState.getBlocks(): a call does not end a block
CALL_MNEMONICS = frozenset(("jal", "jalr", "jalr.hb", "bal", "bgezal", "bltzal", "bgezall", "bltzall", "jalx"))

_COND_OPCODES = frozenset((0x04, 0x05, 0x06, 0x07, 0x14, 0x15, 0x16, 0x17))
# Octeon's bbit0 / bbit032 / bbit1 / bbit132, which capstone reads where lwc2 and friends were
_BBIT_OPCODES = frozenset((0x32, 0x36, 0x3A, 0x3E))


def rs_field(word):
    return (word >> 21) & 0x1F


def rt_field(word):
    return (word >> 16) & 0x1F


def rd_field(word):
    return (word >> 11) & 0x1F


def signed16(word):
    value = word & 0xFFFF
    return value - 0x10000 if value & 0x8000 else value


def isLikely(word):
    """Whether a conditional branch is a "likely" one: its delay slot runs only when it is taken."""
    opcode = word >> 26
    if opcode == 0x01:
        return rt_field(word) in (0x02, 0x03, 0x12, 0x13)
    if opcode == 0x11:
        return rs_field(word) == 0x08 and bool(word & 0x20000)
    return 0x14 <= opcode <= 0x17


def flowOf(word):
    """The FLOW_* kind of an instruction word, or 0 for one that just runs on to the next."""
    opcode = word >> 26
    if opcode == 0:
        funct = word & 0x3F
        if funct == 0x08:
            return FLOW_RETURN if rs_field(word) == REG_RA else FLOW_JUMP_REG
        if funct == 0x09:
            return FLOW_CALL_REG
        if funct == 0x0D or (funct == 0x34 and rs_field(word) == rt_field(word)):
            # break, and `teq $r, $r`, the trap that always fires
            return FLOW_END
        return 0
    if opcode == 0x02:
        return FLOW_JUMP
    if opcode == 0x03:
        return FLOW_CALL
    if opcode in _COND_OPCODES:
        # `beq $r, $r` is how `b` is spelled, and `blez $zero` branches just as surely
        if opcode in (0x04, 0x14) and rs_field(word) == rt_field(word):
            return FLOW_JUMP
        if opcode in (0x06, 0x16) and rs_field(word) == REG_ZERO:
            return FLOW_JUMP
        return FLOW_COND
    if opcode == 0x01:
        kind = rt_field(word)
        if kind in (0x10, 0x11, 0x12, 0x13):
            return FLOW_CALL
        if kind in (0x00, 0x01, 0x02, 0x03):
            # `bgez $zero` is the other spelling of `b`
            return FLOW_JUMP if kind in (0x01, 0x03) and rs_field(word) == REG_ZERO else FLOW_COND
        # bposge32 (DSP)
        return FLOW_COND if kind == 0x1C else 0
    if opcode in (0x10, 0x11, 0x12) and rs_field(word) == 0x08:
        # bc0f / bc0t, bc1f / bc1t, bc2f / bc2t
        return FLOW_COND
    if opcode == 0x11 and (rs_field(word) in (0x0B, 0x0F) or rs_field(word) >= 0x18):
        # MSA's bz.v / bnz.v and bz.df / bnz.df
        return FLOW_COND
    if opcode in _BBIT_OPCODES:
        return FLOW_COND
    return 0


def branchTarget(word, address):
    """Where a pc-relative branch at `address` goes."""
    return address + INSTRUCTION_SIZE + (signed16(word) << 2)


def jumpTarget(word, address):
    """Where a `j` / `jal` at `address` goes: 26 bits inside the delay slot's 256 MiB region."""
    return ((address + INSTRUCTION_SIZE) & ~0x0FFFFFFF) | ((word & 0x03FFFFFF) << 2)


def directTarget(word, address):
    return jumpTarget(word, address) if word >> 26 in (0x02, 0x03) else branchTarget(word, address)


def writtenRegister(word):
    """The general register an instruction writes: its number, 0 for none, -1 for more than
    one or an encoding this table does not know."""
    opcode = word >> 26
    if opcode == 0:
        funct = word & 0x3F
        if funct in (0x08, 0x0C, 0x0D, 0x0F, 0x11, 0x13) or 0x18 <= funct <= 0x1F or 0x30 <= funct <= 0x36:
            # jr, syscall, break, sync, mthi, mtlo, mult/div, traps
            return 0
        return rd_field(word)
    if 0x08 <= opcode <= 0x0F or opcode in (0x18, 0x19, 0x1A, 0x1B):
        return rt_field(word)
    if 0x20 <= opcode <= 0x27 or opcode in (0x30, 0x34, 0x37, 0x38, 0x3C):
        # loads, and the success flag of sc / scd
        return rt_field(word)
    if opcode in (0x01, 0x02, 0x04, 0x05, 0x06, 0x07, 0x14, 0x15, 0x16, 0x17):
        return REG_RA if opcode == 0x01 and rt_field(word) & 0x10 else 0
    if opcode == 0x03:
        return REG_RA
    if 0x28 <= opcode <= 0x2F or opcode in (0x31, 0x32, 0x35, 0x36, 0x39, 0x3A, 0x3D, 0x3E, 0x3F):
        # stores, cache, and the coprocessor loads and stores
        return 0
    if opcode in (0x10, 0x11, 0x12):
        # mfc / dmfc / cfc / mfhc move a coprocessor register into rt
        return rt_field(word) if rs_field(word) <= 0x03 else 0
    if opcode == 0x1C:
        return rd_field(word)
    if opcode == 0x1F:
        funct = word & 0x3F
        if funct <= 0x07 or funct == 0x3B:
            # ext / ins and their 64-bit forms, rdhwr
            return rt_field(word)
        if funct in (0x20, 0x24):
            # seb / seh / wsbh and dsbh / dshd
            return rd_field(word)
    return -1


def readRegisters(word):
    """The general registers an instruction reads, as far as this table knows them; a value
    stored to the stack is a save, not a use."""
    opcode = word >> 26
    rs = rs_field(word)
    if opcode in (0x00, 0x04, 0x05, 0x14, 0x15, 0x1C, 0x1F):
        return rs, rt_field(word)
    if 0x28 <= opcode <= 0x2F or opcode == 0x3F:
        return (rs,) if rs == REG_SP else (rs, rt_field(word))
    if opcode in (0x02, 0x03) or 0x10 <= opcode <= 0x13:
        return ()
    return (rs,)


def opensStackFrame(word):
    """`addiu $sp, $sp, -n` / `daddiu $sp, $sp, -n`."""
    return word & 0xFFFF8000 in (0x27BD8000, 0x67BD8000)


def closesStackFrame(word):
    """`addiu $sp, $sp, n` / `daddiu $sp, $sp, n`."""
    return word & 0xFFFF8000 in (0x27BD0000, 0x67BD0000) and word & 0x7FFF != 0


def movesStackForCall(wordAt, address):
    """Whether the `addiu $sp, $sp, -n` at `address` only makes room for the arguments of the
    call that follows: clang, in a function whose frame has no fixed size. A function that
    opens a frame saves ra before it calls anything (gcc and clang do so even where the
    function never returns)."""
    for step in range(1, _CALL_AREA_REACH):
        word = wordAt(address + step * INSTRUCTION_SIZE)
        if word is None:
            return False
        flow = flowOf(word)
        if flow in (FLOW_CALL, FLOW_CALL_REG):
            return not _savesRa(wordAt(address + (step + 1) * INSTRUCTION_SIZE) or 0)
        if flow or opensStackFrame(word) or _savesRa(word):
            return False
    return False


def _savesRa(word):
    """`sw`/`sd $ra, <offset>($sp)`."""
    return word & 0xFFFF0000 in (0xAFBF0000, 0xFFBF0000)


def isGpSetupHead(word):
    """`lui $gp, <hi>`: the first word of a function's gp setup."""
    return word & 0xFFFF0000 == 0x3C1C0000


def looksLikeMips(buffer) -> str | None:
    """ "mips" or "mipsel" for a headerless buffer dense in `jr $ra` words, else None."""
    if hasDenseReturnRun(buffer, b"\x03\xe0\x00\x08", INSTRUCTION_SIZE, MIN_RETURN_SITES):
        return "mips"
    if hasDenseReturnRun(buffer, b"\x08\x00\xe0\x03", INSTRUCTION_SIZE, MIN_RETURN_SITES):
        return "mipsel"
    return None


_FP_CONDITIONS = (
    "f",
    "un",
    "eq",
    "ueq",
    "olt",
    "ult",
    "ole",
    "ule",
    "sf",
    "ngle",
    "seq",
    "ngl",
    "lt",
    "nge",
    "le",
    "ngt",
)


def decodeFpCompare(word):
    """(mnemonic, operands) of `c.<cond>.<fmt> $fcc<n>, $f<s>, $f<t>`, or None.

    capstone 5 does not decode the double-precision compares that set a condition code other
    than $fcc0, which gcc uses freely from MIPS IV on.
    """
    if word >> 26 != 0x11 or word & 0x30 != 0x30 or word & 0xC0 or (word >> 21) & 0x1F not in (0x10, 0x11):
        return None
    fmt = "s" if (word >> 21) & 0x1F == 0x10 else "d"
    return (
        f"c.{_FP_CONDITIONS[word & 0xF]}.{fmt}",
        f"$fcc{(word >> 8) & 0x7}, $f{(word >> 11) & 0x1F}, $f{(word >> 16) & 0x1F}",
    )


_GPR_NAMES = [
    "zero",
    "at",
    "v0",
    "v1",
    "a0",
    "a1",
    "a2",
    "a3",
    "t0",
    "t1",
    "t2",
    "t3",
    "t4",
    "t5",
    "t6",
    "t7",
    "s0",
    "s1",
    "s2",
    "s3",
    "s4",
    "s5",
    "s6",
    "s7",
    "t8",
    "t9",
    "k0",
    "k1",
    "gp",
    "sp",
    "fp",
    "ra",
]
_MULTIPLY_ADDS = {
    0x20: "madd.s",
    0x26: "madd.ps",
    0x28: "msub.s",
    0x2E: "msub.ps",
    0x30: "nmadd.s",
    0x36: "nmadd.ps",
    0x38: "nmsub.s",
    0x3E: "nmsub.ps",
}


def decodeIndexedFp(word):
    """(mnemonic, operands) of the COP1X instructions capstone 5 takes for a coprocessor 3
    branch when their base (or addend) register is number 8, or None."""
    if word >> 21 != 0x268:
        return None
    function = word & 0x3F
    index, source, target = (word >> 16) & 0x1F, (word >> 11) & 0x1F, (word >> 6) & 0x1F
    if function == 0x00 and not source:
        return "lwxc1", f"$f{target}, ${_GPR_NAMES[index]}($t0)"
    if function == 0x08 and not target:
        return "swxc1", f"$f{source}, ${_GPR_NAMES[index]}($t0)"
    if function == 0x0F and not target:
        return "prefx", f"{source}, ${_GPR_NAMES[index]}($t0)"
    if function == 0x1E:
        return "alnv.ps", f"$f{target}, $f{source}, $f{index}, $t0"
    if function in _MULTIPLY_ADDS:
        return _MULTIPLY_ADDS[function], f"$f{target}, $f8, $f{source}, $f{index}"
    return None
