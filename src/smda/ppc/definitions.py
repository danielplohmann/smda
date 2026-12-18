"""PowerPC instruction words: fields, control flow and the few shapes the backend looks for.

Every instruction is one 32-bit word, read here as a number whatever the image's byte order.
Bits are counted from the least significant one, not the way the ISA books number them.
"""

from smda.common.instruction_set_probe import MIN_RETURN_SITES, hasDenseReturnRun

INSTRUCTION_SIZE = 4

NOP = 0x60000000
#: what fills the space between functions: `nop`, and `ori r2, r2, 0`, the nop that also ends a
#: dispatch group on POWER
PADDING = frozenset((NOP, 0x60420000))
TRAP = 0x7FE00008
BLR = 0x4E800020
BCTR = 0x4E800420
MFLR_R0 = 0x7C0802A6
MTLR_R0 = 0x7C0803A6
MR_R31_R1 = 0x7C3F0B78
SC = 0x44000002

REG_SP = 1
REG_TOC = 2
REG_GOT = 30
REG_FP = 31
REG_CTR = "ctr"
REG_LR = "lr"

FLOW_RETURN = 1
FLOW_COND_RETURN = 2
FLOW_JUMP = 3
FLOW_COND = 4
FLOW_CALL = 5
FLOW_COND_CALL = 6
FLOW_JUMP_REG = 7
FLOW_COND_JUMP_REG = 8
FLOW_CALL_REG = 9
FLOW_END = 10
#: flow that never reaches the next instruction
UNCONDITIONAL = frozenset((FLOW_RETURN, FLOW_JUMP, FLOW_JUMP_REG, FLOW_END))
CALLS = frozenset((FLOW_CALL, FLOW_COND_CALL, FLOW_CALL_REG))

# a call may change r0, r3 to r12, the count and the link register (both ELF ABIs); r2 is the
# caller's again once the `ld r2` behind the call has run
CALL_CLOBBERED = frozenset((0, *range(3, 13), REG_CTR, REG_LR))
CALLEE_SAVED = frozenset(range(14, 32))

_CONDITIONS = ("lt", "le", "eq", "ge", "gt", "ne", "so", "ns", "un", "nu", "dnz", "dz", "dnzt", "dnzf", "dzt", "dzf")


def _spellings(suffixes):
    # capstone appends the branch prediction hint to a conditional mnemonic: `beqlr-`, `bdnzl+`
    return tuple(
        f"b{condition}{suffix}{hint}" for condition in _CONDITIONS for suffix in suffixes for hint in ("", "+", "-")
    )


# every spelling capstone has for a branch that links
CALL_MNEMONICS = frozenset(
    ("bl", "bla", "bctrl", "blrl", "bcl", "bcla", "bclrl", "bcctrl", *_spellings(("l", "la", "lrl", "ctrl")))
)
#: a return or a jump through the count register under a condition: the block ends, the code runs on
CONDITIONAL_REGISTER_BRANCHES = frozenset(("bclr", "bcctr", *_spellings(("lr", "ctr"))))
END_MNEMONICS = frozenset(("blr", "trap", "rfi", "rfid", "hrfid", "rfci", "rfmci", "rfdi"))
#: what SmdaFunction.num_returns counts
RETURN_MNEMONICS = frozenset(("blr", "bclr", *_spellings(("lr",))))
#: mnemonics on `b` that are no branch
NOT_BRANCHES = frozenset(("brinc", "bpermd"))
UNCONDITIONAL_MNEMONICS = frozenset(("b", "ba", "bl", "bla", "blr", "blrl", "bctr", "bctrl"))

# op 19: return from an interrupt in its Book III-S and Book E spellings
_INTERRUPT_RETURNS = frozenset((18, 38, 39, 50, 51, 274))
# op 31, by the 10-bit extended opcode: the instructions that write rt only
_X_WRITES_RT = frozenset((19, 20, 21, 23, 83, 84, 87, 279, 339, 341, 343, 371, 532, 534, 790))
# the 9-bit extended opcodes (an overflow flag sits above them) that write rt only
_XO_WRITES_RT = frozenset((8, 9, 10, 11, 40, 73, 75, 104, 136, 138, 200, 202, 232, 233, 234, 235, 266, 457, 459))
_XO_WRITES_RT_DIVIDES = frozenset((489, 491))
# the ones that write ra only: logic, shifts, extensions, counts
_X_WRITES_RA = frozenset(
    (24, 26, 27, 28, 58, 60, 122, 124, 154, 186, 284, 316, 378, 412, 444, 476, 506, 536, 538, 539, 570, 792, 794)
    + (824, 922, 954, 986)
)
# the ones that write no general register: compares, traps, stores, cache and barrier operations
_X_WRITES_NONE = frozenset(
    (0, 4, 32, 54, 68, 86, 144, 146, 149, 150, 151, 178, 214, 215, 246, 278, 407, 438, 470, 598, 660, 661, 662, 663)
    + (694, 726, 727, 918, 982, 983, 1014)
)


def signed16(word):
    return (word & 0xFFFF) - ((word & 0x8000) << 1)


def rt_field(word):
    return (word >> 21) & 0x1F


def ra_field(word):
    return (word >> 16) & 0x1F


def rb_field(word):
    return (word >> 11) & 0x1F


def xo_field(word):
    return (word >> 1) & 0x3FF


def _always(word):
    """Whether the BO field of a conditional branch tests neither a condition nor the count."""
    return word & 0x02800000 == 0x02800000


def flowOf(word):
    """The FLOW_* kind of an instruction word, or 0 for one that runs on into the next."""
    opcode = word >> 26
    if opcode == 18:
        return FLOW_CALL if word & 1 else FLOW_JUMP
    if opcode == 16:
        if word & 1:
            return FLOW_CALL if _always(word) else FLOW_COND_CALL
        return FLOW_JUMP if _always(word) else FLOW_COND
    if opcode == 19:
        extended = xo_field(word)
        if extended == 16:
            if word & 1:
                return FLOW_CALL_REG
            return FLOW_RETURN if _always(word) else FLOW_COND_RETURN
        if extended in (528, 560):
            if word & 1:
                return FLOW_CALL_REG
            return FLOW_JUMP_REG if _always(word) else FLOW_COND_JUMP_REG
        if extended in _INTERRUPT_RETURNS:
            return FLOW_END
        return 0
    if word == TRAP:
        return FLOW_END
    return 0


def directTarget(word, address, mask=0xFFFFFFFFFFFFFFFF):
    """Where the `b`, `bl` or `bc` at `address` goes."""
    if word >> 26 == 18:
        offset = (word & 0x03FFFFFC) - ((word & 0x02000000) << 1)
    else:
        offset = (word & 0xFFFC) - ((word & 0x8000) << 1)
    return (offset if word & 2 else address + offset) & mask


# instructions between a `bl .+4` and the `mflr` that makes it a read of the address
_PC_READ_REACH = 32


def getPcSkip(word, word_at, address):
    """How far behind the linking branch at `address` the code goes on that only reads its own
    address with it: `bcl 20, 31`, or a `bl` to the next word or the one behind it (an offset
    word sits in between then) where the code there takes the link register (`mflr rN`) before
    anything else uses it. 0 for a real call: one of a function that does not return to the
    function behind it looks the same."""
    if word in (0x429F0005, 0x429F0009):
        return word & 0xC
    if word not in (0x48000005, 0x48000009):
        return 0
    skip = word & 0xC
    # the `mflr` can stand a few instructions on, behind a select done with short branches
    last = address + skip + (_PC_READ_REACH if skip == 4 else 1) * INSTRUCTION_SIZE
    for cursor in range(address + skip, last, INSTRUCTION_SIZE):
        follower = word_at(cursor)
        if follower is None or opensStackFrame(follower) or follower == MFLR_R0:
            # `mflr r0` or a frame opening is the next function's
            return 0
        if follower & 0xFC1FFFFF == MFLR_R0:
            return skip
        kind = flowOf(follower)
        if kind in (FLOW_COND, FLOW_JUMP):
            if not cursor < directTarget(follower, cursor) < last:
                return 0
        elif kind or REG_LR in writtenRegisters(follower):
            return 0
    return 0


def isExitSyscall(word_at, address):
    """Whether the `sc` at `address` is Linux's exit or exit_group: the nearest write of r0
    among the three instructions in front of it selects one of them."""
    for back in range(1, 4):
        word = word_at(address - back * INSTRUCTION_SIZE)
        if word is None or flowOf(word):
            return False
        if 0 in writtenRegisters(word):
            # `li r0, 1` / `li r0, 234`
            return word in (0x38000001, 0x380000EA)
    return False


def linksThroughLr(word):
    """Whether a register branch goes through the link register (`blr`, `blrl`), not the count."""
    return xo_field(word) == 16


def opensStackFrame(word):
    """`stwu r1, -n(r1)` / `stdu r1, -n(r1)`, or the indexed form a frame past 32 KiB takes."""
    top = word >> 16
    if top == 0x9421:
        return bool(word & 0x8000)
    if top == 0xF821:
        return word & 0x8003 == 0x8001
    # stwux / stdux r1, r1, rb
    return word & 0xFFFF07FE in (0x7C21016E, 0x7C21016A)


def closesStackFrame(word):
    """`addi r1, r1, n` with n > 0, or the back chain loaded into r1."""
    top = word >> 16
    if top == 0x3821:
        return not word & 0x8000
    return word in (0x80210000, 0xE8210000)


def isRestoreRoutine(word):
    """Whether the word opens one of libgcc's out-of-line epilogues of 32-bit code, which a
    function built for size ends in a jump to: `lwz rN, -4*(32-N)(r11)` or
    `lfd fN, -8*(32-N)(r11)` (_restgpr_N_x, _restfpr_N_x)."""
    register = rt_field(word)
    scale = {0x800B: 4, 0xC80B: 8}.get((word >> 16) & 0xFC1F)
    return scale is not None and register >= 14 and signed16(word) == -scale * (32 - register)


def isSaveRoutine(word):
    """Whether the word opens one of libgcc's out-of-line prologues, which a function built for
    size calls before it opens its frame: `std rN, -8*(32-N)(r1)`, `stw rN, -4*(32-N)(r11)`,
    `stfd fN, -8*(32-N)(r1)` (_savegpr0_N, _savegpr_N, _savefpr_N)."""
    register = rt_field(word)
    scale = {36: 4, 54: 8, 62: 8}.get(word >> 26)
    return (
        scale is not None
        and ra_field(word) in (1, 11, 12)
        and register >= 14
        and signed16(word) == -scale * (32 - register)
    )


def isGlobalEntry(first, second):
    """Whether two words are the ELFv2 global entry of a function: r2 set up from r12, the
    function's own address (`addis r2, r12, hi; addi r2, r2, lo`), or loaded outright in code
    that is not position independent (`lis r2, hi; addi r2, r2, lo`)."""
    return first is not None and second is not None and first >> 16 in (0x3C4C, 0x3C40) and second >> 16 == 0x3842


def writtenRegisters(word):
    """The registers an instruction may write, of the general ones, the count and the link
    register. Errs on the side of more: an instruction not known here counts as writing both
    of the fields a general register is named in."""
    opcode = word >> 26
    rt, ra = rt_field(word), ra_field(word)
    if opcode in (7, 8, 12, 13, 14, 15, 32, 34, 40, 42):
        return (rt,)
    if 20 <= opcode <= 30 and opcode != 22:
        return (ra,)
    if opcode in (33, 35, 41, 43):
        return (rt, ra)
    if opcode in (37, 39, 45, 49, 51, 53, 55):
        return (ra,)
    if opcode in (2, 3, 10, 11, 17, 36, 38, 44, 47, 48, 50, 52, 54, 59, 60, 61, 63):
        return ()
    if opcode == 46:
        return tuple(range(rt, 32))
    if opcode == 58:
        return (rt, ra) if word & 3 == 1 else (rt,)
    if opcode == 62:
        return (ra,) if word & 3 == 1 else ()
    if opcode == 18:
        return (REG_LR,) if word & 1 else ()
    if opcode in (16, 19):
        if opcode == 19 and xo_field(word) not in (16, 528, 560):
            return ()
        written = () if word & 0x00800000 else (REG_CTR,)
        return (*written, REG_LR) if word & 1 else written
    if opcode == 31:
        extended = xo_field(word)
        if extended == 467:
            spr = ((word >> 16) & 0x1F) | ((word >> 6) & 0x3E0)
            return (REG_LR,) if spr == 8 else (REG_CTR,) if spr == 9 else ()
        if extended in _X_WRITES_NONE:
            return ()
        if extended in _X_WRITES_RA or extended >> 1 == 413:
            return (ra,)
        if (
            extended in _X_WRITES_RT
            or extended & 0x1FF in _XO_WRITES_RT
            or extended & 0x1FF in _XO_WRITES_RT_DIVIDES
            or extended & 0x1F == 15
        ):
            return (rt,)
        if extended in (55, 119, 311, 375, 53, 373):
            # the indexed loads with update
            return (rt, ra)
        if extended in (183, 247, 439, 181):
            return (ra,)
    if opcode == 56:
        return (rt, (rt + 1) & 0x1F)
    return (rt, ra)


def tracebackTableEnd(read, address, byteorder):
    """Where the traceback table ends that a 64-bit compiler sets behind a function: a zero
    word, eight bytes of flags and the fields those announce. None if `address` holds none.
    `read(address, size)` gives the image's bytes, or None outside it."""
    head = read(address, 12)
    if head is None or any(head[:4]):
        return None
    fields = head[4:]
    if byteorder == "little" and not any(fields[:4]) and fields[5] & 0x20:
        # hand-written assembly states the eight bytes as one number: the other way round here
        fields = fields[::-1]
    if fields[0] or fields[1] > 13:
        # version 0, and a language the format knows
        return None
    flags, more = fields[2], fields[3]
    cursor = address + 12
    if fields[6] or fields[7] >> 1:
        # parameters given: a word of their types
        cursor += 4
    if flags & 0x20:
        cursor += 4
    if more & 0x80:
        cursor += 4
    if flags & 0x08:
        anchors = read(cursor, 4)
        if anchors is None or int.from_bytes(anchors, byteorder) > 64:
            return None
        cursor += 4 + 4 * int.from_bytes(anchors, byteorder)
    if more & 0x40:
        length = read(cursor, 2)
        if length is None or int.from_bytes(length, byteorder) > 1024:
            return None
        name = read(cursor + 2, int.from_bytes(length, byteorder))
        if name is None or not all(0x20 < byte < 0x7F for byte in name):
            return None
        cursor += 2 + len(name)
    if more & 0x20:
        cursor += 1
    return (cursor + 3) & ~3


def looksLikePpc(buffer) -> str | None:
    """ "ppc" or "ppcle" if the buffer holds PowerPC code in that byte order, else None: `blr`
    as dense as code has it (see smda.common.instruction_set_probe)."""
    for name, pattern in (("ppc", b"\x4e\x80\x00\x20"), ("ppcle", b"\x20\x00\x80\x4e")):
        if hasDenseReturnRun(buffer, pattern, INSTRUCTION_SIZE, MIN_RETURN_SITES):
            return name
    return None
