import bisect
import logging
import re
import struct
from itertools import pairwise

from smda.intel.definitions import (
    CALL_INS,
    RET_INS,
    VALUE_PRESERVING_MNEMONICS,
    canonicalRegister,
    stripFlatSegmentOverride,
)

LOGGER = logging.getLogger(__name__)

_DIRECT_TABLE_RE = re.compile(r"[a-z0-9]{2,3}, dword ptr \[[^ ]+ \+ 0x[0-9a-f]+\]")
# A 64-bit absolute table stores whole pointers, so its entries are qword rather than dword.
# Deliberately narrower than the dword form above: it requires the scaled index and admits no
# base register, because an 8-byte load off a plain base - `mov rax, qword ptr [rbp + 0x10]`,
# an ordinary stack read - would otherwise be taken for a table whose base is the displacement.
# With a base register present the effective address is not the displacement at all.
_DIRECT_TABLE_QWORD_RE = re.compile(r"[a-z0-9]{2,3}, qword ptr \[[a-z][a-z0-9]{1,3}\*[1248] \+ 0x[0-9a-f]+\]")
# Capstone spells a displacement below 10 as bare decimal and a zero one as plain "[rip]", so
# neither form matches. Both would put the table within ten bytes of the `lea` that addresses it,
# which no compiler emits - a switch table lives in a read-only section, not in the middle of the
# code reading it - and the walk that consults this stops at an unmatched `lea` rather than
# resolving one, so the residue is a table not found and never a wrong one.
_X64_LEA_TABLE_RE = re.compile(r"[a-z0-9]{2,3}, \[rip (\+|\-) 0x[0-9a-f]+\]")
# the table register of `movsxd rax, dword ptr [rsi + rax*4]`
_MOVSXD_BASE_RE = re.compile(r"\[([a-z][a-z0-9]{1,3}) \+ [a-z][a-z0-9]{1,3}\*4\]")
# The other 64-bit absolute form keeps the table base in a register, so the operand carries no
# displacement to recognize it by and the base is what has to be resolved. It is written either
# into the branch register ("rax, qword ptr [rsi + rax*8]") or read by the branch itself
# ("qword ptr [rax + rdx*8]"), hence the optional destination.
_BASEREG_TABLE_RE = re.compile(
    r"(?:[a-z][a-z0-9]{1,3}, )?qword ptr \[(?P<base>[a-z][a-z0-9]{1,3}) \+ [a-z][a-z0-9]{1,3}\*8\]$"
)
_X64_BONUS_OFFSET_RE = re.compile(r"[a-z0-9]{2,4},.*0x[0-9a-f]+\]")
# A table read through an address the code computed itself, "mov eax, dword ptr [eax]", which
# gcc -O0 emits for 32-bit switches as "shl eax, 2; add eax, <table>; mov eax, [eax]; jmp eax".
_COMPUTED_TABLE_READ_RE = re.compile(r"^(?:dword|qword) ptr \[(?P<address>[a-z][a-z0-9]{1,3})\]$")
# The address arithmetic between such a read and the index: scaling and adding the table base.
_TABLE_ADDRESS_ARITHMETIC = frozenset({"add", "shl", "sal"})
# "[ebx + 0x98]": a slot off a base register with no index, which is a GOT or a struct field
# (an i386 PIC PLT stub reads its slot through ebx), never a table at the displacement
_BASE_PLUS_DISPLACEMENT_RE = re.compile(r"\[(?!rip )(?P<base>[a-z][a-z0-9]{1,3}) [+-] 0x[0-9a-f]+\]$")
_PIC_TABLE_READ_RE = re.compile(
    r"^dword ptr \[(?P<base>[a-z]{3}) \+ (?P<index>[a-z]{3})\*4 (?P<sign>[+-]) (?P<displacement>0x[0-9a-f]+)\]$"
)
# "dword ptr [eax*4 + 0x44faf8]": an i386 table read with no base register
_ANCHORED_TABLE_READ_RE = re.compile(r"^dword ptr \[(?P<index>[a-z]{3})\*4 \+ (?P<table>0x[0-9a-f]+)\]$")
#: spill/reload pairs `_anchorValue` follows back to the `call $+5; pop`
_ANCHOR_MAX_SPILLS = 8
_STACK_SLOT_RE = re.compile(r"^dword ptr \[(?:esp|ebp)(?: [+-] 0x[0-9a-f]+)?\]$")
_CALLEE_SAVED_I386 = frozenset({"rbx", "rsi", "rdi", "rbp"})
# how many instructions ahead of an anchored switch's jump its add may sit
_ANCHOR_ADD_LOOKBACK = 4
_ANCHORED_TABLE_MAX_ENTRIES = 0x100
_STACK_MOVING = frozenset({"push", "pop", "pushal", "popal", "pushfd", "popfd", "enter", "leave"})
_SCALED_INDEX_RE = re.compile(r"\[(?:[a-z][a-z0-9]{1,3} \+ )?(?P<index>[a-z][a-z0-9]{1,3})\*[1248]")
_IMMEDIATE_RE = re.compile(r"^(?:0x[0-9a-f]+|[0-9]+)$")
_NEGATIVE_IMMEDIATE_RE = re.compile(r"^-(0x[0-9a-f]+|[0-9]+)$")
_REBASED_INDEX_RE = re.compile(r"^\[([a-z][a-z0-9]{1,4}) \+ (0x[0-9a-f]+|[0-9]+)\]$")
_REBASING_LEA_RE = re.compile(r"^\[([a-z][a-z0-9]{1,4}) - (0x[0-9a-f]+|[0-9]+)\]$")
# The byte table of a two-level switch, which maps the switch value to the case number that
# indexes the jump table. MSVC emits it for a switch with many values and few cases, and places
# it after the jump table: absolute on x86, an RVA off a register holding the image base on x64.
#   movzx ecx, byte ptr [ecx + 0x10001440]
#   movzx ecx, byte ptr [r10 + rcx + 0x1528]
_INDEX_TABLE_RE = re.compile(
    r"^(?P<destination>[a-z][a-z0-9]{1,4}), byte ptr "
    r"\[(?:(?P<base>[a-z][a-z0-9]{1,3}) \+ )?(?P<index>[a-z][a-z0-9]{1,3}) \+ (?P<displacement>0x[0-9a-f]+|[0-9]+)\]$"
)
# A byte table read with no displacement off its base register (gcc: "movzx eax, byte ptr
# [rdi + rax]"), or off an absolute displacement on 32-bit ("movzx eax, byte ptr [eax + 0x4a3c10]").
_CASE_NUMBER_READ_RE = re.compile(
    r"^(?P<destination>[a-z][a-z0-9]{1,4}), byte ptr \[(?P<first>[a-z][a-z0-9]{1,3})"
    r"(?: \+ (?P<second>[a-z][a-z0-9]{1,3})(?:\*1)?)?(?: \+ (?P<displacement>0x[0-9a-f]+))?\]$"
)
# how far ahead of the dispatch the byte table is read
_INDEX_TABLE_WINDOW = 4
_IDENTIFIER_RE = re.compile(r"[a-z][a-z0-9]{1,4}")
# 32-bit writes zero the upper half, so these are the widths an `and` bounds the whole register at
_FULL_WIDTH_REGISTER_RE = re.compile(r"^(?:r[a-z]{2}|e[a-z]{2}|r(?:[89]|1[0-5])d?)$")
# the largest `and` mask read as a table bound; a real switch index is masked to a few bits
# (0x3f is the widest seen in Go type switches), and a wider one is more likely a zero-extension
_MAX_MASK_BOUND = 0xFF
_REGISTER_WIDTHS = (
    (re.compile(r"^(?:[a-d]l|sil|dil|bpl|spl|r(?:[89]|1[0-5])b)$"), 8),
    (re.compile(r"^(?:[a-d]x|si|di|bp|sp|r(?:[89]|1[0-5])w)$"), 16),
    (re.compile(r"^(?:e[a-z]{2}|r(?:[89]|1[0-5])d)$"), 32),
    (re.compile(r"^(?:r[a-z]{2}|r(?:[89]|1[0-5]))$"), 64),
)
_MEMORY_WIDTHS = {"byte": 8, "word": 16, "dword": 32, "qword": 64}
_INDEX_COPY_MNEMONICS = frozenset({"mov", "movzx", "movsx", "movsxd", "movabs"})
# Mnemonics whose only register write is the operand they name first, so a backward walk can
# carry a value past one that names a different register.
_NAMED_DESTINATION_MNEMONICS = frozenset(
    {
        "adc",
        "add",
        "and",
        "bswap",
        "dec",
        "inc",
        "lea",
        "mov",
        "movabs",
        "movsx",
        "movsxd",
        "movzx",
        "neg",
        "not",
        "or",
        "rol",
        "ror",
        "sal",
        "sar",
        "sbb",
        "shl",
        "shr",
        "sub",
        "xor",
    }
)
# What these write on top of whatever operand they name. A walk only has to stop at one when the
# register it is chasing is among them: a `cdqe` sign-extending the switch index sits between the
# table read and the `lea` that produced its base in ordinary compiler output, and stopping there
# would abandon the table. The one-operand forms of mul and imul write rdx:rax and name their
# other factor, so the pair is listed for both; the multi-operand `imul` writes only what it
# names, and _writesRegister asks that question separately.
#
# Two deliberate imprecisions, both of which only ever stop a walk that could have carried on.
# The pair is listed for mul and div without regard to operand size, though the 8-bit forms
# write ax alone and leave rdx untouched. And cwd/cdq/cqo are listed as writing rdx only,
# where capstone reports rax as written too: the value of rax is unchanged by them, so
# following capstone here would abandon a table for no reason. Do not "fix" either against a
# regs_write sweep without a measurement showing the precision is worth something.
_IMPLICIT_REGISTER_WRITES = {
    "cbw": ("rax",),
    "cwde": ("rax",),
    "cdqe": ("rax",),
    "cwd": ("rdx",),
    "cdq": ("rdx",),
    "cqo": ("rdx",),
    "mul": ("rax", "rdx"),
    "imul": ("rax", "rdx"),
    "div": ("rax", "rdx"),
    "idiv": ("rax", "rdx"),
    "rdtsc": ("rax", "rdx"),
    "rdtscp": ("rax", "rcx", "rdx"),
    "xgetbv": ("rax", "rdx"),
    "cpuid": ("rax", "rbx", "rcx", "rdx"),
    "syscall": ("rax", "rcx", "r11"),
}
# first operand read but not written, so it redefines no index
_INDEX_READ_ONLY_MNEMONICS = frozenset({"test", "push", "bt", "nop"})


def _isPlainStore(instruction):
    """A `mov` whose destination is memory."""
    return instruction[2] == "mov" and instruction[3].split(",")[0].strip().endswith("]")


class _DeferredDataRefs:
    """Holds the data refs a dispatch books until a table behind it has resolved.

    Every arm books the table base it guessed before reading any entry. A guess that yields
    no target would otherwise stay booked as data, and a function starting there - the
    address a `lea` before an indirect tail call put in a register - collides with it.
    """

    __slots__ = ("refs",)

    def __init__(self):
        self.refs = []

    def addDataRef(self, addr_from, addr_to, size=1, is_table=False):
        self.refs.append((addr_from, addr_to, size, is_table))

    def commit(self, state):
        for addr_from, addr_to, size, is_table in self.refs:
            state.addDataRef(addr_from, addr_to, size=size, is_table=is_table)


class JumpTableAnalyzer:
    #: whether the bound of the table being read came from an index mask, not a compare
    _bound_is_mask = False
    #: whether that bound came from a compare not traced to the dispatch's index
    _bound_is_untied = False
    #: whether a compare on the dispatch's index bounds it directly (not through a cmov)
    _bound_is_tied = False
    _count_is_checked = False
    #: the table starts the image's dispatches name, set per analysis in __init__
    table_offsets = frozenset()

    """Perform jump table handling.
    There are generally a few typical patterns here:
    A) multiplicative
        cmp     eax, jumptable_size
        ja      loc_default
        mov     eax, ds:off_jumptable[eax*4]
        jmp     eax
    B) additive
        cmp     [ebp+arg_4], jumptable_size
        ja      loc_default
        mov     eax, [ebp+arg_4]
        shl     eax, 2
        add     eax, off_jumptable
        mov     eax, [eax]
        jmp     eax
    C) multiplicative, relative
        cmp     rcx, jumptable_size
        lea     r11, off_jumptable
        movsxd  rcx, ds:(off_jumptable)[r11+rdx*4]
        lea     rcx, [r11+rcx]
        jmp     rcx
    """

    # Deliberately register-only. The pattern-B bound check above compares a stack slot, but
    # widening this to any `cmp <mem>, <imm>` matches unrelated compares in the backtrack
    # window, and _findJumpTableSize takes the first hit without tying it to the jump index:
    # measured on the bundled mirai_x64 fixture, that enables a bogus direct table and costs
    # one recovered function. Recognizing pattern B needs index tracking, not a wider regex.
    RE_CMP_SIZE = re.compile(r"[a-z0-9]{2,4}, (([0-9])|(0x[0-9a-f]+))")

    def __init__(self, disassembler):
        self.disassembler = disassembler
        # whether the last bound _findJumpTableSize returned came from an `and` mask alone
        self._bound_is_mask = False
        self.disassembly = self.disassembler.disassembly
        self.table_offsets = self._findJumpTables()

    def _findJumpTables(self):
        jumptables = set()
        for match_offset in re.finditer(
            b"(\x48|\x4c)\x8d[\x00-\xff]{5}([\x00-\xff]\x63|\x77|[\x00-\xff]\x89[\x00-\xff]{2}\x63)",
            self.disassembly.binary_info.binary,
        ):
            raw_offset_bytes = self.disassembly.getRawBytes(match_offset.start() + 3, 4)
            if len(raw_offset_bytes) < 4:
                continue
            # the lea disp32 is signed; a backward-referencing lea (e.g. -0x1000) must
            # unpack as a signed value or the table offset overflows and gets dropped.
            rel_table_offset = struct.unpack("<i", raw_offset_bytes)[0]
            ins_offset = self.disassembly.binary_info.base_addr + match_offset.start()
            table_offset = ins_offset + rel_table_offset + 7
            if self.disassembly.isAddrWithinMemoryImage(table_offset):
                jumptables.add(table_offset)
        if self.disassembly.binary_info.bitness == 32:
            # `jmp dword ptr [reg*4 + table]`: where one table begins bounds the read of an
            # unbounded table in front of it
            for match_offset in re.finditer(
                rb"\xff\x24[\x85\x8d\x95\x9d\xad\xb5\xbd]", self.disassembly.binary_info.binary
            ):
                raw_table = self.disassembly.getRawBytes(match_offset.start() + 3, 4)
                if len(raw_table) == 4:
                    table_offset = struct.unpack("<I", raw_table)[0]
                    if self.disassembly.isAddrWithinMemoryImage(table_offset):
                        jumptables.add(table_offset)
        return jumptables

    @staticmethod
    def _operandKey(operand):
        """A comparable name for whatever an operand reads: a register family or a memory cell.

        A memory key keeps its size prefix. "dword ptr [rbp - 8]" and "byte ptr [rbp - 8]" name
        overlapping storage but not the same value, so treating them as one key ties a bound to
        an index that was never compared against it.
        """
        operand = stripFlatSegmentOverride(operand.strip())
        register = canonicalRegister(operand)
        if register:
            return register
        if operand.startswith("[") or "ptr [" in operand:
            return operand
        return None

    @staticmethod
    def _keyRegisters(key):
        """The register families a memory key addresses through, empty for a register key."""
        if "[" not in key:
            return frozenset()
        return frozenset(
            register for register in (canonicalRegister(token) for token in _IDENTIFIER_RE.findall(key)) if register
        )

    @classmethod
    def _invalidated(cls, tracked, destination_key):
        """tracked with everything the write to destination_key just made stale.

        A memory cell is only as stable as the registers that address it: once the base is
        written, the same text names different storage.
        """
        return {key for key in tracked if key != destination_key and destination_key not in cls._keyRegisters(key)}

    @classmethod
    def _dispatchIndexKeys(cls, operand):
        """The operand a table read takes its index from, as a one-element set.

        A scaled memory operand ("[r11 + rdx*4]") indexes with its scaled register, so that
        register is what a bound check tests; anything else reads as a whole.
        """
        scaled = _SCALED_INDEX_RE.search(operand)
        if scaled:
            key = cls._operandKey(scaled.group("index"))
            return {key} if key else set()
        key = cls._operandKey(operand)
        return {key} if key else set()

    def _isCodePointer(self, address):
        """Whether an absolute table entry holds an address a case body could start at.

        The mapped image is too coarse a test on its own: whatever follows the table reads as
        more entries, and a data address comes back as a case target - measured at 49 entries
        running out of .text and into .rodata on a static glibc, which cost 20 recovered
        functions across the labelled corpus. A case body is code, so an entry outside the
        executable areas is not one, whether it is past the end of a table or a bound recovered
        from the sample's own compare was too large. A memory dump carries no section table,
        and isInCodeAreas then answers for the whole image exactly as the image bound alone did.
        """
        return self.disassembly.isAddrWithinMemoryImage(address) and self.disassembly.binary_info.isInCodeAreas(address)

    @classmethod
    def _addsTableBase(cls, mnemonic, destination_key, source):
        """Whether this instruction adds a table base to the value it overwrites.

        A relative dispatch ends by adding the table's base to the entry the table read
        produced - "add rax, rdi", or "lea rcx, [r11 + rcx]" - so the register the branch
        reads is that sum and not the switch index. A walk that treats the add as a
        redefinition stops one instruction short of the table read, which is where the index
        the bound was checked against is named. `lea` only does this when it reads the
        register it writes: "lea rax, [rip + 0x2004]" loads a base and derives nothing from
        rax. An immediate source is index arithmetic rather than a base, and is left to
        redefine as before, as is a write to a memory cell: the step this recognizes ends in
        the register the branch reads, and a compare against a cell that has since been
        written back to is not a bound on what is loaded out of it afterwards.

        Only the instruction the branch reads is asked. An `add <reg>, <reg>` further back is
        index arithmetic - "add rax, rcx" before the table read makes the index a sum, and a
        compare bounding one summand does not bound it - so carrying the tie across that one
        would report a bound smaller than the table and truncate the scan.
        """
        if canonicalRegister(destination_key) is None:
            return False
        if mnemonic == "add":
            return cls._operandKey(source) is not None
        if mnemonic == "lea":
            return destination_key in cls._keyRegisters(source.strip())
        return False

    @staticmethod
    def _maskBound(destination, source):
        """The table size an `and <index>, <imm>` guarantees, or 0 when it guarantees none.

        Go 1.22+ dispatches type switches on bits of the type hash and bounds the index with
        this mask alone, with no compare after it. Masking keeps the index within 0..mask, so
        mask + 1 entries cover it. Only a 32- or 64-bit write bounds the whole register - `and
        al, 7` leaves the bits above untouched - and only a low run of bits is how an index is
        masked; anything else (`and eax, 0xffffffff` zero-extends, it bounds nothing useful)
        is left to the compare scan.
        """
        destination = destination.strip()
        source = source.strip()
        if not _IMMEDIATE_RE.match(source) or not _FULL_WIDTH_REGISTER_RE.match(destination):
            return 0
        mask = int(source, 16 if source.startswith("0x") else 10)
        if mask & (mask + 1) or mask > _MAX_MASK_BOUND:
            return 0
        return mask + 1

    @staticmethod
    def _operandWidth(operand):
        """The bit width an operand reads, or 0 when it is not a plain low slice of a value.

        ah and its siblings read bits 8..15, so a compare on them says nothing about the low
        bits a mask keeps, and they answer 0 like anything unrecognized.
        """
        operand = stripFlatSegmentOverride(operand.strip().lower())
        if "ptr [" in operand:
            return _MEMORY_WIDTHS.get(operand.split(" ", 1)[0], 0)
        for pattern, width in _REGISTER_WIDTHS:
            if pattern.match(operand):
                return width
        return 0

    def _spilledSubBound(self, reversed_window, position, tracked):
        """The bound of clang -O0's `mov [cell], reg; sub reg, imm; ja default` when the
        dispatch reloads its index from that cell, or 0."""
        destination, _, source = reversed_window[position][3].partition(",")
        source = source.strip()
        if not _IMMEDIATE_RE.match(source):
            return 0
        branch = reversed_window[position - 1][2].split(" ")[-1]
        if branch not in ("ja", "jae"):
            return 0
        spill = reversed_window[position + 1]
        if spill[2].split(" ")[-1] != "mov":
            return 0
        cell, _, spilled = spill[3].partition(",")
        if self._operandKey(spilled) != self._operandKey(destination) or self._operandKey(cell) not in tracked:
            return 0
        limit = int(source, 16 if source.startswith("0x") else 10)
        return limit + 1 if branch == "ja" else limit

    def _findJumpTableSize(self, backtracked, index_keys=None):
        """Recover the switch bound, preferring a compare against the dispatch's own index.

        Walking back to the first `cmp <reg>, <imm>` finds an unrelated compare whenever one
        sits between the real bound check and the dispatch, and misses pattern B entirely,
        where the bound is checked against the memory cell the index is loaded from. Following
        the index backwards through its copies answers both: the compare that bounds the table
        is the one testing whatever the dispatch ends up indexing with.

        An `and` mask on the index bounds it too, but a compare further back can bound it
        tighter - `cmp eax, 5; ja; and eax, 7` leaves six cases, not eight - so the walk goes
        on past a mask and takes the smaller of the two.
        """
        tracked = set(index_keys) if index_keys else set()
        # index register -> constant the dispatch added to it (`lea eax, [rbx + 0x11]`)
        rebased = {}
        self._bound_is_mask = False
        self._bound_is_untied = False
        # a compare reached through a cmov picks the value, it does not bound it
        self._bound_is_tied = False
        through_cmov = False
        untied_size = 0
        mask_bound = 0
        # set between a computed-address table read and the instruction that loaded the index
        in_table_address = False
        reversed_window = backtracked[::-1]
        for position, instr in enumerate(reversed_window):
            mnemonic = instr[2].split(" ")[-1]
            if mnemonic in RET_INS:
                break
            operands = instr[3]
            if mnemonic == "sub" and tracked and 0 < position < len(reversed_window) - 1:
                spilled_bound = self._spilledSubBound(reversed_window, position, tracked)
                if spilled_bound:
                    return spilled_bound
            if mnemonic == "cmp":
                left, _, right = operands.partition(",")
                right = right.strip()
                negative = _NEGATIVE_IMMEDIATE_RE.match(right)
                if negative and tracked and self._operandKey(left) in tracked:
                    # gcc on a switch over -N..-1: `cmp ebx, -N; jb default; lea eax, [rbx + N]`
                    count = int(negative.group(1), 0)
                    if rebased.get(self._operandKey(left)) == count:
                        self._bound_is_tied = not through_cmov
                        return count
                    continue
                if _IMMEDIATE_RE.match(right):
                    bound = int(right, 16 if right.startswith("0x") else 10) + 1
                    if position and reversed_window[position - 1][2].split(" ")[-1] in ("jae", "jnb"):
                        # `cmp eax, 2; jae default` leaves 0 and 1
                        bound -= 1
                    if tracked and self._operandKey(left) in tracked:
                        self._bound_is_tied = not through_cmov
                        if not mask_bound:
                            return bound
                        # a compare narrower than the mask leaves the bits above it unchecked
                        if mask_bound <= 1 << self._operandWidth(left):
                            return min(bound, mask_bound)
                        self._bound_is_mask = True
                        return mask_bound
                    if not untied_size and self.RE_CMP_SIZE.match(operands):
                        untied_size = bound
                continue
            if not tracked or mnemonic in _INDEX_READ_ONLY_MNEMONICS:
                continue
            if mnemonic in CALL_INS:
                # A call returns its value in rax and clobbers what the ABI lets it, but its
                # operand is a bare address, so the destination parse below reads no key and
                # the tie survived it. The window is address-ordered rather than a path, so a
                # compare from before a call is not a bound this dispatch was checked against.
                tracked = set()
                continue
            destination, _, source = operands.partition(",")
            destination_key = self._operandKey(destination)
            if destination_key is None:
                continue
            through_cmov |= mnemonic.startswith("cmov") and destination_key in tracked
            if (
                in_table_address
                and mnemonic in _TABLE_ADDRESS_ARITHMETIC
                and destination_key in tracked
                and _IMMEDIATE_RE.match(source.strip())
            ):
                # scaling the index or adding the table base: the address still derives from
                # the index alone, so whatever bounds the index bounds the table read. The cell
                # the read named is another one before this write, so it no longer counts
                tracked = {
                    key
                    for key in tracked
                    if "[" not in key
                    or destination_key
                    not in {canonicalRegister(name) for name in re.findall(r"[a-z][a-z0-9]{1,3}", key)}
                }
                continue
            in_table_address = False
            rebase = _REBASED_INDEX_RE.match(source.strip()) if mnemonic == "lea" else None
            if rebase and destination_key in tracked:
                base_key = canonicalRegister(rebase.group(1))
                if base_key:
                    tracked = self._invalidated(tracked, destination_key) | {base_key}
                    rebased[base_key] = int(rebase.group(2), 0)
                    continue
            if mnemonic in _INDEX_COPY_MNEMONICS:
                computed_read = _COMPUTED_TABLE_READ_RE.match(source.strip())
                if computed_read and destination_key in tracked and position <= 1:
                    address_key = canonicalRegister(computed_read.group("address"))
                    if address_key:
                        # the cell itself stays tracked: "mov eax, [ebx]" may load the index,
                        # not the target, and a compare on "[ebx]" then bounds it
                        tracked = self._invalidated(tracked, destination_key) | {
                            address_key,
                            self._operandKey(source),
                        }
                        in_table_address = True
                        continue
                carried = self._dispatchIndexKeys(source) if destination_key in tracked else set()
                tracked = self._invalidated(tracked, destination_key) | carried
                continue
            if mnemonic == "and" and destination_key in tracked and _IMMEDIATE_RE.match(source.strip()):
                # An immediate mask only clears bits, so the value before it is no smaller and
                # a compare bounding that bounds the index as well: the tie is kept.
                bound = self._maskBound(destination, source)
                if bound:
                    mask_bound = min(mask_bound, bound) if mask_bound else bound
                continue
            if mnemonic in _NAMED_DESTINATION_MNEMONICS and destination_key not in tracked:
                # These write only the operand they name, so a write to a register the index
                # is not held in leaves the index alone - the `lea` loading the table base
                # sits right before the dispatch in Go's type switches, and dropping the tie
                # there lost every bound behind it. Cells addressed through that register
                # still name different storage from here on.
                tracked = self._invalidated(tracked, destination_key)
                continue
            if position == 0 and destination_key in tracked and self._addsTableBase(mnemonic, destination_key, source):
                tracked = self._invalidated(tracked, destination_key) | {destination_key}
                continue
            # Anything else redefines whatever it writes, and several x86 instructions write a
            # register they do not name first - xchg and xadd write both operands, mul and div
            # write rdx:rax, cpuid writes four. Invalidating only the named one would leave a
            # tie to a compare that bounds a value the dispatch never indexes with, so the tie
            # is dropped whole and the untied scan answers instead.
            tracked = set()
        self._bound_is_mask = bool(mask_bound)
        # a compare the index was not traced to may bound something else entirely
        self._bound_is_untied = not mask_bound and bool(untied_size)
        return mask_bound or untied_size

    def _globalOffsetTable(self):
        """Where an i386 ELF's _GLOBAL_OFFSET_TABLE_ points: .got.plt, else .got. None elsewhere."""
        cached = getattr(self, "_got_base", False)
        if cached is not False:
            return cached
        got = None
        binary_info = self.disassembly.binary_info
        lief_binary = binary_info.getLiefBinary() if binary_info.bitness == 32 else None
        if lief_binary is not None and lief_binary.format.name == "ELF":
            sections = {section.name: section.virtual_address for section in lief_binary.sections}
            got = sections.get(".got.plt") or sections.get(".got")
            if got:
                got += binary_info.base_addr - lief_binary.imagebase
        self._got_base = got
        return got

    def _picGotRelativeTable(self, jump_instruction_address, jump_operand, state, backtracked):
        """Targets of an i386 PIC switch: entries are offsets from the GOT and so is the table.

        "mov eax, [ebx + eax*4 - 0x17778]; add eax, ebx; jmp eax" with ebx holding the GOT
        address. Read as an absolute table, -0x17778 named the start of the image."""
        register = canonicalRegister(jump_operand)
        if register is None or len(backtracked) < 2:
            return []
        window = backtracked[::-1][: _INDEX_TABLE_WINDOW + 2]
        add_position = None
        base = None
        for position, instruction in enumerate(window):
            mnemonic, operands = instruction[2], instruction[3]
            destination, _, source = operands.partition(",")
            if canonicalRegister(destination) != register:
                if self._writesRegister(mnemonic.split(" ")[-1], operands, register) is not False:
                    return []
                continue
            if add_position is None:
                if mnemonic != "add" or canonicalRegister(source.strip()) is None:
                    return []
                add_position = position
                base = canonicalRegister(source.strip())
                continue
            match = _PIC_TABLE_READ_RE.match(source.strip()) if mnemonic == "mov" else None
            if match is None or canonicalRegister(match.group("base")) != base:
                return []
            got = self._globalOffsetTable()
            if not got:
                return []
            sign = -1 if match.group("sign") == "-" else 1
            table = (got + sign * int(match.group("displacement"), 16)) & 0xFFFFFFFF
            preceding = backtracked[: len(backtracked) - 1 - position]
            bound = self._findJumpTableSize(preceding, {self._operandKey(match.group("index"))})
            if not bound or bound > 0x1000:
                return []
            targets = set()
            for index in range(bound):
                raw = self.disassembly.getBytes(table + 4 * index, 4)
                if raw is None or len(raw) != 4:
                    return []
                target = (got + struct.unpack("<i", raw)[0]) & 0xFFFFFFFF
                if not self._isCodePointer(target):
                    return []
                targets.add(target)
                state.addDataRef(jump_instruction_address, table + 4 * index, size=4, is_table=True)
            return sorted(targets)
        return []

    def _picAnchorRelativeTable(self, jump_instruction_address, jump_operand, pending, backtracked, bound, state):
        """Targets of an i386 switch whose entries are offsets from a `call $+5; pop` anchor.

        "mov eax, [eax*4 + T]; add eax, esi; jmp eax" or "add esi, [eax*4 + T]; jmp esi", the
        anchor held in esi or spilled to a stack slot and reloaded. LLVM emits these for i686
        PE code; read as absolute, the entries are small offsets and name nothing."""
        if self.disassembly.binary_info.bitness != 32:
            return []
        register = canonicalRegister(jump_operand)
        if register is None or not backtracked:
            return []
        # LLVM may schedule a move of another register between the add and the jump
        position = len(backtracked) - 1
        while (
            position > 0
            and len(backtracked) - position <= _ANCHOR_ADD_LOOKBACK
            and self._writesRegister(backtracked[position][2], backtracked[position][3], register) is False
        ):
            position -= 1
        add = backtracked[position]
        destination, _, source = add[3].partition(",")
        source = source.strip()
        if add[2] != "add" or canonicalRegister(destination) != register:
            return []
        read = _ANCHORED_TABLE_READ_RE.match(source)
        if read is not None:
            base, base_before = register, add[0]
        else:
            base = canonicalRegister(source)
            if base is None or base == register or position < 1:
                return []
            load = backtracked[position - 1]
            load_destination, _, load_source = load[3].partition(",")
            if load[2] != "mov" or canonicalRegister(load_destination) != register:
                return []
            read = _ANCHORED_TABLE_READ_RE.match(load_source.strip())
            if read is None:
                return []
            base_before = load[0]
        anchor = self._anchorValue(state, base, base_before)
        if anchor is None:
            # the path that reloads the anchor may not be decoded yet; a function sets up
            # one anchor, and the entries below are checked against it
            anchors = self._functionAnchors(state)
            if len(anchors) != 1:
                return []
            anchor = anchors.pop()
        table = int(read.group("table"), 16)
        if not state.start_addr <= anchor < table:
            return []
        if bound and bound > _ANCHORED_TABLE_MAX_ENTRIES:
            # a compare of some other value (a float's exponent mask) was taken for the bound
            bound = None
        targets = set()
        # a compare on the table's own index sizes it (a second table right behind this one would
        # pass the test below, so it is not extended); any other is a floor: the compare it came
        # from can test a value derived from the index (`lea esi, [ecx - 5]; cmp esi, 4`), and the
        # scan runs on until an entry stops pointing between the entry and the table
        index_register = canonicalRegister(read.group("index"))
        tied = bool(bound) and any(
            instruction[2] == "cmp"
            and canonicalRegister(instruction[3].partition(",")[0]) == index_register
            and instruction[3].partition(",")[2].strip() in (hex(bound - 1), str(bound - 1))
            for instruction in backtracked
        )
        if not tied and self._bound_is_untied:
            # a compare on something other than the index (`cmp edx, 0xff; je`) is no floor
            bound = None
        limit = max(bound or 0, 0 if tied else _ANCHORED_TABLE_MAX_ENTRIES)
        for index in range(limit):
            entry_address = table + 4 * index
            if index and entry_address in self.table_offsets:
                break
            raw = self.disassembly.getBytes(entry_address, 4)
            if raw is None or len(raw) != 4:
                break
            target = (anchor + struct.unpack("<i", raw)[0]) & 0xFFFFFFFF
            # the bodies sit between the function's entry and the table LLVM places behind them
            if not (state.start_addr <= target < table and self._isCodePointer(target)):
                if bound and index < bound:
                    return []
                break
            targets.add(target)
            pending.addDataRef(jump_instruction_address, entry_address, size=4, is_table=True)
        if len(targets) < 2 and not bound:
            return []
        return sorted(targets)

    def _anchorValue(self, state, register, before):
        """The address a `call $+5; pop register` left in register at `before`, or None.

        The nearest write ahead of `before` decides; a reload from a stack slot follows the
        slot back to the one store into it, provided nothing in between moved the stack.
        Compilers spill an anchor once or twice; a chain longer than _ANCHOR_MAX_SPILLS is
        not followed."""
        for _ in range(_ANCHOR_MAX_SPILLS + 1):
            followed = self._anchorStep(state, register, before)
            if not isinstance(followed, tuple):
                return followed
            register, before = followed
        return None

    def _anchorStep(self, state, register, before):
        """The anchor address, None, or the (register, address) of the store a reload reads."""
        ordered = state.backtrackInstructions(before, len(state.instructions))
        for position in range(len(ordered) - 1, -1, -1):
            address, size, mnemonic, operands = ordered[position][:4]
            written = self._writesRegister(mnemonic, operands, register)
            if written is False or (mnemonic == "call" and register in _CALLEE_SAVED_I386):
                continue
            if mnemonic == "pop" and canonicalRegister(operands) == register:
                previous = ordered[position - 1] if position else None
                if previous is not None and previous[2] == "call" and previous[0] + previous[1] == address:
                    call_target = self.disassembler.getReferencedAddr(previous[3]) if previous[3] else None
                    if call_target == address:
                        return address
                return None
            destination, _, source = operands.partition(",")
            source = source.strip()
            if mnemonic != "mov" or canonicalRegister(destination) != register or not _STACK_SLOT_RE.match(source):
                return None
            esp_relative = not source.startswith("dword ptr [ebp")
            for store_position in range(position - 1, -1, -1):
                store = ordered[store_position]
                if esp_relative and self._movesStack(ordered, store_position):
                    return None
                store_destination, _, store_source = store[3].partition(",")
                if store[2] == "mov" and store_destination.strip() == source:
                    stored = canonicalRegister(store_source.strip())
                    if stored is None:
                        return None
                    return stored, store[0]
            return None
        return None

    def _functionAnchors(self, state):
        """Every address a `call $+5; pop` in the instructions decoded so far left behind."""
        anchors = set()
        for address, size, mnemonic, operands, *_ in state.instructions:
            if mnemonic == "call" and size == 5 and self.disassembler.getReferencedAddr(operands) == address + 5:
                anchors.add(address + 5)
        return {anchor for anchor in anchors if anchor in state.instruction_start_bytes}

    @staticmethod
    def _movesStack(ordered, position):
        """Whether the instruction at `position` leaves esp moved for the code after it.

        Argument pushes belong to the call they run into, which pops them itself or is followed
        by the `add esp` that does; neither moves esp past the call."""
        mnemonic, operands = ordered[position][2], ordered[position][3]
        if mnemonic == "push":
            following = position + 1
            while following < len(ordered) and ordered[following][2] == "push":
                following += 1
            return following >= len(ordered) or ordered[following][2] != "call"
        if mnemonic in ("add", "sub") and canonicalRegister(operands.split(",")[0]) == "rsp":
            return not (mnemonic == "add" and position and ordered[position - 1][2] == "call")
        return mnemonic in _STACK_MOVING

    def _caseNumberBound(self, backtracked, index_keys, bound, extended=True):
        """The jump table's size when its index comes out of a byte table, else bound unchanged.

        A two-level switch bounds the value it reads the byte table with, so the compare the
        bound walk finds sizes the byte table and not the jump table behind it. glibc's printf
        switch reads 91 bytes holding case numbers up to 30, and 91 entries read from its jump
        table run on into the next function's table. The bytes themselves say how many cases
        there are.

        None when the index is a case number and `bound` cannot be what bounds it.

        `extended` allows the readings whose count getJumpTargets checks against the table: the
        index followed through a register load, an absolute byte table in 64-bit code, a bias.
        """
        self._count_is_checked = False
        if not bound or not index_keys:
            return bound
        index_registers = {key for key in index_keys if canonicalRegister(key)}
        for position, instruction in enumerate(backtracked[::-1][:_INDEX_TABLE_WINDOW]):
            mnemonic = instruction[2].split(" ")[-1]
            operands = instruction[3]
            match = _CASE_NUMBER_READ_RE.match(operands) if mnemonic == "movzx" else None
            if match is not None and canonicalRegister(match.group("destination")) in index_registers:
                destination = canonicalRegister(match.group("destination"))
                behind = backtracked[len(backtracked) - position :]
                if any(
                    later[2] == "cmp"
                    and canonicalRegister(later[3].split(", ")[0]) == destination
                    and _IMMEDIATE_RE.match(later[3].split(", ")[-1])
                    and following[2] in ("ja", "jae", "jb", "jbe")
                    for later, following in pairwise(behind)
                ):
                    # range-checked after it was read, the byte is the switch value itself
                    return bound
                window = backtracked[: len(backtracked) - position]
                preceding = window[:-1]
                # a jmp to the instruction behind it stays on the way here
                path = next(
                    (
                        at
                        for at in range(len(preceding) - 1, -1, -1)
                        if preceding[at][2] == "ret"
                        or (preceding[at][2] == "jmp" and preceding[at][3] != hex(window[at + 1][0]))
                    ),
                    -1,
                )
                astray = bound > 0x400 or (
                    path >= 0 and not any(previous[2] in ("cmp", "and") for previous in preceding[path + 1 :])
                )
                source = operands.split(", ", 1)[-1]
                if any(
                    previous[2] == "cmp" and stripFlatSegmentOverride(previous[3]).startswith(source + ", ")
                    for previous in preceding[-_INDEX_TABLE_WINDOW:]
                ):
                    # the compare bounds the case number read itself (gcc -m32 `cmp byte ptr
                    # [eax + tbl], 7; ja; movzx eax, byte ptr [eax + tbl]`): it sizes the jump table
                    return bound
                address = self._caseNumberTableAddress(match, preceding)
                if address is None:
                    return None if astray and self._count_is_checked else bound
                bias = self._caseNumberBias(match.group("first"), preceding) if extended else 0
                address += bias
                self._count_is_checked = bool(
                    bias
                    or self._count_is_checked
                    or (match.group("displacement") and self.disassembly.binary_info.bitness != 32)
                )
                if not (self._count_is_checked and extended):
                    if self._count_is_checked or bound > 0x400:
                        return bound
                elif astray:
                    # no compare bounds a byte to that, or none lies on the way here: the walk
                    # took one from another path
                    return None
                case_numbers = self.disassembly.getBytes(address, bound)
                if case_numbers is None or len(case_numbers) != bound:
                    return bound
                count = max(case_numbers) + 1
                return bound if self._count_is_checked and count > bound else count
            scaled = _SCALED_INDEX_RE.search(operands) if mnemonic == "mov" else None
            if extended and scaled and canonicalRegister(operands.split(", ")[0]) in index_registers:
                # `mov eax, [eax*4 + table]; jmp eax`: the case number is the scaled register
                index_registers = {canonicalRegister(scaled.group("index"))}
                self._count_is_checked = True
            elif any(self._writesRegister(mnemonic, operands, register) is not False for register in index_registers):
                return bound
        return bound

    def _caseNumberTableAddress(self, match, preceding):
        first, second, displacement = match.group("first", "second", "displacement")
        if displacement is not None:
            # an absolute byte table indexed by one register; a base register here holds the
            # image base (MSVC x64), which _recordIndexTable resolves on its own
            return None if second is not None else int(displacement, 16)
        if second is None:
            return None
        for base in (first, second):
            address = self._ripRelativeBase(base, preceding, None)
            if address is not None:
                return address
        return None

    def _caseNumberBias(self, index, preceding):
        """What the bound compare took off the switch value when the byte table is read with the
        value itself, so that the table address has it folded in.

        gcc: `lea ebx, [eax - 0x20]; cmp bl, 0x5a; ja; movzx eax, byte ptr [eax + table - 0x20]`.
        glibc's printf: `sub edx, 0x20; cmp dl, 0x5a; ja`, then the character is loaded again
        into another register and that one reads the table.
        """
        index = canonicalRegister(index)
        position = next((at for at in range(len(preceding) - 1, 0, -1) if preceding[at][2] == "cmp"), None)
        if position is None:
            return 0
        compared = canonicalRegister(preceding[position][3].split(", ")[0])
        mnemonic, operands = preceding[position - 1][2:4]
        destination, _, source = operands.partition(", ")
        if canonicalRegister(destination) != compared:
            return 0
        if mnemonic == "lea":
            folded = _REBASING_LEA_RE.match(source)
            if not folded or canonicalRegister(folded.group(1)) != index or compared == index:
                return 0
            rewritten = any(
                self._writesRegister(later[2].split(" ")[-1], later[3], index) is not False
                for later in preceding[position + 1 :]
            )
            return 0 if rewritten else int(folded.group(2), 0)
        if mnemonic != "sub" or not _IMMEDIATE_RE.match(source) or compared == index:
            return 0

        def loaded(register, instructions):
            for instruction in reversed(instructions):
                target, _, memory = instruction[3].partition(", ")
                if canonicalRegister(target) == register:
                    return memory.partition("[")[2] if instruction[2] in ("mov", "movzx", "movsx") else None
            return None

        reloaded = loaded(index, preceding[position + 1 :])
        return int(source, 0) if reloaded and reloaded == loaded(compared, preceding[: position - 1]) else 0

    def _recordIndexTable(self, jump_instruction, state, backtracked):
        """Book the byte table a two-level switch reads its case number from as data.

        Only the jump table is read through the dispatch, so nothing else marks the byte table,
        and its bytes, sitting between two functions, then decode as code.
        """
        jump_instruction_address = jump_instruction[0]
        case_registers = set()
        window = [(None, None, None, stripFlatSegmentOverride(jump_instruction[3])), *backtracked[::-1]]
        for position, instruction in enumerate(window[: _INDEX_TABLE_WINDOW + 1]):
            operands = instruction[3]
            scaled = _SCALED_INDEX_RE.search(operands)
            if scaled:
                case_registers.add(canonicalRegister(scaled.group("index")))
            match = _INDEX_TABLE_RE.match(operands) if instruction[2] == "movzx" else None
            if match is None or canonicalRegister(match.group("destination")) not in case_registers:
                continue
            preceding = backtracked[: len(backtracked) - position]
            displacement = match.group("displacement")
            address = int(displacement, 16 if displacement.startswith("0x") else 10)
            if match.group("base"):
                # the base register holds the image base, not a table, so nothing is booked at it
                image_base = self._ripRelativeBase(match.group("base"), preceding, None)
                if image_base is None:
                    return
                address += image_base
            entries = sorted(entry for source, entry in state.data_refs if source == jump_instruction_address)
            bound = self._findJumpTableSize(preceding, {self._operandKey(match.group("index"))})
            extent = self._indexTableExtent(address, bound, entries)
            if extent is not None:
                state.addDataRef(instruction[0], extent[0], size=extent[1], is_table=True)
            return

    def _indexTableExtent(self, address, bound, entries):
        """Where the byte table read at `address` lies, as (start, length), or None.

        Every byte in it is a case number, smaller than the jump table's entry count. Indexed
        from 0, the table is `bound` bytes at `address`. A switch whose smallest value is not 0
        is read with a bias folded into `address`, so the table starts later, and MSVC puts it
        right behind the jump table; its compare bounds a value the table is not indexed with,
        so it runs up to the first byte that is not a case number, which has to be the padding
        or the alignment the next function starts at.
        """
        if not entries:
            return None
        entry_size = entries[1] - entries[0] if len(entries) > 1 else 4
        start = entries[-1] + entry_size
        # a range over the jump table itself is a biased address, whatever its bytes are
        if bound and (address >= start or address + bound <= entries[0]):
            case_numbers = self.disassembly.getBytes(address, bound)
            if case_numbers is not None and len(case_numbers) == bound and max(case_numbers) < len(entries):
                return address, bound
        if not address < start <= address + 0xFF:
            return None
        following = self.disassembly.getBytes(start, 0x100)
        if not following:
            return None
        length = next((index for index, value in enumerate(following) if value >= len(entries)), None)
        if not length or (following[length] != 0xCC and (start + length) % 16):
            return None
        return start, length

    def _directHandler(self, jump_instruction_op_str, state, backtracked):
        """Locate an absolute jump table and the width of one of its entries."""
        register = jump_instruction_op_str.lower()
        data_ref_instruction_addr = None
        off_jumptable = None
        entry_size = 4
        for instr in backtracked[::-1]:
            qword_table = instr[2] == "mov" and _DIRECT_TABLE_QWORD_RE.match(instr[3])
            if instr[2] == "mov" and (qword_table or _DIRECT_TABLE_RE.match(instr[3])):
                entry_size = 8 if qword_table else 4
                data_ref_instruction_addr = instr[0]
                off_jumptable = self.disassembler.getReferencedAddr(instr[3])
                state.addDataRef(data_ref_instruction_addr, off_jumptable, size=entry_size)
                # print("    0x%x: _directHandler() found potential jump table offset (mov) with backtracking: 0x%x (%s %s)" % (instr[0], off_jumptable, instr[2], instr[3]))
                break
            elif instr[2] == "add" and instr[3].startswith(register):
                data_ref_instruction_addr = instr[0]
                off_jumptable = self.disassembler.getReferencedAddr(instr[3])
                state.addDataRef(data_ref_instruction_addr, off_jumptable, size=4)
                # print("  0x%x: _directHandler() found potential jump table offset (add) with backtracking: 0x%x (%s %s)" % (instr[0], off_jumptable, instr[2], instr[3]))
                break
        return off_jumptable, entry_size

    @staticmethod
    def _writesRegister(mnemonic, operands, canonical_register):
        """Whether this instruction writes canonical_register, or None when that is unknowable.

        An unnamed write is one the instruction makes *in addition* to the operand it names,
        so a mnemonic that has one is still asked about its named destination: `imul rbx, rcx`
        writes rbx and leaves rdx:rax alone, while `imul rcx` writes rdx:rax and leaves rcx.

        Anything neither table describes writes something the operand text does not show - a
        call writes whatever its ABI allows, xchg writes both its operands - so it answers None
        rather than False, and a walk relying on this has to stop there.
        """
        if mnemonic in VALUE_PRESERVING_MNEMONICS:
            return False
        implicit = _IMPLICIT_REGISTER_WRITES.get(mnemonic)
        # Only the implicit *form* makes those writes. Every entry here is operand-less or
        # single-operand except `imul`, whose two- and three-operand forms write nothing but
        # the register they name - so applying the pair to those stops a walk chasing a base
        # held in rax or rdx at an `imul rcx, rsi` that cannot touch it, and abandons the
        # table. The syscall walk in the backend already draws the same distinction.
        names_its_destination = implicit is not None
        if implicit is not None and operands.count(",") > 0:
            implicit = None
        if implicit is not None and canonical_register in implicit:
            return True
        if names_its_destination or mnemonic in _NAMED_DESTINATION_MNEMONICS:
            return canonicalRegister(operands.split(",")[0]) == canonical_register
        return None

    def _ripRelativeBase(self, base_register, preceding, state):
        """The address a rip-relative `lea` left in base_register, reading back from the table.

        It is booked as an 8-byte table in `state`; pass None for a base that is not a table.

        Carrying the value past a write the walk does not model would resolve the base from
        before that write, which names a different table rather than none, so the walk ends at
        the first instruction that is not known to leave the register alone. The window is the
        instructions at lower addresses, not the path that reached the dispatch, so a `lea` on
        a branch of the switch that was not taken reads here as if it had been - the same
        window every other arm of this analyzer already backtracks over.
        """
        canonical_base = canonicalRegister(base_register)
        if canonical_base is None:
            return None
        for instruction in preceding[::-1]:
            mnemonic = instruction[2].split(" ")[-1]
            operands = instruction[3]
            if (
                mnemonic == "lea"
                and _X64_LEA_TABLE_RE.match(operands)
                and canonicalRegister(operands.split(",")[0]) == canonical_base
            ):
                # getReferencedAddr() preserves the displacement sign
                off_jumptable = instruction[0] + instruction[1] + self.disassembler.getReferencedAddr(operands)
                if state is not None:
                    state.addDataRef(instruction[0], off_jumptable, size=8)
                return off_jumptable
            if self._writesRegister(mnemonic, operands, canonical_base) is not False:
                return None
        return None

    def _resolveRegisterBaseTable(
        self, jump_instruction_address, jump_instruction_op_str, state, backtracked, jumptable_size
    ):
        """Targets of a 64-bit absolute table whose base a rip-relative `lea` put in a register.

        The displacement forms are recognized by the table address standing in the operand
        text. Here the operand names only registers, so the base is chased back to the `lea`
        that produced it instead. Entries are whole pointers and one that does not address the
        image ends the table, so a table of some other shape read this way yields nothing.
        """
        if self.disassembly.binary_info.isPositionIndependentElf():
            # A shared object stores no absolute address a compiler did not have to relocate,
            # and a switch table is emitted as offsets exactly so that it needs no relocation.
            # An absolute table here is the function-pointer table a tail call dispatches
            # through, whose entries are separate functions: reading it as a switch merged
            # four of them into one 14 KB routine in libc and two multi-megabyte ones in
            # libcrypto, all of which the labelled corpus - executables only - could not see.
            return []
        if not jumptable_size:
            # Without a bound on the index nothing tells a switch from a call through a table of
            # function pointers (a vtable, a dispatch array), whose entries are functions of their
            # own. Compilers bound-check a switch index before the dispatch.
            return []
        branch_operand = stripFlatSegmentOverride(jump_instruction_op_str)
        match = _BASEREG_TABLE_RE.match(branch_operand)
        preceding = backtracked
        if match is None:
            branch_register = canonicalRegister(branch_operand)
            if branch_register is None:
                return []
            for position, instruction in enumerate(backtracked[::-1]):
                mnemonic = instruction[2].split(" ")[-1]
                if self._writesRegister(mnemonic, instruction[3], branch_register) is False:
                    continue
                # whatever last wrote the branch register decides the dispatch; if it is not a
                # table read of this shape there is nothing here to resolve
                if mnemonic == "mov":
                    match = _BASEREG_TABLE_RE.match(instruction[3])
                preceding = backtracked[: len(backtracked) - 1 - position]
                break
            if match is None:
                return []
        off_jumptable = self._ripRelativeBase(match.group("base"), preceding, state)
        if off_jumptable is None:
            return []
        return self._extractDirectTableOffsets(
            jumptable_size,
            off_jumptable,
            state=state,
            jump_instruction_address=jump_instruction_address,
            entry_size=8,
        )

    def _x64Handler(self, state, backtracked, target_register=None):
        off_jumptable = None
        for instr in backtracked[::-1]:
            if instr[2] == "lea" and _X64_LEA_TABLE_RE.match(instr[3]):
                if target_register and instr[3].split(",")[0] != target_register:
                    continue
                data_ref_instruction_addr = instr[0]
                # getReferencedAddr() preserves the displacement sign
                offset = self.disassembler.getReferencedAddr(instr[3])
                off_jumptable = instr[0] + instr[1] + offset
                state.addDataRef(data_ref_instruction_addr, off_jumptable, size=4)
                # print("  0x%x: _addHandler() found potential jump table offset (mov) with backtracking: 0x%x (%s %s)" % (instr[0], off_jumptable, instr[2], instr[3]))
                break
        return off_jumptable

    @staticmethod
    def _movsxdBaseRegister(backtracked):
        """The base register of the `movsxd reg, dword ptr [base + index*4]` feeding the dispatch."""
        for instr in backtracked[::-1][:3]:
            if instr[2] == "movsxd":
                match = _MOVSXD_BASE_RE.search(instr[3])
                return match.group(1) if match else None
        return None

    def _getx64BonusOffset(self, backtracked):
        bonus_offset = 0
        for instr in backtracked[::-1][:3]:
            if instr[2] == "mov" and _X64_BONUS_OFFSET_RE.match(instr[3]):
                bonus_offset = self.disassembler.getReferencedAddr(instr[3])
                break
        return bonus_offset

    def _extractDirectTableOffsets(
        self, jumptable_size, off_jumptable, state=None, jump_instruction_address=None, entry_size=4
    ):
        # A mask bounds the index by its bit width, not by the case count: Lua's opcode mask
        # is 0x7f over 83 cases, and the 45 words behind its table held a TLS callback pointer.
        # Past the first entry that is not code, a mask-bounded table is over.
        bound_was_recovered = bool(jumptable_size) and not self._bound_is_mask
        jumptable_size = jumptable_size if jumptable_size else 0xFF
        unpack_format = "<Q" if entry_size == 8 else "<I"
        jump_targets = set()
        if off_jumptable and self.disassembly.isAddrWithinMemoryImage(off_jumptable):
            for index in range(jumptable_size):
                if index and off_jumptable + index * entry_size in self.table_offsets:
                    break
                raw_entry_bytes = self.disassembly.getBytes(off_jumptable + index * entry_size, entry_size)
                if raw_entry_bytes is None or len(raw_entry_bytes) < entry_size:
                    break
                entry = struct.unpack(unpack_format, raw_entry_bytes)[0]
                if not entry or not self._isCodePointer(entry):
                    if bound_was_recovered:
                        continue
                    break
                jump_targets.add(entry)
                if state is not None:
                    state.addDataRef(
                        jump_instruction_address, off_jumptable + index * entry_size, size=entry_size, is_table=True
                    )
        return sorted(jump_targets)

    def _extractRelativeTableOffsets(
        self,
        jumptable_size,
        off_jumptable,
        alternative_base=None,
        bonus_offset=0,
        state=None,
        jump_instruction_address=None,
        function_start=None,
    ):
        # a bound tied to the dispatch's compare sizes the table; only a guessed one can run on
        # into the next table
        bound_was_recovered = bool(jumptable_size) and self._bound_is_tied
        jumptable_size = jumptable_size if jumptable_size else 0xFF
        jump_targets = set()
        jump_base = alternative_base if alternative_base else off_jumptable
        if jumptable_size and off_jumptable and self.disassembly.isAddrWithinMemoryImage(off_jumptable):
            rebased = off_jumptable + bonus_offset - self.disassembly.binary_info.base_addr
            # loop-invariant, so it decides the whole scan on the first entry rather than
            # once per declared entry
            if rebased < 0:
                return sorted(jump_targets)
            for index in range(jumptable_size):
                raw_entry_bytes = self.disassembly.getRawBytes(rebased + index * 4, 4)
                # the read offset only grows, so a short one means the table has run off the
                # end of the image and every later entry reads the same way. The bound is
                # recovered from a compare against attacker-controlled bytes, so continuing
                # here spends it as an iteration count: 0xffffffff is a four-billion-entry
                # walk over an image that holds a few thousand.
                if len(raw_entry_bytes) < 4:
                    break
                # relative entries are target - table_base as int32 and are negative
                # whenever the switch bodies precede the table; unpack signed so the
                # real offset is recovered, then mask before the bounds check (line 140
                # already masks when building the target).
                entry = struct.unpack("<i", raw_entry_bytes)[0]
                # check if we are hitting a known jump table
                if index and (
                    (off_jumptable + bonus_offset + index * 4) in self.table_offsets
                    or (off_jumptable + bonus_offset + index * 4) in self._functionRipTargets(function_start)
                ):
                    # print("  Hit limit for jump table: 0x%x" % (off_jumptable + index * 4))
                    break
                # the same test the absolute forms apply: what the scan reads back past the end
                # of a table is whatever follows it, and a relative entry resolving into a data
                # section is not a case body. 221 of 5045 entries admitted by the image bound
                # alone resolve outside every code area across five of the labelled binaries.
                if not self._isCodePointer((jump_base + entry) & self.disassembler.getBitMask()):
                    break
                if entry:
                    target = (jump_base + entry) & self.disassembler.getBitMask()
                    if (
                        not bound_was_recovered
                        and function_start is not None
                        and self._crossesDeclaredRoutine(jump_instruction_address, target, function_start)
                    ):
                        # read past the end, into the next table: its entries are relative
                        # to another base and land inside other functions. With the bound
                        # known, a case moved to a split-off part with a record of its own
                        # (mingw-w64's unchained `.cold` records) is still a case
                        break
                    jump_targets.add(target)
                    if state is not None:
                        # Claim the entry as data. `rebased` is an image offset, so the address
                        # has to be rebuilt from off_jumptable -- without this the table bytes
                        # stay unclaimed and the gap scan seeds function candidates inside them.
                        state.addDataRef(
                            jump_instruction_address,
                            off_jumptable + bonus_offset + index * 4,
                            size=4,
                            is_table=True,
                        )
                elif not alternative_base:
                    break
        return sorted(jump_targets)

    _RIP_LEA = re.compile(rb"[\x48\x4c]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]", re.DOTALL)

    def _functionRipTargets(self, function_start):
        """Addresses the `lea reg, [rip + disp]` in a function's declared extent point at.

        Two unbounded tables of one function sit back to back; where the second one's base is
        loaded only into a register the opcode pattern in _findJumpTables does not cover
        (`lea r10, [rip + X]` ahead of `movsxd r14, [r10 + rbx*4]`), reading the first runs on
        into it. The extent comes from the unwind records, so without one this is empty."""
        if function_start is None:
            return frozenset()
        cache = self.__dict__.setdefault("_rip_targets_by_function", {})
        cached = cache.get(function_start)
        if cached is not None:
            return cached
        fc_manager = self.disassembler.fc_manager
        extent = fc_manager.primaryExceptionExtent(function_start) if fc_manager._pdata_ranges else None
        if extent is None:
            declared = fc_manager.declaredFdeRangeContaining(function_start + 1)
            extent = declared if declared is not None and declared[0] == function_start else None
        targets = set()
        if extent is not None:
            code = self.disassembly.getBytes(extent[0], extent[1] - extent[0]) or b""
            for match in self._RIP_LEA.finditer(code):
                position = match.start()
                if position + 7 <= len(code):
                    displacement = struct.unpack("<i", code[position + 3 : position + 7])[0]
                    targets.add(extent[0] + position + 7 + displacement)
        cached = cache[function_start] = frozenset(targets)
        return cached

    def _scaledBeforeDispatch(self, backtracked, register):
        """Whether the dispatch's base register was scaled to the entry size right before it:
        `shl eax, 2; jmp dword ptr [eax + table]` is an index pre-scaled for an absolute table."""
        family = canonicalRegister(register)
        shift = "2" if self.disassembly.binary_info.bitness == 32 else "3"
        for instruction in backtracked[::-1][:_INDEX_TABLE_WINDOW]:
            operands = instruction[3]
            destination = operands.split(", ", 1)[0]
            if canonicalRegister(destination) != family:
                continue
            return instruction[2] in ("shl", "sal") and operands.endswith(", " + shift)
        return False

    def _crossesDeclaredRoutine(self, jump_instruction_address, target, function_start):
        """Whether an unwind record or FDE of another routine opens between the dispatch and
        `target`: a case body is never past the start of a different function."""
        if jump_instruction_address is None:
            return False
        low, high = sorted((jump_instruction_address, target))
        return self.disassembler.fc_manager.declaredRoutineStartBetween(low, high, function_start)

    def _resolveExplicitTable(
        self, jump_instruction_address, state, jumptable_address, jumptable_size=None, function_start=None
    ):
        # _findJumpTableSize reports an unrecovered bound as 0, not None, so testing against
        # None here read "zero entries" and abandoned the table -- mirror the truthiness test
        # _extractRelativeTableOffsets uses, and let the per-entry image bound stop the scan.
        unbounded = not jumptable_size
        jumptable_size = jumptable_size if jumptable_size else 0xFF
        jumptable_addresses = []
        next_entry = None
        if unbounded and function_start is not None:
            next_entry = self._nextCandidateAfter(jump_instruction_address)
        bitness = self.disassembly.binary_info.bitness
        if bitness == 32:
            entry_size = 4
            entry_format = "<I"
        elif bitness == 64:
            entry_size = 8
            entry_format = "<Q"
        else:
            LOGGER.warning("Unsupported %s-bit jump table analysis", bitness)
            return jumptable_addresses
        if jumptable_address and self.disassembly.isAddrWithinMemoryImage(jumptable_address):
            for i in range(jumptable_size):
                if i and jumptable_address + i * entry_size in self.table_offsets:
                    break
                raw_entry_bytes = self.disassembly.getBytes(jumptable_address + i * entry_size, entry_size)
                if raw_entry_bytes is None or len(raw_entry_bytes) < entry_size:
                    break
                table_entry = struct.unpack(entry_format, raw_entry_bytes)[0]
                if not table_entry or not self._isCodePointer(table_entry):
                    break
                if function_start is not None and self._crossesDeclaredRoutine(
                    jump_instruction_address, table_entry, function_start
                ):
                    # an unbounded read runs on into the next function's table
                    break
                if next_entry is not None and not function_start <= table_entry < next_entry:
                    # or into data that happens to look like a code address: a case body lies
                    # between the function's entry and the next function's
                    break
                state.addDataRef(
                    jump_instruction_address,
                    jumptable_address + i * entry_size,
                    size=entry_size,
                    is_table=True,
                )
                jumptable_addresses.append(table_entry)
        return jumptable_addresses

    def _tableRunsOn(self, pending, count):
        """Whether one more target stands behind the `count` entries read: then the bytes the
        count came from were not case numbers (a data array switched on directly) or not all of
        them, and the table is read again without the extended readings."""
        entries = sorted((address, size) for _, address, size, is_table in pending.refs if is_table)
        if len(entries) != count:
            return False
        address, size = entries[-1]
        entry = self.disassembly.getBytes(address + size, size)
        return entry is not None and len(entry) == size and self._isCodePointer(int.from_bytes(entry, "little"))

    def _nextCandidateAfter(self, address):
        """The nearest called function candidate behind `address`, or None. Only a call
        vouches for an entry here: pointers into code also name the case bodies themselves."""
        candidates = self.disassembler.fc_manager.candidates
        if getattr(self, "_candidate_count", None) != len(candidates):
            # only unbounded tables ask, so the sort is rare; the call refs can still change
            # after it and are read at lookup time
            self._sorted_candidates = sorted(candidates)
            self._candidate_count = len(candidates)
        ordered = self._sorted_candidates
        for index in range(bisect.bisect_right(ordered, address), len(ordered)):
            candidate = candidates.get(ordered[index])
            if candidate is not None and candidate.call_ref_sources:
                return ordered[index]
        return None

    _FRAME_PROLOGUES = (b"\x55\x89\xe5", b"\x55\x8b\xec", b"\x55\x48\x89\xe5")
    # or, behind a last call that does not return, the fill up to it
    _FILL_OPENERS = (b"\xcc", b"\x90", b"\x66\x90", b"\x0f\x1f", b"\x66\x0f\x1f", b"\x66\x2e\x0f\x1f")

    def _isCalledCandidate(self, address):
        # a prologue alone also opens every case body a compiler gives a frame of its own
        candidate = self.disassembler.fc_manager.candidates.get(address)
        if candidate is None:
            return False
        # a call names an entry; so does a pointer to an aligned start (case labels are not aligned)
        return bool(candidate.call_ref_sources) or (candidate.is_initial_candidate and address % 16 == 0)

    def _fillsToAlignment(self, address):
        """Whether nothing but int3 and nops runs from `address` to the next 16-byte boundary:
        fill in front of a function, not a case that opens on a nop or a `__debugbreak`."""
        window = bytes(self.disassembly.getBytes(address, 16) or b"")
        end = address
        for _, size, mnemonic, _ in self.disassembler.capstone.disasm_lite(window, address):
            if mnemonic not in ("nop", "int3"):
                return False
            end += size
            if end % 16 == 0:
                return True
        return False

    def _withoutUnreachableDefault(self, targets, jump_instruction_address):
        """Drop the entry LLVM gives an `unreachable` default: its empty block sits at the
        very end of the function, so the entry names what follows it, behind every real case:
        the fill in front of the next function, or that function's entry with its own frame."""
        distinct = sorted(set(targets))
        if len(distinct) < 2:
            return targets
        last = distinct[-1]
        if last < jump_instruction_address:
            return targets
        head = self.disassembly.getBytes(last, 4) or b""
        if not (
            (head.startswith(self._FILL_OPENERS) and self._fillsToAlignment(last))
            or (head.startswith(self._FRAME_PROLOGUES) and self._isCalledCandidate(last))
        ):
            return targets
        return [target for target in targets if target != last]

    def _sliceTargets(self, jump_instruction, state, pending):
        """The last resort: evaluate the dispatch from capstone's operands (SliceEvaluator)."""
        evaluator = getattr(self, "_slice_evaluator", None)
        if evaluator is None:
            from smda.intel.SliceEvaluator import SliceEvaluator

            evaluator = self._slice_evaluator = SliceEvaluator(self.disassembler, self.disassembly.binary_info.bitness)
        targets, reads = evaluator.resolve(jump_instruction, state, self._isCodePointer)
        candidates = self.disassembler.fc_manager.candidates
        for target in targets:
            candidate = candidates.get(target)
            # a table into other functions' entries is a tail-call table, not a switch
            if candidate is not None and (candidate.is_symbol or candidate.call_ref_sources):
                return []
        for address, size in reads:
            pending.addDataRef(jump_instruction[0], address, size=size, is_table=True)
        return targets

    def getJumpTargets(self, jump_instruction, state):
        table_offsets = self._textJumpTargets(jump_instruction, state)
        if not table_offsets:
            pending = _DeferredDataRefs()
            table_offsets = self._sliceTargets(jump_instruction, state, pending)
            if table_offsets:
                pending.commit(state)
        return table_offsets

    def _textJumpTargets(self, jump_instruction, state, extended=True):
        (
            jump_instruction_address,
            jump_instruction_size,
            jump_instruction_mnemonic,
            jump_instruction_op_str,
        ) = jump_instruction
        table_offsets = []
        off_jumptable = None
        # Every consumer of this window matches anchored operand patterns, and a segment
        # override renders inside the operand, so the byte that makes a dispatch a notrack
        # dispatch also hides its table base and its bound compare. Normalizing the window
        # at its single source keeps the strip off the stored instruction, whose operand
        # text and escaped form still describe the bytes that are there.
        backtracked = [
            (instr[0], instr[1], instr[2], stripFlatSegmentOverride(instr[3]), *instr[4:])
            for instr in state.backtrackInstructions(jump_instruction_address, 50)
        ]
        # a spill the compiler schedules between the address computation and the jump writes
        # memory only; it is not part of the dispatch the sequence below is matched against
        while len(backtracked) > 1 and _isPlainStore(backtracked[-1]):
            backtracked.pop()
        # `test rax, rax; je skip; jmp rax`: a slot checked for null holds a function pointer, not
        # what a compare bounds; the operand evaluator may still find a table of labels here
        if (
            len(backtracked) > 1
            and backtracked[-1][2] == "je"
            and backtracked[-2][2] == "test"
            and backtracked[-2][3] == f"{jump_instruction_op_str}, {jump_instruction_op_str}"
        ):
            return []
        backtracked_sequence = "-".join([ins[2] for ins in backtracked[::-1]][:3])
        pending = _DeferredDataRefs()
        index_keys = self._dispatchIndexKeys(stripFlatSegmentOverride(jump_instruction_op_str))
        jumptable_size = self._findJumpTableSize(backtracked, index_keys)
        case_count = self._caseNumberBound(backtracked, index_keys, jumptable_size, extended)
        counted = extended and self._count_is_checked and case_count not in (None, jumptable_size)
        if case_count is None:
            # a byte selects 256 entries at most, and without a count the table is over at its
            # first entry that is not code
            jumptable_size, self._bound_is_mask = min(jumptable_size, 0x100), True
            self._bound_is_untied = False
        elif case_count != jumptable_size:
            jumptable_size = case_count
            self._bound_is_mask = False
            # a checked count keeps the guards the bound it replaces had
            self._bound_is_untied = counted and self._bound_is_untied
        # if False and jump_instruction_address:
        #     print("0x%x %s %s -> %s" % (jump_instruction_address, jump_instruction_mnemonic, jump_instruction_op_str, backtracked_sequence))
        slot_read = _BASE_PLUS_DISPLACEMENT_RE.search(jump_instruction_op_str)
        if slot_read and not (jumptable_size and self._scaledBeforeDispatch(backtracked, slot_read.group("base"))):
            return []
        bound_is_mask, bound_is_tied = self._bound_is_mask, self._bound_is_tied
        pic_offsets = self._picGotRelativeTable(jump_instruction_address, jump_instruction_op_str, pending, backtracked)
        if not pic_offsets:
            pending.refs.clear()
            self._bound_is_mask, self._bound_is_tied = bound_is_mask, bound_is_tied
            pic_offsets = self._picAnchorRelativeTable(
                jump_instruction_address,
                jump_instruction_op_str,
                pending,
                backtracked,
                jumptable_size,
                state,
            )
        if pic_offsets:
            if counted and self._tableRunsOn(pending, case_count):
                return self._textJumpTargets(jump_instruction, state, extended=False)
            pending.commit(state)
            return pic_offsets
        # a PIC guess that read no table leaves neither its refs nor its bound reading behind
        pending.refs.clear()
        self._bound_is_mask, self._bound_is_tied = bound_is_mask, bound_is_tied
        if jump_instruction_op_str.startswith(("dword ptr [", "qword ptr [")):
            off_jumptable = self.disassembler.getReferencedAddr(jump_instruction_op_str)
            table_offsets = self._resolveExplicitTable(
                jump_instruction_address,
                pending,
                off_jumptable,
                jumptable_size,
                # a read without a compare on its own index runs on into the next table
                function_start=getattr(state, "start_addr", None)
                if not jumptable_size or self._bound_is_mask or self._bound_is_untied
                else None,
            )
        else:
            # 32bit cases typically load into target register directly
            if backtracked_sequence.startswith("mov"):
                off_jumptable, entry_size = self._directHandler(jump_instruction_op_str, pending, backtracked)
                table_offsets = self._extractDirectTableOffsets(
                    jumptable_size,
                    off_jumptable,
                    state=pending,
                    jump_instruction_address=jump_instruction_address,
                    entry_size=entry_size,
                )
            elif backtracked_sequence.startswith("add-movsxd"):
                # read the table through the register the movsxd indexes: with two switches in
                # one function the last rip-relative lea is just as likely the other table's
                table_register = self._movsxdBaseRegister(backtracked)
                off_jumptable = self._x64Handler(pending, backtracked, table_register)
                if table_register and off_jumptable is None:
                    off_jumptable = self._x64Handler(pending, backtracked)
                alternative_base = 0
                if "rsi" in backtracked[::-1][0][3]:
                    alternative_base = self._x64Handler(pending, backtracked, "rsi")
                table_offsets = self._extractRelativeTableOffsets(
                    jumptable_size,
                    off_jumptable,
                    alternative_base=alternative_base,
                    state=pending,
                    jump_instruction_address=jump_instruction_address,
                    function_start=getattr(state, "start_addr", None),
                )
            elif backtracked_sequence.startswith(("lea", "add-add", "add-shr")):
                off_jumptable = self._x64Handler(pending, backtracked)
                table_offsets = self._extractRelativeTableOffsets(
                    jumptable_size,
                    off_jumptable,
                    state=pending,
                    jump_instruction_address=jump_instruction_address,
                    function_start=getattr(state, "start_addr", None),
                )
            elif backtracked_sequence.startswith("add-mov"):
                off_jumptable = self._x64Handler(pending, backtracked)
                bonus = self._getx64BonusOffset(backtracked)
                table_offsets = self._extractRelativeTableOffsets(
                    jumptable_size,
                    off_jumptable,
                    bonus_offset=bonus,
                    state=pending,
                    jump_instruction_address=jump_instruction_address,
                    function_start=getattr(state, "start_addr", None),
                )
        if not table_offsets:
            # Every arm above recognizes its table by an address standing in the operand text of
            # the dispatch or of the instruction feeding it. A base register holds no address,
            # so those arms come back empty on a table the compiler addressed that way and this
            # is the only place it can be recovered.
            table_offsets = self._resolveRegisterBaseTable(
                jump_instruction_address, jump_instruction_op_str, pending, backtracked, jumptable_size
            )
        if table_offsets:
            if counted and self._tableRunsOn(pending, case_count):
                return self._textJumpTargets(jump_instruction, state, extended=False)
            table_offsets = self._withoutUnreachableDefault(table_offsets, jump_instruction_address)
            pending.commit(state)
            self._recordIndexTable(jump_instruction, state, backtracked)
        # if False and off_jumptable and table_offsets:
        #     print("  Found jump table: 0x%x -> %d" % (off_jumptable, len(table_offsets)))
        #     for offset in sorted(list(set(table_offsets))):
        #         print("    0x%x" % offset)
        return table_offsets
