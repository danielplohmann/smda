from typing import Literal

from smda.common.RecursiveDisassembler import RecursiveDisassembler

from .definitions import FLOW_JUMP, INSTRUCTION_SIZE, directTarget, flowOf
from .MipsBackend import MipsBackend

DECODE_WINDOW = 32


class MipsDisassembler(RecursiveDisassembler):
    """MIPS disassembler: the architecture-agnostic recursive engine driven by
    :class:`~smda.mips.MipsBackend.MipsBackend`, for MIPS I to MIPS32/64 release 5 code in
    either byte order. MIPS16, microMIPS and release 6 are not decoded."""

    decode_window_size = DECODE_WINDOW

    def __init__(self, config, big_endian=True, forced_bitness=None):
        super().__init__(config, MipsBackend(big_endian), forced_bitness=forced_bitness)
        self.byteorder: Literal["little", "big"] = "big" if big_endian else "little"
        # (image, address behind it, function) of the dead branch last left to the function in front
        self._island = (None, 0, 0)

    @property
    def pointer_size(self):
        return 8 if self.disassembly.binary_info.bitness == 64 else 4

    @property
    def address_mask(self):
        return 0xFFFFFFFFFFFFFFFF if self.disassembly.binary_info.bitness == 64 else 0xFFFFFFFF

    def _branchesBackInto(self, addr, owner):
        word = self.wordAt(addr) or 0
        return flowOf(word) == FLOW_JUMP and owner <= directTarget(word, addr) < addr

    def _deadCodeIslandEnd(self, addr):
        # glibc sets a wrapper's error exit in front of its entry, so code of one function on
        # both sides is no sign of an island where a gp setup opens the stretch
        if self.fc_manager.isGpSetupAt(addr, True):
            return None
        end = super()._deadCodeIslandEnd(addr)
        owner = self.disassembly.ins2fn.get(addr - INSTRUCTION_SIZE)
        image, behind, island_owner = self._island
        self._island = (None, 0, 0)
        if (
            owner is None
            and image is self.disassembly
            and addr == behind
            and self._branchesBackInto(addr, island_owner)
        ):
            # a run of `b <back>; <delay slot>` that nothing reaches: the piece in front was
            # left to that function and is decoded for nobody
            owner = island_owner
        if (
            end is None
            and owner is not None
            and not self.disassembly.code_refs_to.get(addr)
            and not self.fc_manager.isInStubs(addr)
            and self.fc_manager.continuesFunction(addr, owner)
        ):
            # code nothing reaches that leans on the frame of the function in front of it: what
            # the compiler left behind a call it did not know never returns
            end = addr
            if self._branchesBackInto(addr, owner):
                self._island = (self.disassembly, addr + 2 * INSTRUCTION_SIZE, owner)
        return end

    def valueAt(self, address, size, signed):
        """The `size`-byte value the image holds at `address`, or None outside it."""
        binary_info = self.disassembly.binary_info
        offset = address - binary_info.base_addr
        if offset < 0:
            return None
        raw = binary_info.binary[offset : offset + size]
        if len(raw) != size:
            return None
        return int.from_bytes(raw, self.byteorder, signed=signed)

    def wordAt(self, address):
        return self.valueAt(address, INSTRUCTION_SIZE, False)
