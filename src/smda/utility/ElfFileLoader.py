import contextlib
import logging
import struct
import sys
import warnings

import lief

from smda.SmdaConfig import SmdaConfig
from smda.utility.common import mergeCodeAreas
from smda.utility.lief_helper import safe_lief_parse

LOGGER = logging.getLogger(__name__)

# Sentinel: distinguishes "caller did not supply parsed" (legacy direct
# call, do your own lief.parse) from "caller already tried to parse and
# got None" (e.g. FileLoader saw lief.parse fail; do NOT retry).
_NOT_PROVIDED = object()

# Single source of truth mapping ELF machine types to (architecture, bitness,
# has_backend). SMDA ships Intel, AArch64 and ARM disassembly backends, but reporting the
# real architecture for recognized non-Intel ELFs keeps loader metadata honest
# instead of pretending every ELF is x86. Architectures with has_backend=False
# intentionally resolve to no disassembler later (controlled error report).
# A bitness of 0 here means the machine type alone is width-ambiguous; it is
# then resolved from the ELF class (identity_class) in _resolve_elf_machine().
_ELF_MACHINE_TYPES = {
    lief.ELF.ARCH.X86_64: ("intel", 64, True),
    lief.ELF.ARCH.I386: ("intel", 32, True),
    lief.ELF.ARCH.AARCH64: ("aarch64", 64, True),
    lief.ELF.ARCH.ARM: ("arm", 32, True),
    lief.ELF.ARCH.PPC64: ("ppc", 64, True),
    lief.ELF.ARCH.PPC: ("ppc", 32, True),
    lief.ELF.ARCH.SPARCV9: ("sparc", 64, False),
    lief.ELF.ARCH.SPARC: ("sparc", 32, False),
    lief.ELF.ARCH.MIPS: ("mips", 0, True),
    lief.ELF.ARCH.RISCV: ("riscv", 0, False),
    lief.ELF.ARCH.M68K: ("m68k", 0, False),
    lief.ELF.ARCH.SH: ("sh", 0, False),
    lief.ELF.ARCH.ALTERA_NIOS2: ("nios2", 0, False),
    lief.ELF.ARCH.OPENRISC: ("openrisc", 0, False),
    lief.ELF.ARCH.XTENSA: ("xtensa", 0, False),
}
# NOTE: MicroBlaze (e_machine 189) is intentionally absent: lief has no
# lief.ELF.ARCH enum value for it and reports the raw integer, so it resolves
# through the unknown-machine-type fallback below.
_PLT_SECTION_NAMES = frozenset({".plt", ".plt.sec", ".plt.got", ".iplt"})
_GOT_SECTION_NAMES = (".got.plt", ".got")
# the largest common maximum page size: a linker starts the next PT_LOAD within one page of the previous one
_MAX_HEADER_SEGMENT_GAP = 0x10000
# a dynamic table holds a few dozen entries; stop looking for its DT_NULL well past that
_MAX_DYNAMIC_ENTRIES = 1024
_EF_MIPS_ARCH = 0xF0000000
_EF_MIPS_RELEASE_6 = (0x90000000, 0xA0000000)
_EF_MIPS_MICROMIPS = 0x02000000
_EF_MIPS_MIPS16 = 0x04000000
_DT_STRTAB = 5
_DT_SYMTAB = 6


def _resolve_elf_machine(elffile):
    """Return (architecture, bitness, has_backend) for a parsed ELF.

    Architecture and support status come from the machine type. Bitness comes
    from the same mapping when the machine type implies a fixed width; for
    width-ambiguous architectures (e.g. MIPS, RISC-V) it falls back to the ELF
    class so the reported bitness stays correct.
    """
    # Guard against a missing header (failed parse, or an incomplete/mock
    # object) so we report unsupported metadata instead of raising. We avoid a
    # blanket try/except here so genuine parse/memory errors still surface.
    if elffile is None or not hasattr(elffile, "header"):
        return "", 0, False
    header = elffile.header
    architecture, bitness, has_backend = _ELF_MACHINE_TYPES.get(header.machine_type, ("", 0, False))
    if architecture and bitness == 0:
        identity_class = header.identity_class
        if identity_class == lief.ELF.Header.CLASS.ELF64:
            bitness = 64
        elif identity_class == lief.ELF.Header.CLASS.ELF32:
            bitness = 32
    if architecture == "arm" and header.identity_data == lief.ELF.Header.ELF_DATA.MSB:
        # the arm backend decodes little-endian code only
        return "armeb", bitness, False
    if architecture == "mips":
        # release 6 re-encodes the branches; microMIPS and MIPS16 are other instruction sets altogether
        flags = header.processor_flag
        if flags & _EF_MIPS_ARCH in _EF_MIPS_RELEASE_6:
            return "mipsr6", bitness, False
        if flags & _EF_MIPS_MICROMIPS:
            return "micromips", bitness, False
        if flags & _EF_MIPS_MIPS16:
            return "mips16", bitness, False
        if header.identity_data != lief.ELF.Header.ELF_DATA.MSB:
            architecture = "mipsel"
    if architecture == "ppc" and header.identity_data != lief.ELF.Header.ELF_DATA.MSB:
        architecture = "ppcle"
    return architecture, bitness, has_backend


def _is_dynamic_table(data, offset, size, is_64bit, byte_order):
    """Whether ``data[offset:offset + size]`` reads as a DT_NULL-terminated table naming a symbol table."""
    entry_format = byte_order + ("qQ" if is_64bit else "iI")
    entry_size = struct.calcsize(entry_format)
    if offset < 0:
        return False
    num_entries = min(size, len(data) - offset) // entry_size
    tags = set()
    for index in range(min(num_entries, _MAX_DYNAMIC_ENTRIES)):
        tag, _value = struct.unpack_from(entry_format, data, offset + index * entry_size)
        if tag == 0:
            return {_DT_STRTAB, _DT_SYMTAB} <= tags
        tags.add(tag)
    return False


def align(v, alignment):
    remainder = v % alignment
    if remainder == 0:
        return v
    else:
        return v + (alignment - remainder)


def has_bogus_sections(elffile, base_addr=0):
    max_virtual_address = 0
    for section in elffile.sections:
        if section.virtual_address:
            max_virtual_address = max(max_virtual_address, section.size + section.virtual_address)
    return (max_virtual_address - base_addr) > sys.maxsize


def _get_load_segments(elffile):
    with warnings.catch_warnings():
        # lief warns on every p_type outside its enum, and corrupt program headers carry hundreds
        warnings.simplefilter("ignore", RuntimeWarning)
        return [segment for segment in elffile.segments if segment.type == lief.ELF.Segment.TYPE.LOAD]


def _skip_zero_vaddr_segment(segment):
    """segments without an address are unmapped, except a non-empty PT_LOAD placed at vaddr 0 (typical for PIE/.so)."""
    if segment.virtual_address:
        return False
    if segment.type != lief.ELF.Segment.TYPE.LOAD:
        return True
    return not (segment.virtual_size or segment.physical_size)


def _calculate_base_address(elffile):
    base_addr = 0
    candidates = [0xFFFFFFFFFFFFFFFF]
    if not elffile:
        return base_addr
    if not has_bogus_sections(elffile):
        header = getattr(elffile, "header", None)
        mips = header is not None and header.machine_type == lief.ELF.ARCH.MIPS
        for section in elffile.sections:
            # a MIPS toolchain gives the empty `.mdebug.abi32` an address though nothing loads it
            if section.virtual_address and (section.size or not mips):
                addr = section.virtual_address - section.offset
                if addr >= 0:
                    candidates.append(addr)
        if len(candidates) == 1:
            # no mapped sections (e.g. section headers stripped, as UPX leaves them):
            # apply the same rule to the PT_LOAD segments instead
            for segment in _get_load_segments(elffile):
                addr = segment.virtual_address - segment.file_offset
                if addr >= 0:
                    candidates.append(addr)
        else:
            # a linker leaves the PT_LOAD that maps the ELF header without any section when nothing
            # else read-only goes there (no .rodata, no build-id note); the image a loader maps still
            # starts at that segment, so take it when it ends within a page of the sections
            section_base = min(candidates)
            for segment in _get_load_segments(elffile):
                if (
                    segment.file_offset == 0
                    and segment.virtual_address < section_base
                    and section_base - (segment.virtual_address + segment.virtual_size) <= _MAX_HEADER_SEGMENT_GAP
                ):
                    candidates.append(segment.virtual_address)
    else:
        # go for segments only instead
        base_addr = 0
        candidates = [0xFFFFFFFFFFFFFFFF]
        for segment in elffile.segments:
            if _skip_zero_vaddr_segment(segment):
                continue
            candidates.append(segment.virtual_address)
    if len(candidates) > 1:
        base_addr = min(candidates)
    return base_addr


def _get_sorted_sections(elffile):
    return sorted(elffile.sections, key=lambda section: section.size, reverse=True)


def _get_boundaries(elffile, base_addr=0):
    # find min and max virtual addresses.
    max_virtual_address = 0
    min_virtual_address = 0xFFFFFFFFFFFFFFFF
    min_raw_offset = 0xFFFFFFFFFFFFFFFF

    # find begin of the first section/segment and end of the last section/segment.
    if not has_bogus_sections(elffile, base_addr):
        for section in _get_sorted_sections(elffile):
            if not section.virtual_address:
                continue
            LOGGER.debug(f"ELF: section: 0x{section.virtual_address:x} 0x{section.size:x} 0x{section.file_offset:x}")
            max_virtual_address = max(max_virtual_address, section.size + section.virtual_address)
            min_virtual_address = min(min_virtual_address, section.virtual_address)
            min_raw_offset = min(min_raw_offset, section.file_offset)
    else:
        LOGGER.warning("ELF: found possibly bogus section information, trying to parse segments.")
    # parse segments regardless
    for segment in elffile.segments:
        if _skip_zero_vaddr_segment(segment):
            continue
        LOGGER.debug(
            f"ELF: segment: 0x{segment.virtual_address:x} 0x{segment.virtual_size:x} 0x{segment.file_offset:x}"
        )
        max_virtual_address = max(max_virtual_address, segment.virtual_size + segment.virtual_address)
        min_virtual_address = min(min_virtual_address, segment.virtual_address)
        min_raw_offset = min(min_raw_offset, segment.file_offset)

    return max_virtual_address, min_virtual_address, min_raw_offset


class ElfFileLoader:
    @staticmethod
    def isCompatible(data):
        # check for ELF magic
        return data[:4] == b"\x7fELF"

    @staticmethod
    def parseBinary(binary):
        # Single lief.parse entry point so FileLoader can share one parse
        # across all accessors instead of each accessor re-parsing.
        return safe_lief_parse(binary)

    @staticmethod
    def getBaseAddress(binary, parsed=_NOT_PROVIDED):
        elffile = safe_lief_parse(binary) if parsed is _NOT_PROVIDED else parsed
        if not elffile:
            return 0
        return _calculate_base_address(elffile)

    @staticmethod
    def _calculate_boundaries(elffile, base_addr=0):
        return _get_boundaries(elffile, base_addr)

    @staticmethod
    def _map_segments(elffile, mapped_binary, base_addr):
        # map segments.
        # segments may contains 0 or more sections,
        # so we do segments first.
        #
        # load sections from largest to smallest,
        # because some segments may overlap.
        #
        # technically, we should only have to load PT_LOAD segments,
        # but we do all of them here.
        for segment in sorted(elffile.segments, key=lambda segment: segment.physical_size, reverse=True):
            if _skip_zero_vaddr_segment(segment):
                continue
            rva = segment.virtual_address - base_addr
            if rva < 0:
                continue
            LOGGER.debug(
                "ELF: mapping segment of 0x%04x bytes at 0x%08x-0x%08x (0x%08x)",
                segment.physical_size,
                rva,
                rva + segment.physical_size,
                segment.virtual_address,
            )
            # mapped_binary's capacity is sized from virtual_size (p_memsz), but the write extent
            # here is physical_size (p_filesz); ELF convention requires filesz <= memsz, but
            # lief.parse() never enforces that (only an explicit lief.ELF.check_layout() call
            # does, which this loader never makes), so a crafted/corrupted ELF with filesz >
            # memsz must not be allowed to write past mapped_binary's capacity.
            copy_size = min(segment.physical_size, max(0, len(mapped_binary) - rva))
            if len(segment.content) != segment.physical_size:
                LOGGER.warning("ELF: Mismatch in segment content vs. header-specified physical size!")
                if len(segment.content) < segment.physical_size:
                    LOGGER.warning("ELF: Padding to physical size with zeroes!")
                    content_copy_size = min(len(segment.content), copy_size)
                    mapped_binary[rva : rva + content_copy_size] = segment.content[:content_copy_size]
                    mapped_binary[rva + content_copy_size : rva + copy_size] = b"\x00" * (copy_size - content_copy_size)
                else:
                    LOGGER.warning("ELF: More content than physical size!? Aborting, please report this case. :)")
                    raise AssertionError("Received more content than physical size, which should never be possible?")
            else:
                mapped_binary[rva : rva + copy_size] = segment.content[:copy_size]

    @staticmethod
    def _map_sections(elffile, mapped_binary, base_addr):
        # map sections.
        # may overwrite some segment data, but we expect the content to be identical.
        if not has_bogus_sections(elffile, base_addr):
            for section in _get_sorted_sections(elffile):
                if not section.virtual_address:
                    continue
                rva = section.virtual_address - base_addr
                if rva < 0:
                    # a negative index would silently wrap to the end of mapped_binary, and the
                    # slice assignment below would then resize it (LHS and RHS lengths disagree),
                    # desynchronizing every later VA->offset translation - mirror _map_segments
                    continue
                LOGGER.debug(
                    "ELF: mapping section of 0x%04x bytes (content: 0x%04x bytes) at 0x%08x-0x%08x (0x%08x)",
                    section.size,
                    len(section.content),
                    rva,
                    rva + section.size,
                    section.virtual_address,
                )
                # clamp to the remaining capacity so both sides of the assignment have the same
                # length and a section extending past the sized buffer cannot grow it
                copy_size = min(section.size, max(0, len(mapped_binary) - rva))
                content = section.content
                if len(content) >= section.size:
                    mapped_binary[rva : rva + copy_size] = content[:copy_size]
                else:
                    # potentially perform zero padding if we have less content than section size
                    content_to_be_mapped = bytearray(content)
                    content_to_be_mapped += b"\x00" * (section.size - len(content))
                    mapped_binary[rva : rva + copy_size] = content_to_be_mapped[:copy_size]

    @staticmethod
    def mapBinary(binary, parsed=_NOT_PROVIDED):
        """
        map the ELF file sections and segments into a contiguous bytearray
        as if into virtual memory with the given base address.
        """
        elffile = safe_lief_parse(binary) if parsed is _NOT_PROVIDED else parsed
        if not elffile:
            return b""
        base_addr = ElfFileLoader.getBaseAddress(binary, parsed=elffile)

        LOGGER.debug("ELF: base address: 0x%x", base_addr)

        # a segment may contain 0 or more sections.
        # ref: https://stackoverflow.com/a/14382477/87207
        #
        # i'm not sure if a section may be found outside of a segment.
        # therefore, lets load segments first, and then load sections over them.
        # we expect the section data to overwrite the segment data; however,
        # it should be exactly the same data.

        max_virtual_address, min_virtual_address, min_raw_offset = ElfFileLoader._calculate_boundaries(
            elffile, base_addr
        )

        if not max_virtual_address:
            LOGGER.warning("ELF: no section or segment data")
            return b""

        # create mapped region.
        # offset 0x0 corresponds to the ELF base address
        virtual_size = max_virtual_address - base_addr
        if virtual_size > SmdaConfig.MAX_IMAGE_SIZE:
            raise ValueError("ELF file larger than MAX_IMAGE_SIZE")
        LOGGER.debug("ELF: max virtual section offset: 0x%x", max_virtual_address)
        LOGGER.debug("ELF: min virtual section offset: 0x%x", min_virtual_address)
        LOGGER.debug("ELF: mapped size: 0x%x", virtual_size)
        LOGGER.debug("ELF: min raw offset: 0x%x", min_raw_offset)
        mapped_binary = bytearray(align(virtual_size, 0x1000))

        ElfFileLoader._map_segments(elffile, mapped_binary, base_addr)
        ElfFileLoader._map_sections(elffile, mapped_binary, base_addr)

        # map header.
        # we consider the headers to be any data found before the first section/segment
        if min_raw_offset != 0:
            LOGGER.debug(
                "ELF: mapping 0x%x bytes of header at 0x0 (0x%x)",
                min_raw_offset,
                base_addr,
            )
            # clamp to both the raw file's actual length and mapped_binary's capacity so this
            # slice assignment can never resize mapped_binary on a truncated/malformed file
            header_copy_len = min(min_raw_offset, len(binary), len(mapped_binary))
            mapped_binary[0:header_copy_len] = binary[0:header_copy_len]

        LOGGER.debug("ELF: final mapped size: 0x%x", len(mapped_binary))
        return bytes(mapped_binary)

    @staticmethod
    def getAbi(binary, parsed=_NOT_PROVIDED):
        abi = ""
        try:
            elffile = safe_lief_parse(binary) if parsed is _NOT_PROVIDED else parsed
            if elffile:
                identity_os_abi = elffile.header.identity_os_abi
                abi = getattr(identity_os_abi, "name", "")
                if not abi:
                    LOGGER.debug("ELF: unnamed OS ABI %r, reporting it as unknown", identity_os_abi)
        except ValueError as exc:
            LOGGER.warning("Failed to determine ELF ABI: %s", exc)
        return abi

    @staticmethod
    def getArchitecture(binary, parsed=_NOT_PROVIDED):
        elffile = safe_lief_parse(binary) if parsed is _NOT_PROVIDED else parsed
        return _resolve_elf_machine(elffile)[0]

    @staticmethod
    def getBitness(binary, parsed=_NOT_PROVIDED):
        elffile = safe_lief_parse(binary) if parsed is _NOT_PROVIDED else parsed
        return _resolve_elf_machine(elffile)[1]

    @staticmethod
    def getHasBackend(binary, parsed=_NOT_PROVIDED):
        elffile = safe_lief_parse(binary) if parsed is _NOT_PROVIDED else parsed
        return _resolve_elf_machine(elffile)[2]

    @staticmethod
    def mergeCodeAreas(code_areas):
        return mergeCodeAreas(code_areas)

    @staticmethod
    def getCodeAreas(binary, parsed=_NOT_PROVIDED):
        elffile = safe_lief_parse(binary) if parsed is _NOT_PROVIDED else parsed
        if elffile is None:
            return []
        code_areas = []
        for section in elffile.sections:
            section_flags = 0
            # ignore invalid section flags and assume it's not a code section
            with contextlib.suppress(ValueError):
                section_flags = section.flags
            # SHF_EXECINSTR = 4
            if section_flags & lief.ELF.Section.FLAGS.EXECINSTR.value:
                section_start = section.virtual_address
                section_size = section.size
                if section.alignment and section_size % section.alignment != 0:
                    section_size += section.alignment - (section_size % section.alignment)
                section_end = section_start + section_size
                if section_end > section_start:
                    code_areas.append([section_start, section_end])
        for segment in sorted(elffile.segments, key=lambda segment: segment.physical_size, reverse=True):
            segment_flags = 0
            # ignore invalid segment flags and assume it's not a code section
            with contextlib.suppress(ValueError):
                segment_flags = segment.flags.value
            # PF_X = 1 (segment flags use the ELF program-header bits, not section SHF_* bits)
            if segment_flags & lief.ELF.Segment.FLAGS.X.value:
                segment_start = segment.virtual_address
                segment_size = segment.virtual_size
                if segment.alignment and segment_size % segment.alignment != 0:
                    segment_size += segment.alignment - (segment_size % segment.alignment)
                segment_end = segment_start + segment_size
                if segment_end > segment_start:
                    code_areas.append([segment_start, segment_end])
        return ElfFileLoader.mergeCodeAreas(code_areas)

    @staticmethod
    def getPltRanges(binary, parsed=_NOT_PROVIDED):
        elffile = safe_lief_parse(binary) if parsed is _NOT_PROVIDED else parsed
        if elffile is None:
            return []

        ranges = []
        for section in getattr(elffile, "sections", []) or []:
            if section.name not in _PLT_SECTION_NAMES or not section.virtual_address:
                continue
            ranges.append((section.virtual_address, section.virtual_address + section.size))
        return ranges

    @staticmethod
    def getGotBases(binary, parsed=_NOT_PROVIDED):
        elffile = safe_lief_parse(binary) if parsed is _NOT_PROVIDED else parsed
        if elffile is None:
            return []

        sections = getattr(elffile, "sections", []) or []
        return [
            section.virtual_address
            for section_name in _GOT_SECTION_NAMES
            for section in sections
            if section.name == section_name and section.virtual_address
        ]

    @staticmethod
    def getRelativeRelocationTargets(parsed, base_addr):
        """Map each pointer slot a RELATIVE relocation fills to the address it is filled with."""
        if not isinstance(parsed, lief.ELF.Binary):
            return {}
        delta = base_addr - parsed.imagebase
        targets = {}
        try:
            with warnings.catch_warnings():
                # lief warns on every relocation type outside its enum
                warnings.simplefilter("ignore", RuntimeWarning)
                for relocation in parsed.dynamic_relocations:
                    if relocation.type in (
                        lief.ELF.Relocation.TYPE.X86_64_RELATIVE,
                        lief.ELF.Relocation.TYPE.AARCH64_RELATIVE,
                        lief.ELF.Relocation.TYPE.PPC64_RELATIVE,
                        lief.ELF.Relocation.TYPE.PPC_RELATIVE,
                    ):
                        targets[relocation.address + delta] = relocation.addend + delta
                    elif relocation.type == lief.ELF.Relocation.TYPE.X86_RELATIVE:
                        # REL form: the addend is the word already stored in the slot
                        stored = bytes(parsed.get_content_from_virtual_address(relocation.address, 4))
                        if len(stored) == 4:
                            targets[relocation.address + delta] = int.from_bytes(stored, "little") + delta
        except Exception:
            return targets
        return targets

    @staticmethod
    def getInitFiniEntries(parsed, base_addr):
        """The code addresses DT_INIT and DT_FINI name: run by the loader, called by nothing."""
        if not isinstance(parsed, lief.ELF.Binary):
            return set()
        delta = base_addr - parsed.imagebase
        entries = set()
        try:
            for tag in (lief.ELF.DynamicEntry.TAG.INIT, lief.ELF.DynamicEntry.TAG.FINI):
                entry = parsed.get(tag)
                if entry is not None and entry.value:
                    entries.add(entry.value + delta)
        except Exception:
            return entries
        return entries

    @staticmethod
    def unmapImage(image, parsed):
        """Rebuild the file layout of an ELF image whose PT_LOAD segments sit at their p_vaddr.

        lief reads an ELF by file offset, so handed a mapped image it looks for the dynamic table, and
        through it the dynamic symbols, at the wrong place once a segment is mapped away from its file
        offset. Returns None unless the dynamic table is found at its address but not at its file
        offset, i.e. unless ``image`` is a mapped image rather than a file. Section headers are never
        loaded, so the rebuilt view drops them rather than pointing lief at whatever lies there.
        """
        if not isinstance(parsed, lief.ELF.Binary) or len(image) < 0x40 or image[4] not in (1, 2):
            return None
        segments = list(parsed.segments)
        loads = [segment for segment in segments if segment.type == lief.ELF.Segment.TYPE.LOAD]
        headers = [segment for segment in loads if segment.file_offset == 0]
        dynamic = [segment for segment in segments if segment.type == lief.ELF.Segment.TYPE.DYNAMIC]
        if not headers or len(dynamic) != 1:
            return None
        # the image starts with the ELF header, so its first byte is the address of file offset 0
        image_base = headers[0].virtual_address
        dynamic = dynamic[0]
        is_64bit = image[4] == 2
        byte_order = ">" if image[5] == 2 else "<"
        mapped_offset = dynamic.virtual_address - image_base
        if mapped_offset == dynamic.file_offset:
            return None
        if _is_dynamic_table(image, dynamic.file_offset, dynamic.physical_size, is_64bit, byte_order):
            return None
        if not _is_dynamic_table(image, mapped_offset, dynamic.physical_size, is_64bit, byte_order):
            return None
        file_size = max(segment.file_offset + segment.physical_size for segment in loads)
        if file_size > len(image):
            return None
        file_view = bytearray(file_size)
        for segment in loads:
            source = segment.virtual_address - image_base
            if source < 0:
                continue
            content = image[source : source + segment.physical_size]
            file_view[segment.file_offset : segment.file_offset + len(content)] = content
        # e_shoff, then e_shnum and e_shstrndx
        if is_64bit:
            struct.pack_into(byte_order + "Q", file_view, 0x28, 0)
            struct.pack_into(byte_order + "HH", file_view, 0x3C, 0, 0)
        else:
            struct.pack_into(byte_order + "I", file_view, 0x20, 0)
            struct.pack_into(byte_order + "HH", file_view, 0x30, 0, 0)
        return bytes(file_view)
