# Changelog

All notable changes to this project are documented here, in the format of [keep a
changelog](https://keepachangelog.com/en/1.1.0/).

**The package version is a release counter, not [semantic versioning](https://semver.org/).** Major has meant a new
capability, minor a notable feature group, and patch everything else including small features -- `v4.3.4` added a
new configuration option, `v4.0.0` added an architecture without breaking anything, and `v4.4.3` carried a whole
audit-hardening pass. Reading a version bump as a compatibility signal will mislead you.

The compatibility promise for report consumers is carried by three constants instead, alongside the `toDict()`
report shape:

| constant | what it versions |
|---|---|
| `SmdaConfig.ESCAPER_DOWNWARD_COMPATIBILITY` | the escaped-operand form that escaped-block shingles and minhashes are built from |
| `SmdaFunction.INTEL_PIC_HASH_ESCAPE_VERSION` | the Intel `pic_hash` escaping |
| `SmdaFunction.CIL_PIC_HASH_ESCAPE_VERSION` | the CIL `pic_hash` escaping |

**If a release moves any of the three, that release's `Compatibility` section names which one and from what to
what.** A header pointing at constants the entries do not track would be worse than no promise at all, because it
looks precise.

## How an entry is written

Each PR adds its own bullet under `## [Unreleased]` while the change is fresh, rather than the release being
reconstructed from merge commits afterwards. At release time a missing entry looks exactly like a change that did
not need one, and only the author can tell the difference. A PR touching `src/smda/` therefore has to touch this
file or carry the `no-changelog` label.

Subsections are the keep-a-changelog set -- `Added`, `Changed`, `Deprecated`, `Removed`, `Fixed`, `Security` --
plus `Compatibility`, which comes last and holds both "recovery output moves on binaries these paths touch" and
"this constant moved, from X to Y". Drop the ones a release did not use when it is cut.

A bullet opens with a bold subsystem prefix, then one summary sentence, then the mechanism, the measurement and the
cost:

```markdown
### Fixed
- **(intel)** Keep the switch index tied across a relative dispatch's base add. `_findJumpTableSize` read the
  base `add` as a redefinition and sized a 27-case table at 2, so 25 unreferenced case bodies reached the gap
  scan and five were booked as functions inside the function they belong to. *Measured on `<sha>`:* 140 built
  C/C++ cells (117,654 truth functions) -- 20 false positives removed, no true positive lost, 135/140 cells
  bit-identical. *Reproduced by reviewer on bundled fixtures.* (#306)
```

**The prefix is the PR title's own scope token**, from the list `.github/workflows/semantic-pr-title.yml` already
enforces: `core`, `intel`, `aarch64`, `arm`, `ppc`, `dalvik`, `cil`, `common`, `utility`, `loaders`, `labels`, `report`,
`ida`, `binja`, `cli`, `profiling`, `tests`, `ci`, `build`, `docs`. A PR carrying no scope gets no prefix rather than an invented
one, and a scope added to that workflow is available here the same day -- one vocabulary, enforced in one place.

Four rules for the content:

1. **Any accuracy or performance claim names the corpus it was measured on.** A bare percentage is not an
   entry.
2. **Say whether the figure was reproduced.** A figure resting on a corpus that is not bundled cannot be checked
   by a reader, and saying which ones those are is what keeps the rest worth something.
3. **A measured claim states its cost, or says there was none.** "20 false positives removed" reads as free. What
   makes an entry trustworthy is *no true positive lost*, or *-580 false positives against -53 functions*, or
   *bit-identical on the corpora it does not reach*. An entry reporting only the gain is the one that gets written
   when a trade did happen and nobody wanted to lead with it.
4. **A figure that is marginal against a moving baseline says so** -- in practice "measured on `<tree>`", four more
   words. An exact split is a property of an instruction encoding and does not decay; an absolute count is a
   property of every other rule in the engine on the day it was taken, and one published as 2,941 false positives
   removed measured 745 two releases later against a baseline 6.5 points higher. Neither number was wrong when it
   was taken, and without the tree a reader cannot tell staleness from disagreement.

On length: the summary line is one sentence, the attached block is the mechanism, the measurement and the cost, and
past roughly six lines it belongs in the PR the entry links.

## [Unreleased]

### Added

### Changed
- **(mips)** The def-use walk takes its expression helpers (`substitute`, `leaves`, `size`, `mentions`, `INDEX`,
  `Unresolvable`) from `smda.common.slicing` instead of its own copies. `leaves` there takes several kinds, and
  `substitute`, `size` and `mentions` are plain loops now, which pays for the move on every backend that uses
  them. The walk stays in `mips/dataflow.py`: it follows every way into a jump and names call targets, which the
  shared single-path walk does not. *Python 3.13: whole reports identical on 156 built MIPS binaries and 74
  Malpedia MIPS samples (not bundled); callgrind -0.11% on three of the built binaries.*

### Deprecated

### Removed

### Fixed
- **(ppc)** A function whose last instruction is a call is told from one that returns by a word behind the call
  that is no instruction, with a function opening right behind it (clang keeps the distance to the GOT there in
  front of a 32-bit function). The walk that decides whether a function returns ended undecided at that word, so
  a function ending in a call through a pointer (`dropbear_exit`) was taken to return and its callers ran on into
  the next function. A call to the function right behind that word does not count. *dropbear 2018.76, ppc32 clang
  -O2 of 2018 (the pair attached to #490): `constant_time_memcmp` is found, `expand_homedir_path` ends where it should.
  On the 1,418 gcc 13 and clang 18 builds no function start changes; 8 clang ppc32 builds lose 64 dead
  instructions behind calls to `dropbear_close`, `Exit`, `quit` and `less_exit`, none of which returns. The 533
  samples are unchanged.* (#495)

### Security

### Compatibility
- Recovery output moves on PowerPC functions whose last instruction is a call followed by a word that is no
  instruction, with a function opening behind it (#495): their callers end at the call, dead code behind it is no
  longer decoded, and a function start the caller ran into can appear.

## [v7.0.0] - 2026-12-18

### Added
- **(ppc)** PowerPC backend: `ppc` (big endian) and `ppcle` reports for 32- and 64-bit ELF files (32-bit SysV,
  64-bit ELFv1 and ELFv2) and for buffers, which are routed there when they are dense in `blr` words. Function
  starts come from the entry point, call targets, symbols, the `.opd` descriptors of ELFv1 (a function is where its
  descriptor points), `.eh_frame`, data pointers, Go's pclntab and a gap pass that steps over padding (`nop`, `ori
  r2,r2,0`, `trap`, zero words) and traceback tables. An ELFv2 function is reported at its global entry; the local
  entry eight bytes in is not one of its own. `bcl 20,31` and `bl .+4` that only read the program counter are not
  calls. `bctr` dispatches and calls through `ctr` are resolved by a backward walk over the register's definitions
  (`smda.common.slicing`), which gives switch tables, TOC and GOT loads and the import behind a linker call stub
  (32-bit PLT and secure-PLT, `plt_call`) at the call into it; a stub of a 64-bit file whose import has a name is
  an API thunk itself. `pic_hash` and `opc_hash` byte forms are written most significant byte first in both byte
  orders. Mach-O and XCOFF PowerPC stay without a backend. *Measured against the symbol tables and DWARF of the
  unstripped twins of 1,418 stripped binaries: 110 gcc 13 / clang 18 builds of zlib, lz4, Lua and a C++ program and
  1,308 of busybox, dropbear, inetutils and lighttpd, for ppc, ppc64 and ppc64le at -O0, -O2, -O3 and -Os, static
  and dynamic, 336,235 functions:* 38 starts missed, 8 reported that no symbol names, no function running into the
  next one. All 38 misses are in statically linked ppc64le glibc: POWER9/POWER10 variants that begin with an
  instruction capstone 5 does not decode (`scv`, prefixed instructions, quad-precision VSX). The extras are dead
  epilogues behind a call that does not return at -O0 and two one-instruction blocks. 0.7% of the instruction words
  inside the symbols' ranges are not reached (computed gotos without a bound, code behind calls that do not return,
  traceback bytes counted into a symbol's size). *533 PowerPC malware files (Mirai, Gafgyt, Tsunami and others, 36
  of them unpacked from UPX first):* 509 analysed, none crashed or timed out; the 24 that return an error report
  are the still-packed files, whose program headers describe an image larger than `MAX_IMAGE_SIZE`.

### Changed
- **(labels)** Go function names are read in place. Each name was cut from a copy of the rest of the mapped
  image, which is tens of megabytes per function once a large `.noptrbss` sits behind the tables. *One 7 MB ppc64
  Go binary with 7,090 functions: 177 s in the name reader alone before, 43 s for the whole analysis after; names unchanged.*

### Fixed
- **(mips)** More switch dispatches resolved. A `jr` that several table loads branch to (printf in busybox and
  uClibc) took the table of the first way decoded; it is asked again for each way in. Where ways meet, a
  caller-saved register that every reaching write sets to the same constant is that constant, also across a
  direct call to a leaf that leaves it alone. clang's -O0 index forms (`srl r, r, 0`, a mask from `li`) are read,
  and the entry clang writes for an unreachable default (the end of the function) is skipped instead of ending
  the table. *On the 213 binaries with symbols: 27,669 more instructions decoded inside known functions, none
  lost, 4 false starts fewer (Lua's interpreter loop at clang -O0), no start missed that was found before.*

### Compatibility
- None of the three constants moves; escaped-block shingles, minhashes and `pic_hash` values of x86 and CIL
  functions are unchanged. x86, CIL, ARM and AArch64 output is unchanged (bundled fixtures: same blocks,
  references and hashes).
- Recovery output moves on MIPS binaries with switch dispatches (#489): function starts stay, more instructions
  are decoded inside them, and some false starts in code that used to stay undecoded go away.
- PowerPC ELF files and buffers dense in `blr` words, which came back as an error report naming the instruction
  set, now come back as `ppc` / `ppcle` reports.

## [v6.0.0] - 2026-12-17

### Added
- **(mips)** MIPS backend: `mips` (big endian) and `mipsel` reports for 32- and 64-bit ELF files (o32, n32, n64)
  and for buffers, which are routed there when they are dense in `jr $ra` words. MIPS I to MIPS64 release 5;
  release 6, microMIPS and MIPS16 files come back as "no backend". A branch's edges are booked on its delay slot, so
  the slot closes the block. Register calls and jumps are resolved by a backward walk over the register's
  definitions (GOT loads off `$gp`, `lui` pairs, table loads, values kept in callee-saved registers or stack
  slots), which also gives switch tables, GOT imports, `.MIPS.stubs` and PLT thunks; no intermediate
  representation is built. Function starts come from the entry point, call targets, symbols, `.eh_frame`
  (now read in the image's byte order), Go's pclntab and a gap pass. `pic_hash` and `opc_hash` byte forms are
  written most significant byte first in both byte orders. *Measured against the symbol tables of the unstripped
  twins of 213 stripped binaries (156 gcc 12 / clang 18 builds of zlib, lz4, Lua and a C++ program at -O0 to -O3
  and -Os, static and dynamic, 44 Debian packages for mips, mipsel and mips64el, 13 malware samples that ship
  with symbols), 142,895 functions:* 20 starts missed, 49 reported that no symbol names. The misses are labels
  inside glibc's hand-written `__clone` family, a data symbol typed as a function and two signal-return
  trampolines; the extras are unreferenced syscall error exits that glibc places outside any symbol and a few
  dead two-instruction blocks. *On a second set built from application code (busybox, inetutils and lighttpd
  with gcc 12 and clang 18 at -O0, -O2 and -O3; 303 binaries, 45,290 functions, not bundled):* no start missed,
  86 reported that no symbol names, each the same unreachable return at the end of one gnulib function. The 48
  fixtures of the other backends produce the same blocks, references and hashes as before.

### Changed
- **(aarch64, arm)** Switch dispatches are read from what the instructions compute before the context and pattern
  resolvers are asked. The walk is the one `SliceEvaluator` does on x86, written arch-neutral in
  `smda.common.slicing` with the instruction semantics per backend (the x86 evaluator is not moved onto it here).
  The older resolvers stay as the fallback for what it declines: no bound it can see, a second test of the index
  it does not understand, a write it does not model, a frame slot the function may reach through a pointer.
  Beyond the x86 version it takes a mask or a `ccmp` as the bound, follows a table base the function sets once in
  a callee-saved register or frame slot, reads tables lld leaves to `R_AARCH64_RELATIVE` relocations, and asks
  again for a dispatch once the rest of the function is decoded (`ArchBackend.resumeAnalysis`). Two things are
  taken on trust: a load from the image is constant, writable data included, and an address taken in the frame
  is not used to write below itself.
  *Measured on the 43 ARM and AArch64 binaries of the truth corpus:* function starts unchanged, 5,469
  instructions move into the function the symbol tables put them in, none move out; nearly all of it is AArch64
  (interpreter loops and `-Os` switches). *On 28 ARM Malpedia samples with symbols:* output identical.
  *Callgrind on the gate fixtures:* -0.01% total against the parent commit, +0.32% on the AArch64 fixture.
- **(intel)** The x86 def-use evaluator runs on the walk and table read of `smda.common.slicing` and keeps only
  the x86 instruction semantics (#481). Its bound rule stays its own: the last `cmp` with an immediate on the way
  has to be the unsigned bound, and a `test`, a register compare or a branch behind it does not refuse the
  dispatch. The stricter rule the ARM backends use was tried and costs 9,321 instructions on 6 of 120 x86/x64 ELF
  binaries (range-split switches, a branch between bound and dispatch).
  Three things change. A table ends where the first of its own cases begins. A bound check whose branch loops
  back over the compare is read by where it sits on the way, not by its address (falling out of
  `cmp edx, 5; jbe back` used to pass as a bound of 6, falling out of `ja back` as none). And `pop reg` reads the
  pc only behind a call placed right in front of it, no longer behind any call that targets it.
  *Measured against the parent on 55 x86/x64 truth binaries, 65 distribution ELF binaries, 66 Malpedia Windows
  dumps and the 50 fixtures:* output identical. *Callgrind on three truth binaries:* within 0.15%.

### Fixed
- **(mips)** The check for functions that never return carries t9 along each path it walks. It used to look for
  the `lui`/`addiu` pair or GOT load in the three instructions in front of a `jalr $t9`, which missed a pair that
  gcc -O2 schedules further away and did not see a branch that joins in between with another t9. A wrapper ending
  in such a call was taken to return and its caller ran on into the next function. *busybox 1.20.2 built with gcc
  -O2 and -O3: `s_term` missed, now found. Function starts unchanged on the 516 binaries of the earlier sets.*
- **(mips)** A run of unreachable `b <back>; <delay slot>` pieces behind a function is left to that function as a
  whole. Only the first piece was, and each one behind it became a function of two instructions. *lighttpd 1.4.49
  built with gcc -O3: 6 extra starts behind `strftime_cache_get`, now none. Function starts unchanged on the 516
  binaries of the earlier sets.*
- **(report)** PE synthesis of a report without a PE header skips an import slot that lies further from the
  functions than `MAX_IMAGE_SIZE`. `.smdaIAT` spans all slots, so one slot 1 GiB out cost a 1 GiB file, one near
  4 GiB raised `struct.error` and one at 2^40 `MemoryError`. An import whose library or function name is not
  text raised `AttributeError` in PE output; it is skipped for every output format. *Found while sweeping the
  sibling fields of the string-ref crash; both inputs are pinned under `tests/fuzz_regressions/`.*
- **(report)** `synthesizeBinary` no longer raises on a report whose string refs cannot be planted. A function
  that carries the analyzer's mapping of referencing address to string instead of the list of refs (or entries
  without an integer data address and a text) raised `AttributeError` or `TypeError`; such refs are skipped. In
  a headerless PE, a string ref near 4 GiB above the image base or further raised `struct.error` from the
  optional header; a ref more than `MAX_IMAGE_SIZE` above the base or below it gets no section now. One below
  the base used to stretch the string section down onto `.text`, which dropped every string. *Found by the CI
  fuzzer (`fuzz_synthesis`); the minimized input and one for the far address are pinned under
  `tests/fuzz_regressions/`.*
- **(elf)** An empty section no longer moves the base address of a MIPS image. `.mdebug.abi32` of old MIPS
  toolchains has no size and is not loaded, but carries an address; the base was taken from it and every address
  of the image came out shifted. Other machines are read as before. *One unstripped MIPS sample decodes 14,062
  more instructions.*

### Compatibility
- None of the three constants moves; escaped-block shingles, minhashes and `pic_hash` values of x86 and CIL
  functions are unchanged.
- Recovery output moves on ARM and AArch64 binaries with switch dispatches: function starts stay, and
  instructions a resolved table reaches move into the function that dispatches to them. x86 and x64 output is
  identical. MIPS files had no backend before this release, so there is no earlier MIPS output to differ from.

## [v5.2.1] - 2026-12-16

### Fixed
- **(intel)** Size a jump table by its byte table also when the dispatch goes through a register
  (`mov eax, [eax*4 + table]; jmp eax`). glibc's printf bounds the character (91 values) and reads one of 30
  case numbers per character; 91 entries deep, the read ran over zero words into `_IO_helper_jumps` and made
  blocks of printf out of the functions that table names. Three readings are new: the case-number read is
  followed through the register load, an absolute byte table is read in 64-bit code, and a bias the compare
  took off the value (`lea ebx, [eax - 0x20]; cmp bl, 0x5a`, or `sub` on a register the value is then reloaded
  past) is added back to the table address. A count read one of these ways is checked against the table: when
  one more code pointer stands right behind the counted entries (gcc and clang `switch (array[i])` with an
  unreachable default read the array itself), or the count is above the bound, the dispatch is read as before.
  With them, a bound above 0x400, or one with a `jmp` or `ret` and no compare between it and the read, was not
  this dispatch's: the table is over at the first entry that is not code, 256 entries or the bound at most. A byte that is
  range-checked after it was read (`cmp eax, 2; ja`) is the switch value, not a case number. A slot that is null-checked before the jump
  (`test rax, rax; je`) is a function pointer: the pattern reading stops there and leaves the dispatch to the
  operand evaluator, which refuses tables of called functions. A computed-goto table with empty slots behind
  such a check is no longer followed, and one whose bytes are filled in at run time ends at the first empty slot
  behind the cases its static bytes name. *Measured against the previous head on 221
  stripped Malpedia ELF and Mach-O samples scored by their own symbols:* 88 missed functions found, none lost,
  no new extra; the 50 bundled fixtures are unchanged; callgrind gate -0.5% instructions.
- **(intel)** A register added to itself in front of a bounded `jmp reg` no longer hangs the def-use evaluator.
  Each `add eax, eax` (or `lea eax, [eax + eax*2]`, or two registers added to each other in turn) doubled the
  expression on the way back: 22 of them took 19 s, 30 did not finish. Expressions are capped at 64 nodes; the
  largest on a resolved dispatch was 24. *Measured on `7704fe2`:* 55 built x86/x64 ELF cells (21,486 truth
  functions) and the bundled fixtures are instruction-identical, crafted chains of 30 finish in under 0.01 s.
  *The chains were reproduced by a reviewer.*

### Security
- **(labels)** demangle 0.9.4 -> 0.9.6 (#480). A crafted symbol name can no longer take minutes or gigabytes to
  demangle: D, Swift, Itanium, MSVC vftable, Delphi, g++ 2.x, Rust v0 and Objective-C names each had a shape that
  did, and smda demangles the names of the binaries it is given. A demangled name that would carry a C1 control
  (`\x9b`, a terminal's CSI) or a bidirectional override (U+202A to U+202E, U+2066 to U+2069) is now refused.

### Compatibility
- Labels change only for MSVC C++/CLI names: those with `$$F`, `$$H` or `$$Q` after the name, and handles,
  tracking references, `pin_ptr` and `cli::array`, were refused and are now read as dbghelp reads them. That
  reaches mixed-mode binaries analysed with their PDB. Everything else demangles as before (demangle's own check
  over 1.09 million names); the bundled fixtures are unchanged.

## [v5.2.0] - 2026-12-15

### Added
- **(intel)** Switch tables the operand-text patterns miss are now read from what the instructions compute. When
  every pattern comes back empty, `SliceEvaluator` walks back from the dispatch along the path that reaches it,
  substitutes each register's definition from capstone's operands, and reads the table for the indices the bound
  check allows. It gives up rather than guesses: no bound check, a write it does not model, an entry that is not
  code, or a table into other functions' entries (a tail-call table). *Measured on the 275-binary truth corpus
  and 30 x64 Malpedia samples:* function starts unchanged, 33,867 instructions move into the function the symbol
  tables put them in, none move out. *Callgrind on the gate fixtures:* +0.06% total against the parent commit.

### Changed
- **(common)** CIL and Dalvik share one per-function analysis state. Both kept near-identical copies of the
  code-ref bookkeeping, function booking and block reconstruction; they now subclass
  `BytecodeFunctionAnalysisState` and keep only what differs. Internal helpers with no caller are gone too
  (-236 lines in `src/smda/`). *Measured on the bundled test binaries:* reports bit-identical on all 38 that
  analyse. *Measured under callgrind on the gate fixtures:* -0.4% in total, blockblast +0.3%, njrat -0.2%.
- **(core)** The new checks cost analysis time. A call into a local function now walks the callee to decide
  whether it returns, unless the code after the call uses the result; unwind-record checks run per branch where an
  image has records; ARM reads literal pools and IT blocks around candidate entries. The analysis takes over the
  instructions the walk decoded, and report building got cheaper (nesting depth from immediate dominators, the
  moffs64 width read off the bytes), which pays for it outside the analysis. *Measured under callgrind on the gate
  fixtures:* -1.0% instructions in total, all fixtures within +0.8% but pe_export (+6.3% on a tiny base).
  *Measured by the Malpedia benchmark (155 files, Python 3.11, same runner), which times the analysis only:*
  median paired time per file +6.7%.
- **(core)** `_getDisasmWindowBuffer` is now public as `getDisasmWindowBuffer`, since the x86 analyzers outside
  the disassembler read code bytes through it.

### Fixed
- **(core)** Function starts and extents now match symbol, unwind and debug-info tables on every architecture and
  format in a 185-binary corpus built for it (zlib, lua, lz4, C++, Rust, Go; gcc, clang, mingw, MSVC with PDBs;
  x86, x64, ARM, Thumb, Thumb-1, AArch64; ELF, PE, Mach-O). Where a mismatch remains it is one the tables cannot
  see (linker import thunks, Go callback tables, cold parts) and is listed as such. *Measured on `9af62e4` vs this
  branch, 119,487 truth functions:* unexplained missed 1,340 to 0, extra 3,741 to 0, functions owning code outside
  their range 1,130 to 0, orphaned code 429 to 0. 26 Malpedia x64 PEs against their `.pdata`: recall 0.963 to
  0.9997, precision 0.956 to 0.986. *The corpus and the samples are not bundled; the mechanisms are in the PR.*
- **(intel)** Boundaries on a wider corpus: MSVC-style x86 C++ EH funclets and frame handler stubs, unwind
  actions that jump to a destructor, SEH scope tables in images that merge `.rdata` into `.text`, size-optimized
  tail calls (zero-displacement jumps, constant getters behind a `ret`), gcc `.cold` parts that open on a nop
  before a landing pad, unbounded absolute jump tables that run into the next routine's table, Zig's
  unreachable switch prongs and debug-build panics, jumps into an incremental linking table, dead code behind a
  noreturn call in the gap pass, and a refuted-call check that decoded one byte short of the call it looked
  for. Also: Free Pascal's `ret` behind a jump and labels aligned
  behind calls that return, XFG type hashes in front of MSVC x64 entries, MASM `lea` alignment fill, int3-led
  i386 tail jumps, Linux exit syscalls on AArch64 with the next routine right behind, AArch64 frame-record
  setup opening a candidate, Thumb `bkpt; b .` traps, clang -O0 spilled switch bounds, `jae` bounds, x64 switches
  whose `movsxd` reads a different table than the last `lea`, RVA tables indexed through r8d-r15d, MSVC
  `call; nop` closing a chained unwind range in front of a funclet, functions re-analyzed after a refuted call
  candidate is reverted, gap functions kept when they only branch into a later candidate, and exception
  tables that open with zeroed records. *Measured on 275 binaries (the 185 above plus clang-cl PE at
  Od/O1/O2/GS/hotpatch, Zig, Swift, D, Fortran, Free Pascal, UPX-unpacked images and Windows system DLLs
  against public symbols), 164,811 truth functions, `9af62e4` vs this branch:* unexplained missed 1,754 to
  0, extra 3,902 to 0, overreach 1,133 to 0, no mismatch master does not also have. 30 Malpedia x64 PEs
  against `.pdata`: 53 to 0, 71 to 0, 36 to 0. Explained means a classifier rule with the evidence for it
  (multi-entry hand-written CRT code, cold blocks no symbol covers, records that split one function).
- **(core)** A PE section name that is not valid UTF-8 no longer aborts the analysis: lief returns it as bytes,
  which the `.eh_frame` lookup compared against a `str` prefix.
- **(core)** Review follow-up on malware and broken input: traps (`int3`, `hlt`, port I/O) leave a callee's
  return undecided instead of proving it never returns; a `call [slot]` is only followed through read-only memory;
  Delphi strings, GUIDs and VMT data no longer pass as entries or hide the prologue behind them; switch bounds tied
  to the case-number read are kept; ARM Go padding, Thumb far jumps and A32 argument setup checks are narrower;
  `.eh_frame` is found through `.eh_frame_hdr` without section headers; ELF and MinGW landing pads stay in their
  functions; a jump to the next instruction continues the function. Hostile input: the anchor lookup is iterative and
  capped, the noreturn walk reuses depth-cut answers within one question (a crafted 800-function call graph: minutes to
  2 s), and a `.pdata` record that overlaps the next one or ends mid-code no longer bounds a function. *Measured
  against the previous head:* 275-binary truth corpus 9 mismatches fixed, none new; 30 Malpedia x64 PEs 1 fixed,
  2 changed (a record that starts mid-instruction is no longer taken as a start); callgrind gate -5.5%
  instructions.
- **(intel)** Seed gcc's stack-realigning i386 `main` at its entry. The prologue scan skipped the frame opener
  behind `push [ecx-4]` as body, which is right, but seeded nothing for the realignment in front of it, so in a
  stripped static image whose `_start` only pushes the address (uClibc) `main` was missed. The candidate now goes
  to `lea ecx, [esp+4]`, or to the CET pad in front of it, when a return or alignment fill precedes it; 32-bit
  only. *Measured against `9aae986` on 221 stripped Malpedia ELF and Mach-O samples scored by their own symbols
  (not bundled):* `main` found in 7 samples, nothing else moves.
- **(core)** Eight defects found by fuzzing with checks on the report, not only on crashes. A block ran on
  across a gap when an unresolved indirect jump had the function's entry behind it, and a block start nothing
  refers to (a landing pad behind a call that does not return) was also kept as the tail of the block in front,
  so its instructions were in the function twice. An ELF header that declares executable ranges far larger than
  the image made the ARM and AArch64 scans walk them for the whole time budget (a 284-byte file); code areas are
  now cut to the mapped image. A Mach-O without an entry command got a negative `oep`, which
  `SmdaReport.fromDict` refuses; it is `None` now. A Mach-O section name that is not UTF-8 comes back from lief as bytes and raised
  `TypeError` in the ARM stub scan; Mach-O section flags lief has no name for raised in the code-area
  walk (the flags are now asked for one by one); a Mach-O cpu type lief has no name for comes back as a plain
  int, and comparing it with the enum raised `TypeError`; an ARM ELF whose `PT_ARM_EXIDX` segment has no entry
  raised `ValueError` in the pairing of its starts. All four ended as an error report. The fuzz targets fail on a small image that times out, on those block
  faults and on an error report whose traceback ends in a defect exception. *Measured against the previous head on the 50 bundled fixtures:* function and instruction
  sets identical, blocks of 5 functions change (`cxx_eh_elf_x64_O2`, `elf_cxx_landing_pads_x64`); callgrind gate
  +0.22% instructions.

### Compatibility
- The `pic_hash` and block hashes of a function that held instructions twice change (5 functions in two bundled
  C++ fixtures), and a block that ran across a gap is now two. `code_areas` in a report no longer reach past the
  mapped image. No compatibility constant moved.
- Recovery output moves on most binaries: functions start, end and split where the image's tables say they do.
  The Malpedia benchmark diff is expected to be non-empty for that reason. No compatibility constant moved.

## [v5.1.1] - 2026-12-08

### Added
- **(report)** `SmdaReport.release()` gives a report's functions back at once. Functions, blocks and instructions
  point back at their owner, so a dropped report is reference loops and waits for a full collector pass, while a
  caller that analyses many files in one process still holds the old ones. `release()` empties the report so reference
  counting frees it. The metadata stays and `is_released` is True; `xcfg`, the accessors on top of it and any function
  taken from the report before raise `SmdaReportReleasedError` instead of reading as empty. *Measured on `5ed7790`, 78
  Malpedia samples (not bundled) analysed, `toDict()` and `json.dumps` in one process, one run each:* collector time
  29.1 to 17.2 s, peak RSS 783 to 667 MB. Cost: none unless called. *Covered by `testReportRelease`.*

### Fixed
- **(report)** `toFile()` encodes the report before it opens the file, so a report that cannot be written no longer
  leaves an existing file empty.

## [v5.1.0] - 2026-12-07

### Added

- **(loaders)** Analyze ordinary x86/x64 ELF relocatable and COFF objects with deterministic section placement,
  section-relative symbols and supported relocations. Preserve the original input hash and record the derived layout,
  aliases and unresolved external references in `xmetadata.object_image`; no archive support is added.
  Synthetic fixtures cover both architectures. A pinned Ubuntu CRC32 kernel module additionally checks nine recovered
  bodies against its symbol addresses, extents and independent instruction counts, including the padding-label case.
  Unsupported relocations, TLS and extended object variants remain errors; linked-image recovery is unchanged by design.

### Changed
- **(core)** Decode each capstone window once and cut the per-instruction bookkeeping; on AArch64 keep a
  function's detailed context decodes, propagate constants once per register call and end the gap scan at the
  last code area. *Measured on `2e9e844` under callgrind, together with the two entries below:* 244.1 to 194.2
  billion instructions (-20%) over the ten gate fixtures plus 26 public x86, x64, ARM and ARM64 ELF, PE and Mach-O
  files; -8 to -10% on x86/x64 ELF and Mach-O, -14 to -31% on x86/x64 PE, -8 to -10% on ARM, -11 to -15% on ARM64
  ELF, -34 to -46% on ARM64 PE and Mach-O. Cost: none found, reports are bit-identical on those files, with and
  without `WITH_STRINGS`, on 78 Malpedia samples and on 148,000 generated buffers. *The 26 files and the samples
  are not bundled; the Instruction Count Gate reproduces the fixture rows.*
- **(core)** Keep less while analysing and let a finished analysis go without the collector. `ins2fn` is a paged
  `CodeOwners` mapping instead of a dict, equal operand strings are shared, and the reference loops between
  `Disassembler`, backend and analyzers are taken out when `analyzeBuffer()` returns. A new analysis drops the
  cached last result before it starts, and `analyze.py` drops the analysis state before it writes. *Measured on
  `2e9e844` with a 230k and a 705k instruction x64 ELF (not bundled):* peak RSS of one analysis 364 to 292 MB;
  analyse, `toDict()` and `json.dumps` ten times in one process 632 to 434 MB; `analyze.py -o` on the larger one
  1,006 to 658 MB. Cost: none in the output. `ins2fn` iterates in address order, `Disassembler.disassembly` is
  `None` after an analysis that fails in `analyzeBuffer()` or while its report is built, and `analyzeFunction()`
  called on its own after `analyzeBuffer()` has no deadline, where it used to inherit the finished analysis' one,
  and gets new indirect-call and jump-table analyzers, so nothing they held from that analysis carries over.
- **(labels)** Load less at start-up. ApiScout collections are parsed only for buffer analyses, since a file
  answers from its import table, and `purepdb` and `demangle` are imported on first use. *Measured on `2e9e844`
  under callgrind:* the import 2,607 to 2,500 million instructions, and 0.6 billion fewer for a PE file analysed
  with the XP collection configured. Cost: an image with a PDB or mangled symbols pays that import when it meets
  the first one, and a missing or broken collection file goes unnoticed until a buffer is analysed.
- **(cil)** Load the .NET backend (`dnfile`, `dncil`) on first use instead of with every import of
  `smda.Disassembler`. *Measured on `2e9e844` under callgrind:* the import drops from 2,607 to 2,504 million
  instructions (-3.9%). Cost: the first .NET analysis of a process pays that import inside its run. The
  Instruction Count Gate reports fixtures net of the import, so its `njrat` row reads +12.8% and fails on this
  change; with the import counted `njrat` is +0.4% and the other nine fixtures are 1.7 to 3.9% cheaper. Output
  is unchanged.

### Fixed
- **(labels)** Apply the per-DLL `aslr_offset` of an ApiScout DB in `WinApiResolver`, as ApiScout does. The
  offset was ignored, so a DB built with ASLR offsets mapped every rebased DLL to its file ImageBase, where most
  64-bit system DLLs collide at `0x180000000`. *Measured on apiscout's `win10_prof_1803_example.json` (`668c981`):*
  5,706 of 86,703 resolver addresses matched ApiScout's before, all 97,516 after. Cost: none, DBs without offsets
  (the bundled Win7 and XP ones) load bit-identical. *Not bundled; the behaviour is covered by
  `test_win_api_resolver_applies_aslr_offsets_of_the_database`.*
- **(loaders)** Read the object-file limits from the caller's `SmdaConfig` instance. `MAX_OBJECT_SYMBOLS`,
  `MAX_OBJECT_RELOCATIONS`, `MAX_OBJECT_NAME_LENGTH` and the `MAX_IMAGE_SIZE` of `ObjectImage.allocate()` were read
  from the class, so a value set on the config passed to `Disassembler` was ignored for ELF ET_REL and COFF input.
  `FileLoader` and `MemoryFileLoader` take an optional `config` and hand it to `load_object()`; without one the class
  defaults apply as before. The PE, ELF and Mach-O loaders still read `MAX_IMAGE_SIZE` from the class. Cost: none,
  default-config output is unchanged. The shared demangling dispatch moves to the public
  `labelprovider.symbol_names.readable_name`, so `BinaryInfo` and `ObjectSymbolProvider` no longer import a private
  helper of `PeSymbolProvider`. (follow-up to #435)
- **(aarch64)** Stop reading a pointer table behind an unindexed `ldr xN, [xM, #off]; br xN`. Without an index
  register or a relative entry the load reads one slot, but the analyzer walked 32 entries from the page base and
  booked every code pointer there as a case of the branching function: PLT0, Mach-O stubs and tail calls (`br`)
  through a fixed slot absorbed the functions their GOT, lazy-pointer or slot array named. *Measured on `2e9e844`,
  local corpus of 11 arm64 ELF, PE and Mach-O files plus Go builds:* +34 functions (`elf_arm64_ls` PLT0 held 167
  blocks, 28 of them `bti c` entries; three Rust `call_once` shims; Mach-O `__stub_helper` leaves `_matches_member`),
  none lost.
  *Covered by `testAArch64IndirectBranchFixes`, built from clang/lld output.*
- **(aarch64)** Stop at a function that begins with a `nop` when walking the padding after a call. The walk stepped
  over every `nop` before asking whether a function starts there, so a symbol that opens with one stayed inside the
  caller. A mid-walk stop needs a symbol or a finished function, not a data-pointer candidate, which Go images
  hold at `nop`s inside functions. *Measured on `2e9e844`:* `go_windows_arm64` +1 function at a `pclntab` symbol;
  no other file of the corpus moves. *Covered by `testAArch64IndirectBranchFixes`.*
- **(arm)** Follow Thumb-1's inline switch, `add rt, pc; ldrb rt, [rt, #disp]; lsls rt, rt, #1; add pc, rt`. The
  dispatch was resolved only when a load wrote the branch register directly, so the `lsls` between them left the
  table unread: its bytes decoded as code and every case became a function of its own. This is what clang 18 emits
  for a dense switch at `-mcpu=cortex-m0`/`m0plus`, `-O2` and `-Os`. *Measured on a ten-case switch built that way:*
  10 false functions removed at `-O2`, 5 at `-Os`, the switch function gets all its cases. Cost: none on the four
  armhf files of the local corpus (Thumb-2 and A32 only, bit-identical) or on the `tbb` form cortex-m3 gets.
  *Covered by `ArmThumbOneInlineSwitchTest`.*
- **(loaders)** Map ELF and Mach-O segments that start at address 0. Every mapping pass skipped each segment
  with a zero `virtual_address`, which also dropped the first `PT_LOAD` of a PIE or shared object linked with
  `--no-rosegment`, so a section-less ELF mapped none of its code. Only unmapped segments (non-load, empty, or
  `__PAGEZERO`) are skipped now; a Mach-O dylib whose smallest section offset is 0 (zerofill) also gets its header
  mapped. *Measured on `2e9e844`:* the 28 files of the smda-perf corpus (not bundled) -- identical function sets, the
  mapped Mach-O header bytes now match the file. Cost: none observed. *Covered by `testZeroVaddrSegments`.*
- **(loaders)** Honour the PE `SectionAlignment` and clamp raw copies. Section sizes were always rounded up to 0x1000,
  so with `/align:0x200` the code areas of `.text` swallowed the following `.rdata` and its bytes were disassembled as
  functions. `getCodeAreas`, `BinaryInfo.getSections` and `mapBinary` now round to the header's alignment (a power of
  two up to 64 KiB, else the page), a section's raw data is no longer copied past its own virtual extent, and the
  header copy is `SizeOfHeaders` long, as the Windows loader maps it (sections with raw offsets below 0x200 were
  copied into it). *Measured on `2e9e844`:* the 28 files of the smda-perf corpus and 43 Malpedia samples (not bundled)
  -- identical function sets. Cost: none observed. *Covered by `testPeSectionAlignment`.*
- **(labels)** Name ordinal-only PE exports `Ordinal_<n>`. `parseExports` took only exports that carry a name, so a
  `NONAME` export was neither labelled nor a function seed. Only entries pointing into an executable section are
  taken, and none from a directory whose ordinal base leaves no room for 16-bit ordinals (dumped images carry
  garbage export tables). Forwarders are still skipped, and a named export at the same address keeps its name.
  *Measured on `2e9e844`:* the 28 files of the smda-perf corpus and 43 Malpedia samples (not bundled) -- identical
  function sets. *Covered by `testPeOrdinalExports`.*
- **(intel)** End a function at `ud0`, `ud1`, `ud2`, `sysret` and `sysexit`. Block building already stopped there, but
  traversal only knew `int3` and `hlt`, so it ran on into the next function and booked its bytes without putting
  them in any block. Traversal, block building and the gap scan now read one terminator table (so a failed gap run
  that ends in `int3` or `retf` also counts as ending cleanly). Two follow-ups the stop exposed: the gap scan dropped
  the rest of a gap once a function found since covered its start, and the `.eh_frame` landing-pad and FDE-range
  refusals only ran on ELF, so 32-bit PE built with DWARF unwinding (mingw, Rust gnu; `.eh_frame` or the stripped
  `.eh_fram`) reported its landing pads as functions. *Measured on `2e9e844` together with the two fixes below, 32
  stripped clang/gcc/mingw/rustc/Go builds with symbol truth:* +4144 functions, 3504 of them at symbols; -2193, 8 at
  symbols. *The `ud2` stop is covered by `testX86FunctionBoundaryFixes`; the gap-scan and PE `.eh_frame` parts only
  by that measurement.*
- **(intel)** After a call into padding, cut when a function candidate sits at the aligned entry behind the padding,
  not only at the padding itself. A prologue-less function after a `noreturn` call stayed inside the caller. This
  holds on every format, Go included, as a candidate at the padding already did; padding reached by falling through
  keeps the entry-shape check, as it can be loop-head alignment. *Covered by `testX86FunctionBoundaryFixes`.*
- **(intel)** Book a jump table's data only once a table resolves. The table arms added the `lea` base and the
  entries they read to the data map before anything checked them, so an unresolved `lea; jmp reg` left the start of
  its target marked as data: Go's `runtime.call*` were found four bytes late or not at all. The refs of all arms are
  held back and dropped when none resolves; when one does, an earlier arm's failed guess is still booked with it, as
  before. A register-based table is now only walked with a bound (compare or mask) in the window: without one it is
  a call through a pointer array (vtable, dispatch array), and walking it merged the pointed-to functions into the
  caller. *Covered by `testX86FunctionBoundaryFixes` and `testJumpTableAnalyzer`.*

### Compatibility
- **(aarch64)** Function sets move on images with PLT stubs, Mach-O stubs, slot calls through a fixed pointer, or
  `nop`-led functions after a call: the branching function loses the blocks it absorbed and its `pic_hash` moves,
  the absorbed functions are reported on their own.
- **(arm)** Function sets move on Thumb-1 images with inline byte or halfword switches: the switch function takes
  its case blocks back and its `pic_hash` moves.
- **(intel)** Function sets move on x86/x64 images with code after `ud2` (including Linux kernel `WARN` sites, where
  execution resumes after the trap: that code can now surface as gap functions), unresolved `lea; jmp reg`
  dispatch, calls through pointer arrays, prologue-less functions after `noreturn` calls, and 32-bit PE with
  `.eh_frame`: absorbed functions are reported on their own and the absorbing function's `pic_hash` moves.

## [v5.0.2] - 2026-10-29

### Added
- **(labels)** `MAX_DELPHI_METADATA_ENTRIES` (default 1,000,000) caps the metadata entries the ReSym provider
  reads per image, so a corrupt or hostile image cannot drive VMT and method-table parsing without bound.
- **(binja)** Export 32-bit ARM views (`armv7` and `thumb2`) as `arm` reports. Each function is decoded in
  its own instruction set and carries `thumb` metadata like the file-based backend. A T32 function's blocks in A32
  (PLT veneers) are left out. Where an A32 and a T32 function claim the same bytes, only the one with more evidence
  is exported: no invalid instructions, then more references to its start. `binja_analyze.py` creates T32 functions
  as T32. *Measured on `04652e66` with Binary Ninja 6.0.10905 on the bundled `arm_lz4_mixed_O2`, `arm_lz4_thumb_Os`,
  `armnt_lz4_dll` and `mirai_arm`:* 479 of 491 ground-truth starts exported, all in their ground-truth instruction
  set. Cost: four `udf #0xf9` in the ARMNT DLL that Capstone cannot decode. Big-endian ARM stays unsupported.

### Changed
- **(labels)** Delphi detection is looser. `_computeDelphiScore` now reaches the 0.6 that `checkDelphi()` needs
  when ReSym validates at least two self-referencing VMTs (one can occur by chance; a real image has one per class,
  dozens from the RTL alone), which turns on the Delphi candidates and finally recovery. Pythia no longer requires
  `_validate_metadata_addresses`, and Pascal strings decode as cp1252, so 0x80-0x9F count as printable. Cost: a
  non-Delphi image is somewhat more likely to be classed as Delphi. *Not measured on non-Delphi samples:* none of
  the bundled non-Delphi fixtures contains `TObject`, so they never reach these checks.
- **(aarch64)** Jump the gap scan over non-executable sections instead of stepping through them a word at a time.
  `nextGapCandidate` now bisects into the sorted, merged executable section ranges and resumes at the next one, as
  the ARM backend already does. *Measured on `04652e6`:* gap scan time on a 50 MB Go ELF (gh 2.62.0 linux/arm64)
  11.8 s to 3.2 s, about 5% of the whole run, and 25-60% less on three numpy/pydantic-core wheel libraries. Recovered
  functions, blocks, instructions and PIC hashes are identical on all four. *Not bundled; the behaviour is covered by
  `testAArch64GapScanExecSkip`.*

### Fixed
- **(common)** Read successors in `Tarjan.closure()` with `graph.get(v, ())`, as `calculateScc()` already does.
  A vertex that only appears as a successor raised `KeyError`. Nothing in SMDA calls `closure()`, so no report
  output changes. (#414)
- **(labels)** Repair Delphi class RTTI offsets, published/extended method-table traversal, record bounds,
  Unicode names, executable-target validation and Pythia table bounds, and prefer explicit PDB names over generic
  PE entry-point labels. Cache shared legacy tables, share provider results and use a dependency-free
  pointer-suffix scan. *Measured on the supplied `1d4e5452…5681c` sample against `04652e6`:* 292 usable labels
  become 7,969; five-run median provider time falls from 1.100s to 0.084s, with lower peak Python allocation.
  Real metadata excerpts and malformed-input tests are bundled; the full binary is private. See
  `profiling/delphi_audit/`.
- **(labels)** PE export and entry-point labels (and their candidates) are no longer dropped when a PDB is
  supplied. The PDB pass re-ran every label provider on the PDB's empty `BinaryInfo`, which cleared
  `PeSymbolProvider`; it now updates only `PdbSymbolProvider`. With `USE_SYMBOLS_AS_CANDIDATES` on by default,
  exports and the OEP are candidates again on PE+PDB runs, so the function set can grow where the PDB does not
  already name an export. *Measured against `bfe39ec`:* `msvc_cxx_pdb_pe` with its PDB keeps 3 PE symbols instead
  of 0; the function sets of `msvc_cxx_pdb_pe` and `rust_pe_msvc_i686` with their PDBs are unchanged.
- **(intel)** Recover normal-flow continuations from the validated 32-bit Delphi finally-dispatch idiom.
  Constructor tails previously ended at `pop eax; jmp eax`; match the saved continuation and linked
  handler thunk before following the missing edge. Real and generated regression fixtures are bundled.
  *Measured against `bfe39ec`:* complete reports bit-identical on 18 bundled non-Delphi x86/x64 PE, ELF and
  PE+PDB fixtures. *Reproduced by reviewer on 16.*
- **(arm)** Pass operands through `SmdaInstruction.getMnemonicGroup()` for ARM.
  Float-suffixed NEON instructions using `q` registers now classify as vector (`V`); scalar VFP stays float (`F`).
  This changes ARM escaped-block signatures, so stored ones need recomputing; recovery and PIC/opcode hashes are
  unchanged. Covered by `testArmDisassembler` and the fingerprint corpus's new ARM cases.

### Compatibility
- **(labels)** Delphi names gain correct unit/class qualification and validated signatures.
- **(labels)** An explicit PDB symbol now takes precedence over PE's synthetic `original_entry_point` label
  at the same address.
- **(intel)** Delphi finally continuations extend owning function bodies and can change CFG fingerprints.
- **(arm)** `ESCAPER_DOWNWARD_COMPATIBILITY` moves from `4.4.5` to `5.0.2`, the release that ships the NEON
  grouping change, so ARM reports from 5.0.1 and earlier compare as stale.

## [v5.0.1] - 2026-10-20

### Changed
- **(core)** Tune Capstone lookahead and streamline graph traversals. Block decoding uses 32-byte ARM/AArch64
  windows and 30-byte x86 windows, preserving the 15-byte default used by x86 padding probes; simplify the dominator
  node set and iterative Tarjan traversal. Add mixed ARM/Thumb and Thumb-only targets to the fixture benchmark.
  *Measured against `a23d395`:* Debian dash AArch64 decoder calls fall from 20,030 to 4,958; ARM32 stays at 6,581.
  Complete report hashes match on ARM32, AArch64, x86 and x64. Instruction-size bounds and padding semantics are
  unchanged. (#408)

### Fixed
- **(common)** End the gap scan at the image end, not at the address mask, preventing intel and ARM timeouts on
  32-bit images at or across 4 GiB and intel timeouts on images ending there in a non-padding byte.
  An in-image mask remains a forward-only checkpoint, preserving recovery above 4 GiB after a failed gap candidate.
  *Measured against `a23d395`:* Debian dash i386 text ending at, crossing and above 4 GiB changes from `timeout` to
  `ok` with the same 233, 27 and 0 functions; complete dash file reports match on ARM32, AArch64, x86 and x64.
  The crossing-boundary regression retains all three functions. Branch-target address masking remains limited. (#407)

## [v5.0.0] - 2026-10-16

### Added
- **(arm)** Add a 32-bit ARM backend for A32 and Thumb/T32 code in ELF, PE (ARMNT, Windows CE), Mach-O armv7 and raw
  buffers, choosing the instruction set per function (`architecture_metadata["thumb"]`) from its strongest evidence:
  the image's own statements, then decoded instructions, then linear scans. Starts come from symbols,
  `.ARM.exidx`/`.pdata`, Go pclntab, calls and relocated pointers; switch tables, PLT/IAT stubs and veneers are
  followed, IT conditions survive `getDetailed()` and `Exporter`, and `ArmInstructionEscaper` gives PicHash/OpcHash.
  *Measured on `9b8d24c`:* 264 stripped Debian bookworm armhf/armel binaries against their dbgsym symbols, 97.3%/95.4%
  of 91,686 functions found, 675/953 false starts, none in the wrong mode, 0.85 s per file; every instruction in the
  three bundled lz4 ELF fixtures lands on a ground-truth instruction start. Not reproduced: the corpus is not bundled,
  the 12 ARM fixtures are. *Cost:* a raw buffer has no symbols or unwind table to start from and finds fewer
  functions. (#364)

### Changed
- **(core)** Give `SmdaInstruction` and `SmdaBasicBlock` `__slots__` and trim per-instruction work: blocks are built
  in one pass, block refs skip normalization without `try_ranges`, `getReferencedAddr` skips its regex without a `0x`,
  Dalvik decode objects are slotted and its payload-range checks are plain loops, the AArch64 nibble formatter is
  unrolled. *Measured on `ff722ac`,* callgrind instructions of a second analysis on the 8 benchmark-gate fixtures: -3.4%
  on 3.13 (`pe_export` -0.2% to `blockblast` -7.8%), -1.7% on 3.11; heap held by the report (tracemalloc) -6% to -9%.
  Wall time is inside noise. *Reproduced on bundled fixtures.* Cost: none in output, reports identical on 112 bundled
  fixture and fuzz-corpus inputs; instructions and blocks no longer take attributes outside their slots. (#404)

### Fixed
- **(core)** Keep an uncomputed block hash uncomputed across pickle and `deepcopy`. The `_UNSET` sentinel came back as
  a bare `object()`, which `getPicBlockHash()` and `getOpcBlockHash()` then returned as the hash. *Measured on
  `ff722ac`:* `cutwail` (file mode) with blocks built but not hashed returned it on all 253 blocks, now on none.
  *Reproduced on bundled fixtures.* No cost; pickles written before this change still load. (#404)
- **(build)** Declare capstone's lower bound as `>=5.0.2`. `StringExtractor` imports `CS_GRP_BRANCH_RELATIVE`
  since #382, which capstone 4.x does not have, but only `capstone<6` was declared, so pip resolved 4.0.2 beside
  dumpulator (`capstone~=4.0.2`), `pip check` passed, and `import smda.Disassembler` raised ImportError. 5.0.0.post1
  and 5.0.1 import `distutils` and fail on Python 3.12+. *Measured on Python 3.14:* full suite 2397 passed on 5.0.2
  and 5.0.9 alike; 4.0.2 fails at collection. Cost: smda no longer co-installs with dumpulator 0.2.6. (#405)

### Compatibility
- **(arm)** Little-endian 32-bit ARM ELF, PE and Mach-O files, and raw buffers the probe reads as ARM, now return an `arm`
  report instead of the `status == "error"` report naming an unsupported instruction set. Big-endian ARM still
  returns that error, now naming `armeb`. On ARM ELF images `ElfSymbolProvider` keys function symbols without the
  Thumb bit, so labels land on the address the code starts at. (#364)

## [v4.11.0] - 2026-10-15

### Added
- **(utility)** `extract_strings` reads Go and Rust strings at their real length, from the paired length load or a
  (pointer, length) header, as UTF-8, with `data_addr` on the string. Adds `mode="rust"`, picked when the Rust score
  and a `/rustc/<commit>/` path agree; Go mode still needs a pclntab. A reference without a usable length keeps the
  NUL-terminated read, stopped at the next referenced address. *Measured on `0575a23`, reproduced by reviewer on
  bundled fixtures:* `rust_pe_gnu` 2657 -> 2909 refs, strings over 200 chars 820 -> 1, 3 pointer reads lost. Cost:
  an in-image `/rustc/` path puts `mirai_x64` in Rust mode and shortens 13 of its 162 strings, 16 before #402 (tail-merged C strings
  such as `"\r\n"` -> `"\r"`); string extraction on `rust_pe_gnu` went 0.66 s -> 1.12 s on the reviewer's machine. (#382)

### Changed
- **(core)** Keep the per-instruction state of large images compact: a lone code reference is stored bare, not in a
  one-element set (`AddressRefs`), `code_map` reads `ins2fn`, mnemonics are interned and pointer escaping drops the
  capstone detail. *Measured on `af37541`, not bundled:* RSS after analysis libjvm.so 7,289 to 4,015 MB. *Reproduced
  by reviewer:* peak RSS -26 to -35% on libpython3.14.so, libcrypto.so.3 and an x64 and an ARM64 PE, CPU 1-7% lower,
  reports identical. Cost: `code_map` can no longer be assigned, writes through it land in `ins2fn`, and its values
  are function starts; lone `code_refs_from`/`code_refs_to` entries read as frozensets that only `add()` and
  `discard()` change. (#396)
- **(core)** Suspend the cyclic garbage collector while a buffer is analysed. Analysis builds millions of long-lived
  objects and almost no cycles, so every full collection walked the growing heap and freed nothing. *Measured on
  `af37541`, not bundled, reproduced by reviewer:* analysis CPU on libpython -27% under CPython 3.12 (14.4 to 10.5 s),
  -5 to -7% under 3.14, whose incremental collector already does less; reports identical. Cost: the collector is off
  process-wide during analysis, and a `toDict()` right after pays one heap walk (1.0 to 2.2 s on 3.12). (#396)

### Fixed
- **(loaders)** Start a mapped ELF at its `PT_LOAD` segments where the sections miss them, so the ELF header is
  mapped. With no section headers (as UPX leaves them) the base was 0; with a header-only first `PT_LOAD` (lld, no
  `.rodata` or build-id) it sat a page above the header. Either way `disassembleBuffer` lost the header and found no
  code or the wrong architecture. *Measured on `b34154e`:* the 18 bundled ELF fixtures with section headers zeroed
  map at their sectioned base and size, was 3 (three overran `MAX_IMAGE_SIZE`). *Reproduced on bundled fixtures.* No
  cost: base and functions unchanged on the shipped fixtures, 264 Debian armhf/armel and 50 x86 system ELFs. (#394)
- **(loaders)** Keep a mapped ELF buffer's dynamic symbols. lief read `disassembleBuffer()`'s image by file offset and
  so missed the dynamic table of any segment mapped above its offset; `ElfFileLoader.unmapImage` now rebuilds the file
  layout from the PT_LOADs when the table is found at its address but not at its offset. *Measured on `af37541`:* 7
  built x86/x64/AArch64 libraries, exported-function labels in buffer mode 0 -> 33 (file 33); the ELF fixtures gain
  their imports in buffer mode (19, 16, 3), functions/blocks/instructions bit-identical on every pre-existing fixture
  in every mode. *Reproduced on bundled fixtures.* Cost: one extra lief parse per mapped ELF buffer. (#395)
- **(intel)** Keep the body behind an early `ret` in its function when the body is analyzed first. A body whose
  prologue outranked its entry in the candidate order was a function by the time the entry's jcc reached it; the jcc
  now takes it back when the entry's own code runs without a gap into the `ret` in front of it, at most 0x100 bytes
  past the entry, and analyzes it again if the entry does not keep it. *Reproduced by reviewer on 494 benign PEs (not
  bundled):* 70 starts fewer in 55 files, all bodies behind their entry's `ret` (`_RTC_CheckEsp`, `__isa_available`
  helpers, LLVM shrink-wrapped functions), runtime unchanged. (#388, #389)
- **(utility)** Go mode no longer loses the whole report to an `OverflowError` when a string header's length word is
  out of range; sized reads stop at 64 KiB. Lengths that cut a C string short now fall back to it, so cgo code keeps
  `open("/dev/watchdog", 2)` whole. *Bundled fixtures with a pclntab header planted in padding:* `mirai_x64` errored
  on master and now has 125 refs (162 unplanted); in Go mode 1-character reads are dropped. *go1.24.7 amd64 and 386
  builds, not bundled, not reproduced:* unchanged by the fallback, 4 two-character reads gained on 386. (#382)
- **(utility)** Go and Rust mode keep a C string whose last character the compiler also stores as a string of its
  own (`"="` in the tail of `"url="`); the NUL-terminated read stopped at the suffix's reference. Adds a 1 MB go1.24.7
  linux/amd64 fixture so Go mode is tested on a real pclntab. *Measured on `1cec0bc`, reproduced by reviewer on
  bundled fixtures:* `mirai_x64` with a planted pclntab header or `/rustc/` path keeps `url=` and `Cookie: ` (3 refs
  longer; in Rust mode 13 strings shortened against unplanted, was 16); `rust_pe_gnu` and the Go fixture are
  unchanged. Chains of suffixes (`"\r\n\r\n"`, `"\r\n"`, `"\n"`) are still cut. (#402)
- **(ida)** The IDAPython backend no longer fails the whole export when IDA passes no name for an import by ordinal.
  `_cbEnumImports` concatenated the missing name and raised `TypeError`; it now writes `module!#<ordinal>`, as the
  `ida_domain` backend already does. A stubbed `enum_import_names` test reproduces it. IDA 9.4 names such an import
  itself (`mcritord_23`), so it is not known which IDA versions reach the error. No recovery output changes. (#400)

### Compatibility
- **(intel)** x86 function boundaries move where an early-return body was analyzed before its entry: the body now joins
  the entry instead of standing as a function of its own. (#388, #389)
- **(utility)** String output changes on every binary extracted in Go or Rust mode: strings stop at their real
  length instead of running into the next literal, some are added or dropped, and UTF-8 ones carry the new
  `utf8` type. Nothing in mcrit, mcrit-plugin or capa reads `type` or `data_addr`. (#382)

## [v4.10.0] - 2026-10-14

### Changed
- **(labels)** Read every mangled symbol through the `demangle` package, pinned at `==0.5.1`, where an installed
  plugin cannot replace a built-in scheme unless the caller asks. `ItaniumDemangler`, `MsvcDemangler`,
  `MachoDemangler` and `rust_demangler` keep their public functions and wrap it, replacing the `pycxxfilt` build, the
  vendored MSVC and Rust demanglers and the `swift demangle` subprocess. *Measured on the bundled fixtures:* every
  Itanium, MSVC and Rust label is unchanged; 32 of 7,937 stored labels change, all Swift names a host without a Swift
  toolchain left mangled. *Reproduced on the bundled fixtures.* Cost: C++ names demangle slower per name than the
  native build did; labelling the fixtures end to end went 381 ms to 297 ms cold, measured on 0.5.0. (#379, #383)
- **(labels)** Bump `demangle` to `==0.6.0`. Labels move on non-ASCII and ARM64e names: Itanium and Swift source-name
  lengths count UTF-8 bytes, as GCC and Clang mangle them, so `_ZN4main5caféE` reads as `main::café` where it was
  refused, `_Z4cafév` is now refused, and `$s4main5caféV1fyyF` reads as `main.café.f() -> ()` instead of
  `maincaféV.f() -> ()`. MSVC ARM64e `__ptrauth` names, refused before, now demangle, and Swift `~Deinitable` is
  rendered by name. Rust gains bounds checks on oversized lengths with no output change found. *Measured on the
  bundled fixtures:* 8,282 labels, 0 changed; no fixture name is non-ASCII. *Reproduced by reviewer.* (#387)
- **(labels)** Rust names follow rustc-demangle: a lowercase `.llvm.` suffix is kept (`foo::bar.llvm.1234567890abcdef`),
  `_RIC1aKh_E` reads as `a::<0>`, `_ZN3$u$E` as `$u$`, and `_ZN17h0000000000000000E`, a hash and nothing else, is
  refused instead of labelled `""` and stays mangled rather than read as C++. MSVC now reads `void f(...)` and
  `operator co_await`, and still refuses malformed names llvm-undname reads past (a literal length that disagrees
  with its bytes, a non-hexadecimal unnamed-namespace discriminator, a scope fragment `?` does not open, a
  conversion operator with parameters). None of these names occurs in the bundled fixtures.

- **(binja)** Read instruction lengths from the core instead of rendering each block's disassembly text.
  `_instructionAddresses` iterated each block, which builds text tokens for every instruction, and ran twice per
  block; it now calls `get_instruction_length` with the block's architecture, decodes each block once and serves
  `getInstructionBytes` from one read per block. *Measured on `2247ee6` with Binary Ninja 6.0 on a 2,329-function
  x64 PE, not bundled, median of three:* `exportBinaryView` 7.39 s to 2.15 s, report identical. Cost: one bytes
  object per instruction is held for the lifetime of the interface. (#378)

### Removed
- **(labels)** The vendored MSVC demangler, the vendored Rust demangler and the Swift subprocess machinery,
  2,519 lines under `src/`, with the NOTICE section for the demangler behaviour they reimplemented.
  `primeSwiftSymbols` stays as a no-op for callers.

### Fixed

- Keep a shrink-wrapped function's frame setup in the function whose early-exit check runs ahead of it: on AArch64
  the code before an unnamed, uncalled exception record or prologue seeds the function, and on x86 a jcc into a
  prologue-only candidate stays in the function unless that candidate sits aligned behind padding. Reproduced on the
  bundled #385 fixtures. *On python.org's 3.13.7 `python313.dll` (not bundled), PDB as truth, against `ddffed4`:*
  ARM64 without the PDB gains 24 entries, splits inside functions fall from 55 to 23, and `__gsfailure` joins
  `__security_check_cookie` (pinned in a test); x86 loses nothing. (#384)

- Stop decoding a function at a switch table it reads. MSVC puts the table right after the last block, and when that
  block ends in a call that does not return, decoding ran on into the table and the next function; a function that
  reached a table before its dispatch is analyzed again with the table known. A two-level switch's byte table is
  booked as data, so the gap scan no longer starts functions in it. *Same DLL, x86:* 2 functions recovered, none
  lost, starts inside functions 116 to 43. The official sqlite 3.54 DLL drops 44 (x86) and 1 (x64) false starts that
  sat inside switch tables. (#384)

- **(intel)** Bound Go 1.22+ type-switch jump tables by the `and` mask on their index (capped at 0xFF, and tightened
  by any `cmp` on the index behind it). Writes to an unrelated register no longer drop the index tie, so since the
  backtrack window is address-ordered the tie can now reach a `cmp` in another block. *Measured on the issue's
  go1.24.7 reproducer, windows and linux amd64 (not bundled):* `image/draw.DrawMask` drops from 1,065 / 549 blocks
  to 238. *Malpedia CI corpus:* 154/155 files identical; one Akira ELF goes -13/+4, as a recovered table removes a
  false function that had split a gap. Bundled fixtures keep their golden results. (#363)
- **(intel)** Resume the gap scan past a failed candidate on binaries padded with nops. The int3 resume from #338
  never fires on GCC/Clang ELFs, so when the failed candidate's straight-line code ends in `ret`/`jmp` and only
  nops follow up to a 16-byte boundary, the scan now resumes there. Only capstone's `nop` counts, so old i386
  binutils fillers (`lea esi, [esi]`, `mov esi, esi`) are not padding: Delphi emits `lea eax, [eax]` inside code.
  *Reproduced by reviewer on 866 stripped x86/x64 ELFs against their symbol tables:* +464/-2 true starts,
  +2/-6 false starts. *Malpedia CI corpus, before #380:* 152/155 files identical, +111 functions, none lost. (#381)

### Compatibility
- Function boundaries move on AArch64 images with shrink-wrapped functions, on x86 code that jumps over an early
  `ret` into a prologue, on functions with a switch table behind a call that does not return (any architecture),
  and on x86/x64 two-level switches. (#384)

## [v4.9.0] - 2026-09-28

### Added

- `smda.export`: the engine that turns a disassembler frontend's analysis into a report, and
  `Disassembler.setExporter(exporter)` to pin one, which `ida_domain_export.py` and downstream
  callers used to do through a private flag. (#360)

- **(binja)** Export Binary Ninja's analysis as a SMDA report, the way `smda.ida` does for IDA.
  `smda.binja.BinjaInterface` reads functions, blocks, edges, symbols and imports from a
  `BinaryView` and feeds `smda.export.Exporter`, `smda.binja.BinjaExporter.exportBinaryView(bv)`
  wraps the two, and the scripts match the IDA ones: `binja_export.py` exports the open view from
  *Run Script...* or a binary or `.bndb` headlessly, and `binja_analyze.py` adds SMDA's recovered
  functions and names to the open view as one undo step. Ported from the MCRIT plugin, where the
  exporter was versioned by the plugin's releases instead of the report format it produces. No new
  dependency: Binary Ninja's API comes with the application, and the module imports without it.
  *Measured with Binary Ninja 6.0 on an x64 PE DLL, two x86_64 Mach-O binaries and `/bin/ls`:*
  reports identical to the plugin's exporter except `oep`, which ELF and Mach-O reports now record
  relative to the base address as native SMDA reports and IDA exports do (the plugin recorded an
  absolute address; PE entry points were already RVAs). *Not reproducible from the repository:*
  none of the binaries is bundled and the comparison needs a licensed Binary Ninja. No cost to the
  disassembly backends, which it does not touch. (#357)

### Changed
- **(cli)** `analyze.py` detects container formats on its own, so `-p/--parse_header` is no longer
  needed to get a PE/ELF/Mach-O/Delphi-KB/DEX file mapped and its symbols parsed. Routing is decided
  by `shouldParseHeader()`, which asks every loader in `FileLoader.file_loaders` whether it claims
  the bytes -- the same list `FileLoader` dispatches on, not a second copy of the magic. An explicit
  `-a/--base_addr` or `-i/--oep` still selects raw buffer mode, because a dump of a mapped image
  begins with the header it was mapped from and the caller naming its base address is describing
  exactly that -- and so does a base address in the file name, the `_0x<addr>` form
  `parseBaseAddrFromArgs()` already read, since a memory-dumped PE still starts with `MZ` and would
  otherwise be mapped a second time; `-p` keeps working and overrides all of them. DEX is unchanged
  in output: routed through `disassembleFile` the `blockblast` fixture yields the same 2,219
  functions / 2,527 blocks / 9,824 instructions at base 0 as the buffer path. Detection needs the bytes, so `disassembleFile()` and
  `FileLoader` take an optional `buffer` the caller has already read and skip reading the file a
  second time; omitting it loads from the path as before.
- **(build)** Correct the package summary and describe the package to PyPI properly. The summary
  shipped `disassmbler` in every release's metadata, which is also the string PyPI's search index
  matches on. The classifier list gained `Typing :: Typed` -- `py.typed` has shipped since the
  package-data entry was added, with nothing advertising it -- plus the two `Intended Audience`
  entries, `Programming Language :: Python :: 3 :: Only`, and a `keywords` list, none of which
  PyPI could infer. No code, no runtime dependency and no report field moves.
- **(build)** Stop shipping `tests/` in the sdist. setuptools' default rules picked up every
  `.py` file under the root but not the extension-less xored corpora they read, so the published
  sdist carried 1.6 MB of a test suite that could not run from it -- and the corpora are live
  malware, which is not something to publish to an index either. A `MANIFEST.in` prunes it; the
  sdist goes 3.12 MB -> 1.49 MB and the wheel is unaffected. Run the suite from a clone.

- The export engine moved out of `smda.ida` into `smda.export`. `Exporter(config, interface)` builds
  the report from any `BackendInterface`, and `BackendInterface` now declares exactly the methods
  the engine reads: `getApiMap` and `isExternalFunction` added, the never-called `getApiOffsets`
  dropped. The engine was IDA-only in name: the interface it reads has had two IDA implementations
  since the IDA Domain backend, and nothing in it touches IDA, so a second frontend should not
  import it from the first. `smda.ida.IdaExporter` and `smda.ida.BackendInterface` remain as
  before, so no caller changes; the engine's code moved verbatim. (#360)

- **(ci)** Pull requests only start the jobs their diff can move. A `Changed paths` job reads
  the PR file list and gates the rest: the MCRIT install matrix needs a packaging change, lint
  and tests skip a documentation-only PR, the two security audits need a dependency or `.github/`
  change, the benchmark workflow triggers only on files that can move output or timing and skips
  Malpedia for changes confined to the AArch64, CIL or Dalvik backends, and each fuzz target runs
  only when its region of the tree was touched. `push`, `schedule` and `workflow_dispatch` still
  run every job. (#359)

### Fixed

- **(report)** Refuse an ELF or Mach-O synthesis whose section span exceeds `SmdaConfig.MAX_IMAGE_SIZE`, instead
  of allocating it. `_resolveFunctionOffsets` bounded the span from the first function offset to the last
  function's extent end, but `_syntheticSpan` also stretches the section up to the highest function offset. A
  report whose function offset lies far above its own blocks therefore passed the check and asked `_nopFill` for
  gigabytes. `fuzz_synthesis` found it on `master` after #371 merged, though synthesis has not changed since 4.8.0.
  `_syntheticSpan` now raises `ValueError` over the limit, the same operational error the offset check raises. PE
  synthesis, which does not use it, still builds such a report. *Reproduced in `tests/testSynthesis.py`:* a report
  with one function 0x90000000 above its blocks raises `MemoryError` under a 4 GiB cap before this change, and
  `ValueError` without allocating after it. (#376)

- **(ci)** Classify a large pull request's file list correctly. Every path filter piped the list into
  `grep -q` under `set -o pipefail`; `grep -q` exits on its first match, `printf` then dies of SIGPIPE once the
  list outgrows the 64 KB pipe buffer, and the pipeline's exit status reads as "no match". A PR of about 1,500
  paths or more could therefore skip lint, tests, the audits, the benchmark and fuzzing and still show green, and
  pass the changelog check without an entry. The filters now read the list from a here-string. On the same
  change, `CHANGELOG.md` no longer counts as documentation for the lint/test gate (the release guard tests parse
  it), `data/` counts as benchmark input (`run_perf_check.py` loads the ApiScout database from it), and the MCRIT
  install matrix runs when `ci.yml` itself changes. *Measured by running each filter's step script locally against
  a stubbed file list:* at 3,000 paths the old filters gave the wrong verdict in every workflow and the new ones
  the right one; on small lists both agree except for the three filter changes above. (#370)

- **(binja)** Cap the image `BinjaInterface.getBinary()` assembles at `SmdaConfig.MAX_IMAGE_SIZE`, as the IDA
  frontends already do. It allocated from the lowest segment to the highest segment end in one piece, so a view
  whose segments lie far apart raised `MemoryError` instead of exporting. Both frontends now share
  `assembleSegmentBuffer`, which moved from `smda.ida.segment_mapping` to `smda.export.segment_mapping` (the old
  module re-exports it); its truncation warning no longer names IDA. No other change to Binary Ninja output: a
  segment's unbacked tail past `data_length` is still zero-filled and still counts toward the image size. (#371)

- **(report)** Apply `SmdaConfig.MAX_IMAGE_SIZE` when a report is written, not only when it is read. Since #350
  `fromDict()` refuses to inflate a stored buffer larger than the limit, but `toDict()` still packed any buffer, so
  a dump over 100 MiB analysed with `STORE_BUFFER=True` wrote a buffer that its own reload dropped. `toDict()` now
  leaves out a buffer over the limit and logs a warning, so a written report loads back with everything it
  contains; the in-memory report keeps its buffer. No cost for buffers within the limit, which serialize as
  before. Nothing in the MCRIT family reads a stored buffer (searched 2026-09-28). (#372)

- **(cli)** Keep shellcode that starts with `MZ` in raw buffer mode. `analyze.py`'s container detection took any
  loader's `isCompatible()` as its answer, and `PeFileLoader`'s checks only the two `MZ` bytes, so `MZ`-prefixed
  shellcode went down the PE header path and could come back as an empty report. For PE, detection now also needs
  the `PE\0\0` signature at `e_lfanew`; `isCompatible()` itself, which `FileLoader` dispatches on, is unchanged, and
  `-p` still forces header parsing. No cost on well-formed PE files, which carry the signature (`cutwail` fixture). (#373)

- `Disassembler(backend="IDA").disassembleFile()` no longer fails on the unconditional
  `addPdbFile` call; the export engine now carries the same no-op the CIL and Dalvik backends have.
  (#360)

### Security

- **(report)** Bound stored report-buffer inflation by `SmdaConfig.MAX_IMAGE_SIZE` and reject non-native ZIP
  layouts before materializing their contents, so a crafted serialized report cannot trigger unbounded
  decompression while the remainder of a malformed report stays loadable. (#350)

## [v4.8.0] - 2026-09-14

### Added

- **(ci)** Pushing a `vX.Y.Z` tag now releases: the workflow builds, publishes to PyPI through
  trusted publishing, creates the GitHub release from that version's changelog section, and closes
  the milestone named for the tag. It refuses to publish unless the tag matches the packaged
  version, the version has a changelog section, the commit is on `master`, CI passed on that
  commit, and the milestone has no open items — the checks that previously lived in a person's
  memory between `make package` and `make publish`. No API token is stored anywhere, and each file
  carries signed provenance. Pre-release tags (`v4.7.0rc1`) are marked as such. A manual run
  rehearses the whole path against TestPyPI. The process is documented in `RELEASING.md` and is
  the one every MCRIT ecosystem repository follows. (#343)

### Changed

- **(core)** `SmdaConfig.VERSION` is read from `smda.__version__` instead of being a second literal
  kept in sync by hand, so a release bumps one line. `report.smda_version` is unchanged. (#343)

- **(build)** `pyproject.toml` declares the license as the SPDX expression `BSD-2-Clause` with
  `license-files` (PEP 639) instead of the free-text form and the deprecated license classifier,
  and gains `Repository`, `Issues` and `Changelog` URLs. Building now needs `setuptools>=77`; the
  wheel's metadata is otherwise unchanged. (#343)

### Deprecated

- **(build)** Python 3.11 support will end at whichever comes first: MCRIT and purepdb moving their
  floor to 3.12, a runtime dependency dropping 3.11, or 3.11's end of life in October 2027. SMDA's
  floor follows MCRIT's and the two move together, because an SMDA that dropped an interpreter MCRIT
  still declares would be silently held back under MCRIT rather than failing. This affects
  `smda.ida` users too: IDA 9.3 and 9.4 accept any Python from 3.8 through `idapyswitch`, so an IDA
  pointed at 3.11 or older will need switching to 3.12 or newer once the floor moves. (#343)

### Fixed

- **(common)** Order a pre-release version when importing a report, instead of treating it as no
  version at all. `SmdaFunction.fromDict` gated its escape-version comparisons on
  `v?\d+(\.\d+)*`, which no PEP 440 pre-release matches, so a report written by `4.8.0rc1` fell to
  the "no valid version information" branch and had every function's `pic_hash` and nesting depth
  recomputed on every import -- correct values at a cost proportional to the report, and the wrong
  reading of a report from the newest build in existence. A pre-release now sorts directly below its
  own release, so a candidate for the release that changed an escaper is still recomputed. *Measured
  on `669153c` on the bundled `cutwail_xored` report:* 33 of 33 functions recomputed before, 0 after,
  with hashes identical either way; a version this cannot order, such as `4.4.4-dev`, still
  recomputes. (#345)

## [v4.7.0] - 2026-09-13

### Changed

- **(common)** Let a PE exception directory refuse an interior candidate too, not only an ELF's
  `.eh_frame`. A `RUNTIME_FUNCTION` extent names the addresses inside a routine the way an FDE range
  does, and it now answers where analysis would begin on a candidate from any source, under the same
  guards: the record's own function has to be recovered, and its recovered extent has to surround the
  address. A fragment record is not the shortcut it is in the gap scan -- its own start is not the
  function covering the address, so it declines rather than refusing. *Measured on `fb510c4` against
  compiler symbol tables:* 120 MinGW PE x64 cells 93.191 -> 93.235 PPV (-47 false positives, 109/120
  bit-identical) and 2 Rust windows-gnu-x64 cells (-2), both at identical true positives and false
  negatives; the 140 C/C++ ELF cells and all 57 malpedia dumps are bit-identical. Three of the dumps
  do declare an exception directory, and the rule is consulted on all three and refuses nothing, which
  is what makes that a control rather than an absence. (#329)

- **(tests)** `make test` now runs the fast tier and `make test-all` runs the whole suite. The `slow`
  marker already existed, was already applied to the eleven fixture-corpus files, and was documented in
  `pyproject.toml` with its own deselect recipe — but no entry point used it, so every local run paid for
  it. *Measured on `857081f`:* the marked tier is 124 of 2110 tests and 116s of the 151s total, so the
  default target drops from about 150s to about 40s. *Not reproduced on other hardware;* the ratio is what
  travels, not the seconds. CI is unchanged and still runs the whole suite on every leg, so the gate does
  not move — `make test-all` before pushing is what keeps a slow-tier failure from reaching the PR. (#340)

- **(common)** Refuse a candidate from any source that the image's `.eh_frame` declares interior to a function,
  not only a gap-scan candidate -- the gap pointer reaches only what the gap scan walks to, so the prologue,
  reference and symbol scans seeded the rest unchecked. A procedure linkage table is exempt, the declared
  range's own start has to be a recovered function, and that owner's recovered extent has to surround the
  address. *Measured on `0a0a4c6` against compiler symbol tables:* 72 AArch64 ELF cells 95.994 -> 97.063 PPV
  (-683 false positives) and 140 built C/C++ ELF cells 98.903 -> 98.969 (-77), both at identical true positives
  and false negatives; the PE, Go, ARM64 Mach-O and 57 malpedia cells are bit-identical, which is the control
  that it reaches only images carrying an `.eh_frame`. *Not reproducible from the bundled fixtures, which
  produce 0 refusals.* (#327)

### Fixed

- **(intel)** Resume the gap scan inside the gap a failed candidate was found in, rather than
  abandoning the rest of it. `getNextGap`'s resume refinement is gated on the candidate being in
  `code_map`, so one that failed to become a function fell through to the next entry of a gap map
  that is snapshotted once when the gap phase opens and never refreshed -- everything between the
  failed candidate and the end of its gap was never offered as a candidate at all. The Intel
  backend now names the first entry past the padding run that ends the failed candidate, and only
  when that entry is already 16-byte aligned; a backend with no reading of its own padding keeps
  the previous behaviour. *Measured on `857081f` against compiler symbol tables:* 120 MinGW PE
  cells +47 true positives against +18 false, 24 Rust cells +0 against +6, 57 malpedia dumps +7
  against +12, and **no true positive lost on any corpus**. The 140 C/C++ ELF cells, 72 AArch64
  ELF cells and 11 ARM64 Mach-O cells are bit-identical. *Not reproducible from the bundled
  fixtures, which do not move.* (#338)
- **(common)** Bound the LSDA reads that lead nowhere, and remember a pointer that reads back empty. The
  call-site table budget is charged only once a table's length field is parsed, so an LSDA failing before that
  point -- an unsupported LPStart mode, a short buffer, a TType offset that will not read -- cost a read of up to
  `MAX_LSDA_BYTES` and charged nothing: a section naming `MAX_RECORDS` such pointers read 12.2 GB over 199,999
  reads. `MAX_LSDA_FAILED_READ_BYTES` holds that to 256 MB over 4,096, leaving 8.6x headroom over the heaviest
  real image measured, which spends 29.75 MB. Separately, an address the reader hands nothing back for returned
  before the memo was written, so a section naming one dead pointer from every record read it once per record;
  remembered by address, that is now one read. *All 447 cells across the six corpora are bit-identical.* (#335)

- **(common)** Let each backend decide whether its own exception-directory interior rule is enabled. Both native
  backends fill the same `_pdata_ranges` list, but the shared rule named `USE_PE_X64_PDATA_INTERIOR_GAPS` alone,
  so on an ARM64 PE the refusal answered to a switch for a format it never sees: the ARM64 flag no longer turned
  it off, and the x64 flag would have. Default output does not move -- with both flags on the gap scan reaches
  those addresses first -- so this is flag semantics rather than a recovery change, and the bundled ARM64 PE
  fixture is what makes it visible. (#329)

### Compatibility

- Recovery output moves on PE images that declare an exception directory: an address a
  `RUNTIME_FUNCTION` extent covers is no longer reported as a function start unless it is that
  record's own start. No true positive was lost on the corpora this was measured over. (#329)

- Recovery output moves on Intel PE and ELF images whose gap scan meets a failed candidate: the
  bytes after it are now scanned instead of skipped. No true positive was lost on the corpora
  this was measured over. (#338)
- Recovery output moves on ELF images carrying an `.eh_frame`: an address a declared FDE range covers is no
  longer reported as a function start unless it is that range's own start. No true positive was lost on the
  corpora this was measured over. (#327)

## Older releases

Entries below predate this format and are kept verbatim, in the one-line shape they were written in. They are
ordered by **version**, not by date, so a patch on an older line can sit below a minor released before it --
`v4.4.0` above `v4.3.11` and `v3.1.0` above `v3.0.2` are both that rather than filing errors. The undated lines at
the very bottom predate versioned releases entirely.

 * 2026-09-10: v4.6.0 - Function-boundary accuracy taken from what the image declares rather than guessed from the
   bytes, plus an analysis hot-path pass that leaves report output unchanged. Each topic below links the PR that
   carries the full mechanism, the measurements and the approaches that were tried and rejected.
   * **Recovery -- believe the binary over the bytes**
     ([#300](https://github.com/danielplohmann/smda/pull/300)): compilers write down a lot the engine was not
     reading. An ELF says in `.eh_frame` which address range belongs to which routine and in `.gcc_except_table`
     which addresses are landing pads; a PE declares where its exception table lives; a COFF header states the
     bitness and the instruction set outright. Each was previously ignored or re-derived from a byte heuristic that
     is wrong on a predictable class of binaries. Nothing here is a new heuristic: every rule refuses a candidate
     because a structure the compiler emitted says the address is inside a function rather than at the start of one.
     * *Read the header when there is one.* `Disassembler.declaredArchitecture()` and
       `BitnessAnalyzer._declaredBitness()` believe a buffer that parses as PE, ELF or Mach-O and names an
       instruction set a backend exists for, instead of scoring REX.W density and running a byte probe. A headerless
       dump or a shellcode blob falls through to the same probes as before, so this narrows where the guessing
       happens rather than replacing it. A managed PE still routes to `intel`, because CLR metadata is addressed by
       file offset and a mapped dump has none. 93 functions recovered and 64 false positives removed on the malpedia
       dump corpus with bitness withheld.
     * *The PE exception table's address is declared, not conventional.* The x64 table is read from the data
       directory through a new `BinaryInfo.getExceptionDirectory()`, falling back to a section named `.pdata` only
       when the image declares no directory entry -- `.pdata` is the name MSVC happens to use, and the .NET
       ReadyToRun compiler puts the table in `.data`. On a ReadyToRun image: 419 to 626 functions, which is every
       start the directory declares and nothing it does not name. The walk now also polls the analysis budget every
       4,096 records, since reading from the directory is what widened the range it covers.
     * *A prologue that begins exactly where an earlier prologue ends is not a function* (intel). clang follows
       `push rbp; mov rbp, rsp` with the callee-saved run `push r15; push r14`, and both are on the seeded prologue
       list, so the scan booked a second "function" four bytes into the same body. Refused when the earlier address
       is already a candidate, which is what keeps it off byte coincidences. Across ten corpora: 912 false positives
       removed, 0 true positives lost.
     * *`endbr64` is an indirect-branch marker, not a function marker.* Under `-fcf-protection` it sits at every
       address an indirect branch can land on, jump-table case labels and landing pads included. An FDE covers
       exactly one routine, so an `endbr64` that is not its own range's start is inside that routine. Applied to
       this one seeded pattern deliberately: it is the only one naming a place a branch can arrive rather than a way
       a function opens.
     * *A call that never returns is a function boundary* (AArch64). With no `ret` after a call to `abort` or a
       panic handler, decoding runs into the next function and the two merge; the existing checks all look for a
       reason to stop and decline when the next function is packed right up against this one.
       `_callFallthroughFunctionStart` now also asks whether the next instruction opens a stack frame -- `sub sp, sp,
       #imm` followed within three instructions by `stp x29, x30, [sp, #imm]`. Neither half is conclusive alone; the
       pair is, because nothing mid-function re-saves the incoming link register into a frame it just created.
     * *The candidate snapshot predates analysis, so it cannot be the whole answer* (AArch64). Checks asking whether
       an address is in `getFunctionStartCandidates()` could not see a function gap analysis had discovered, since
       that set is snapshotted before analysis and never added to; they ask the live function set as well now. On
       the bundled ARM64 Mach-O corpus: 8 recovered, 0 new false positives, and the fixture's primary pass moves
       from 246 to 269 functions.
     * *After a `bl` fall-through the cut recovers the function and the seed makes it worse* (AArch64). The backend
       cut the caller short **and** seeded the boundary as a tailcall candidate, where the seed re-books the address
       with worse extents than the ordinary machinery would. The seed now sits behind `RESOLVE_TAILCALLS` (default
       off); the cut still happens either way. Gate off to on: Go n=47, -408 false positives at identical TP; ARM64
       Mach-O n=11, -27 false positives and +11 functions; built C/C++ AArch64 ELF n=72, **-580 false positives
       against -53 functions**. That last row is a reject by the strict per-change rule and is kept anyway, because
       before this release nothing turned the AArch64 seeding off at all, so the gate is what makes both behaviours
       reachable; with `USE_ELF_EH_FRAME_CANDIDATES` on it costs 13 and gains 24 instead.
   * **New (default on)** ([#300](https://github.com/danielplohmann/smda/pull/300)): two rules refusing a gap
     candidate the image declares interior, each with the guard that makes it safe.
     * `USE_LSDA_LANDING_PADS` -- `.gcc_except_table` tells the unwinder where to resume when an exception escapes a
       call site, which is by definition inside a function. These addresses are the perfect storm for a byte scan:
       they open with the indirect-branch marker (`endbr64`, or `bti` on AArch64) and sit in gaps precisely because
       nothing branches to them. Where the scan resumes is the whole decision -- one instruction past a refused pad
       lands *inside* it, so it resumes at the end of the declaring FDE. Across the three corpora carrying pads, 0
       of 41,215 pads have a declared function start between the pad and that resume point. On AArch64 the rule also
       runs in `locatePrologueCandidates`, because `bti` is a recognised prologue there.
     * `USE_ELF_FDE_INTERIOR_GAPS` -- the same idea with a wider net: any gap candidate strictly inside a declared
       `.eh_frame` range, which catches the jump-table case labels a switch emits under `-fcf-protection`. Two
       guards, both found by measuring what it cost without them: the PLT is exempt, since the whole PLT sits under
       one FDE and without it every stub after the first reads as interior to the first (3,457 real functions); and
       the range's own start must already be a recovered function, since an FDE can begin in the padding ahead of it
       (the remaining 35 losses). Reached only from the gap scan -- widening where it is consulted is #324.
     * Over six representative C/C++ cells, `endbr64` seeded as a function start accounted for **822 false
       positives** before these rules and the prologue refusal, and **zero** after, with true positives on the same
       cells up from 5,695 to 5,718.
   * **Measured** against compiler symbol tables on corpora built from source, both trees run back to back on the
     same machine, arithmetic macro mean, `6240b74` to this release. Full table, per-rule attribution and the five
     proposals that were measured and left out are in
     [#300](https://github.com/danielplohmann/smda/pull/300):

     | corpus | n | PPV | TPR | FP change | TP change |
     |---|---|---|---|---|---|
     | Built C/C++ AArch64 ELF (gcc cross) | 72 | 91.497 to 94.947 | 97.705 to 98.069 | -3,645 | +151 |
     | Built Rust (gnu targets) | 24 | 79.659 to 87.480 | 98.237 to 98.361 | -1,641 | +19 |
     | Built Go (pclntab truth) | 47 | 95.361 to 95.626 | 99.367 to 99.367 | -408 | 0 |
     | ARM64 Mach-O (`LC_FUNCTION_STARTS`) | 11 | 94.281 to 94.499 | 96.402 to 97.207 | -27 | +38 |
     | Malpedia dumps (`.fnmap` truth) | 57 | 92.645 to 92.648 | 98.552 to 98.552 | -1 | 0 |

     The 260-cell C/C++ matrix rebuilt from source (213,706 truth functions): PPV 94.038 to 96.908, TPR 97.001 to
     97.074, FP -12,853, TP +210. **No corpus loses recall.** Three further corpora are bit-identical -- 120 MinGW
     PE cells and both ByteWeight msvc10-64 sets -- and that is the control rather than filler: Go carries no
     landing pads and Mach-O no `.eh_frame`, so movement there would have meant a rule firing where it had no
     business firing. The malpedia row is level because those are packed Windows dumps that carry no ELF unwind
     data; on the three files that do move, the benchmark gate's own artifact reads 143 likely false positives
     removed against 5 addresses that read as a lost function. Figures are the contributor's own except the ARM64
     Mach-O row and the ReadyToRun result, which were reproduced here.
   * **Robustness** ([#300](https://github.com/danielplohmann/smda/pull/300)): both new decoders read structures the
     analysed file controls. A 205 KB `.eh_frame` whose records each named a 64 KB LSDA took 155 seconds to decode;
     each LSDA is memoised once and a per-section budget bounds the call-site bytes decoded, taking the same input
     to 0.047s. A pad falling outside its own FDE is refused, because the format guarantees it cannot: on one
     NativeAOT image, LSDA pointers led into arbitrary data that parsed cleanly and produced 4,826 fabricated pads,
     and across four corpora and three system libraries all 43,881 genuine pads are inside their own FDE while all
     4,828 spurious ones are outside.
   * **Performance** ([#299](https://github.com/danielplohmann/smda/pull/299)): six changes cutting overhead with
     report output unchanged -- per-instruction lookups hoisted to locals in `analyzeFunction`'s loop, PIC-hash
     escaping memoised behind a size-capped cache (real binaries repeat 30-50% of their instructions, a DEX classes
     dump 98%), a `getNormalizedBlockRefs` fast path plus a duplicate `fix_graph()` dropped, AArch64 candidate scans
     prefiltered by top byte via one `bytes.translate` (prologue scan 4.14ms to 0.74ms, BL 1.17ms to 0.59ms),
     `hasUnprocessedBlocks()` trusting the queue instead of allocating a set difference per call, the Dalvik
     resolver closure hoisted, and ApiScout database parsing deferred to the first API lookup. Interleaved median
     wall-clock against master: aarch64_static -9 to -10%, komplex -6 to -7%, blockblast/asprox -2 to -4%,
     cutwail/njrat neutral within noise. Serialized reports hash byte-for-byte equal to master across ten fixtures
     spanning all four backends.
   * **Three defects a report-identity check could not see**
     ([#299](https://github.com/danielplohmann/smda/pull/299)), fixed before merge, each with a regression test that
     fails on the pre-fix source. An explicit `setOsName()` was silently discarded once the os-name inference moved
     into the deferred load. The `getNormalizedBlockRefs()` fast path stopped normalizing on the `fromDict()` path,
     where blockrefs come from a report this code did not write, so duplicates reached the SCC and dominator-tree
     passes. And `updateFunctionGaps()` had been re-keyed from a walk over `code_map` byte keys to a merge of
     `disassembly.functions` intervals, which are not interchangeable -- `code_map` records every decoded byte,
     `functions` only finalized ones -- dropping the decoded-but-unattributed regions out of the gap scan: on a
     32-bit MSVC PE, **6,249 functions to 5,247**, a 16% loss, for a pass that also got slower. Only that hunk is
     reverted. The lesson generalises: a report-identity comparison is evidence about the fixtures, not about the
     change, and the first two live on paths no bundled fixture reaches while the third lives on one they
     under-represent.
   * **Two bundled fixture baselines moved,** both stated in the tests.
     `elf_cet_landing_pads_x64` drops four `endbr64` addresses, all jump-table case labels strictly inside the
     function the symbol table names `dispatch` -- a correction. `aarch64_static` drops `0x400350` and `0x40DF30`,
     both mid-function instructions inside a range the image declares. Separately `0x40DF34` is refused and is a
     Binary Ninja function start, though it was not recovered before this release either: it repeats its FDE's
     opening minus a `prfm` prefetch, i.e. an alternate entry sharing one frame, and these rules follow the unwinder
     where the two disagree. All three are asserted absent rather than deleted from the expected list, so the
     disagreement stays visible in the source.
   * **Compatibility:** no escaper output changed. The only escaping-related edit memoises `escapeBinary` results
     behind a cache keyed on its complete input tuple and no escaper module is touched, so
     `ESCAPER_DOWNWARD_COMPATIBILITY` stays at `4.4.5` and `INTEL_PIC_HASH_ESCAPE_VERSION` at `4.3.5`, and no report
     needs reprocessing. Three intentional nuances, none of which moves a report: an uncached ApiScout database is
     parsed at the first `getApi()` call rather than at resolver construction, an explicit `setOsName()` outranks
     the inference regardless of when the deferred load fires, and `getNormalizedBlockRefs()` still deduplicates and
     sorts on the `fromDict()` path.
   * **New fixtures,** built from source and XORed like the rest: `elf_cxx_landing_pads_x64_xored` (g++ 13.3.0,
     `-O2 -fcf-protection=full`), `elf_cxx_landing_pads_arm64_xored` (aarch64 cross-g++ 13.3.0,
     `-O2 -mbranch-protection=standard`, 5 pads all `bti j`) and `elf_cet_landing_pads_x64_xored`, with seven new
     test files behind the rules above.
   * **Housekeeping:**
     * The perf benchmark workflow was comparing two machines -- base on one runner, PR on another, an hour apart --
       and once reported a branch 13.18% slower at p = 0.0000 when its only source change was AArch64-only code
       measured on an x86 corpus. Both sides are now timed interleaved in one job with the leading side rotated per
       pass ([#300](https://github.com/danielplohmann/smda/pull/300)).
     * The per-rule figures in `SmdaConfig.py` for `USE_LSDA_LANDING_PADS`, `USE_ELF_FDE_INTERIOR_GAPS` and
       `RESOLVE_TAILCALLS` are the re-measured ones; the first two had shipped with attribution measured before
       #304/#307/#309/#310/#311 landed, against a baseline whose AArch64 PPV had since moved from 76.676 to 91.497.
       A PR description records a conversation; a config comment is what the next reader has. Also here:
       `getExceptionDirectory` matches the typed `lief.PE.DataDirectory.TYPES.EXCEPTION_TABLE` rather than a
       substring of the enum's repr, and a comment #312 left dangling is removed
       ([#325](https://github.com/danielplohmann/smda/pull/325)).
   * (THX: @r0ny123)
 * 2026-09-08: v4.5.1 - Function-recovery fixes across intel and AArch64, a fuzz-found synthesis crash, and the
   report's address-space contract written down.
   * **Recovery (intel):**
     * A 64-bit relative switch dispatch ends by adding the table's base to the entry the table read produced, and
       `_findJumpTableSize` treated that `add` as a redefinition -- dropping the index tie one instruction short of
       the table read, falling back to the first register-against-immediate compare in the window, and sizing a
       27-case table at 2. The 25 unreferenced case bodies then reached the gap scan, which booked five of them as
       functions inside the function they belong to, so one defect produced a false positive and a shattered function
       together. The tie is now carried across the base add in both spellings a compiler writes (`add rax, rdi` with a
       register or memory source, and a `lea` whose address reads the register it writes), and only on the instruction
       the branch actually reads: an `add` further back is index arithmetic, and a compare bounding one summand is not
       a bound on the sum. Measured on 140 built C/C++ cells (117,654 truth functions): 20 false positives removed, no
       true positive lost on any cell, 135 of 140 cells bit-identical.
     * The alignment cut also gained its second way in. It had exactly one before -- padding that follows a `call` --
       on the theory that a noreturn call is what leaves padding behind; GCC pads between functions whatever the
       previous one ended with, so a function reached by falling through inter-function padding was decoded as a
       continuation of its predecessor and the two came back as one. Padding is now evidence in its own right, read as
       a whole run: every byte from the current address to the next 16-byte boundary has to be alignment filler and
       the run has to stop at that boundary. Because GCC aligns loop heads with the same encodings it pads between
       functions with, a fall-through cut additionally requires its seed to decode as a function entry on every
       format, where the call path keeps the old exemption. Two CS-prefixed GCC/binutils multi-byte nops (`2e 8d 74 26
       00` and `2e 8d b4 26 00 00 00 00`) join `GAP_SEQUENCES`, which sharpens every padding test that reads it, not
       only the new one. Measured on 296,225 ground-truth functions over 191 samples: pooled recall 97.29% to 98.31%
       and precision 92.83% to 93.70%, +3,009 true starts against -2,676 false ones, all 47 Go cells bit-identical, at
       +3.4% analysis time (reproduced here at +3.84%).
     * The exception directory now also refuses gap candidates it places inside a function. A 64-bit PE carries one
       `RUNTIME_FUNCTION` record per function, each naming the extent the unwinder needs, so an address strictly
       inside one is declared to belong to a routine that starts earlier and cannot itself be an entry; only the gap
       scan ever reaches these addresses, since every one of them sits in a region no reference and no prologue
       claimed. Two conditions keep it from overreaching. A chained record (`UNW_FLAG_CHAININFO`) describes a fragment
       of another function, so its first byte is interior too and suppresses on its own, while a primary record's
       first byte is the entry and stays bookable; and a primary range only suppresses once the analysis has actually
       recovered the function it names, because a record whose function never analysed is not evidence about what
       covers the address. The scan then resumes at the extent's end rather than one byte on, which skips the body the
       record describes instead of re-testing it. Extents are deliberately not merged -- functions are laid out
       end-to-start, and merging adjacent records would collapse the text section into a handful of spans in which
       every address but the first reads as interior. Records carved out of an image with no parseable header seed
       candidates but contribute no extents, which is the distinction that keeps suppression honest: seeding is cheap
       and self-correcting, suppression is expensive and silent. `USE_PE_X64_PDATA_INTERIOR_GAPS`, on by default. The
       `is_pe` guard that came with it also stops *seeding* from a non-PE section merely named `.pdata`, which is a
       candidate-discovery change wider than the title suggests and inert on every bundled image.
   * **Recovery (AArch64):**
     * Candidate discovery seeds a function start at the target of a backward branch or a short no-frame stub, and the
       AArch64 candidate manager recorded the branching instruction as an inbound *call* reference for it. An inbound
       call is one of exactly two things exempt from the inferred alignment floor -- the image's own declaration that
       an address is an entry -- so the seed manufactured the evidence the floor trusts, and mid-function addresses
       went through it. That is worse than a stray false positive: on a routine only the gap scan recovers, the
       smuggled interior address is analysed first, takes the bytes, and the real start is never reported. A branch is
       not a call, so no reference is recorded now; the address is still discovered, queued and analysed, on the
       alignment and prologue it actually has. The shared implementation in `common/` never recorded one. Measured
       across three corpora: 175 false positives removed and 3 functions recovered, with no corpus losing recall; on
       the bundled 11-sample ARM64 Mach-O corpus the totals are flat because `LockBit_3e4bbd21756a` gains a function
       and `RustyPages_e98756472404` loses `0x10000548c`, which is the single recall cost anywhere and is offset
       inside the same corpus.
     * Separately, candidate discovery read all four BTI forms as entry prologues, and two of them mean opposite
       things: `bti j` permits a target reached by `br` and never one reached by `blr`, so a call landing on a J-only
       pad faults and the compiler that wrote J was naming an interior label - a switch case or a computed-goto target
       - rather than an entry. The existing guard reads the word before a pad and refuses one that follows ordinary
       code, which cannot separate these, because a case block is preceded by the previous case's terminating branch
       and that is exactly the boundary shape the guard accepts. `USE_AARCH64_BTI_TARGET_TYPE`, on by default, reads
       the target type instead: over 1,308 prologue-sole bookings on 72 built AArch64 ELF cells the split is exact
       rather than statistical, `bti j` accounting for 803 false positives and no true ones against `bti c`'s 505 true
       and none false. Precision moves 87.596 to 89.186 with recall unchanged to three decimals and 2,941 false
       positives removed, which is more than the 803 bookings because a wrong entry also starts an analysis that
       fragments the routine it sits inside. `bti jc` is deliberately untouched: it permits `blr`, so it can be a real
       entry. Refusing a pad then has to resume past the block the pad labels rather than one instruction on, or the
       false positive simply moves four bytes onto the pad's own first body instruction - and that walk stops at
       `brk`/`hlt`/`udf` as well as at `ret`/`br`/`b`, because `analyzeInstruction` ends a function on all three traps
       and a walk that reads past one skips whatever lies behind it, which is exactly the unreferenced routine the gap
       scan exists to reach.
     * A follow-up pass then took four candidate-quality defects the BTI series exposed. The interior-BTI test read
       the candidate snapshot rather than the live function set, so it judged a landing pad against what discovery had
       proposed instead of against what analysis had recovered. The hoisted-guard heuristic claimed a
       compare-and-branch could not be a function's first instruction, which is simply false -- on
       `aarch64_static_xored` the corrected entry sits at `0x40df30`, four bytes ahead of what was booked, and the
       inter-function `nop` in front of it settles which of the two is the boundary. A metadata-coverage gate now
       skips the address-materialization scan on an image whose own metadata already named its functions, guarded by a
       minimum sample count, because a coverage ratio over four resolved call targets says nothing: across the 13
       bundled AArch64 images it fires exactly once, on `Turtle_5f9cd91d8d1d` at 98.3% coverage, with output
       bit-identical either way, so on bundled data it is a work saving with no accuracy consequence. And the ARM64
       counterpart of the x64 interior-gap refusal above lands with it: an ARM64 `RUNTIME_FUNCTION` carries no
       `EndAddress`, so the extent is reconstructed from bits 2-12 of the packed unwind word or from bits 0-17 of the
       `.xdata` header it points at, both counting instructions. Once an extent is known the rule is identical, which
       is why the lookup moved into `common/` rather than being written twice; the x64 path keeps the same list, the
       same bisect and the same running-maximum walk. `USE_PE_ARM64_PDATA_INTERIOR_GAPS`, on by default. Worth knowing
       that ARM64 PE seeding over-reports on MSVC-built images -- a separated chunk of a routine gets its own record
       and sets up its own frame, so the entry-shape filter reads it as an entry -- and that no exact test for it is
       in reach, since 120 of 145 such chunks continue a record with no `.xdata` handler data to name them.
   * **Synthesis:** a report's entry point is the one image field no span check bounds. `_resolveFunctionOffsets` caps
     how far apart the *functions* may sit, which is what keeps every RVA derived from them inside a header field, but
     `oep` is not a function offset and reached the header packers unchecked. `fuzz_synthesis` found it: a PE whose
     entry sits more than 4 GiB above the image base raised `struct.error` out of `struct.pack_into("<I", ...)` and
     lost the whole image. The quieter half is ELF32, whose bound was checked against the 64-bit space on both
     branches while the 32-bit branch packs `<I`, so an out-of-range entry silently truncated and aimed somewhere
     unrelated. Both now fall back to `.text`, which is what a report carrying no `oep` already got and what the
     Mach-O synthesizer has always done for an entry outside its text segment; an entry past the end of the 64-bit
     space still raises, because that describes no image at all. The relative-or-absolute reading of `oep` moves to
     `BinarySynthesizer._resolveEntryPoint` so the next backend inherits the bound along with the reading, and the
     minimized reproducer is pinned under `tests/fuzz_regressions/`.
   * **Defaults changed:** `USE_MACHO_ADDRESS_REF_CANDIDATES` moves from `False` to `True`. The
     address-materialization scan was off because it was a per-container bet; the coverage gate above now decides per
     image, which is what makes turning it on defensible. It is the only default whose value changes in this release,
     and it changes recovery output on Mach-O input without any configuration change on the caller's side, so it is
     called out here rather than left inside a follow-ups entry.
   * **New (default off):** `USE_READYTORUN_NATIVE_ROUTING` offers a ReadyToRun assembly's precompiled native body
     instead of its CIL. Such an assembly ships both, its CLR header is what routes it, so the native half -- most of
     what the image contains -- was never analysed; on the bundled fixture the native body holds 51 more functions
     than the CIL half. It ships off because there is no way to have both: a CIL report addresses methods by file
     offset and a native report by virtual address, so one report cannot carry both without putting two address spaces
     in one `offset` field. `PeFileLoader.getReadyToRunArchitecture()` answers the instruction set named by the COFF
     machine field of an image whose CLR header points at an `RTR\0` managed-native header, and `""` for everything
     else -- including a ReadyToRun image whose machine field names no instruction set a backend exists for, which the
     bundled fixture is: declining beats guessing, since the optional header's magic is as true of ARM64 as of x86-64.
   * **Docs:** the report's offsets are virtual addresses on `intel` and `aarch64` and **file offsets** on `cil` and
     `dalvik`, and nothing said so, so a consumer correlating a managed report with a native one -- or adding
     `base_addr` to either -- was silently comparing two address spaces. Now stated in the README and in both managed
     disassemblers' docstrings, with the reason they differ: a CIL method has an RVA that `CilDisassembler` declines
     to use, where a DEX carries no load address at all. Recorded rather than corrected, because the offsets are a
     public compatibility surface downstream consumers index on.
   * **Housekeeping:**
     * `ty` 0.0.74's new `unsound-return-statement`/`unsound-assignment` rules were addressed after a Dependabot bump
       landed them unaccompanied and turned `Code Quality` red on master (41 errors across 15 files); `ty` is now
       Dependabot-ignored, since a pre-1.0 checker that ships rules in patch releases has to move in a change that
       handles them.
     * `ruff` gained a pin at `0.16.6` level with the `ruff-pre-commit` rev, which had drifted apart -- the pip side
       floated while the hook was fixed, so CI and `pre-commit run` could disagree about what counts as a lint error.
     * A follow-up pass then took five corrections the reviews above had left behind: the address-space section had
       named `metadata.language` alongside `report.architecture` as a way to tell which backend produced a report,
       which is wrong in the direction that section exists to prevent -- it is a source-language score map, decisive
       on the two managed backends but a distribution carrying a `.net` score on the native ones, so branching on it
       can read a native report as managed, and the file already stated that contract 130 lines below;
       `smda_instruction_matches_capstone` got its `-> bool` back through a `bool()` wrapper rather than keeping the
       annotation deleted; the ruff hook moved to `id: ruff-check`, astral having renamed it and left `ruff` as a
       legacy alias; `GAP_SEQUENCES` gained a note that it is read in seven places outside the alignment cut, which is
       what makes a measurement over a change to that table hard to attribute to one caller; and the queue-rebuild
       test now says it guards against reintroducing scoring into `addTailcallCandidate`, its assertion having become
       trivially true when that scoring was removed. No escaper output changed, so `ESCAPER_DOWNWARD_COMPATIBILITY`
       stays at `4.4.5` and `INTEL_PIC_HASH_ESCAPE_VERSION` at `4.3.5`.
     * One serialized value does change shape, in a way worth knowing about downstream: `binweight`'s class default
       moved from int `0` to float `0.0` while the `ty` errors were being cleared, and `binweight` is written into
       `toDict()`. Every function with at least one block was already a float, since the per-block accumulation adds
       `float(...)`, so this is visible only on a function that has no blocks at all -- a zero-function or error
       report -- where the value now serializes as `0.0` rather than `0`. Nothing reads it as an integer, but a
       consumer diffing stored reports byte-for-byte will see it.
     * The two items that pass had deliberately left open close here as well, both having needed work upstream of the
       annotation rather than the annotation itself. `SmdaFunction.blocks` is now typed as what it holds, which
       restores `getInstructionsForBlock`'s return annotation and forces a decision on the PIC/OPC hash path: it
       refuses an instruction carrying no bytes rather than defaulting it to a blank the way seven formatting and
       length-arithmetic sites nearby do, because a blank there would hash a different instruction sequence and the
       result would still look like a valid hash. And `extract_strings` narrows from `Tuple[str, Any, Any, str]` to
       `Tuple[str, Optional[int], int, str]`, which required typing `read_string`, `read_go_string` and `derefs`
       first, and those in turn required declaring `SmdaReport.base_addr`, `.bitness` and `._derefs_cache` -- the
       reason the item could not be taken as a signature change. Both are behaviour-neutral, and checked as such:
       PIC/OPC hashes and extracted strings are identical on every fixture that produces them, and the corpus
       benchmark reports 0 of 155 files differing over 175,946 functions.
   * **Recovery output moves on binaries these paths touch:** eight of the 21 bundled fixtures these paths reach
     change between v4.5.0 and this release, and the two that carry independent ground truth were scored against it
     rather than against the contributing PRs' own corpora. `rust_pe_gnu_xored`, against the 2,186 `.text` function
     symbols its mingw build retains: 2,355 to 2,201 starts, +26 real against -180 false, recall 92.45% to 93.64% and
     precision 85.82% to 93.00%. The 11-sample ARM64 Mach-O corpus, against `LC_FUNCTION_STARTS` over 2,056 truth
     functions: 1,787 to 1,818 true positives and 1,113 to 1,107 false ones, recall 86.92% to 88.42%, with no sample
     losing recall. `aarch64_static_xored` holds at 278 functions with one start corrected four bytes earlier, and
     `Turtle_5f9cd91d8d1d` drops 12 starts to the inbound-call fix; it carries no `LC_FUNCTION_STARTS`, so those 12
     cannot be scored here, but they are part of that change's measured 175 false positives. The remaining 13 are
     bit-identical. Two headline figures could **not** be reproduced against bundled data and are the contributors'
     own: the `bti j` 803/0 split, since no bundled fixture contains a single `bti j` word, and the ARM64 PE
     interior-gap result, since no bundled fixture is an ARM64 PE at all -- of 104 fixture files, 8 are i386 PEs, 4
     are AMD64, one is the ReadyToRun image, and none is `0xAA64`. (THX: @r0ny123)

 * 2026-08-25: v4.5.0 - Function-recovery accuracy pass, MSVC/PDB symbol recovery, synthesis robustness, and the escaper compatibility marker that downstream indexes read. **Recovery (intel/AArch64):** CET `notrack` switch dispatches are now classified as dispatches instead of far jumps and discarded (a single switch previously produced 43 bogus functions); switch tables whose base is register-held are recovered via a bounded `lea` back-walk; jump-table entry scans are bounded against attacker-controlled counts (1049.7 s to 0.002 s) and the address-0 sentinel class is refused at five call sites; the indirect-call backward walk stops resolving against stale registers (branch predecessors, ABI-preserving calls, memory-writing `mov` forms); a function is cut at the CET landing pad it runs into after padding; `push rbp`-opening prologues seed their real entry instead of one byte in; direct calls outrank the inferred alignment floor (recovered `abort` in static glibc). On AArch64, a jump table whose sign-extension is folded into the merging `add` (`add x8, x8, w9, sxtw #2`) is read as signed instead of losing the whole table at its first backward entry, and the constant tracker now drops the registers capstone reports only as implicit writes, so a value held in x30 no longer survives the `bl`/`blr` that clobbers it. On intel, `popa`/`popad` join the instructions known to overwrite eax without naming it, so the syscall-number backtrack stops reporting a `mov eax, N` the pop had already replaced, which is a wrong answer rather than an unresolved one. PE ARM64 exception records are carved from headerless images (0 to 24 functions on veneer-style images) with packed-fragment rejection. Absolute memory operands book data references, which enables a late candidate pass recovering Delphi method-table entries nothing else names (+3 real functions on the corpus, replacing three recoveries that rested on provably wrong stale-register dataflow). Both Delphi method-table walks stop at the first unreadable entry rather than spending a declared 16-bit entry count as an iteration count. The analysis budget is an actual in-pass bound now (polled within passes, latched between them). **Measured against newly bundled labelled ground truth (50 locally built binaries, 11,384 labelled functions): recall 93.781% to 95.098%, body splits 1095 to 306 (-72%), with documented deliberate moves to the `mirai_x64`, `mirai_i386`, `rust_pe_gnu` and `asprox` fixtures.** Median runtime dropped 34% on the 155-file malpedia corpus alongside. **Symbols/demangling:** new vendored MSVC demangler measured per-name against `llvm-undname` on LLVM's own 609-name stress corpus (100% exact spellings, zero third spellings, hostile-input depth and output bounds, shipped with a fuzz target and an attributed reference corpus); `PdbSymbolProvider` rebuilt on `purepdb>=0.3.0`, a declared BSD-compatible pure-Python dependency replacing the optional GPL `pdbparse` import whose failure was silent (three-source record merge: procedures, publics, thunks; OMAP-aware RVA resolution; parent-relative fragment attribution `<parent>$+0x<delta>`; naming 273/4045 to 3698/4045 functions on sqlite3 x64 and 1/477 to 442/477 on Rust x64); MSVC-decorated PDB public records demangle ahead of the Rust evidence gate; PE symbols demangle Itanium names like their ELF/Mach-O siblings and resolve through `section_idx`; demangled Rust names keep rustc spacing instead of Ghidra-style condensation; punycode identifiers decode non-ASCII text; lief symbol names survive invalid UTF-8 via a shared helper; ELF import names stay binary-encoded for import reconstruction and report merging; Mach-O Swift demangling batches through one toolchain call per image (4.29 s to 0.08 s over the 12-sample corpus, identical output); confirmed-format parse failures across providers and loaders warn instead of vanishing at debug. **Probes/loaders:** bitness decided by REX.W usage statistics over code areas; AArch64 recognized in raw buffers; unrecognized inputs pass through to analysis instead of erroring; opt-in `.eh_frame_hdr`/linker-table candidates on both instruction sets; `WITH_STRINGS` no longer destroys a DEX report's string references; a lief type object's repr can no longer reach a DEX report's type field dressed as a type descriptor, since the `<lief.` guard ran after the normalization that strips the very prefix it tests for, and an orphan code item takes its label from what the object is instead of from matching the generated name back off the text a real method is free to carry; timed-out analyses announce themselves instead of returning quietly; gap scans honour the analysis budget. **Synthesis:** blocks overflowing their section are planted instead of dropped; stored headers are only read when they are the target format's own; the synthetic image base lowers so low-RVA ELF functions fit a PE; sections are bounded by the image limit; imports named like ordinals stay names. **Compatibility:** `ESCAPER_DOWNWARD_COMPATIBILITY` moves from `1.13.16` to `4.4.5`, the release whose Intel escaper changed output: segment-qualified memory operands escape as `PTR` where they had been flattened to `CONST`, AVX-512 mask and high registers as `XREG` instead of leaking their raw names, and six mnemonics move group. The marker had never moved, so a downstream staleness test read `4.4.4 < 1.13.16` as false and passed on precisely the reports that change had invalidated. Anything persisting escaped-operand signatures needs those pre-4.4.5 reports reprocessed, minhashes and escaped-block shingles first among them, and this marker is what makes them selectable; pic-hashes escape through `escapeBinary`, which the classification change never touched, so `INTEL_PIC_HASH_ESCAPE_VERSION` stays at 4.3.5. A committed fingerprint over mnemonic group plus escaped operands now fails the suite when escaper output moves, so the marker and the change that needs it land together. capstone is pinned below 6 until the arm64-to-aarch64 rename is ported: its compatibility shim covers neither the six `ARM64_*` constants used here that it omits nor the three modules importing `CS_ARCH_ARM64` before any `capstone.arm64*` submodule loads it, and capstone 6 has no stable release yet, so nothing installable is excluded today (tracked in #297). **Housekeeping:** NOTICE with vendored-code attribution, Dependabot exempted from the semantic PR title check, the corpus benchmark classifier reports which direction each changed address points, the AArch64 Mach-O corpus budget sits at `SmdaConfig`'s own 300 s default so a contended runner stops reporting as an analysis defect, the bundled MSVC PE fixture finally has provider-level tests behind it, ruff/pre-commit/dependency bumps. (THX: @r0ny123)

 * 2026-08-11: v4.4.7 - Seven defects in x86/x64 function-start recovery, each one a heuristic discarding a start the binary itself identifies. `mov edi, edi` is both alignment filler and a hot-patched function's own first instruction, and the two were never separated: the prologue scan seeded the body two bytes behind the pad, and the gap scan skipped the pad unless the whole five-byte window matched, mislocating the start. The separator is alignment, since filler exists only to reach the next 16-byte boundary. `_findJumpTableSize` reports an unrecovered bound as `0` while `_resolveExplicitTable` tested against `None`, so an unresolved switch table was abandoned and each case body became a one-block pseudo-function. A relative jump table's own bytes were never claimed as data, letting the gap scan seed functions inside them. A headerless x64 dump lost `.pdata` entirely, since locating it needed the section table; `RUNTIME_FUNCTION` records are now carved directly, validated against exact ground truth at 56/56 tables and 103,815/103,815 entries before any accuracy was measured. And the inferred alignment floor no longer outranks an exception record, which is the image's own declaration. **Recovery output moves on binaries these paths touch**: measured on the bundled fixtures, function sets are unchanged everywhere, while `cutwail` gains two failed functions under a mapped-buffer load and `rust_pe_gnu_xored` gains 3,400 data references from the jump-table claim. (THX: @r0ny123)

 * 2026-08-11: v4.4.6 - `PeSymbolProvider.parseSymbols()` recovered no names at all from a PE carrying a COFF symbol table, because it resolved each symbol's section through `Symbol.section`, which lief leaves as `None` for every PE symbol on 0.17 and 1.0 alike. The 1-based `Symbol.section_idx` carries the same information across the supported lief range and is what the provider reads now. Measured on a mingw-linked Rust binary: 1 of 2344 functions named before, 2020 of 2354 after, and 96% of the functions above the 10-instruction threshold; the function count moves with it because recovered symbols also seed candidates. The failure was silent, so a corpus could be built entirely unnamed without anything complaining; a populated symbol table that yields no usable offset now logs a warning. `tests/rust_pe_gnu_xored` is a new fixture for it, our own `x86_64-pc-windows-gnu` build rather than a sample, because none of the bundled PEs carried a COFF symbol table and the mocked tests had been asserting a shape lief never produces. Closes #229.

 * 2026-08-11: v4.4.5 - Correctness sweep across all four backends, plus report-import and CI hardening. `SmdaReport.fromDict` now validates what it reads, so a truncated or crafted report raises `ValueError` at one boundary instead of a `KeyError` from mid-rebuild, and every address it carries has to fit the 64-bit space the synthesizers pack it into. Recovery fixes: a PE section at `PointerToRawData == 0x200` no longer copies the whole raw file to RVA 0, a zero-`VirtualSize` section no longer yields a code area that rejects every address, the `is_jmp` latch and the `jump_targets` purge no longer split blocks that nothing branches into, .NET blocks end at `throw`/`rethrow`/`endfinally`/`endfilter` and methods are no longer all reported as leaves, AArch64 relative jump-table targets are rebased on the `adr` anchor, strings are read from the mapped image and follow pointer chains at the target word size, and sixteen native-endian `struct` reads are pinned little-endian. **This invalidates previously computed CIL `pic_hash` values for methods containing `throw`, `rethrow`, `endfinally` or `endfilter`.** The block structure changed rather than the escaping, so unlike v4.4.2 no recalculation gate can repair it and affected samples have to be analyzed again. Also: `SmdaConfig` no longer leaks `API_COLLECTION_FILES` between instances, `safe_lief_parse` degrades on a native `ValueError` as well as a `MemoryError`, `py.typed` ships so consumers get types, the test suite runs on Windows and macOS, coverage is measured and floored at 75%, and `pip-audit` plus `zizmor` scan dependencies and workflows on a weekly cron. `version_history.md` and `requirements.txt` are gone, folded into this file and into `pyproject.toml`. Binary synthesis closes four defects that made a synthesized file unusable: the synthetic IAT no longer plants gap and terminator thunks over recovered code, unnamed ELF ranges get `.smdaN` names so the file describes its `PT_LOAD`s instead of re-loading at base 0, synthesized ELF and Mach-O images map at the base the report recorded, and the minimal-PE string section no longer straddles the headers. Report metadata gains the APIs resolved during analysis: `xmetadata.imported_functions` merges them with the static import table, so a sample that builds its own import table at runtime is described by what it actually uses rather than by an IAT that does not parse (0 to 95 imports on the bundled `asprox` dump, with recovery unchanged). Two new options control it, `RESOLVE_COMPUTED_IMPORT_SLOTS` on by default for `call/jmp <ptr> [<reg> + <disp>]`, and `RECORD_IMPORT_SLOT_LOADS` off by default for a slot that is only loaded into a register and never called through. Go symbol recovery reads a big-endian pclntab in its own byte order, reads a 1.16 function entry at its real pointer width instead of four bytes, and takes the text start from the container rather than from the header field Go no longer maintains, which moves externally linked (cgo) builds from 0.0 to 0.986 symbol recall against `go tool nm` across Go 1.18 to 1.25; symbol names now render `U+00B7` as `.`, matching `debug/gosym`. Closes #214, #216, #217, #218, #219, #223. A profile-driven pass over the pipeline then cut roughly a third of the primitive calls out of it, measured here as 18% to 21% less wall time across the bundled fixtures with recovered functions, blocks, instructions and report identity hashes unchanged on every one: per-instruction call overhead removed from the CFG and report paths, instruction dispatch by table, precompiled escaper regexes, literal prefixes for the stub-chain and pclntab scans so the regex engine can fast-search instead of entering the matcher at every offset, one shared metadata parse for .NET, a shallow decoder for the Dalvik start sweep, and the removal of eight `lru_cache` decorators keyed on a LIEF object whose `__hash__` cost more than the work they cached. Batch mode additionally runs inputs above 1 MB on a separate pool whose concurrency is capped by a memory budget (`SmdaConfig.LARGE_INPUT_RSS_FACTOR` and `MEMORY_BUDGET_FRACTION`), derived from the cgroup limit where one applies and from physical RAM otherwise, with workers recycled per file: measured 3.39 GiB to 2.55 GiB aggregate peak child RSS on two multi-megabyte inputs. (THX: @r0ny123)
 * 2026-08-04: v4.4.4 - Continuous fuzzing and determinism hardening: an atheris/libFuzzer harness (`fuzzing/`) covers loaders, format parsers, the full disassembly pipeline, and report JSON round-trip, running on a schedule and on relevant PRs. Fixes it surfaced: CIL `TypeDef`/`TypeSpec` operands fell through to `str(operand)` and serialized a raw memory address, making every report of the same input non-deterministic; a negative disassembly-window offset could read from the tail of the mapped image and book unrelated bytes into `code_map`; and `MachoFileLoader.parseBinary` was missing the `safe_lief_parse` guard against a crafted-header `std::bad_alloc`. Also adds `SmdaReport`/`SmdaInstruction` picklability (excludes the ctypes-backed capstone objects from `__getstate__`), parallel batch disassembly (`smda.utility.BatchProcessor`, `batch_analyze.py`, ~4.5x on a 10-core box), and a report-identity-hash correctness channel in the perf-benchmark gate. (THX: @r0ny123)
 * 2026-08-04: v4.4.3 - Audit hardening: `ty` static type checking wired into CI, ~36 Hypothesis fuzz tests over the file loaders/Rust demangler/Go+Delphi label providers, 15 property tests (report round-trip, block coverage, pic-hash relocation stability, escaper determinism, a dominator-tree brute-force oracle), and an advisory sibling-pair CI check that flags when a PR touches one file in a related group (loaders, escapers, backends, ...) but not its siblings. Adds `safe_lief_parse()` so a crafted header that would make lief attempt an unbounded allocation degrades to `None` instead of aborting the process, and fixes mutable class-level defaults shared across `SmdaFunction`/`SmdaReport` instances plus a register-operand `getDataRefs()` false positive on base-0 images. (THX: @r0ny123)
 * 2026-07-29: v4.4.2 - Dalvik PIC hashing is now position-independent: `escape_intraprocedural_jumps` was inverted relative to the Intel and CIL escapers, retaining the raw signed branch offset on the `pic_hash` path so two structurally identical methods whose branch deltas differed only by an earlier instruction's width produced different hashes. Branch-only formats (10t/20t/21t/22t/30t) are now masked on both paths. **This invalidates previously computed Dalvik `pic_hash` values**; reports below 4.4.2 recalculate on import.
 * 2026-07-29: v4.4.1 - Experimental binary synthesis: `SmdaReport.synthesizeBinary()` rebuilds fictive PE/ELF/Mach-O files from a recovered CFG, planting bytes per basic block at their original VAs and fusing import metadata (new `smda/synthesis/` package with `BinarySynthesizer`, `PeSynthesizer`, `ElfSynthesizer`, `MachoSynthesizer`). Includes review-hardening fixes: graceful fallbacks for malformed/headerless inputs, non-contiguous IAT gap handling, and removal of dead base-class helpers. (No new runtime deps.)
 * 2026-07-26: v4.4.0 - Labels/reporting: recover and demangle ELF function/data exports and relocation imports, add `xmetadata.exported_symbols`, normalize `metadata.language` to score-only maps (including legacy report loading), replace host C++ demangler tools with the bundled `pycxxfilt` LLVM demangler, and require Python 3.11+. (THX: @r0ny123)
 * 2026-07-28: v4.3.11 - Labels: tier-1 symbol recovery — apply `DelphiPythiaProvider` names via the engine (register it as a symbol provider so recovered VMT/method-table names land on functions), format Go pclntab marker error messages as hex, and expand `OrdinalHelper` with stable Winsock (`ws2_32`/`wsock32`) and `oleaut32` ordinals for more accurate API name resolution. (THX: @r0ny123)
 * 2026-07-24: v4.3.10 - Dalvik: format-aware DalvikInstructionEscaper for PIC/OPC hashing (pool-index/immediate/branch masking), typed exception edges surfaced via SmdaFunction.getExceptionBlockRefs(), method_handle/call_site resolution (DEX 038+), orphan code_item discovery, unreachable-code flagging, backward-payload fixed-point sweep, ART-reconciled can_throw flags (incl. fill-array-data), goto/32 self-branch accepted, and explicit ODEX/CDEX rejection. (THX: @r0ny123)
 * 2026-07-24: v4.3.9 - Common: surface Rust detection in the language-guess heuristic (wire RustSymbolProvider.is_rust_binary() into LanguageAnalyzer so Rust binaries guess "rust" instead of "c++", and harden _get_binary_data() against missing raw_data/file_path). (THX: @r0ny123)
 * 2026-07-24: v4.3.8 - CIL: complete opcode coverage in the CIL instruction escaper by deriving mnemonic grouping and binary token/branch escaping directly from dncil's opcode table (instead of a hand-maintained list), and add a CIL pic_hash recalculation gate for older reports. (THX: @r0ny123)
 * 2026-07-24: v4.3.7 - Performance: cross-backend hot-path pass hoisting repeated lookups and avoiding redundant allocations (setdefault->get+conditional-set, zero-copy memoryview word scans in Aarch64 candidate discovery, skipped capstone re-decode in _recordDataRefs, debug-f-string gating, frozenset mnemonic membership in the intel backend). (THX: @r0ny123)
 * 2026-07-24: v4.3.6 - Cross-backend correctness sweep: intel prefix normalization and xadd clobber fixes, Aarch64 LSL shift propagation, CIL/Dalvik exception-flow and throwable-opcode handling plus DEX payload hardening, and label-provider/type-surface fixes. (THX: @r0ny123)
 * 2026-07-22: v4.3.5 - Widened Intel PIC-hash escaping to cover 64-bit immediates (`mov r64, imm64` constants were previously truncated to their first 8 hex digits and never escaped, so PicHash was not relocation-invariant on 64-bit binaries). (THX: @r0ny123)
 * 2026-07-22: v4.3.4 - Added a default-off x64 PE pass (`USE_PE_X64_PDATA_ENDS`) that splits already-recovered functions at exact `.pdata` RUNTIME_FUNCTION boundaries when an interior boundary has an external non-fall-through inbound reference. (THX: @r0ny123)
 * 2026-07-22: v4.3.3 - Detect x86/x64 import-jmp thunks (a single `jmp` through a resolved IAT/GOT slot) and populate `num_thunk_functions` in reports. (THX: @r0ny123)
 * 2026-07-22: v4.3.2 - Fixed language identification to prefer exact Go build-ID evidence over the structurally noisy C++ score and now export the computed `language` guess in `SmdaReport`. (THX: @r0ny123)
 * 2026-07-22: v4.3.1 - Restored the dropped reachable-collision cleanup in `FunctionAnalysisState.getBlocks()` so a fall-through colliding with another function removes the stale cross-function code reference and ends the block. (THX: @r0ny123)
 * 2026-07-17: v4.3.0 - Format-aware `xheader` capture: `getHeaderBytes()` now stores computed, trailing-zero-trimmed, capped header regions for PE (section table), ELF (program headers), and Mach-O (active-slice load commands) instead of fixed truncations, enabling metadata recovery and binary re-synthesis. Added a normalized PE header hash (`SmdaReport.pe_header_hash`, volatile TimeDateStamp/CheckSum/SizeOfImage zeroed) for hash-busting-resistant clustering.
 * 2026-07-17: v4.2.17 - Improved function-boundary accuracy on ARM64 PE binaries (trap-data gap rejection, prologue-gated call-fallthrough alignment cuts, .pdata-authoritative conditional-tailcall boundaries) with the matching x86 gap-scan/alignment-cut fixes. (THX: @r0ny123)
 * 2026-07-15: v4.2.16 - Aarch64: add platform-specific function-candidate sources (PE ARM64 exception directory, ELF .eh_frame FDEs, Mach-O function-pointer metadata), wire the analysis-timeout callback into candidate identification, and extend README platform support wording. (THX: @r0ny123)
 * 2026-07-15: v4.2.15 - Improved interoperability with IDA Pro: Now using `ida_domain` if available, supporting headless IDB->SMDA report conversion. (THX: @r0ny123)
 * 2026-07-15: v4.2.14 - Improved consistency for capstone instance retrieval from SmdaReport. (THX: @r0ny123)
 * 2026-07-14: v4.2.13 - Adressed an issue where a lazy data structure caused issues after (un)marshalling.
 * 2026-07-14: v4.2.12 - Better exposure of getInstructionEscaper(), which no returns the correct instance based on the respective architecture.
 * 2026-07-14: v4.2.11 - Performance: skip redundant Aarch64 report-time data-ref re-derivation and complete the set.update([x]) -> set.add(x) sweep (both behavior-preserving). (THX: @r0ny123)
 * 2026-07-14: v4.2.10 - Aarch64: deduplicate shared raw-word GOT/reference decode constants and register-field helpers into definitions.py. (THX: @r0ny123)
 * 2026-07-14: v4.2.9 - Aarch64: shared constant-propagation dataflow module enabling cross-block indirect-call resolution and deeper jump-table recovery (predecessor-resolved bases/sizes, ldr+extend chains). (THX: @r0ny123)
 * 2026-07-14: v4.2.8 - Aarch64: architecture-aware report metrics (num_calls/num_returns/isApiThunk), indirect-jump PLT/GOT API attribution, and candidate-scan timeout guards. (THX: @r0ny123)
 * 2026-07-14: v4.2.7 - Intel x64: extended AMD64 prologue family (endbr64, callee-saved pushes, masked mov/sub openers) and exit_group / int 0x80 syscall-exit detection. (THX: @r0ny123)
 * 2026-07-13: v4.2.6 - Aarch64: FEAT_HBC bc.<cond>/drps classification, adrp+ldr+br API/GOT thunk detection, and stack-built string recovery. (THX: @r0ny123)
 * 2026-07-13: v4.2.5 - Core: hoist shared import-stub range helpers into ArchBackend and report the unsupported architecture in no-backend error reports. (THX: @r0ny123)
 * 2026-07-11: v4.2.4 - Cross-format loader parity: Mach-O fat-binary slice handling, Intel/AArch64 import stub resolution, and Mach-O Rust symbol demangling. (THX: @r0ny123)
 * 2026-07-10: v4.2.3 - Fix: function promotion bug caused by missing symbol type evaluation (THX: @r0ny123).
 * 2026-07-09: v4.2.2 - Now also parsing delay import tables from Windows PEs.
 * 2026-07-09: v4.2.1 - Better detection of CFG instructions with prefixes, improved accuracy of gap search. (THX: @r0ny123) IDA ARM64 export.
 * 2026-06-24: v4.2.0 - Further improvements for inter-procedural operand escaping (closer to x86_x64 and traditional PIC hashing).
 * 2026-06-23: v4.1.0 - Significantly extended Aarch64 mnemonic escapes and improved PIC/OPC hashing. (THX: @r0ny123)
 * 2026-06-23: v4.0.2 - Improvements to Aarch64 function recovery, adressing tailcalls and gap function cornercases.
 * 2026-06-23: v4.0.1 - Refactoring: improved and streamlined symbol parsing and metadata handling. (THX: @r0ny123)
 * 2026-06-12: v4.0.0 - Support for Aarch64! (THX: @r0ny123)
 * 2026-06-12: v3.4.2 - Minor bugfixes regarding corner case offset extraction and calculations. (THX: @r0ny123)
 * 2026-06-12: v3.4.1 - Added test payloads for various additional architectures. (THX: @r0ny123)
 * 2026-06-12: v3.4.0 - Now properly inferring architecture and bitness based on ELF headers. Information sources like symbols etc. are properly handled. (THX: @r0ny123)
 * 2026-06-12: v3.3.2 - Added ability to store binary input file/buffer using MCRIT's deflate+base85 method. (THX: @r0ny123)
 * 2026-06-12: v3.3.1 - Added safeguards intended to limit processing time and heap consumption explosions. (THX: @r0ny123)
 * 2026-06-12: v3.3.0 - Introdcued a performance benchmarking suite with profilers for execution and memory to verify and guide improvements. (THX: @r0ny123)
 * 2026-06-10: v3.2.1 - minor fixes, dependency bumps.
 * 2026-05-26: v3.2.0 - Several performance optimizations to reduce processing time. (THX: @r0ny123)
 * 2026-05-26: v3.1.0 - Repository structure changed to src-style, modernized overall package and CI procedures. (THX: @r0ny123)
 * 2026-06-01: v3.0.2 - Added safeguards against memory usage explosion during candidate identification on pathological/junk samples (issue #85): new SmdaConfig backstops `MAX_FUNCTION_CANDIDATES` (default 200000) and `MAX_CALL_REFS_PER_CANDIDATE` (default 2000), the high-volume reference/prologue locators now honor the existing wall-clock TIMEOUT, and high-value candidate locators run before the cap can be exhausted.
 * 2026-05-20: v3.0.1 - Improved performance for string extraction by reducing type casts. (THX: @r0ny123)
 * 2026-05-20: v3.0.0 - Support for Android Dalvik disassembly. (THX: @r0ny123)
 * 2026-05-20: v2.6.0 - Use Pythia as drop-in replacement for current Delphi VMT parser. (THX: @r0ny123)
 * 2026-05-20: v2.5.4 - Improve performance by precompiling regexes, doing additional prefix extraction and covering more GAP sequence NOPs. (THX: @r0ny123)
 * 2026-03-23: v2.5.3 - Added ELF ABI to SmdaReport info, upgraded DelphiReSym to handle Delphi 13, slight performance improvements by removing redundant label extraction. (THX: @r0ny123)
 * 2026-01-16: v2.5.2 - Fixed bug in IdaInterface where binary data was unproperly extracted.
 * 2026-01-16: v2.5.1 - Reducing calls to lief by caching the object. (THX: @r0ny123)
 * 2026-01-16: v2.5.0 - Introduced Rust symbol extraction and demangling. (THX: @r0ny123)
 * 2026-01-16: v2.4.7 - Improved reliability of exception handler candidate extraction. (THX: @r0ny123)
 * 2026-01-07: v2.4.6 - Fixed version check for IDA compatibility decision
 * 2025-12-17: v2.4.5 - Improved security and reliability in various spots. (THX: @r0ny123)
 * 2025-12-15: v2.4.4 - Extended set of default prologues for additional 64bit GCC-style byte combinations. Added exit syscall check to improve function end recognition. (THX: @N0fix)
 * 2025-12-10: v2.4.3 - Compatibility issue for IDA export, API changes happened already in 8.5, so adjusted the version check.
 * 2025-11-28: v2.4.2 - Fix for a bug when extracting and merging code areas from section tables. (THX: @r0ny123)
 * 2025-11-28: v2.4.1 - Modernized packaging by also building a wheel. (THX: @dimbleby)
 * 2025-11-21: v2.4.0 - Integration of DelphiReSym by @WenzWenzWenz for Delphi VMT parsing, thanks to @r0ny123 for adapting it!!
 * 2025-10-21: v2.3.1 - Fixed lief error for section/segment flags in ELF files crashing file loading. Now properly parsing and providing symbol info for PEs in their own xmetadata section.
 * 2025-10-21: v2.3.0 - Major code refactor and cleanup, with many thanks to the contribution @r0ny123!!
 * 2025-07-25: v2.2.3 - Minor bugfixes.
 * 2025-07-23: v2.2.1 - Added xmetadata field to SmdaReport, with information about imports and exports. Improved string extraction from Go binaries.
 * 2025-06-13: v2.1.0 - Support for export from IDA 9.0+ (THX to @jershmagersh for the update!).
 * 2025-02-26: v2.0.2 - Adjusting relative import, adding init file.
 * 2025-02-25: v2.0.0 - Initial experimental support for CIL (.NET) disassembly.
 * 2025-02-24: v1.14.3 - PicHashing can now be disabled via SmdaConfig to save some processing time. (THX to @Nalexander-hanel!)
 * 2025-02-24: v1.14.2 - We are Python 3.8+ compatible again (changed UTC usage) and (DWARF) PE symbols for PE files should be extracted again (THX to @N0fix for the update!)
 * 2025-02-21: v1.14.1 - Fixed changed field names in LIEF usage that broke ELF parsing, added tests for ELF+macOS parsing (THX to @N0fix for the update!)
 * 2025-01-29: v1.14.0 - Bump to LIEF 0.16.0+ (THX to @huettenhain for the ping!). Migrated tests to `pytest`, UTC datetime handling fixes.
 * 2025-01-26: v1.13.24 - Added functionality to import and export SMDA reports as JSON. Fixed byte patterns matching special regex chars (THX to @alexander-hanel!).
 * 2024-07-26: v1.13.23 - Now using OEP as symbol function candidate when available (THX to @alexander-hanel for reporting!).
 * 2024-05-10: v1.13.22 - Handled odd case where disassembly with capstone and IDA would return different results (THX to @r0ny123 for reporting!).
 * 2024-04-17: v1.13.21 - Fixed handling of Go binaries for version 1.20+ (THX to @Manny684!).
 * 2024-04-08: v1.13.20 - Fixed handling of bnd prefix in CFG instructions to help with parsing PLT (THX to @Manny684!).
 * 2024-04-02: v1.13.19 - Fixed bug in string parsing, added tests, strings now no longer are hex-encoded as they are always printable anyway.
 * 2024-03-12: v1.13.18 - Added functionality to extract and store all referenced strings along SmdaFunctions (has to be enabled via SmdaConfig).
 * 2024-03-12: v1.13.17 - Extended disassembleBuffer() to now take additional arguments `code_areas` and `oep`.
 * 2024-02-21: v1.13.16 - BREAKING IntelInstructionEscaper.escapeMnemonic: Escaper now handles another 200 instruction names found in other capstone source files (THX for reporting @malwarefrank!).
 * 2024-02-15: v1.13.15 - Fixed issues with version recognition in SmdaFunction which cause issues in MCRIT (THX to @
 * 2024-02-02: v1.13.12 - Versions might be non-numerical, addressed that in SmdaFunction.
 * 2024-01-23: v1.13.11 - Introduced indicator in SmdaConfig for compatibility of instruction escaping.
 * 2024-01-23: v1.13.10 - Parsing of PE files should work again with lief >=0.14.0.
 * 2024-01-23: v1.13.9  - Improved parsing robustness for section/segment tables in ELF files, also now padding with zeroes when finding less content than expected physical size in a segment (THX for reporting @schrodyn!).
 * 2024-01-23: v1.13.8  - BREAKING adjustments to IntelInstructionEscaper.escapeMnemonic: Escaper now is capable of handling all known x86/x64 instructions in capstone (THX for reporting @schrodyn!).
 * 2023-12-01: v1.13.7  - Skip processing of Delphi structs for large files, workaround until this is properly reimplemented.
 * 2023-11-29: v1.13.6  - Made OpcodeHash an attribute with on-demand calculation to save processing time.
 * 2023-11-29: v1.13.3  - Implemented an alternative queue working with reference count based brackets in pursuit of accelerated processing.
 * 2023-11-28: v1.13.2  - IndirectCallAnalyzer will now analyze at most a configurable amount of calls per basic block, default 50.
 * 2023-11-21: v1.13.1  - SmdaBasicBlock now has `getPredecessors()` and `getSuccessors()`.
 * 2023-11-21: v1.13.0  - BREAKING adjustments to PicHashing (now wildcarding intraprocedural jumps in functions, additionally more immediates if within address space). Introduction of OpcodeHash (OpcHash), which wildcards all but prefixes and opcode bytes.
 * 2023-10-12: v1.12.7  - Bugfix for parsing Delphi structs.
 * 2023-09-15: v1.12.6  - Bugfix in BlockLocator (THX to @cccs-ay!).
 * 2023-08-28: v1.12.5  - Bugfix for address dereferencing where buffer sizes were not properly checked (THX to @yankovs!).
 * 2023-08-08: v1.12.4  - SmdaBasicBlock can now do getPicBlockHash().
 * 2023-05-23: v1.12.3  - Fixed bugs in PE parser and Go parser.
 * 2023-05-08: v1.12.1  - Get rid of deprecation warning in IDA 8.0+.
 * 2023-03-24: v1.12.0  - SMDA now parses PE export directories for symbols, as well as MinGW DWARF information if available.
 * 2023-03-14: v1.11.2  - SMDA report now also contains SHA1 and MD5.
 * 2023-03-14: v1.11.1  - rendering dotGraph can now include API references instead of plain calls.
 * 2023-02-06: v1.11.0  - SmdaReport now has functionality to find a function/block by a given offset contained within in (THX to @cccs-ay!).
 * 2023-02-06: v1.10.0  - Adjusted to LIEF 0.12.3 API for binary parsing (THX to @lainswork!).
 * 2022-11-18: v1.9.16- Fixed a bug where handling of inrefs in SmdaReport could lead to crashes (THX to @1337-42!).
 * 2022-09-27: v1.9.15- Fixed a bug where recognition of code areas would not incorporate virtual addressing (infinite loops while Delphi VMT parsing).
 * 2022-09-20: v1.9.13- Fixed a bug for listing unreachable basic block refs pointing outside of function boundaries (exception handling).
 * 2022-09-19: v1.9.12- Fixed a logic binding bug in IntelInstructionEscaper (THX to @1337-42!).
 * 2022-09-08: v1.9.11- Exposed masking of intraprocedural jmps/calls in SmdaInstruction.
 * 2022-08-31: v1.9.9 - Better handling of colliding code due to tailjumps.
 * 2022-08-30: v1.9.8 - Improved accuracy for references around tailcalls.
 * 2022-08-25: v1.9.6 - Fixed bug in delphi knowledge base handling and improved performance.
 * 2022-08-23: v1.9.4 - Fixed bug in section padding for ELF files.
 * 2022-08-22: v1.9.3 - Added parsing for Delphi knowledge base files (THX to @danielenders1!).
 * 2022-08-22: v1.9.2 - Improved structural parsing of Delphi binaries (THX to @danielenders1!).
 * 2022-08-12: v1.9.1   - Added support for parsing intel MachO files, including Go parsing.
 * 2022-08-10: v1.8.5 - Fixed Go 64bit lavel parsing for v1.12 binaries.
 * 2022-08-04: v1.8.4 - Dot export now uses hex formatted addresses in node names.
 * 2022-08-03: v1.8.3 - Added support for producing a Dot export for SmdaFunction.
 * 2022-08-01: v1.8.1 - Added support for parsing 32bit Go binaries as well.
 * 2022-08-01: v1.8.0   - Added support for parsing Go function information (THX to @danielenders1!).
 * 2022-07-22: v1.7.4 - Bugfix for marshalling of reports.
 * 2022-07-08: v1.7.2 - Excluded overly aggressive tailcall recognition heuristics when processing Golang binaries.
 * 2022-01-27: v1.7.0   - SmdaReports now contains a field `oep`; SmdaFunctions now indicate `is_exported` and can provide CodeXrefs via `getCodeInrefs()` and `getCodeOutrefs()`. (THX for the ideas: @mr-tz)
 * 2021-08-20: v1.6.1 - Bugfix for alignment calculation of binary mappings. (THX: @williballenthin)
 * 2021-08-20: v1.6.0   - Bugfix for alignment calculation of binary mappings. (THX: @williballenthin)
 * 2021-07-22: v1.5.19 - Now also parsing plt.sec structures to identify functions.
 * 2021-06-07: v1.5.18 - Bugfix for struct.pack 8byte conversion using L instead Q (works on Linux, not on Windows).
 * 2021-05-21: v1.5.17 - Bugfix for MemoryError when having LIEF try to process section data.
 * 2021-05-20: v1.5.16 - Bugfix for formatting exceptions in report output (THX: @BonusPlay)
 * 2021-05-18: v1.5.15 - Changed SHA256 in SmdaReports for unmapped files (was hash of memory-mapped image, not it's the input file's hash).
 * 2021-04-07: v1.5.14 - Bugfix when processing Exception handler addresses as function entry point candidates (THX: capa team).
 * 2021-01-20: v1.5.13 - Now using LIEF 0.11 and moved some print output to logging.
 * 2021-01-15: v1.5.11 - Disassembler now offers `disassembleUnmappedBuffer(buffer)` to load and process unmapped files directly from memory.
 * 2020-12-11: v1.5.10 - Pinned LIEF to 0.10.1.
 * 2020-12-01: v1.5.9 - Bugfix for section names. again. :)
 * 2020-11-25: v1.5.6 - Now considering segments for content when ELF file has no sections (THX: @jcrussell).
 * 2020-11-10: v1.5.5 - Unmarshalling setting default value for older reports.
 * 2020-11-06: v1.5.4 - Minor fix on PE header parsing.
 * 2020-11-05: v1.5.3 - Adjusted API thunk identification.
 * 2020-10-30: v1.5.2 - One bugfix, also removed one print and reduced logging priority for the message in case the PDB parser module is missing.
 * 2020-10-30: v1.5.1 - PE section table now contained in SmdaReport and added `SmdaReport.getSection(offset)`.
 * 2020-10-30: v1.5.0   - PE section table now contained in SmdaReport and added `SmdaReport.getSection(offset)`.
 * 2020-10-30: v1.4.12 - Bugfix in IndirectCallHandler (THX: @jcrussell).
 * 2020-10-29: v1.4.11 - Populate exception handlers specified in PE64 `.pdata` section as FEPs.
 * 2020-10-29: v1.4.10 - Resolves 64bit API calls of style `call qword ptr [rip + offset]` and more register-based API calls in general (THX: @jcrussell).
 * 2020-10-29: v1.4.8 - Bugfixes. Verbose mode added (THX: @jcrussell).
 * 2020-10-28: v1.4.6 - WinApiResolver now tries to resolve import by ordinal to their name if it is known - can be extended in the database of OrdinalHelper.
 * 2020-10-28: v1.4.5 - Store the (mapped) buffer that was used to do disassembly along inside a SmdaReport - goal: enable to read strings/bytes at offsets at a later time.
 * 2020-10-27: v1.4.4 - SmdaInstructions can now provide potential data references via `SmdaInstruction.getDataRefs()`.
 * 2020-10-27: v1.4.3 - SmdaInstructions can now on demand provide the detailed capstone instruction representation via `SmdaInstruction.getDetailed()`.
 * 2020-10-27: v1.4.1 - 10-20% gain in processing speed by switching to `capstone.disasm_lite()`.
 * 2020-10-26: v1.4.0   - Adding SmdaBasicBlock. Some convenience code to ease intgration with capa. (GeekWeek edition!)
 * 2020-09-07: v1.3.11 - Summarizable DisassemblyStatistics.
 * 2020-09-02: v1.3.10 - Fixed a bug where IDA Pro would crash when failing to demangle a function name while exporting a SMDA report.
 * 2020-08-31: v1.3.9 - Adjusted Logging to avoid interference with other loggers configured outside of SMDA (THX: @BonusPlay).
 * 2020-08-25: v1.3.6 - PicHash no longer stored as list.
 * 2020-08-17: v1.3.5 - Bugfix for import parsing (ELF files).
 * 2020-08-17: v1.3.4 - Recalculate PIC hash and nesting depth for  older (v1.2.x) reports on import for compatibility.
 * 2020-08-17: v1.3.3 - Added binary variation of `push ebp;mov ebp, esp` to list of default prologues and added exception handling for DominatorTrees (THX: @fxb).
 * 2020-07-13: v1.3.2 - Use LIEF to parse Import Table for WinAPI usage data when processing unmapped files.
 * 2020-07-13: v1.3.1 - Fixed `setup.py` to properly specify dependencies (THX: @BonusPlay).
 * 2020-06-22: v1.3.0   - Added DominatorTree (Implementation by Armin Rigo) to calculate function nesting depth, shortened PIC hash to 8 byte, added some missing instructions for the InstructionEscaper, IdaInterface now demangles names.
 * 2020-05-28: v1.2.15 - Bugfixes in IntelInstructionEscaper (handling of negative RIP-relative offsets), SmdaReport (datetime handling), PeFileParser (handling of empty pefile.sections); SCC calculation changed to iterative algorithm (using @bwesterb's implementation) and activated by default again.
 * 2020-05-14: v1.2.10 - Bug in IdaInterface fixed.
 * 2020-05-13: v1.2.9 - Bugfix in code gap identification in FunctionCandidateManager, SCC calculation is now optional.
 * 2020-05-12: v1.2.7 - Added additional default metadata field "component" to SmdaReport.
 * 2020-05-11: v1.2.6 - Export from IDA to SMDA data format is now supported (IDA 7.4).
 * 2020-05-09: v1.2.5 - Fixed off-by-one that affected wildcarding of instructions (THX to Viviane Zwanger).
 * 2020-05-04: v1.2.4 - Various minor fixes.
 * 2020-04-29: v1.2.0   - Restructured config.py into smda/SmdaConfig.py to similfy usage and now available via PyPI! The smda/Disassembler.py now emits a report object (smda.common.SmdaReport) that allows direct (pythonic) interaction with the results - a JSON can still be easily generated by using toDict() on the report.
 * 2020-04-28: v1.1.0   - Several improvements, including: x64 jump table handling, better data flow handling for calls using registers and tailcalls, extended list of common prologues based on much more groundtruth data, extended padding instruction list for gap function discovery, adjusted weights in candidate priority score, filtering code areas based on section tables, using exported symbols as candidates, new function output metadata: confidence score based on instruction mnemonic histogram, PIC hash based on escaped binary instruction sequence
 * 2019-08-05: v1.0.3 - SMDA can now export reports from IDA Pro (requires capstone to be available for idapython).
 * 2019-02-14: v1.0.2 - ELF symbols for functions are now resolved, if present in the file. Also "-m" parameter changed to "-p" to imply parsing instead of just mapping (THX: @VPaulV).
 * 2018-07-09: v1.0.1 - Performance improvements.
 * 2018-07-01: v1.0.0   - Initial Release.
 * 2020-03-10: Various minor fixes and QoL improvements.
 * 2019-08-20: IdaExporter is now handling failed instruction conversion via capstone properly.
 * 2019-08-19: Minor fix for crashes caused by PDB parser.
 * 2019-06-13: PDB symbols for functions are now resolved if given a PDB file using parameter "-d" (THX to @VPaulV).
 * 2019-05-15: Fixed a bug in PE mapper where buffer would be shortened because of misinterpretation of section sizes.
 * 2018-12-12: all gcc jump table styles are now parsed correctly.
 * 2018-11-26: Better handling of multibyte NOPs, ELF loader now provides base addr.
 * 2018-09-28: We now have functional PE/ELF loaders.

[Unreleased]: https://github.com/danielplohmann/smda/compare/v7.0.0...HEAD
[v7.0.0]: https://github.com/danielplohmann/smda/compare/v6.0.0...v7.0.0
[v6.0.0]: https://github.com/danielplohmann/smda/compare/v5.2.1...v6.0.0
[v5.2.1]: https://github.com/danielplohmann/smda/compare/v5.2.0...v5.2.1
[v5.2.0]: https://github.com/danielplohmann/smda/compare/v5.1.1...v5.2.0
[v5.1.1]: https://github.com/danielplohmann/smda/compare/v5.1.0...v5.1.1
[v5.1.0]: https://github.com/danielplohmann/smda/compare/v5.0.2...v5.1.0
[v5.0.2]: https://github.com/danielplohmann/smda/compare/v5.0.1...v5.0.2
[v5.0.1]: https://github.com/danielplohmann/smda/compare/v5.0.0...v5.0.1
[v5.0.0]: https://github.com/danielplohmann/smda/compare/v4.11.0...v5.0.0
[v4.11.0]: https://github.com/danielplohmann/smda/compare/v4.10.0...v4.11.0
[v4.10.0]: https://github.com/danielplohmann/smda/compare/v4.9.0...v4.10.0
[v4.9.0]: https://github.com/danielplohmann/smda/compare/v4.8.0...v4.9.0
[v4.8.0]: https://github.com/danielplohmann/smda/compare/v4.7.0...v4.8.0
[v4.7.0]: https://github.com/danielplohmann/smda/compare/v4.6.0...v4.7.0
