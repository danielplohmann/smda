# Function-boundary truth corpus

Stripped builds of open-source code with function-start truth from their unstripped builds,
used by `tests/testTruthCorpus.py`. The test fails when SMDA gets a function wrong that is not
already in that binary's `known` list, so old boundary bugs can't come back unnoticed.

Code: zlib 1.3.1, lua 5.4.7, the lz4 1.10.0 library (no CLI code), and small programs written
for the corpus (C++ with exceptions and virtuals, C with SEH and switch tables, Rust, Swift, D,
Fortran). Compilers: gcc 13, clang 18 (also as clang-cl with lld-link, linked against a
small stub runtime instead of the MSVC CRT), mingw-w64 gcc, rustc, swiftc, gdc, gfortran.
Formats: ELF x64, x86, aarch64, A32, Thumb-2 and bare-metal Thumb-1; PE x64 and x86, with
`-fms-hotpatch`/`/hotpatch` and `/GS` variants.

Files whose names end in `_dump_0x<base>` are UPX-packed builds that were run to their original
entry point under emulation and dumped from memory; they are analysed as mapped buffers at that
base, like Malpedia dumps, and scored against the unpacked build's truth.

Each file is XOR-obfuscated with `byte ^ (index % 256)` like the other fixtures.

`truth.json`, per binary:

- `functions`: start -> code ranges (VA, hex); taken from DWARF subprograms, ELF/COFF symbols,
  PDB procedures and `.pdata`. A function split into ranges (gcc `.cold` parts) keeps all of them.
- `fragments`: starts of split-off parts (`.cold`, chained `.pdata`); a function starting there is
  not counted as extra.
- `code`, `stubs`: executable ranges, and linker stub areas (PLT) where extra starts are not judged.
- `thumb` (ARM): truth starts that are Thumb code.
- `known`: what SMDA currently gets wrong per kind (`missed`, `extra`, `overreach`, `mode`,
  `uncovered`).

After a change that fixes known mismatches, refresh the lists and commit them. On a branch, `--prune`
only drops the entries the branch fixes; `--update` rewrites every list and belongs on master:

```
python tests/testTruthCorpus.py --prune
```

## Rebuilding

`rebuild/` has the corpus's own sources (small C/C++/Rust/Swift/D/Fortran programs, the stub runtime
for the clang-cl builds) and `rebuild.py`, which fetches zlib 1.3.1, lua 5.4.7 and lz4 1.10.0 by URL and
sha256, builds the 30 binaries, strips them, XORs them into the fixtures and regenerates `truth.json`
(Python 3.10+, standard library only). Existing `known` lists are kept.

Toolchains (Ubuntu 24.04), with the versions the fixtures were built with:

```
apt install gcc-13 g++-13 gcc-13-multilib g++-13-multilib gdc-13 gfortran-13 \
    gcc-aarch64-linux-gnu g++-aarch64-linux-gnu gcc-arm-linux-gnueabihf g++-arm-linux-gnueabihf \
    binutils-aarch64-linux-gnu binutils-arm-linux-gnueabihf binutils-mingw-w64 \
    gcc-mingw-w64-x86-64-win32 g++-mingw-w64-x86-64-win32 gcc-mingw-w64-i686-win32 g++-mingw-w64-i686-win32 \
    clang-18 clang-tools-18 lld-18 llvm-18 upx-ucl
update-alternatives --set x86_64-w64-mingw32-gcc /usr/bin/x86_64-w64-mingw32-gcc-win32   # likewise -g++ and i686-
rustup toolchain install 1.97.0 --target x86_64-unknown-linux-gnu    # rustc 1.97.0
# Swift 6.4.3: swiftc on PATH, else rebuild.py downloads the pinned Ubuntu 24.04 toolchain (about 1 GB)
```

gcc 13.3.0, clang/lld/llvm 18.1.3, mingw-w64 gcc 13 (win32 threads), binutils 2.42, UPX 4.2.2.
`llvm-dwarfdump` and `llvm-pdbutil` must be on `PATH` (or in `LLVM_BIN`, default `/usr/lib/llvm-18/bin`).

```
python tests/truth_corpus/rebuild/rebuild.py [--out DIR] [--work DIR] [--only REGEX]
```

Binaries are not byte-identical (build-ids and PE timestamps change); code, function starts and
`truth.json` entries are. The two `_upx` fixtures need a step the script does not run: it packs the
stripped build to `<work>/packed/<name>.exe` (`upx -q --best`). Run that file in a Windows PE emulator
until the first instruction at `ImageBase + AddressOfEntryPoint` of the unpacked stripped build
(`<work>/build/<build>/prog.stripped`), then write `SizeOfImage` bytes read from `ImageBase` to
`<work>/dump/<name>.dump` and run `rebuild.py --only _upx` again. Without a dump they are skipped.

To add a binary: add the source under `rebuild/` (or a pinned download to `SOURCES`), add a row to
`C_BUILDS` or a job in `make_jobs`, append the name to `FIXTURES`, run `rebuild.py --only <name>`,
then `python tests/testTruthCorpus.py --update` to fill in its `known` lists.
