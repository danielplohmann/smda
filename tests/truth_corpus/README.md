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
- `known`: what SMDA currently gets wrong per kind (`missed`, `extra`, `overreach`, `mode`).

After a change that fixes known mismatches, refresh the lists and commit them:

```
python tests/testTruthCorpus.py --update
```
