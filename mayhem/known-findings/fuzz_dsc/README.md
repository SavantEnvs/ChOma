# fuzz_dsc: dropped, upstream bug makes it impossible to run

`fuzz_dsc.c` is the harness (input -> temp file -> `dsc_init_from_path` -> enumerate mappings/images/fixups ->
`dsc_free`); `min_arm64.cache` is a minimal DSC that reaches the crash.

`dsc_init_from_path_premapped` (src/DyldSharedCache.c:182) `malloc`s the `DyldSharedCache` and initialises only a
few fields. `symbolFile.strings`, `symbolFile.nlist` and `symbolFile.loaded` stay uninitialised, so `dsc_free`
(src/DyldSharedCache.c:989-995) `munmap`s/`free`s garbage pointers: ASan SEGV in `free` called from `dsc_free`
on every cache that gets past the header checks; `_dsc_load_symbols` (:449) reads the uninitialised `loaded` bool
(UBSan, on any symbol enumeration). Also :392 sizes a stack VLA from the file's `imagesCount` (UB for 0, stack
overflow for a large value).
Repro: build `fuzz_dsc.c` like the other harnesses (see mayhem/build.sh) and run it on `min_arm64.cache`.
