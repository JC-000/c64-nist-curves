# check_doc_snippets negative-test fixture (issue #142)

Block 1 -- assembles clean, imports a real export.

```asm
.import fp_mul
.segment "CODE"
entry:
        jsr fp_mul
        rts
```

Block 2 -- does not assemble (bad mnemonic).

```asm
.segment "CODE"
        frobnicate #1
```

Block 3 -- assembles, imports a symbol the library does not export.

```asm
.import totally_not_a_library_symbol_142
.segment "CODE"
        jsr totally_not_a_library_symbol_142
```

Block 4 -- untagged fence (must FAIL).

```
.segment "CODE"
        rts
```

Block 5 -- malformed check-docs marker (must FAIL).

<!-- check-docs: skipp reason="typo in the marker keyword" -->
```asm
.segment "CODE"
        rts
```

Block 6 -- explicit skip with a reason (must be listed, not failed).

<!-- check-docs: skip reason="deliberate opt-out, exercised by the fixture" -->
```asm
this is not assembly at all
```

Block 7 -- consumer-owned external declared (must PASS).

<!-- check-docs: external="app_owned_symbol_142" -->
```asm
.import app_owned_symbol_142
.segment "CODE"
        jsr app_owned_symbol_142
```

Block 8 -- stale `.import` line that ca65 drops, naming a dead symbol
(must FAIL via the text-scan half of imports_of).

```asm
.import dead_symbol_142
.segment "CODE"
        rts
```

Block 9 -- `link=` naming an archive that is not built (must FAIL).

<!-- check-docs: link="nistcurves-nonexistent.a" -->
```asm
.segment "CODE"
        rts
```

Block 10 -- `link=` to a real archive with a link-time assert that fires
(must FAIL: does not link).

<!-- check-docs: link="nistcurves.a" -->
```asm
.import LIB_NISTCURVES_ABI_VERSION
.assert LIB_NISTCURVES_ABI_VERSION = 99, lderror, "never true"
```

Block 11 -- `link=` that succeeds (must PASS, counted as linked).

<!-- check-docs: link="nistcurves.a" -->
```asm
.import fp_mul
.segment "CODE"
        jsr fp_mul
```

Block 12 -- no marker at all, false link-time assert: linking is the default
(must FAIL: does not link).

```asm
.import LIB_NISTCURVES_ABI_VERSION
.assert LIB_NISTCURVES_ABI_VERSION = 98, lderror, "never true either"
```

Block 13 -- imports a label that only an object in no archive exports: the
orphan check_negative.py puts into build/ (must FAIL).

```asm
.import fp_tmp2
.segment "CODE"
        lda fp_tmp2
```

Block 14 -- a tilde fence is a fence (must FAIL: does not assemble).

~~~asm
.segment "CODE"
        frobnicate #2
~~~

Block 15 -- `link=` to a minimal archive that lacks the comb entry point the
snippet imports, although nistcurves.a exports it (must FAIL). The import is
never referenced, so only export resolution can see it.

<!-- check-docs: link="nistcurves-p256-verify.a" -->
```asm
.import ec_precompute_256
.segment "CODE"
        rts
```

Block 16 -- `link=` and `external=` together (must FAIL as a bad marker: a
block with consumer externals is not linked, so the `link=` would be dropped).

<!-- check-docs: link="nistcurves-p256-verify.a" -->
<!-- check-docs: external="app_owned_symbol_142" -->
```asm
.import app_owned_symbol_142
.segment "CODE"
        jsr app_owned_symbol_142
```

Block 17 -- never closed (must FAIL). Keep it last in this file.

```sh
make
