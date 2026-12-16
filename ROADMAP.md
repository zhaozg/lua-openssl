# lua-openssl ROADMAP

**Baseline commit**: `cbcad2b` (Merge branch 'v0.x')
**Last verified**: 2026-02-11 — M1 landed, see the per-item checkboxes
**Verification environment**: Tongsuo 8.5.0 (runtime lib reports `OpenSSL 3.5.4 30 Sep 2026`,
`num = 0x30500040`), LuaJIT 2.1, macOS x86_64
**Scope**: bringing the test suite and the 3.x / Tongsuo code paths up to the level the
implementation already claims. Line numbers are valid as of the baseline commit and will
drift — re-grep before editing.

Every item below was measured, not guessed. Where a claim is about a runtime behaviour, the
observed output is quoted verbatim.

---

## Status at a glance

| ID | Item | Severity | Area | Milestone |
|----|------|----------|------|-----------|
| R-01 | KEM `encapsulate` built on the wrong EVP API, test passes anyway | P0 | `src/pkey/kem.c` | M2 |
| R-02 | `ssl_pqc.c` module has zero test coverage | P0 | `src/ssl_pqc.c` | M1 |
| R-03 | `openssl.FIPS_mode()` returns 0 values on 3.x and is skipped by the suite | P0 | `src/openssl.c` | M2 |
| R-04 | Four test files are never executed by `test/test.lua` | P1 | `test/` | M1 |
| R-05 | No minimum-version gate anywhere | P1 | `src/private.h`, tests | M3 |
| R-06 | Tongsuo cannot be identified at runtime; no `features` table | P1 | `src/openssl.c`, `README.md` | M3 |
| R-07 | SM3/SM4 and the absent-weak-algorithm contract untested | P1 | `test/`, `src/cipher.c` | M4 |
| R-08 | Small untested surfaces + one assertion-free test body | P2 | various | M1 |
| R-09 | Tongsuo CI job thin: 1 Lua, 2 OS, no sanitizers, no coveralls | P2 | `.github/` | M4 |
| R-10 | PQC test file silently returns instead of skipping | P2 | `test/9.pqc.lua` | M1 |
| R-11 | `ssl_pqc.c`: group names unusable, `get_*` is not a getter, ctx arg ignored | P0 | `src/ssl_pqc.c` | — (found in M1) |
| R-12 | `openssl_pushparams` pushes a pointer as the integer value | P1 | `src/param.c` | — (found in M1) |
| R-13 | `8.ssl.lua` spawns `8.bio_uv_c.lua`, which does not exist | P2 | `test/8.ssl.lua` | — (found in M1) |

Baseline numbers to track:

```
                       before M1        after M1
make test              Ran 266          Ran 320, 320 successes, 0 failures, 5 skipped
total cases            266              325 (320 run + 5 skipped)
test/*.lua             67 files         69 files (0.suite.lua, 8.ssl_pqc.lua added)
lu.skip occurrences    4 files, all    5 reported skips, all in the active suite
                       orphans
```

Before M1 the suite reported zero skips because every "skip" was spelled
`if cond then return end`.  Nothing in the active suite could report "I did not run".
The five skips after M1 are all deliberate and name the reason, e.g.
`# SKIP bio:set_callback is only built for OpenSSL < 1.1.0`.

---

## M1 — Wire up what already exists (test-only, no C risk)

**Status: done.** Result: 266 → 320 run (325 collected), 5 skips, 0 failures.
No production code changed; every edit is under `test/`.

### R-04 — Four test files are never executed ✅

`test/2.param.lua`, `test/eddsa.lua`, `test/xecdh.lua`, `test/chacha20.lua` are not referenced
by `test/test.lua` nor by the replay list in `test/memleaks.lua`.

Run standalone against the baseline they all pass:

```
2.param    Ran  7 tests ... OK
eddsa      Ran 12 tests ... OK
xecdh      Ran 11 tests ... OK
chacha20   Ran 10 tests ... OK
                           = 40 tests
```

`2.param.lua` is the **only** test for the 3.x-only `openssl.param` module — so on master,
`src/param.c` has no regression protection at all.

**A trap found while wiring them**: all four ended with an unconditional
`os.exit(lu.LuaUnit.run())`.  dofile()-ing them from `test.lua` therefore ran the suite on
that very spot and killed the process — the run reported 81 tests instead of 320, with no
error message.  They now only self-run when executed directly:

```lua
if arg and arg[0] and arg[0]:match("^chacha20%.lua$") then
  os.exit(lu.LuaUnit.run())
end
return TestChaCha20Poly1305
```

(same shape as `test/9.error_handling.lua` already used).  `luajit chacha20.lua` still
works standalone.

- [x] Add four `dofile(...)` lines to `test/test.lua`
- [x] Add the same four to `test/memleaks.lua` (keeps the leak replay list in sync)
- [x] Make the standalone entry point conditional (see above)
- [x] Add a guard test that asserts the `dofile()` list in `test/test.lua` matches
      `ls test/*.lua` minus the declared non-suites → new file `test/0.suite.lua`

`test/0.suite.lua` holds four guard cases: no orphan suite, no `dofile()` of a missing
file, no stale entry in its `NOT_A_SUITE` table, and `memleaks.lua` replaying only files
`test.lua` really runs.  Verified it bites: dropping an empty `test/zz_tmp_orphan.lua` in
place fails `testNoOrphanSuite` with
`suite not run by test.lua and not declared in NOT_A_SUITE: zz_tmp_orphan.lua`.
It skips itself when the directory cannot be listed (no `ls`, i.e. the Windows job).

### R-02 — `ssl_pqc.c` is fully untested ✅ (with defects pinned, see R-11)

Enumerated the 30 methods on `ssl.ctx.__index` at runtime; the six that no test references
are exactly the PQC ones:

```
set_pqc_sigalgs   set_pqc_groups   set_pqc_hybrid_groups
get_pqc_sigalgs   get_pqc_groups   is_pqc_available
```

The module-level `ssl.list_pqc_algorithms()` / `ssl.is_pqc_available()` were unreferenced
too (registered from `src/ssl.c:2909`).

New `test/8.ssl_pqc.lua` (10 cases, wired into `test.lua` and `memleaks.lua`) asserts: the
eight entry points exist; `is_pqc_available` agrees between ctx and module; every name in
`list_pqc_algorithms()` is reported available and vice versa; unknown names are rejected
with `(nil, message)`; and the documented contract (`true` or `nil` + non-empty message)
holds for every set_* call, including the no-argument auto-detect form.

Three things could **not** be asserted as originally planned, because the implementation
does not do what its LDoc says.  They are recorded as R-11 and pinned by tests that will
flip loudly when fixed.

- [x] New `test/8.ssl_pqc.lua`, wired into both `test/test.lua` and `test/memleaks.lua`
- [x] Unknown algorithm name returns `nil, err` (confirmed: `set_pqc_sigalgs` with only
      bogus names fails; a bogus name mixed with a real one is silently dropped)
- [x] `is_pqc_available()` true/false both asserted (module-level; the ctx form is R-11)
- [x] `ssl.list_pqc_algorithms()` table shape + round-trip with `is_pqc_available`
- [ ] TLS 1.3 handshake with a hybrid KEM group — **deferred**: it cannot work until R-11
      is fixed, because `set_pqc_groups()` cannot accept any group name today

### R-08 — Small untested surfaces ✅

| Surface | File | Was | Now |
|---------|------|-----|-----|
| `kdf:set_params` / `gettable_params` | `src/kdf.c` | no test referenced either | `2.kdf.lua:testKDFCTXParams` |
| `ec.group:point_add / point_dbl / point_mul / point_invert` | `src/group.c` | `group.lua` did not touch them | `testPointAddDblMul`, `testPointInvert` |
| `bio:set_callback` | `src/bio.c` | no test referenced it | `0.bio.lua:testSetCallback` (skips on >= 1.1.0) |
| `ssl:set_debug` | `src/ssl.c` | no test referenced it | `8.ssl_options.lua:testSSLSetDebug` (skips on >= 1.1.0) |
| `TestSSLOptions:testCiphersuites` | `test/8.ssl_options.lua` | body had **no assertion** at all | 4 assertions |

The last two rows were wrong in the previous revision of this file: `set_callback` and
`set_debug` are not "callable but untested", they are compiled out above OpenSSL 1.1.0
(`#if OPENSSL_VERSION_NUMBER < 0x10100000L` in `bio.c` / `ssl.c`).  The tests therefore
skip on modern builds and only run on the `openssl-1.0.2u` matrix entry.

The `point_*` tests check algebra rather than types: `point_dbl(G) == point_add(G, G)`,
`point_mul(G, 3) == point_add(2G, G)`, `point_mul(G, 3)` agrees for a number and a `bn`
scalar, `0*G` is infinity, and `P + (-P)` is infinity.

`testCiphersuites` now asserts what its old body pretended to: a TLS 1.3-only suite is
accepted (which proves the `SSL_CTX_set_ciphersuites` branch was taken, since
`set_cipher_list` rejects that name), a mixed 1.3+1.2 list is accepted, a TLS 1.2 suite
alone is accepted, and `ctx_new("TLS", "THIS-IS-NOT-A-CIPHER-SUITE")` raises with "cipher"
in the message.

### R-10 — `9.pqc.lua` hides everything ✅ (one item deferred to M2)

- [x] Every `print("  Skipping: ...")` + `return` became `lu.skip(...)`, including the
      file-level gate, which now declares a one-case `TestPQCGate` class that skips, so
      the file is visible in the count on builds without PQC
- [x] `is_openssl3()` now reads `helper.info.is_3_plus` / `helper.info.num` instead of
      `ssl_ver:match("LibreSSL")` plus a bare `0x30500000` comparison; the 3.5 threshold is
      `helper.version_ge(3, 5, 0)`
- [ ] The `else` branch ("encapsulate not yet supported") becoming a hard failure is a
      **M2** item — it cannot be asserted before R-01 is fixed.  In the meantime it is a
      `lu.skip` naming the defect, so the two KEM round-trip cases show up as
      `# SKIP ML-KEM-512 encapsulate is not implemented yet: unknown object name`
      instead of passing silently

---

## M2 — Correctness of the 3.x code paths

### R-01 — KEM uses the wrong EVP API

`src/pkey/kem.c:129` implements encapsulation with `EVP_PKEY_encrypt_init()` /
`EVP_PKEY_encrypt()`. Measured with plain C against the same Tongsuo build:

```
EVP_PKEY_encrypt_init(ML-KEM-768 ctx)                  ->  -2
   error:03000096:digital envelope routines:evp_pkey_asym_cipher_init:
   operation not supported for this keytype

EVP_PKEY_encapsulate_init / EVP_PKEY_encapsulate       ->  ct=1088 ss=32
EVP_PKEY_decapsulate_init / EVP_PKEY_decapsulate       ->  ss2=32  match=1
```

So the API the module guesses at does not exist for KEM key types at all; the real
`EVP_PKEY_encapsulate` / `EVP_PKEY_decapsulate` pair (OpenSSL 3.0+) works perfectly.

Worse, the Lua-level failure is misreported: `pkey.encapsulate(pub)` returns
`nil, "could not load the shared library"` — an error left over from the zlib/compress
probe at module load, because the error queue is never cleared before the call.

- [ ] Switch to `EVP_PKEY_encapsulate_init` / `EVP_PKEY_encapsulate` and
      `EVP_PKEY_decapsulate_init` / `EVP_PKEY_decapsulate`
- [ ] Two-pass size negotiation (call once with `NULL` outputs to learn lengths) rather than
      a guessed buffer size
- [ ] Gate with a `LUAOPENSSL_HAVE_EVP_KEM`-style probe in `src/private.h`; no `#if
      OPENSSL_VERSION_NUMBER` in `kem.c`
- [ ] `ERR_clear_error()` before the operation, and push the *real* error on failure
- [ ] Tests become hard assertions: `ct ~= nil`, `#ct > 0`, `#ss == 32`,
      `decapsulate(key, ct) == ss`, and a negative case (`decapsulate` with a corrupted
      ciphertext must fail cleanly, not throw)
- [ ] Delete the "not yet supported" branch (R-10)

**Done when**: `pkey.encapsulate` / `pkey.decapsulate` round-trip passes on OpenSSL 3.5.x
and Tongsuo 8.5.0 without an OQS provider, and the reported error string is the real one.

### R-03 — `FIPS_mode()` is a silent no-op on 3.x

`src/openssl.c:500-516` guards the entire body with
`#if !defined(LIBRESSL_VERSION_NUMBER) && (OPENSSL_VERSION_NUMBER < 0x30000000L)`, so on 3.x
`ret` stays 0 and the function returns **zero** values:

```
select("#", openssl.FIPS_mode())       ->  0
select("#", openssl.FIPS_mode(true))   ->  0
```

Meanwhile `test/test.lua:17` excludes it with `if not (helper.openssl3 or helper.libressl)`,
so it is neither exercised nor tested on 3.x.

Pick one and make it explicit:

- [ ] Option A — implement 3.x semantics: query via
      `EVP_default_properties_is_fips_enabled(NULL)` and report enable/disable through the
      property query + provider load; return `boolean`
- [ ] Option B — keep it a no-op, but document it in LDoc ("no-op on OpenSSL 3.x, always
      returns false") **and** add `lu.assertEquals(select("#", openssl.FIPS_mode()), 1)`
      so the arity is pinned
- [ ] Either way: `test/test.lua:17` must stop skipping on 3.x

**Done when**: the function has a documented, tested contract on both `< 3.0` and `>= 3.0`.

---

## New findings from M1 (not in the original scope)

Writing the missing assertions turned up three real defects.  They are not test gaps, so
they cannot be closed by adding tests; each one is currently pinned by a test so a fix
will fail loudly and force the assertion to be updated.

### R-11 — `ssl_pqc.c` is wrong in three ways (P0)

**1. The group name tables are unusable.**  `set_pqc_groups()` feeds
`SSL_CTX_set1_groups_list()` the strings from `pqc_kem_groups[]` in `ssl_pqc.c`
(`"ML-KEM-768"`, `"X25519+ML-KEM-768"`, …).  On OpenSSL 3.5 / Tongsuo 8.5.0 the TLS layer
only accepts the compact spelling.  Measured with a plain C probe:

```
group  ML-KEM-768         -> 0
group  mlkem768           -> 1
group  X25519MLKEM768     -> 1
group  X25519+ML-KEM-768  -> 0
```

`pqc_algorithm_available()` probes `EVP_PKEY_keygen`, not the TLS group name, so every
table entry passes the probe and then fails in the SSL call.  Net effect on Tongsuo:
`ctx:set_pqc_groups()` and `ctx:set_pqc_hybrid_groups()` can **never** succeed, in any
form — the auto-detect form too.  `set_pqc_sigalgs()` is partly affected as well:
`ML-DSA-44` is accepted, but all six `SLH-DSA-*` names are rejected, so the auto-detect
form fails wholesale while the single-name form works.

```
ctx:set_pqc_sigalgs("ML-DSA-44")  -> true
ctx:set_pqc_sigalgs()             -> nil, "Failed to set PQC signature algorithms"
ctx:set_pqc_groups("ML-KEM-768")  -> nil, "Failed to set PQC KEM groups"
ctx:set_pqc_hybrid_groups()       -> nil, "No hybrid PQC groups available"
```

- [ ] Probe the *TLS* name, not just keygen: try `SSL_CTX_set1_groups_list` on a throwaway
      ctx with the candidate name before putting it in the list
- [ ] Fix the tables: group names `mlkem512/768/1024`, `X25519MLKEM768`,
      `SecP256r1MLKEM768`; signature names lowercase (`mldsa44`) or the accepted
      `ML-DSA-44` form, and drop the `SLH-DSA-*` spellings that no TLS API accepts
- [ ] `pqc_sig_algs[]` / `pqc_kem_groups[]` are currently two independent `#if`-free arrays
      in `ssl_pqc.c` that can drift from OpenSSL's own name registry — derive them or add
      a test that every entry is accepted

**2. `get_pqc_sigalgs()` / `get_pqc_groups()` are not getters.**  Both ignore the ctx
(`(void)ctx;`) and return the list of algorithms *available* in the provider configuration,
not the ones configured on that ctx.  The LDoc says "returns a table of currently
configured PQC signature algorithms … queries the SSL_CTX for its sigalgs list", which is
what callers will believe.  Consequence: the set-then-get round-trip that R-02 planned to
assert does not exist.  `test/8.ssl_pqc.lua` pins the actual behaviour
(`get_pqc_sigalgs() == list_pqc_algorithms().sigalgs`).

- [ ] Either implement it with `SSL_CTX_get0_sigalgs` / `SSL_CTX_set1_groups_list` readback,
      or rename to `available_pqc_sigalgs` and fix the LDoc

**3. The ctx method ignores its argument.**  `openssl_ssl_ctx_is_pqc_available()` reads the
name from stack index 1, which is `self` when the function is called as a method:
`lua_tostring()` on the userdata yields `NULL`, so the named form is unreachable and the
call silently answers the *general* question.  Measured:

```
ssl.is_pqc_available("NOT-A-REAL-PQC-ALGORITHM")      -> false   (module: correct)
ctx:is_pqc_available("NOT-A-REAL-PQC-ALGORITHM")      -> true    (method: wrong)
```

- [ ] Read the name from index 2 when `lua_gettop() >= 2`, and make the documented
      `ctx:is_pqc_available("ML-DSA-44")` work; the pinned test
      (`testCtxIsPqcAvailableIgnoresArgument`) must then flip to `assertFalse`

### R-12 — `openssl_pushparams` pushes a pointer where an integer is expected (P1)

`src/param.c:165-168`:

```c
case OSSL_PARAM_INTEGER:
case OSSL_PARAM_UNSIGNED_INTEGER:
  lua_pushinteger(L, (lua_Integer)p->data);   /* p->data is a pointer, not the number */
```

So any integer parameter read back through `kdf_ctx:get_params()` returns the *address* of
the buffer.  Measured on an HKDF ctx:

```
lua> ctx:get_params({{name="size", data=0}})
1  table  size  data=1.055531228699e+14        -- 0x... pointer, in a double
```

The value is never usable; `data_size` is available on the `OSSL_PARAM` and the switch
already has the per-width cases on the write side, so the fix mirrors
`openssl_toparams`'s `PARAM_NUMBER_TYPE` dispatch.

Two related rough edges found in the same function:

- `set_params()` with an unknown parameter **name** prints
  `src/param.c:304 in openssl_toparams: Error NYI` on **stderr** and then returns `true`
  (the parameter list reaches OpenSSL empty, which succeeds).  A typo in a KDF parameter
  name is therefore silent apart from a message nobody reads in production.
- `get_params({{name="size"}})` (name without a `data` placeholder) returns an empty table;
  a placeholder is required to have a buffer to fill, which is not documented.

- [ ] Dereference by `data_size` instead of pushing the pointer
- [ ] Return an error (or at least `nil, err`) for unknown parameter names instead of
      printing and returning `true`
- [ ] Document that `get_params` needs a `data` placeholder
- [ ] `test/2.kdf.lua:testKDFCTXParams` asserts the shape only (name, count) on purpose and
      carries a note pointing here; extend it once the value is real

### R-13 — a spawned helper that does not exist (P2)

`test/8.ssl.lua:93-95` (`testUV_SSL4UV`) starts `8.ssl_uv_s.lua` and then spawns
**`8.bio_uv_c.lua`**, which is not in the tree (`ls test/` has no such file).  The test
still reports `ok`: the `assert(uv.spawn(...))` that would catch it runs inside a libuv
callback, where LuaJIT errors are swallowed.  So the case passes without exercising
anything.  The spawn-list sweep that produced the `NOT_A_SUITE` table in
`test/0.suite.lua` is what surfaced it.

- [ ] Either add the client half or point the test at the existing `8.bio_c.lua`
- [ ] `test/0.suite.lua` could grow a fifth case: every `"*.lua"` string literal passed to
      `helper.spawn` in the suite must exist.  Left out of M1 on purpose because it is red
      until the item above is fixed

---

## M3 — Version and platform contract

### R-06 — Tongsuo is undetectable at runtime

The structured `info` table from `openssl.version()` has 12 fields and no Tongsuo
indicator. This is not an oversight in the Lua layer — the information is genuinely not in
the library:

```
OpenSSL_version(OPENSSL_VERSION)            -> "OpenSSL 3.5.4 30 Sep 2026"
OpenSSL_version(OPENSSL_FULL_VERSION_STRING)-> "3.5.4"
OpenSSL_version_num()                       -> 0x30500040
```

Only the `openssl` CLI prints the extra `Tongsuo 8.5.0` line. Consequence: assertions like
"Tongsuo must not have RC2 but must have SM4" cannot currently be written.

- [ ] Add `info.tongsuo` (boolean) or an `openssl.features` table built from **probes**,
      consistent with the `LUAOPENSSL_HAVE_*` approach in `src/private.h`
- [ ] Probe basis (all cheap, all already used elsewhere in the tree):
      `OBJ_txt2nid("SM2") != NID_undef`, `EVP_get_cipherbyname("sm4-ecb") != NULL`,
      `EVP_get_digestbyname("sm3") != NULL`, and the presence/absence of the RC2 ctrl
      values already detected in `private.h`
- [ ] Document the new fields in `README.md` next to the existing `info` example
- [ ] `test/0.version.lua`: assert the types of the new fields, and that `kind` stays
      `"OpenSSL"` on Tongsuo (it reports the upstream string, which is correct and should
      not be "fixed")

**Done when**: a test can branch on `info.tongsuo` instead of on `helper.libressl`-style
heuristics, and `README.md` documents it.

### R-05 — No minimum-version gate

`test/0.version.lua:93-101` asserts `info.is_3_plus == (num >= 0x30000000 and not libressl)`
— a tautology. It passes just as happily when the module was built against 1.1.1.
`.github/workflows/ci.yml:22` still carries `openssl-1.0.2u` and `openssl-1.1.1w` in the
matrix, and `check.yml`'s coverage matrix carries `1.0.2u, 1.1.1w, 3.0.22, 3.5.8`.

The README/CI floor and the code floor need to agree. Two options, pick per the support
policy decision:

- [ ] Option A — raise the floor to 3.0: `#if OPENSSL_VERSION_NUMBER < 0x30000000L` +
      `#error` at the top of `src/private.h`, drop 1.0.2u/1.1.1w from both matrices, and
      add `lu.assertTrue(info.is_3_plus, "master requires OpenSSL >= 3.0")`
- [ ] Option B — keep 1.x supported: state the floor in `README.md`, keep the matrix, and
      add a test that at least asserts the *declared* floor rather than the tautology

**Done when**: the declared support floor (README) and the enforced floor (compile-time or
test-time) are the same number, and the CI matrix matches it.

---

## M4 — 国密 parity and CI depth

### R-07 — SM3/SM4 and the weak-algorithm contract

No test mentions sm3 or sm4 in `test/3.cipher.lua` or `test/2.digest.lua`; `test/sm2.lua`
only touches SM3 indirectly via `pkey:sign(msg, "sm3")`.

- [ ] `digest.get("sm3")` + an SM3 test vector; SM3-HMAC through the `2.hmac.lua` harness
- [ ] `sm4-ecb` / `sm4-cbc` / `sm4-gcm` encrypt-decrypt round-trip, GCM tag mismatch must fail
- [ ] **Absent-weak-algorithm contract**: measured on Tongsuo, `cipher.get("rc2-ecb")` and
      `cipher.get("sm1")` raise a Lua argerror (`bad argument #1 ... must be a string, NID
      number or asn1_object`), while `cipher.get("rc4")` succeeds. Today those three cases
      are indistinguishable from a typo. Decide the contract — `nil, err` or a stable error
      code — implement it, and test all four outcomes (present / absent / misspelled / wrong type)
- [ ] SM2/TLS (TLCP, NTLS) is not covered anywhere. Either implement or state it explicitly
      as **out of scope** in `README.md` — silence reads as "supported but untested"
- [ ] Both new subtests must run on the Tongsuo job and be skipped (via `lu.skip`, see R-10)
      on stock OpenSSL builds

**Done when**: the Tongsuo job exercises SM3/SM4 and the absence contract, and a stock
OpenSSL 3.5 job reports them as skips rather than silent passes.

### R-09 — CI depth

Current state:

| Job | Matrix | Gaps |
|-----|--------|------|
| `ci.yml` build | 5 Lua × 6 OpenSSL × 2 OS | no sanitizers |
| `tongsuo.yml` build | **1** Lua (luajit2.1) × 1 Tongsuo (8.5.0) × 2 OS | no lua5.4, no valgrind/asan |
| `check.yml` Coverage | OpenSSL 1.0.2u/1.1.1w/3.0.22/3.5.8 | **no Tongsuo entry** → SM paths always 0% |
| `check.yml` Valgrind | single config | not run against Tongsuo |

- [ ] Add `lua5.4` and `lua5.5` to the `tongsuo.yml` matrix (the 国密 paths have never been
      exercised under 5.4's stricter `__gc` rules)
- [ ] Run `make valgrind` or `make asan` at least once against Tongsuo — this branch has a
      history of leaked BNs in the SM2/SM3 code, and 9.pqc/ssl_pqc allocate heavily
- [ ] Add a Tongsuo entry to the coverage matrix (or accept documented 0% and say so)
- [ ] `tongsuo.yml` currently runs `make check-readme-syntax` but not the README *examples*;
      once R-06 lands, add an example that reads `info.tongsuo` so the snippet stays honest

---

## Sequencing

```
M1  R-04, R-02, R-08, R-10        DONE — test-only, 266 -> 320 run (325 collected)
M2  R-01, R-03, R-11              C changes; M1's tests now make each fix provable
M3  R-06, R-05                    contract work: runtime detection + version floor
M4  R-07, R-09                    国密 parity + CI depth
any R-12, R-13                    independent, small, can go with any milestone
```

R-11 moved from "found in M1" to a first-class M2 item: until `set_pqc_groups()` can accept
a group name, the TLS handshake case in R-02 cannot be written, and the assertions that
currently *pin* the defect (`testCtxIsPqcAvailableIgnoresArgument`, the `>= 1 of 2`
configuration-path check) cannot be strengthened.

M3 and M4 can run in parallel with M2.

---

## Appendix — verification commands

```sh
# full suite (expect: Ran 320 ... 0 failures, 5 skipped)
make test

# which test files are not wired in -- now enforced by test/0.suite.lua too
cd test && for f in *.lua; do grep -rq "$f" test.lua || echo "ORPHAN: $f"; done

# which ssl.ctx methods are mentioned somewhere in test/, derived from the runtime
# rather than from the source (this is what listed the six ssl_pqc methods in R-02)
luajit -e 'local o=require("openssl"); local c=o.ssl.ctx_new("TLS")
  local t={} for k in pairs(getmetatable(c).__index) do t[#t+1]=k end
  for _,m in ipairs(t) do print(m) end' | while read m; do
  grep -rq "$m" ../../test/*.lua || echo "UNTESTED: $m"; done

# FIPS_mode arity on 3.x  (expect 0 on baseline, 1 after R-03)
luajit -e 'local o=require("openssl"); print(select("#", o.FIPS_mode()))'

# R-11: which TLS group / sigalg spellings does this build actually accept?
#   (C probe: SSL_CTX_set1_groups_list on "mlkem768" vs "ML-KEM-768" -> 1 vs 0)

# R-12: get_params on an HKDF ctx returns a pointer cast to a double
luajit -e 'local o=require("openssl"); local c=o.kdf.fetch("HKDF"):new()
  c:set_params({{name="digest",data="SHA2-256"}})
  local r=c:get_params({{name="size",data=0}}) print(r[1].name, r[1].data)'
```

---

## Out of scope (unchanged from AGENTS.md)

- FIPS 140-2/3 certification of this binding itself
- Windows CryptoAPI integration
- OpenSSL QUIC API
- Composite/hybrid **keys** in X.509 (see `PQC_PLAN.md` §3.2) — this roadmap only covers
  hybrid **groups** in TLS
