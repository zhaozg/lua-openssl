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
| R-01 | KEM `encapsulate` built on the wrong EVP API, test passes anyway | P0 | `src/pkey/kem.c` | M2 done |
| R-02 | `ssl_pqc.c` module has zero test coverage | P0 | `src/ssl_pqc.c` | M1 + M2 |
| R-03 | `openssl.FIPS_mode()` returns 0 values on 3.x and is skipped by the suite | P0 | `src/openssl.c` | M2 done |
| R-04 | Four test files are never executed by `test/test.lua` | P1 | `test/` | M1 |
| R-05 | No minimum-version gate anywhere | P1 | `src/private.h`, tests | M3 done |
| R-06 | Tongsuo cannot be identified at runtime; no `features` table | P1 | `src/openssl.c`, `README.md` | M3 done |
| R-07 | SM3/SM4 and the absent-weak-algorithm contract untested | P1 | `test/`, `src/cipher.c` | M4 done |
| R-08 | Small untested surfaces + one assertion-free test body | P2 | various | M1 |
| R-09 | Tongsuo CI job thin: 1 Lua, 2 OS, no sanitizers, no coveralls | P2 | `.github/` | M4 done |
| R-10 | PQC test file silently returns instead of skipping | P2 | `test/9.pqc.lua` | M1 |
| R-11 | `ssl_pqc.c`: group names unusable, `get_*` is not a getter, ctx arg ignored | P0 | `src/ssl_pqc.c` | M2 done |
| R-12 | `openssl_pushparams` pushes a pointer as the integer value | P1 | `src/param.c` | done in M2 |
| R-13 | `8.ssl.lua` spawns `8.bio_uv_c.lua`, which does not exist | P2 | `test/8.ssl.lua` | done in M2 |
| R-14 | `pkey:is_private()` answers 0 for EdDSA/XEC on 1.1.x, so `export()` writes the public key | P1 | `src/pkey.c` | done in M2 |
| R-15 | `bio:set_callback()` returns nil below 1.1.0 (void macro cast to int) | P2 | `src/bio.c` | done in M2 |
| R-16 | `cipher.get("chacha20-poly1305")` unreachable on 1.1.x (cipher ships, registered under no name) | P1 | `src/misc.c` | done in M2 |
| R-17 | `bio:free()` deadlocks on a DTLS connection under LibreSSL (implicit `SSL_shutdown` in `BIO_free`) | P0 | `src/bio.c` | done (M2 follow-up) |
| R-18 | Lua 5.3 `~` in two test files: parse error on Lua 5.1/5.2 and stock LuaJIT, every later suite silently never runs | P0 | `test/` | fixed (user report) |

Baseline numbers to track:

```
                        before M1     after M1      after M2     after M2 (7 builds)
make test               266           320           328           220..328
successes / failures    266 / 0       320 / 0       328 / 0       0 failures anywhere
skipped                 0 (orphans)   none          3             3..54, all named
test/*.lua              67 files      69 files      69 files      69 files

                        after M3 (8 builds, incl. the LibreSSL 3.3.6 floor)
make test               216..332        (4 cases added to every target, none removed)
successes / failures    0 failures anywhere
skipped                 3..54, all named, unchanged from M2

                        after M4 (the same 8 builds)
make test               226..343        (+11 on Tongsuo, +10 elsewhere)
successes / failures    0 failures anywhere
skipped                 3..55, all named, +1 (sm4-gcm) on every target but Tongsuo

                        after R-18
make test               227..344        (+1: the 5.1-parser wall in 0.suite.lua)
```

Before M1 the suite reported zero skips because every "skip" was spelled
`if cond then return end`.  Nothing in the active suite could report "I did not run".
M2 removes two of the M1 skips: both ML-KEM `encapsulate` skips are gone, because the
KEM API works now (R-01) and those assertions are hard.  The three remaining skips on a
full 3.x build are `bio:set_callback` and `ssl:set_debug` (compiled out above 1.1.0) and
oqsprovider (not installed here); older targets add version skips, each naming its
version (see the matrix below).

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
- [x] TLS 1.3 handshake with a hybrid KEM group — **deferred in M1, done in M2**: it could
      not work until R-11 was fixed, because `set_pqc_groups()` could accept no group name
      at all.  `test/8.ssl_pqc.lua:testHandshakeWithPqcGroup` now restricts both sides to
      one PQC group and runs a TLS 1.3 handshake over a memory BIO pair.

M2 also flipped the three R-11 pins into positive assertions and added the two that could
not be written before: `testCtxIsPqcAvailableChecksItsArgument` (argument honoured),
`testAvailablePqcSigalgs` / `testAvailablePqcGroups` (the renamed, honest getters), and
`testEverythingListedIsSettable` (every advertised name is accepted by the matching
setter — the drift check that would have caught the group-name bug).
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
- [x] The `else` branch ("encapsulate not yet supported") becoming a hard failure is a
      **M2** item — it cannot be asserted before R-01 is fixed.  In the meantime it is a
      `lu.skip` naming the defect, so the two KEM round-trip cases show up as
      `# SKIP ML-KEM-512 encapsulate is not implemented yet: unknown object name`
      — **done in M2**: R-01 replaced the API, the branch is gone and both KEM round-trip
      cases are hard assertions (`# Ran ... 0 failures`, no ML-KEM skip left)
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

- [x] Switch to `EVP_PKEY_encapsulate_init` / `EVP_PKEY_encapsulate` and
      `EVP_PKEY_decapsulate_init` / `EVP_PKEY_decapsulate`
- [x] Two-pass size negotiation (call once with `NULL` outputs to learn lengths) rather than
      a guessed buffer size
- [x] Gate with a `LUAOPENSSL_HAVE_EVP_KEM`-style probe in `src/private.h`; no `#if
      OPENSSL_VERSION_NUMBER` in `kem.c`
- [x] `ERR_clear_error()` before the operation, and push the *real* error on failure
- [x] Tests become hard assertions: `ct ~= nil`, `#ct > 0`, `#ss == 32`,
      `decapsulate(key, ct) == ss`, and a negative case (`decapsulate` with a corrupted
      ciphertext must fail cleanly, not throw)
- [x] Delete the "not yet supported" branch (R-10)

**Done when**: `pkey.encapsulate` / `pkey.decapsulate` round-trip passes on OpenSSL 3.5.x
and Tongsuo 8.5.0 without an OQS provider, and the reported error string is the real one.

**Result (M2, Tongsuo 8.5.0 / OpenSSL 3.5.4, no OQS provider):**

```
ML-KEM-512   ct=768   ss=32  round-trip ok
ML-KEM-768   ct=1088  ss=32  round-trip ok
ML-KEM-1024  ct=1568  ss=32  round-trip ok
```

The probe is `defined(EVP_PKEY_OP_ENCAPSULATE) && defined(EVP_PKEY_OP_DECAPSULATE)` --
those operation mask constants arrived with the API in 3.0, so no version number is
involved; LibreSSL defines neither, and the module answers "not available in this
OpenSSL build" instead of failing to link.  Sizes come from a query pass, so nothing is
guessed for other KEMs either.

Two details worth recording:

- `decapsulate` with a ciphertext of the wrong length returns 0 and pushes **nothing**
  into the error queue, so `openssl_pushresult()` would have reported "UNKNOWN ERROR".
  `push_kem_failure()` falls back to a message naming the operation when the queue is
  empty.  A *tampered* ciphertext of the right length is not an error at all: ML-KEM
  defines implicit rejection and returns a different secret, which is what
  `test_kem_decapsulate_rejects_bad_ciphertext` asserts.
- the key kinds are checked in the binding: `encapsulate` refuses a private key (it would
  hand back a secret the private-key holder already knows), `decapsulate` a public one.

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

- [x] Option A — implement 3.x semantics: query via
      `EVP_default_properties_is_fips_enabled(NULL)` and report enable/disable through the
      property query + provider load; return `boolean`
- [ ] Option B — keep it a no-op, but document it in LDoc ("no-op on OpenSSL 3.x, always
      returns false") **and** add `lu.assertEquals(select("#", openssl.FIPS_mode()), 1)`
      so the arity is pinned — **not taken**: Option A was implemented, so the arity
      assertion it asks for is the one `test/test.lua` now makes unconditionally
- [x] Either way: `test/test.lua:17` must stop skipping on 3.x

**Done when**: the function has a documented, tested contract on both `< 3.0` and `>= 3.0`.

**Result (M2):** Option A, behind one interface in `src/compat.c`
(`ossl_fips_mode_get()` / `ossl_fips_mode_set()`), so `src/openssl.c` has no conditional
compilation left.  The difference is real and has to be hidden somewhere: below 3.0 FIPS
mode is a process-wide switch, from 3.0 on it is a property query (`fips=yes`) on the
default library context, decided per operation.

```
Tongsuo 8.5.0 (no fips provider installed):
  select("#", openssl.FIPS_mode())   -> 1
  openssl.FIPS_mode()                -> false
  openssl.FIPS_mode(true)            -> nil, "fips mode not supported", 252104805
  openssl.FIPS_mode(false)           -> true
```

Enabling fails cleanly with OpenSSL's own message because `enable_fips()` returns 0 when
no provider can satisfy the query; disabling always works.  LibreSSL has neither API, so
the query is always `false` and the setter answers `-1` from `ossl_fips_mode_set`,
i.e. `nil, "FIPS mode is not supported by this OpenSSL build"` rather than a failure with
an empty error queue.  `test/0.misc.lua:testFIPSMode` covers all three shapes, and
`test/test.lua` no longer skips on 3.x.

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

- [x] Probe the *TLS* name, not just keygen: try `SSL_CTX_set1_groups_list` on a throwaway
      ctx with the candidate name before putting it in the list
- [x] Fix the tables: group names `mlkem512/768/1024`, `X25519MLKEM768`,
      `SecP256r1MLKEM768`; signature names lowercase (`mldsa44`) or the accepted
      `ML-DSA-44` form, and drop the `SLH-DSA-*` spellings that no TLS API accepts
- [x] `pqc_sig_algs[]` / `pqc_kem_groups[]` are currently two independent `#if`-free arrays
      in `ssl_pqc.c` that can drift from OpenSSL's own name registry — derive them or add
      a test that every entry is accepted

**Done (M2).**  The tables are now *candidates*, and the probe is the TLS layer itself:
`ssl_pqc_group_accepted()` / `ssl_pqc_sigalg_accepted()` run
`SSL_CTX_set1_groups_list()` / `SSL_CTX_set1_sigalgs_list()` on a throwaway ctx.  What
they refuse is dropped instead of being advertised and then rejected, so a spelling this
OpenSSL does not know costs nothing.  On Tongsuo 8.5.0 the tables now resolve to:

```
groups  MLKEM512 MLKEM768 MLKEM1024 X25519MLKEM768 SecP256r1MLKEM768
        SecP384r1MLKEM1024 curveSM2MLKEM768
sigalgs ML-DSA-44 ML-DSA-65 ML-DSA-87
```

`curveSM2MLKEM768` is Tongsuo's 国密 hybrid group; the `SLH-DSA-*` spellings stay in the
candidate list because upstream OpenSSL 3.5 does have SLH-DSA (Tongsuo does not), and
the probe keeps them out of the reported list either way.  The drift check is
`test/8.ssl_pqc.lua:testEverythingListedIsSettable`: every name reported as available
must be accepted by the matching setter.  A TLS 1.3 handshake restricted to one PQC group
over a memory BIO pair (`testHandshakeWithPqcGroup`) now passes, which is the case R-02
could not write — this is what closes R-02.

**2. `get_pqc_sigalgs()` / `get_pqc_groups()` are not getters.**  Both ignore the ctx
(`(void)ctx;`) and return the list of algorithms *available* in the provider configuration,
not the ones configured on that ctx.  The LDoc says "returns a table of currently
configured PQC signature algorithms … queries the SSL_CTX for its sigalgs list", which is
what callers will believe.  Consequence: the set-then-get round-trip that R-02 planned to
assert does not exist.  `test/8.ssl_pqc.lua` pins the actual behaviour
(`get_pqc_sigalgs() == list_pqc_algorithms().sigalgs`).

- [x] Either implement it with `SSL_CTX_get0_sigalgs` / `SSL_CTX_set1_groups_list` readback,
      or rename to `available_pqc_sigalgs` and fix the LDoc

**Done (M2) — renamed, not read-back.**  OpenSSL offers no API to read either list off an
`SSL_CTX`: `SSL_CTX_get0_sigalgs()` returns the *peer-supported* signature algorithms
during a handshake, not the configured list, and there is no getter for
groups at all (`SSL_get1_groups` is per-connection and only after a handshake).  So the
set-then-get round-trip cannot exist, and the honest name is what the function answers:
`ctx:available_pqc_sigalgs()` / `ctx:available_pqc_groups()`.  The old `get_pqc_*`
names stay as aliases so nothing that already calls them breaks; the LDoc now says
"available in this build/provider configuration", not "configured on this ctx".
`test/8.ssl_pqc.lua:testAvailablePqcSigalgs` asserts both spellings and their meaning.

- [x] Read the name from index 2 when `lua_gettop() >= 2`, and make the documented
      `ctx:is_pqc_available("ML-DSA-44")` work; the pinned test
      (`testCtxIsPqcAvailableIgnoresArgument`) must then flip to `assertFalse`

**Done (M2).**  The method and the module function now share one argument reader: a
name at index 2 in a method call, at index 1 when called on the `ssl` table.  The old
pinning test is gone; `testCtxIsPqcAvailableChecksItsArgument` asserts the argument is
honoured (unknown name -> `false`, every listed name -> `true`), and
`testIsPqcAvailable` cross-checks the method against `ssl.is_pqc_available()`.

```
ssl.is_pqc_available("NOT-A-REAL-PQC-ALGORITHM")      -> false   (module: correct)
ctx:is_pqc_available("NOT-A-REAL-PQC-ALGORITHM")      -> true    (method: wrong)
```

- [x] Read the name from index 2 when `lua_gettop() >= 2`, and make the documented
      `ctx:is_pqc_available("ML-DSA-44")` work; the pinned test
      (`testCtxIsPqcAvailableIgnoresArgument`) must then flip to `assertFalse`
      — done in M2: the method form reads index 2 and the case is now
      `testCtxIsPqcAvailableChecksItsArgument`, which asserts `false` for a bogus name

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

- [x] Dereference by `data_size` instead of pushing the pointer
- [x] Return an error (or at least `nil, err`) for unknown parameter names instead of
      printing and returning `true`
- [x] Document that `get_params` needs a `data` placeholder
- [x] `test/2.kdf.lua:testKDFCTXParams` asserts the shape only (name, count) on purpose and
      carries a note pointing here; extend it once the value is real

**Done (M2).**  `param_read_int()` reads the number out of the buffer: width from
`return_size` (falling back to `data_size`), host byte order, sign-extended for
`OSSL_PARAM_INTEGER` only.  The adjacent `OSSL_PARAM_REAL` case had the mirror bug —
it pushed `p->data_type`, i.e. the constant 5 or 6, instead of the double — and is
fixed the same way.

```
lua> ctx:get_params({{name="size", data=0}})[1]
name  size   data  -1        -- HKDF: SIZE_MAX, "output size not bounded"
lua> ctx:set_params({{name="no-such-kdf-param", data=1}})
nil  unknown parameter name: no-such-kdf-param
```

The stderr `Error NYI` prints are gone with it, including the two `goto done` paths that
silently produced a truncated parameter list.  `test/2.kdf.lua:testKDFCTXParams` now
asserts the value, not just the shape.

One thing the fix does *not* change: `get_params({{name="size"}})` still returns an
empty table, because without a `data` field there is no buffer to fill.  It is now
documented instead of merely surprising.

### R-13 — a spawned helper that does not exist (P2)

`test/8.ssl.lua:93-95` (`testUV_SSL4UV`) starts `8.ssl_uv_s.lua` and then spawns
**`8.bio_uv_c.lua`**, which is not in the tree (`ls test/` has no such file).  The test
still reports `ok`: the `assert(uv.spawn(...))` that would catch it runs inside a libuv
callback, where LuaJIT errors are swallowed.  So the case passes without exercising
anything.  The spawn-list sweep that produced the `NOT_A_SUITE` table in
`test/0.suite.lua` is what surfaced it.

- [x] Either add the client half or point the test at the existing `8.bio_c.lua`
- [x] `test/0.suite.lua` could grow a fifth case: every `"*.lua"` string literal passed to
      `helper.spawn` in the suite must exist.  Left out of M1 on purpose because it is red
      until the item above is fixed

**Done (M2).**  The test now spawns `8.ssl_uv_c.lua`, the real client half of
`8.ssl_uv_s.lua` (`8.bio_c.lua` speaks a different protocol and would hang).  With that
fixed, `test/0.suite.lua` gained the fifth case: every `"*.lua"` literal handed to
`helper.spawn` must exist on disk, which is what keeps this from coming back.

---

## Cross-version verification of M2

M2 touched C code that the 3.x targets never compile (the `#else` branches of
`openssl_pkey_is_private()`, the pre-1.1 `bio:set_callback`), and the M1 wiring had made
three previously-orphan suites run on those targets for the first time.  So M2 was built
and tested against every OpenSSL on this machine:

```
                       run   ok   fail  skip    notes
openssl_1.0  1.0.2v    220   220   0     54     no EdDSA/XEC, no PQC, no OSSL_PARAM
openssl_1.1  1.1.1x    242   242   0     32     built no-poly1305 -> ChaCha20 skips
openssl-3.0  3.0.19    309   309   0     6
openssl-3.5  3.5.2     328   328   0     3     same as Tongsuo
openssl-4.0  4.0.1     326   326   0     3     engines removed -> 2 fewer cases
tongsuo      8.5.0     328   328   0     3     default build
libressl     4.3.2     219   219   0     45     no EdDSA, no PQC, no OSSL_PARAM
```

Every skip names its reason and its version; no suite returns early any more.  Command:

```sh
for v in openssl_1.0 openssl_1.1 openssl-3.0 openssl-3.5 openssl-4.0 tongsuo libressl-4.3; do
  make clean >/dev/null 2>&1
  PKG_CONFIG_PATH=$HOME/.usr/$v/lib/pkgconfig make
  PKG_CONFIG_PATH=$HOME/.usr/$v/lib/pkgconfig make test | grep "Ran .* tests"
done
```

`make clean` between targets is not optional: the Makefile has no header dependency
tracking, so a plain `make` after switching `PKG_CONFIG_PATH` relinks objects compiled
against another OpenSSL and `dlopen` then fails with a symbol error (`EVP_MD_CTX_md_data`,
`EVP_CIPHER_CTX_get0_cipher`).  That is a Makefile defect worth fixing in M3 (out of
scope here, but it costs an hour every time).

**Fixed in M3** (the loop above still works unchanged): `CFLAGS` gained `-MMD -MP` with
`-include $(OBJS:.o=.d)`, and a `.build_flags` stamp holding the compiler command line is a
prerequisite of every object, so switching OpenSSL, Lua or the warning set rebuilds
everything by itself.  A plain `make` in between rebuilds nothing.  The suffix rule was
also wrong: it passed `$?` (every out-of-date prerequisite) to the compiler instead of
`$<` (the implied `.c`), which only stayed invisible while an object had exactly one
prerequisite — adding the stamp put `.build_flags` on the `cc` command line.

Verified: `make` twice in a row compiles 0 files; `PKG_CONFIG_PATH=… make` after building
against another OpenSSL recompiles all 39 objects and the module reports the new version;
`touch src/private.h` recompiles 39; `make clean` removes the `.d` files and the stamp.

Three defects only older versions can show turned up while doing this:

### R-14 — `pkey:is_private()` is wrong for EdDSA/XEC below 3.0 (P1)

`openssl_pkey_is_private()` has a per-type switch (`EVP_PKEY_get0_RSA/DSA/DH/EC_KEY`).
ED25519, ED448, X25519 and X448 have no case, so the function fell through to
`ret = 0` -- for a key that had just been generated:

```
OpenSSL 1.1.1:
  key = pkey.ctx_new("ED25519"):keygen()
  key:is_private()   -> false
  key:export("pem")  -> "-----BEGIN PUBLIC KEY-----..."   (the public half!)
```

`export()` decides PEM vs PUBKEY on that flag, so on 1.1.x there was **no way to export
an EdDSA or XEC private key** at all, and `pkey.read(der, true)` of its own output gave
`nested asn1 error`.  On 3.x `pkey_has_private()` covers it.

- [x] `LUAOPENSSL_HAVE_RAWPKEY` in `private.h` (1.1.1 <= v < 3.0, not LibreSSL)
- [x] Cases for the four key types using `EVP_PKEY_get_raw_private_key()`
- [x] Regression: `test/eddsa.lua` / `test/xecdh.lua` round-trips now pass on 1.1.1

One subtlety: 1.1.1 answers the *length* query (`..._key(pkey, NULL, &len)`) with the
fixed size of the algorithm even for a public-only key, so `== 1` on that alone reports
"private" for a public key.  The key has to be read into a buffer -- verified with a C
probe (`priv read r=1`, `pub read r=0`).  The case therefore passes a 64-byte buffer,
which covers X448 (56) and ED448 (57) as well.

`EVP_PKEY_bits()` also differs: 256/456 on 3.x, 253/448 on 1.1.1, so the tests now accept
both spellings instead of pinning one and failing the other.

### R-15 — `bio:set_callback()` could never return true (P2)

`BIO_set_info_callback()` is a **macro** that assigns to `((BIO *)b)->callback`; its
"value" is the assigned function pointer.  Assigning that to an `int` and pushing it
through `openssl_pushresult()` made the only versions that compile this (< 1.1.0, old
LibreSSL) answer `nil, "unsupported method"`:

```
openssl 1.0.2:  bio.mem("abcd"):set_callback(function() end)  ->  nil, unsupported method
```

Now the macro is called for its effect and the result is `true` -- there is nothing that
can fail.  `test/0.bio.lua:testSetCallback` was written to assert exactly this and is red
on 1.0.2 before the fix, so it is the regression test.

### R-16 — `cipher.get("chacha20-poly1305")` on 1.1.x (P1)

1.1.1 ships the cipher (`EVP_chacha20_poly1305()`) but registers it under **no name**
(`cipher.list()` shows only "chacha20", and `EVP_get_cipherbyname()` returns NULL), and
its NID table has no entry for `NID_chacha20_poly1305` either -- a C probe with the same
headers segfaults on the NULL cipher.  So the whole AEAD path was unreachable from Lua:

```
1.1.1   cipher.get("chacha20-poly1305")  -> raises "must be a string, NID number or ..."
3.x     cipher.get("chacha20-poly1305")  -> openssl.evp_cipher
```

- [x] `LUAOPENSSL_HAVE_CHACHA20_POLY1305_FUNC` in `private.h`
      (`1.1.0 <= v < 3.0`, not LibreSSL, not `OPENSSL_NO_CHACHA`/`NO_POLY1305`)
- [x] `opt_cipher()` falls back to `EVP_chacha20_poly1305()` for that one name

**Not covered on this machine**: the 1.1.1 here was configured `no-poly1305`
(`OPENSSL_NO_POLY1305` in `opensslconf.h`), so `cipher.get` still raises and the 10
ChaCha20 cases skip with "not supported on this platform" -- the correct answer for that
build.  The fallback itself is therefore compiled nowhere on this machine and needs a
standard 1.1.1 build to exercise it.  Do not treat "skips on 1.1.1 here" as proof that it
works.

Two test-level fixes that came with the matrix, both about AEAD usage rather than about
the binding:

- **the tag is set before decrypting.**  OpenSSL 4.0 turned "decrypt reaches final()
  without a tag" into an error (`tag not set`, 4 cases red); 1.1.1/3.x/LibreSSL returned
  no error, which made the plaintext comparison meaningless.  `test/chacha20.lua` now
  does encrypt -> `EVP_CTRL_GCM_GET_TAG` -> `EVP_CTRL_GCM_SET_TAG` -> decrypt, and the
  empty-message case additionally asserts the tag length.
- **`2.param.lua` skips on LibreSSL.**  LibreSSL reports a version above 3.0 (4.3 reads
  as `0x40003000`) but has no `OSSL_PARAM`, so the version check alone ran 7 cases
  against a module that does not exist.  Same for `8.ssl.lua:testMisc`: alerts 21
  (decryption_failed), 41 (no_certificate) and 60 (export_restriction) are SSLv3/TLS1.0
  leftovers that OpenSSL still describes and LibreSSL dropped -- those three are now
  asserted only where they exist.

---

### R-17 — `bio:free()` blocks forever on a DTLS connection under LibreSSL (P0)

`make test` never finished under LibreSSL: it stopped at `TestSSL.testUV_DTLS` with no
output, and killing it 200 s later showed 183 of 219 cases done.  The spawned pair was
stuck the same way when run by hand:

```
$ luajit 8.bio_dtls_s.lua 127.0.0.1 8472 3 &   # server
$ luajit 8.bio_dtls_c.lua 127.0.0.1 8472 3     # client
CONNECT to 127.0.0.1:8472 ...
.                       <- one connection, 100 echo rounds, then silence
                        (server: "accepting..." then "+" and nothing more)
```

`sample(1)` on the client names the call:

```
openssl_bio_free  (in openssl.so)
  BIO_free        (in libcrypto.57.dylib)
    ssl_free      (in libssl.60.dylib)
      ssl3_shutdown
        dtls1_read_bytes -> dtls1_get_record -> ssl3_read_n
          BIO_read -> conn_read -> read   <-- blocked in the kernel
```

Reading it bottom-up: `cli:free()` is `BIO_free()` of an SSL filter BIO (the client of
`ctx:bio("host:port")`), and `BIO_f_ssl`'s `ssl_free()` runs an implicit
`SSL_shutdown()` -- unless the SSL is still in a handshake (OpenSSL 3.x source,
`ssl/bio_ssl.c:84`; the 1.0.x-derived LibreSSL code does the same from `b->shutdown`).
The test had already called `cli:shutdown()`, which only *sends* the close_notify and
returns 0, so this second shutdown is the half that waits for the peer's close_notify.
The peer never sends one: `8.bio_dtls_s.lua` sets `ctx:quiet_shutdown(1)`.  And the
socket is still open, so the blocking `read()` never returns:

```
$ lsof -p <server> | grep 8472
luajit-2. 64517 ... TCP localhost:8472 (LISTEN)
luajit-2. 64517 ... TCP localhost:8472->localhost:55659 (ESTABLISHED)   <-- still open
```

Under OpenSSL 3.x the same code passes, so the asymmetry only shows on LibreSSL:
`ssl_free()` there is reached with `SSL_in_init()` false at that point, and the peer had
already closed.  Nothing about the *test* is DTLS-specific: any Lua program that drops
an SSL BIO on a blocking socket whose peer is gone blocks inside `free()` -- including
inside `__gc`, where it cannot be caught.

**Fix** (`src/bio.c`, `openssl_bio_free`): before releasing a `BIO_TYPE_SSL` BIO, set
`SSL_set_quiet_shutdown(ssl, 1)`.  With that flag `ssl3_shutdown()` returns 1 without
touching the socket, so the free never waits; the SSL object is destroyed immediately
afterwards, so nothing else sees the flag.  `bio:shutdown()` is untouched and still
sends the close_notify when a caller asks for it.  LDoc for `free`/`close` now says that
freeing never waits.

- [x] `openssl_bio_free`: quiet shutdown on an SSL BIO before `BIO_free`/`BIO_free_all`
- [x] LDoc for `free` / `close` rewritten (`@see BIO_free`, `SSL_set_quiet_shutdown`)
- [x] `test/8.bio_dtls_*.lua` is the regression test: it deadlocks on LibreSSL before
      the change and completes 100 connections after it

Verified with the matrix from "Cross-version verification of M2" re-run in full:
LibreSSL 219/219 (12.7 s, was a hang), 1.0.2 220, 1.1.1 242, 3.0 309, 3.5 328,
4.0 326, Tongsuo 328 -- no counts moved on the other six.

**Left open, same area**: on LibreSSL the *server* end of the DTLS test never closes the
accepted socket.  `BIO_free_all(cli)` returns, `cli:next()` is the `socket` BIO and it
reports `fd()` 4, but the descriptor is still open afterwards (`/dev/fd/4` opens,
`lsof` still shows it ESTABLISHED), and it is not closed by `srv:close()` either --
`BIO_new_accept()`'s chain keeps the descriptor in the 1.0.x-derived implementation.
Each accepted connection therefore costs one fd for the life of the process: the
server's fd count went 6 -> 11 -> 16 over three batches of five connections.  100
connections per suite run is under the default limit and the server exits at the end of
the test, so it is not fixed here; it needs a look at `openssl_bio_accept()`'s
`BIO_pop()` on 1.0.x before anybody raises the loop count.

### R-18 — a Lua 5.3 operator in the test tree (P0 for the 5.1/5.2 matrix)

Reported by a user, not found here:

```
/usr/bin/luajit: 9.pqc.lua:415: ')' expected near '~'
```

Three sites, two files, all added on this branch (line numbers before the fix; the
helper below shifts them by 11):

```
test/2.sm.lua:163   local badtag   = string.char(tag:byte(1) ~ 0x01) .. tag:sub(2)
test/2.sm.lua:170   local badct    = string.char(ct:byte(1)  ~ 0x01) .. ct:sub(2)
test/9.pqc.lua:415  local tampered = ct:sub(1, 1) .. string.char(ct:byte(2) ~ 0x01) .. ct:sub(3)
```

`~` as bitwise xor is Lua 5.3.  The 5.1/5.2 grammars have no bitwise operators at all,
and LuaJIT only learned them in the 2026 rolling build — the luajit this branch was
developed and measured with accepts them, so `make test` was green locally on all eight
OpenSSL targets, which is exactly how it got in.  A stock `/usr/bin/luajit` (2.1.0-beta3),
and every lua5.1/5.2 job in the CI matrix, stops at the first of those files.

It is not a test failure, and it is worse than one.  `dofile("9.pqc.lua")` throws from the
parser, `test.lua` aborts at that line (65 of the 82 lines), and the 15 suites listed after
it — `9.issue.lua`, `issues_cipher.lua`, `issue#185.lua`, `chacha20.lua`, `eddsa.lua`,
`xecdh.lua`, `dh.lua`, `dsa.lua`, `rsa.lua`, `group.lua`, `point.lua`, `provider.lua`,
`ec.lua`, `sm2.lua`, `fetchable.lua` — never run.  A parse error in `2.sm.lua` costs 38 of
the 53 `dofile()`s.  And the run does not even print `# Ran … tests`: the TAP summary is
emitted at the end of `test.lua`, so all the caller sees is the parser message, naming
whichever file was reached first rather than the one that broke the matrix.

**Fixed** by writing the toggle in arithmetic, which is right in every version — one
helper per file, next to the other local helpers:

```lua
-- Toggle the low bit of a byte without Lua 5.3's `~`.
local function flip_low_bit(b)
  return b % 2 == 0 and b + 1 or b - 1
end
```

**Guarded** by `TestSuiteWiring:testNoLua53OnlyOperators` in `test/0.suite.lua`, in the
same static-sweep style as the orphan / ghost-entry / spawned-helper checks already there:
comments and string literals are blanked out first (so a `~` in prose or in the base64
PEM fixtures does not count), then the code text is searched for `//`, `<<`, `>>`, `&`,
`|` and `~` (`~=` is inequality and stays legal).  Static on purpose — the interpreter
running the suite may be one of the lenient ones, which is precisely how this arrived.
Putting `2.sm.lua:175` back the old way makes it report:

```
0.suite.lua:322: Lua 5.3-only operator(s), a parse error on Lua 5.1/5.2 and older LuaJIT
(the file then fails to load and takes every later suite with it): 2.sm.lua:175: bitwise xor `~`
```

It runs on every matrix entry, whatever interpreter is installed.  The `luajit` and
`lua5.1` jobs of `ci.yml` would have caught this too — had they been run on the branch
before the merge.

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

- [x] Add `info.tongsuo` (boolean) or an `openssl.features` table built from **probes**,
      consistent with the `LUAOPENSSL_HAVE_*` approach in `src/private.h`
- [x] Probe basis: Tongsuo's own `OpenSSL_version()` info type
      (`TONGSUO_VERSION`, value `"Tongsuo 8.5.0"`) — the proposed SM2/SM3/SM4/RC2
      heuristic was measured and **rejected**, see "Result (M3)" below
- [x] `openssl.features()` — the probe table for algorithm availability
      (`sm2`, `sm3`, `sm4`, `rc2`, `rc4`)
- [x] Document the new fields in `README.md` next to the existing `info` example
- [x] `test/0.version.lua`: assert the types of the new fields, and that `kind` stays
      `"OpenSSL"` on Tongsuo (it reports the upstream string, which is correct and should
      not be "fixed")

**Done when**: a test can branch on `info.tongsuo` instead of on `helper.libressl`-style
heuristics, and `README.md` documents it.

**Result (M3)**:

`src/compat.c` gained five probes, declared in `private.h` with the rest of the runtime
capability macros:

```
ossl_rt_tongsuo_text()  OpenSSL_version(TONGSUO_VERSION) when it starts with "Tongsuo"
ossl_rt_is_tongsuo()    the above != NULL
ossl_rt_has_cipher()    EVP_get_cipherbyname(name) != NULL
ossl_rt_has_digest()    EVP_get_digestbyname(name) != NULL
ossl_rt_has_object()    OBJ_txt2nid(name) != NID_undef
```

`openssl.version()` now also returns `info.tongsuo` (boolean), `info.tongsuo_text`
(`"Tongsuo 8.5.0"`, nil elsewhere) and, from R-05, `info.floor` / `info.floor_text`.
`openssl.features()` returns `{ sm2, sm3, sm4, rc2, rc4 }`, each a probe of the loaded
library rather than a version comparison, so `--no-rc2`, an unloaded provider and
Tongsuo dropping RC2 are all described correctly.

**The heuristic in the original bullet does not work.**  Measured with a C probe against
every library on this machine:

```
build            OBJ_txt2nid   sm3  sm4-ecb  rc2-ecb  rc4  sm4-gcm
openssl 1.0.2v        -        1      1        0      0      0
openssl 1.1.1x       1172      1      1        0      0      0
openssl 3.0.19       1172      1      1        1      1      0
openssl 3.5.2        1172      1      1        1      1      0
openssl 4.0.1        1172      1      1        1      1      0
libressl 4.3.2        0        1      1        1      1      0
tongsuo 8.5.0        1172      1      1        0      1      1
```

`SM2 && SM3 && SM4 && !RC2` is true for this tree's 1.1.1 and 1.0.2 builds as well (both
were configured `no-rc2`), so the heuristic would have labelled them Tongsuo.  Stock
OpenSSL ships SM2/SM3/SM4 since 1.1.1 — there is nothing 国密-specific left in that set.
The only thing that separates the square is `sm4-gcm`, which is a coincidence, not a
contract.

What does hold is the info type Tongsuo adds to `OpenSSL_version()`, and every other
implementation answers it with the documented "not available":

```
OpenSSL_version(TONGSUO_VERSION)          (= type 11)
  1.1.1, 3.0, 3.5, 4.0, LibreSSL 4.3.2  ->  "not available"
  Tongsuo 8.5.0                         ->  "Tongsuo 8.5.0"
```

Upstream headers do not name the constant, so `private.h` spells the number 11 there
(`LUAOPENSSL_TONGSUO_INFO_TYPE`), and `LUAOPENSSL_HAVE_OPENSSL_VERSION_INFO` gates the
call because `OpenSSL_version(int)` arrived in 1.1.0 — 1.0.x only has `SSLeay_version()`
and can never be Tongsuo.  No `#if OPENSSL_VERSION_NUMBER` outside `private.h`.

One deliberate non-change: `info.kind` stays `"OpenSSL"` on Tongsuo.  That is what the
library reports about itself, scripts branch on it, and `0.version.lua` now asserts it so
nobody "fixes" it later.  `info.tongsuo` is the field to branch on.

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
      — **not taken**: 1.0.2/1.1.1 stay supported (embedded, nginx/OpenResty, old distros)
- [x] Option B — keep 1.x supported: state the floor in `README.md`, keep the matrix, and
      add a test that at least asserts the *declared* floor rather than the tautology

**Done when**: the declared support floor (README) and the enforced floor (compile-time or
test-time) are the same number, and the CI matrix matches it.

**Result (M3)** — Option B, floor = OpenSSL 1.0.2 / LibreSSL 3.3.6 / Tongsuo 8.5.0:

| where | what |
|-------|------|
| `README.md` § "Support floor" | the three numbers, and what enforcing them means |
| `src/private.h` | `LUAOPENSSL_FLOOR_MAJOR/MINOR/PATCH/TEXT` + two `#error`s |
| `openssl.version()` | `info.floor` (packed like `info.num`) and `info.floor_text` |
| `test/0.version.lua` | `testSupportFloorIsMet`, `testFloorIsTheDocumentedNumber` |
| `ci.yml` | lowest entry is `openssl-1.0.2u` — the floor |
| `libressl.yml` | lowest entry is now `libressl-3.3.6` (added in M3) |
| `tongsuo.yml` | `tongsuo-8.5.0`, already the floor |

The declared floor moved from 1.0.0 to **1.0.2**: 1.0.0/1.0.1 are a decade end-of-life, no
CI job has ever built them, and the 1.0.x-only code paths in the tree are written against
1.0.2.  Moving the claim to the number that is actually built is the point of the item;
supporting 1.0.0 again would mean building it.

Enforcement is in two places because a compile-time check cannot see the case that
matters most — new headers over an old `libcrypto`:

```
src/private.h   #if ... < 0x10002000L   ->  #error "lua-openssl requires OpenSSL >= 1.0.2
                                             (README.md, Support floor)"
test/0.version.lua   openssl.version_ge(DECLARED_FLOOR) and openssl.version_ge(info.floor)
                     + info.floor / info.floor_text must equal the README numbers
```

The `#error` was verified by temporarily raising the gate to 2.0.0 and building against
1.0.2v (`src/private.h:230:3: error: "lua-openssl requires OpenSSL >= 1.0.2 ..."`), then
restored.

`testSupportFloorIsMet` replaces the tautology the item complained about; the old
`is_3_plus == (num >= 0x30000000 and not libressl)` assertion stays, but is now labelled
a definition check and got a LibreSSL case (`libressl = true` ⇒ `is_3_plus = false` even
at major 4), which is the part that could actually be broken by a "fix".

LibreSSL 3.3.6 was built here from `libressl/portable` v3.3.6 to check the new matrix
entry before adding it: 216 ran, 216 ok, 0 failed, 54 skipped (`libcrypto`/libssl 3.3.6,
luajit2.1, macOS).  It is the oldest LibreSSL the tree has ever been built against, and
the only one that produced a `src/private.h` warning-free build with no new skips.

---

## Cross-version verification of M3

Same loop as M2, plus the LibreSSL floor that R-05 added to the matrix:

```
                       run   ok   fail  skip
openssl_1.0  1.0.2v    224   224   0     54
openssl_1.1  1.1.1x    246   246   0     32
openssl-3.0  3.0.19    313   313   0     6
openssl-3.5  3.5.2     332   332   0     3
openssl-4.0  4.0.1     330   330   0     3
tongsuo      8.5.0     332   332   0     3
libressl     4.3.2     223   223   0     45
libressl     3.3.6     216   216   0     54      <- new matrix floor, built from source
```

Every count moved by exactly +4 and by the same 4 on all eight targets, which is what the
four new cases in `0.version.lua` are: `testSupportFloorIsMet`,
`testFloorIsTheDocumentedNumber`, `testTongsuoIdentity`, `testFeaturesProbeTheLibrary`.
No skip changed, nothing else moved.

`testFeaturesProbeTheLibrary` cross-checks each probe against the accessor the user would
otherwise call (`features.sm4` vs `cipher.get("sm4-ecb")`, `features.sm2` vs
`asn1.txt2nid("SM2")`, …) and asserts the 国密 contract on Tongsuo: SM2/SM3/SM4 present,
RC2 absent.  That is the assertion R-06 said could not be written before.

`make check-readme` runs the three new README snippets (floor assert, `info.tongsuo`,
`features()`); the floor snippet needs its own `require("openssl")` because README blocks
later in the file normally rely on the global set by the first example.

---

## M4 — 国密 parity and CI depth

### R-07 — SM3/SM4 and the weak-algorithm contract

No test mentions sm3 or sm4 in `test/3.cipher.lua` or `test/2.digest.lua`; `test/sm2.lua`
only touches SM3 indirectly via `pkey:sign(msg, "sm3")`.

- [x] `digest.get("sm3")` + an SM3 test vector; SM3-HMAC through the `2.hmac.lua` harness
- [x] `sm4-ecb` / `sm4-cbc` / `sm4-gcm` encrypt-decrypt round-trip, GCM tag mismatch must fail
- [x] **Absent-weak-algorithm contract**: measured on Tongsuo, `cipher.get("rc2-ecb")` and
      `cipher.get("sm1")` raise a Lua argerror (`bad argument #1 ... must be a string, NID
      number or asn1_object`), while `cipher.get("rc4")` succeeds. Today those three cases
      are indistinguishable from a typo. Decide the contract — `nil, err` or a stable error
      code — implement it, and test all four outcomes (present / absent / misspelled / wrong type)
- [x] SM2/TLS (TLCP, NTLS) is not covered anywhere. Either implement or state it explicitly
      as **out of scope** in `README.md` — silence reads as "supported but untested"
- [x] Both new subtests must run on the Tongsuo job and be skipped (via `lu.skip`, see R-10)
      on stock OpenSSL builds

**Done when**: the Tongsuo job exercises SM3/SM4 and the absence contract, and a stock
OpenSSL 3.5 job reports them as skips rather than silent passes.

**Result (M4)**

*The four outcomes.*  `cipher.get()` and `digest.get()` are now one function each, both
going through `openssl_algorithm_get()` / `openssl_push_algorithm_missing()` in
`src/misc.c`:

| outcome | result |
|---------|--------|
| present | the algorithm object |
| absent | `nil, message, "absent"` — `OBJ_txt2nid()` knows the name, this build has no implementation |
| misspelled | `nil, message, "unknown"` — nothing knows the name |
| wrong type | `luaL_argerror`, unchanged (nil, table, function, a userdata of another class) |

"absent" is decided by the object database, never by a version number: `OBJ_txt2nid()`
for a string, `OBJ_nid2sn()` for a NID, `OBJ_obj2nid()` for an asn1_object; the message
reads `cipher 'rc5-ecb' has no implementation in this build (NID 121, RC5-ECB)` and the
third return is the stable part to branch on.  One case needed a fifth answer of sorts:
`cipher.get(<a digest's NID>)` resolves to the *other* kind of algorithm, so it is
"unknown" with `cipher 'SHA256' is a digest, not a cipher (NID 672)` rather than
"absent" — no configuration of this build could add it.

Where the object database has forgotten the name, "unknown" is the honest answer, and
the measurement shows how differently the same algorithm can look per build:

```
name          1.0.2    1.1.1    3.0      3.5/4.0   LibreSSL 4.3   Tongsuo 8.5.0
rc2-ecb       absent   absent   present  present   present        unknown   <- deleted from its tables
rc4           absent   absent   present  present   present        present
rc5-ecb       absent   absent   absent   absent    unknown        absent
md4 (digest)  present  absent   present  present   present        unknown
sm1           unknown  unknown  unknown  unknown   unknown        unknown
sm4-gcm       unknown  unknown  unknown  absent    unknown        present
```

(every column measured with the new code; the `--no-*` configuration of these
builds is what makes 1.0.2 and 1.1.1 say "absent" for RC2/RC4, not "present")

That is why the tests ask `openssl.asn1.txt2nid(name)` instead of hard-coding which one
is absent — the same file is then right on all eight targets.

Callers that did `pcall(cipher.get, name)` to probe for an algorithm can drop the pcall
(the two probes in `test/chacha20.lua` and `test/0.version.lua` did).  `test/9.error_handling.lua`
`testCipherInvalidAlgorithm` was rewritten: its old `else` branch asserted `result == nil`
where `result` was `true`, i.e. it asserted nothing at all.

*SM3/SM4.*  `test/2.sm.lua`: the published vectors (SM3("abc"), SM3("abcd"x16), SM4-ECB
key == plaintext), HMAC-SM3 and a streaming digest, SM4-CBC round trip at 1/15/16/17/32/33
bytes, SM4-GCM with AAD plus a tampered tag and a tampered ciphertext.  The HMAC-SM3 value
came from `openssl dgst -sm3 -hmac`, the others are GB/T 32905 and GB/T 32907.

They **run on every target, not only Tongsuo**: SM3, HMAC-SM3 and SM4-ECB/CBC/OFB/CFB are
present on all eight builds, including 1.0.2 and LibreSSL.  The only case that skips is
SM4-GCM, which really is Tongsuo-only here, and its skip message quotes the library's own
answer, which differs per build: `sm4-gcm is absent in this build (cipher 'sm4-gcm' has no
implementation in this build (NID 1248, SM4-GCM))` on 3.5/4.0, `sm4-gcm is unknown in this
build (unknown cipher 'sm4-gcm')` on 1.0.2/1.1.1/3.0/LibreSSL.  So the stock 3.5 job
reports one skip rather than a silent pass, and the 国密 cases it *can* run, it runs —
skipping them there would have hidden regressions on the majority of the matrix.

*One more defect, found by the tag-mismatch case.*  A failed AEAD tag check returns 0
from `EVP_DecryptFinal_ex()` and pushes **nothing** into the error queue, so
`openssl_pushresult()` reported whatever was left there:

```
final() on a tampered SM4-GCM tag, before:
  nil   "could not load the shared library"   310378599      <- from the module-load probes
```

`src/cipher.c` now calls `ERR_clear_error()` before the final call and, when the queue is
still empty afterwards, names the check that failed:

```
nil   "decrypt final failed: wrong key or IV, or a bad padding/AEAD tag"   nil
```

Same shape as the KEM fix in R-01, and the assertion in `2.sm.lua` could not have been
written before it.

*TLCP / NTLS.*  Declared out of scope in `README.md`, with the measured evidence:
`ssl.ctx_new()` maps only the TLS/DTLS method spellings, so on a Tongsuo build that does
export `TLCP_method()`/`NTLS_method()` the module still answers

```
openssl.ssl.ctx_new("TLCP")
  -> bad argument #1 to '?' (only support TLS, DTLS to negotiate highest available ...)
```

SM2/SM3/SM4 as *algorithms* are covered (`test/sm2.lua`, `test/2.sm.lua`,
`features()`); a 国密 *handshake* is not, and the README now says so instead of leaving
the silence to be read as support.

### R-09 — CI depth

Current state:

| Job | Matrix | Gaps |
|-----|--------|------|
| `ci.yml` build | 5 Lua × 6 OpenSSL × 2 OS | no sanitizers |
| `tongsuo.yml` build | **1** Lua (luajit2.1) × 1 Tongsuo (8.5.0) × 2 OS | no lua5.4, no valgrind/asan |
| `check.yml` Coverage | OpenSSL 1.0.2u/1.1.1w/3.0.22/3.5.8 | **no Tongsuo entry** → SM paths always 0% |
| `check.yml` Valgrind | single config | not run against Tongsuo |

- [x] Add `lua5.4` and `lua5.5` to the `tongsuo.yml` matrix (the 国密 paths have never been
      exercised under 5.4's stricter `__gc` rules)
- [x] Run `make valgrind` or `make asan` at least once against Tongsuo — this branch has a
      history of leaked BNs in the SM2/SM3 code, and 9.pqc/ssl_pqc allocate heavily
- [x] Add a Tongsuo entry to the coverage matrix (or accept documented 0% and say so)
- [x] `tongsuo.yml` currently runs `make check-readme-syntax` but not the README *examples*;
      once R-06 lands, add an example that reads `info.tongsuo` so the snippet stays honest

**Result (M4)**

- `tongsuo.yml`: `lua_version: [luajit2.1, lua5.4, lua5.5]` (was LuaJIT only), and the
  README step is `make check-readme` — the examples are executed, not just parsed, which is
  the environment the `info.tongsuo` snippet from R-06 was written for.  `ci.yml` keeps the
  syntax-only pass: its 1.0.2/1.1.1 entries cannot run examples that need
  chacha20-poly1305 or Ed25519.
- two new jobs, Tongsuo only: `valgrind` (the `make valgrind` target, same invocation as
  `check.yml`'s job but against the built Tongsuo) and `asan` (`make asan` with `CC=clang`).
  `make asan` on a tree that was already built only recompiles because of the `.build_flags`
  stamp added in M3 — without it the sanitizer flags would have changed nothing and the job
  would have tested an uninstrumented module.
- `check.yml` Coverage matrix gained `tongsuo-8.5.0`; `setup_ssl.sh` already knew the name.
  Without it the SM2/SM3/SM4 paths were 0% by construction.
- **A silent-skip bug in the three runners.**  `valgrind`, `asan` and `tsan` set
  `LUA_CPATH=$(pwd)/?.so` — without the `;;` that `test` has (and documents) — so
  `require("luv")` failed inside the child, the `if uv then ... end` blocks of 8.ssl.lua
  and 0.tcp.lua were skipped, and a sanitizer run reported all green eight cases short.
  Fixed in the Makefile, with the reason written next to the targets.

Verified here: `make asan` against Tongsuo 8.5.0 (macOS, clang) — 343 ran, 343 ok,
0 failures, 3 skipped.  `make valgrind` cannot run on this machine (no valgrind), so that
job is written to match `check.yml`'s working one and left to CI; it is the one part of
R-09 not observed locally.

---

## Cross-version verification of M4

```
                       after M3   after M4   skip   what moved
openssl  1.0.2v           224        234      55     +10, sm4-gcm skips
openssl  1.1.1x           246        256      33     +10, sm4-gcm skips
openssl  3.0.19           313        323       7     +10, sm4-gcm skips
openssl  3.5.2            332        342       4     +10, sm4-gcm skips
openssl  4.0.1            330        340       4     +10, sm4-gcm skips
tongsuo  8.5.0            332        343       3     +11, nothing skips
libressl 4.3.2            223        233      46     +10, sm4-gcm skips
libressl 3.3.6            216        226      55     +10, sm4-gcm skips
```

Eleven new cases: six in `test/2.sm.lua` (three SM3/HMAC, three SM4) and five in
`test/3.cipher_lookup.lua`, both wired into `test/test.lua` — `0.suite.lua` fails on an
orphan, so a file added without being dofile()d is caught by the suite itself.

The six SM3/SM4 cases run everywhere except `testGCMRoundTripAndTagMismatch`, which is the
only skip the M4 work added (+1 skip on seven builds, 0 on Tongsuo).  No pre-existing case
changed its verdict on any build.

---

## Sequencing

```
M1  R-04, R-02, R-08, R-10        DONE — test-only, 266 -> 320 run (325 collected)
M2  R-01, R-03, R-11              DONE — C changes; M1's tests make each fix provable
M3  R-06, R-05                    DONE — runtime detection + version floor, 8 builds
M4  R-07, R-09                    DONE — 国密 parity + CI depth, 8 builds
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
# full suite on the default build (expect: Ran 328 ... 0 failures, 3 skipped)
make test

# M2 result, one line per installed OpenSSL (see "Cross-version verification of M2")
for v in openssl_1.0 openssl_1.1 openssl-3.0 openssl-3.5 openssl-4.0 tongsuo libressl-4.3; do
  make clean >/dev/null 2>&1
  PKG_CONFIG_PATH=$HOME/.usr/$v/lib/pkgconfig make >/dev/null
  echo -n "$v: "; PKG_CONFIG_PATH=$HOME/.usr/$v/lib/pkgconfig make test |
    grep -a "Ran .* tests" | tail -1
done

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

# R-12: get_params returns the value, not the buffer address (expect: size  -1)
luajit -e 'local o=require("openssl"); local c=o.kdf.fetch("HKDF"):new()
  c:set_params({{name="digest",data="SHA2-256"}})
  local r=c:get_params({{name="size",data=0}}) print(r[1].name, r[1].data)'

# R-14: EdDSA/XEC private key export on 1.1.x (expect: true, then BEGIN PRIVATE KEY)
luajit -e 'local p=require("openssl").pkey local k=p.ctx_new("ED25519"):keygen()
  print(k:is_private()) print(k:export("pem"):match("^-----BEGIN [A-Z ]+"))'

# R-06: Tongsuo identity and the feature probes (expect: false/true per build;
# on Tongsuo "tongsuo=true, rc2=false, sm4=true")
luajit -e 'local o=require("openssl"); local i=select(4, o.version())
  print(i.tongsuo, i.tongsuo_text) local f=o.features()
  print(f.sm2, f.sm3, f.sm4, f.rc2, f.rc4)'

# R-05: the floor this build carries (expect: floor == num for the oldest
# entry of the matrix, e.g. "OpenSSL 1.0.2" on 1.0.2u)
luajit -e 'local o=require("openssl"); local i=select(4, o.version())
  print(i.num >= i.floor, i.floor_text, o.version_ge(i.floor))'

# R-07: the four lookup outcomes (present / absent / misspelled / wrong type)
luajit -e 'local o=require("openssl")
  for _,n in ipairs{"rc4","rc5-ecb","aes-128-cbx"} do
    local c,e,w = o.cipher.get(n) print(n, c, e, w) end
  print(pcall(o.cipher.get, {}))'          # wrong type still raises

# R-07: SM3 / SM4 vectors -- expect 6 tests, 0 failures (1 skip on non-Tongsuo)
cd test && LUA_CPATH=../?.so\;\; luajit -e 'local lu=require("luaunit")
  dofile("2.sm.lua") os.exit(lu.LuaUnit.run())'

# R-17: the DTLS pair that deadlocked under LibreSSL.  Run it under a timeout:
# before the fix the client stops after its first "." and never exits.
cd test
(luajit 8.bio_dtls_s.lua 127.0.0.1 8455 100 &)
luajit 8.bio_dtls_c.lua 127.0.0.1 8455 100   # expect 100 dots, "SSL bio client done"
```

---

## Out of scope (unchanged from AGENTS.md)

- FIPS 140-2/3 certification of this binding itself
- Windows CryptoAPI integration
- OpenSSL QUIC API
- Composite/hybrid **keys** in X.509 (see `PQC_PLAN.md` §3.2) — this roadmap only covers
  hybrid **groups** in TLS
- 国密 TLS handshakes (TLCP / NTLS) — SM2/SM3/SM4 as algorithms are covered, the
  `ssl.ctx_new()` method table has no TLCP entry; stated in `README.md` under
  "国密 TLS (TLCP / NTLS) is out of scope" (R-07)
