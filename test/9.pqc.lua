--[[
PQC (Post-Quantum Cryptography) Test Suite

Tests for Post-Quantum Cryptography algorithm support in lua-openssl.
These tests verify that PQC algorithms can be discovered, generated,
loaded, and used when the underlying OpenSSL 3.x has PQC provider support
(e.g., OQS provider).

Note: Most systems will not have PQC providers installed, so these tests
are designed to gracefully skip when PQC is not available.  "Gracefully skip"
means lu.skip(), not an early `return`: a file that returns before defining any
class is invisible to luaunit, so it counts as neither a pass nor a skip and
the runner silently reports a smaller test total.
]]

local lu = require('luaunit')
local openssl = require('openssl')
local pkey = openssl.pkey
local helper = require("helper")

-- Toggle the low bit of a byte without Lua 5.3's `~`.
--
-- The support matrix includes Lua 5.1, Lua 5.2 and LuaJIT builds whose parser
-- has no bitwise operators, and there `~` is not a failing test but a *parse*
-- error: dofile() throws, the run aborts at that point and every suite listed
-- after it in test.lua never runs.  (LuaJIT's 2026 rolling build accepts the
-- 5.3 operators, so a local luajit does not necessarily show it -- 2.sm.lua's
-- `~` was invisible here for exactly that reason.)
local function flip_low_bit(b)
  return b % 2 == 0 and b + 1 or b - 1
end

-- Helper: check if we're on OpenSSL 3.x (not LibreSSL).  Goes through the
-- structured info table from openssl.version(), never through string matching
-- of the version text -- see the comment at the top of helper.lua.
local function is_openssl3()
  return helper.info.is_3_plus, helper.info.num
end

-- Helper: check if a specific algorithm is available for key generation
local function is_alg_available(alg_name)
  -- Try to create a key via EVP_PKEY_CTX
  local ok, key = pcall(pkey.new, alg_name)
  return ok and key ~= nil
end

local function is_with_pqs()
  if not is_openssl3() then
    return false
  end
  -- OpenSSL 3.5+ ships ML-DSA / ML-KEM / SLH-DSA in the default provider
  if helper.version_ge(3, 5, 0) then
    return true
  end
  if openssl.provider then
    return openssl.provider.load('oqsprovider')
  end
  return false
end

if not is_with_pqs() then
  -- Declare a single skipping test instead of returning silently: that keeps
  -- the whole file visible in the count.
  TestPQCGate = {}
  function TestPQCGate:test_pqc_provider_available()
    lu.skip("PQC tests need OpenSSL >= 3.5 or an oqsprovider that can be loaded")
  end
  return
end

-- Known PQC algorithm names to probe
local PQC_ALGORITHMS = {
  -- Dilithium / ML-DSA (FIPS 204)
  "DILITHIUM2", "ML-DSA-44",
  "DILITHIUM3", "ML-DSA-65",
  "DILITHIUM5", "ML-DSA-87",
  -- Kyber / ML-KEM (FIPS 203)
  "KYBER512", "ML-KEM-512",
  "KYBER768", "ML-KEM-768",
  "KYBER1024", "ML-KEM-1024",
  -- Falcon
  "FALCON512",
  "FALCON1024",
  -- SPHINCS+ / SLH-DSA (FIPS 205)
  "SPHINCS-SHA256",
  "SPHINCS-SHAKE256",
}

-- Test suite for PQC algorithm detection
TestPQCDetection = {}

function TestPQCDetection:test_openssl_version_check()
  -- Verify we can detect OpenSSL 3.x
  local _, lua_ver, ssl_ver = openssl.version()
  local _, lua_num, ssl_num = openssl.version(true)

  lu.assertNotNil(ssl_ver, "Should have SSL version string")
  lu.assertNotNil(ssl_num, "Should have SSL version number")
end

function TestPQCDetection:test_provider_module_available()
  -- Provider module should be available on OpenSSL 3.x
  if not is_openssl3() then
    lu.skip("provider module requires OpenSSL 3.x")
  end
  lu.assertNotNil(openssl.provider, "Provider module should exist on OpenSSL 3.x")
  if openssl.provider and not openssl.provider._error then
    print("  Provider module is functional")
  end
end

function TestPQCDetection:test_probe_pqc_algorithms()
  -- Probe for available PQC algorithms and report
  local available = {}

  for _, alg in ipairs(PQC_ALGORITHMS) do
    if is_alg_available(alg) then
      available[#available + 1] = alg
    end
  end

  if #available > 0 then
    print(string.format("  Found %d PQC algorithm(s):", #available))
    for _, name in ipairs(available) do
      print("    - " .. name)
    end
  else
    print("  No PQC algorithms detected (OQS provider may not be loaded)")
    print("  To test PQC, install liboqs and OQS provider, then load it:")
    print("    local prov = openssl.provider.load('oqsprovider')")
  end

  -- This test doesn't assert - it's informational
  lu.assertTrue(true, "Probe completed")
end

-- Test suite for PQC key operations (only runs if PQC algorithms available)
TestPQCOperations = {}

function TestPQCOperations:setUp()
  -- Find first available PQC signature algorithm
  self.sig_alg = nil
  self.kem_alg = nil

  for _, alg in ipairs(PQC_ALGORITHMS) do
    if is_alg_available(alg) then
      local name_upper = alg:upper()
      -- Signature algorithms: DILITHIUM/ML-DSA, FALCON, SPHINCS/SLH-DSA
      if name_upper:match("DILITHIUM") or name_upper:match("ML%-DSA") or name_upper:match("FALCON") or name_upper:match("SPHINCS") or name_upper:match("SLH%-DSA") then
        if not self.sig_alg then
          self.sig_alg = alg
        end
      end
      -- KEM algorithms: KYBER, ML-KEM
      if name_upper:match("KYBER") or name_upper:match("ML%-KEM") then
        if not self.kem_alg then
          self.kem_alg = alg
        end
      end
    end
  end
end

function TestPQCOperations:test_generate_pqc_key()
  lu.assertNotNil(self.sig_alg, "Need at least one PQC signature algorithm available")
  if not self.sig_alg then return end

  -- Generate a PQC key pair
  local key = pkey.new(self.sig_alg)
  lu.assertNotNil(key, "Should generate " .. self.sig_alg .. " key")
  lu.assertTrue(key:is_private(), "Generated key should be private")

  -- Get public key
  local pub = pkey.get_public(key)
  lu.assertNotNil(pub, "Should get public key")
  lu.assertFalse(pub:is_private(), "Public key should not be private")

  print(string.format("  Generated %s key pair successfully", self.sig_alg))
end

function TestPQCOperations:test_pqc_sign_and_verify()
  lu.assertNotNil(self.sig_alg, "Need at least one PQC signature algorithm available")
  if not self.sig_alg then return end

  local key = pkey.new(self.sig_alg)
  lu.assertNotNil(key, "Should generate key")

  local pub = pkey.get_public(key)
  lu.assertNotNil(pub, "Should get public key")

  -- Sign a message
  local msg = "Hello, Post-Quantum World!"
  local sig = pkey.sign(key, msg)
  lu.assertNotNil(sig, "Should sign message")
  lu.assertTrue(#sig > 0, "Signature should not be empty")

  -- Verify signature
  local ok = pkey.verify(pub, msg, sig)
  lu.assertTrue(ok, "Should verify signature")

  -- Verify with wrong message should fail
  local wrong_ok = pkey.verify(pub, "Wrong message", sig)
  lu.assertFalse(wrong_ok, "Should reject wrong message")

  print(string.format("  %s sign/verify test passed (sig len: %d bytes)", self.sig_alg, #sig))
end

function TestPQCOperations:test_pqc_key_export_import()
  lu.assertNotNil(self.sig_alg, "Need at least one PQC signature algorithm available")
  if not self.sig_alg then return end

  local key = pkey.new(self.sig_alg)
  lu.assertNotNil(key, "Should generate key")

  -- Export private key as PEM
  local pem_priv = key:export("pem", false)
  lu.assertNotNil(pem_priv, "Should export private key as PEM")
  lu.assertTrue(#pem_priv > 0, "PEM export should not be empty")

  -- Export public key as PEM
  local pub = pkey.get_public(key)
  local pem_pub = pub:export("pem", false)
  lu.assertNotNil(pem_pub, "Should export public key as PEM")

  -- Re-import private key
  local key2 = pkey.read(pem_priv, true)
  lu.assertNotNil(key2, "Should re-import private key from PEM")
  lu.assertTrue(key2:is_private(), "Re-imported key should be private")

  -- Re-import public key
  local pub2 = pkey.read(pem_pub, false)
  lu.assertNotNil(pub2, "Should re-import public key from PEM")
  lu.assertFalse(pub2:is_private(), "Re-imported public key should not be private")

  -- Test sign/verify with re-imported keys
  local msg = "Export-Import test message"
  local sig = pkey.sign(key2, msg)
  lu.assertNotNil(sig, "Should sign with re-imported key")
  local ok = pkey.verify(pub2, msg, sig)
  lu.assertTrue(ok, "Should verify with re-imported public key")

  -- Export as DER
  local der_pub = pub:export("der", false)
  lu.assertNotNil(der_pub, "Should export public key as DER")
  lu.assertTrue(#der_pub > 0, "DER export should not be empty")

  -- Re-import from DER
  local pub3 = pkey.read(der_pub, false, "der")
  lu.assertNotNil(pub3, "Should re-import public key from DER")

  print(string.format("  %s export/import test passed", self.sig_alg))
end

function TestPQCOperations:test_pqc_key_parse()
  lu.assertNotNil(self.sig_alg, "Need at least one PQC signature algorithm available")
  if not self.sig_alg then return end

  local key = pkey.new(self.sig_alg)
  lu.assertNotNil(key, "Should generate key")

  -- Parse key info
  local info = key:parse()
  lu.assertNotNil(info, "Should parse key info")
  lu.assertEquals(type(info), 'table', "Parse result should be a table")

  -- Should have basic fields
  lu.assertTrue(info.bits ~= nil, "Should have bits field")
  lu.assertTrue(info.size ~= nil, "Should have size field")
  lu.assertTrue(info.type ~= nil, "Should have type field")

  print(string.format("  %s parse: type=%s, bits=%d, size=%d",
    self.sig_alg, tostring(info.type), info.bits or 0, info.size or 0))

  -- Parse public key too
  local pub = pkey.get_public(key)
  local pub_info = pub:parse()
  lu.assertNotNil(pub_info, "Should parse public key info")
  lu.assertEquals(pub_info.bits, info.bits, "Public key bits should match")
end

-- A key read back from DER/PEM on 3.x is keymgmt data with no legacy ASN.1
-- method: EVP_PKEY_id() answers -1 there, so every NID lookup comes back
-- empty and parse().type used to be missing on exactly that copy while the
-- generated key still reported a name.  Two things are checked: the name
-- survives the round trip, and it is a real name rather than the OID short
-- name "id-alg-ml-kem-768" that OBJ_nid2sn() gives for the ML-KEM NIDs
-- (no release defines the EVP_PKEY_ML_KEM_* aliases the name table used to
-- be keyed on, so a fresh ML-KEM key was named that way).
function TestPQCOperations:test_parse_type_survives_round_trip()
  local algs = { self.sig_alg, self.kem_alg }
  local tested = 0

  for _, alg in ipairs(algs) do
    if alg then
      tested = tested + 1
      local key = pkey.new(alg)
      lu.assertNotNil(key, "Should generate " .. alg .. " key")

      local before = key:parse()
      lu.assertNotNil(before.type, alg .. " key should report a type")
      lu.assertNil(before.type:match("^id%-alg"),
        alg .. " should be named by its algorithm name, not " .. before.type)

      local pem = key:export("pem", false)
      lu.assertNotNil(pem, "Should export " .. alg .. " private key")
      local back = pkey.read(pem, true)
      lu.assertNotNil(back, "Should read back " .. alg .. " private key")

      local after = back:parse()
      lu.assertNotNil(after.type, "Re-imported " .. alg .. " key should still report a type")
      -- compare case-insensitively: a provider is free to spell its own
      -- name in another case, the algorithm is the same
      lu.assertEquals(after.type:lower(), before.type:lower(),
        "type should survive an export/read round trip")

      -- the reported name is one pkey.new() takes
      local ok, made = pcall(pkey.new, before.type)
      lu.assertTrue(ok and made ~= nil, "pkey.new('" .. tostring(before.type) .. "') should work")

      print(string.format("  %s: parse().type = %s, same after round trip", alg, before.type))
    end
  end

  if tested == 0 then
    lu.skip("no PQC algorithm available to round-trip")
  end
end

-- Test suite for provider-based PQC loading
TestPQCProvider = {}

function TestPQCProvider:test_load_oqs_provider()
  -- Try to load OQS provider if available
  if not is_openssl3() then
    lu.skip("loading a provider requires OpenSSL 3.x")
  end

  if not openssl.provider or openssl.provider._error then
    lu.skip("provider module is not available in this build")
  end

  -- Try to load OQS provider (may not be installed)
  local prov, err = openssl.provider.load('oqsprovider')
  if prov then
    print("  OQS provider loaded successfully")
    lu.assertEquals(prov:name(), 'oqsprovider', "Provider name should be 'oqsprovider'")

    -- Now probe for PQC algorithms
    local count = 0
    for _, alg in ipairs(PQC_ALGORITHMS) do
      if is_alg_available(alg) then
        count = count + 1
      end
    end
    print(string.format("  Found %d PQC algorithms after loading OQS provider", count))

    -- Clean up
    prov:unload()
  else
    lu.skip(string.format("oqsprovider not loadable (%s); install liboqs + oqsprovider to test this", tostring(err)))
  end
end

-- Test suite for edge cases
TestPQCEdgeCases = {}

function TestPQCEdgeCases:test_unknown_algorithm_error()
  -- Should get a proper error for unknown algorithm
  local ok, err = pcall(pkey.new, "NONEXISTENT_PQC_ALG_12345")
  lu.assertFalse(ok, "Should fail for unknown algorithm")
  if not ok then
    lu.assertTrue(type(err) == 'string', "Error should be a string")
    print("  Error for unknown algorithm: " .. tostring(err))
  end
end

function TestPQCEdgeCases:test_read_invalid_pqc_pem()
  -- Reading invalid PEM should fail gracefully
  local invalid_pem = "-----BEGIN PUBLIC KEY-----\nINVALIDDATA\n-----END PUBLIC KEY-----"
  local ok, err = pcall(pkey.read, invalid_pem, false)
  -- Should either return nil or throw an error
  if not ok then
    lu.assertTrue(type(err) == 'string', "Error should be a string")
  end
  print("  Invalid PEM handling: OK")
end

-- Test suite for KEM (Key Encapsulation Mechanism) operations
TestPQCKEM = {}

function TestPQCKEM:setUp()
  -- Find first available KEM algorithm
  self.kem_alg = nil

  for _, alg in ipairs(PQC_ALGORITHMS) do
    if is_alg_available(alg) then
      local name_upper = alg:upper()
      if name_upper:match("KYBER") or name_upper:match("ML%-KEM") then
        if not self.kem_alg then
          self.kem_alg = alg
        end
      end
    end
  end
end

function TestPQCKEM:test_kem_key_generation()
  lu.assertNotNil(self.kem_alg, "Need at least one KEM algorithm available")
  if not self.kem_alg then return end

  local key = pkey.new(self.kem_alg)
  lu.assertNotNil(key, "Should generate " .. self.kem_alg .. " key")
  lu.assertTrue(key:is_private(), "Generated KEM key should be private")

  local pub = pkey.get_public(key)
  lu.assertNotNil(pub, "Should get public KEM key")
  lu.assertFalse(pub:is_private(), "Public KEM key should not be private")

  print(string.format("  Generated %s KEM key pair successfully", self.kem_alg))
end

function TestPQCKEM:test_kem_encapsulate_decapsulate()
  lu.assertNotNil(self.kem_alg, "Need at least one KEM algorithm available")
  if not self.kem_alg then return end

  -- Generate KEM key pair
  -- Generate KEM key pair
  local key = pkey.new(self.kem_alg)
  lu.assertNotNil(key, "Should generate key")

  local pub = pkey.get_public(key)
  lu.assertNotNil(pub, "Should get public key")

  -- Encapsulate: create a shared secret with the public key.  On failure the C
  local ct, ss1 = pkey.encapsulate(pub)
  lu.assertNotNil(ct, string.format("%s encapsulate failed: %s",
    self.kem_alg, tostring(ss1)))
  lu.assertTrue(#ct > 0, "ciphertext should not be empty")
  lu.assertIsString(ss1, "encapsulate must also return the shared secret")
  -- FIPS 203 fixes the shared secret at 32 bytes for every ML-KEM parameter set
  -- (same for the Kyber sets the OQS provider names).
  lu.assertEquals(#ss1, 32, "shared secret should be 32 bytes")
  print(string.format("  %s encapsulate: ct=%d bytes, ss=%d bytes",
    self.kem_alg, #ct, #ss1))

  -- Decapsulate: recover the shared secret with the private key
  local ss2, decapsulate_error = pkey.decapsulate(key, ct)
  lu.assertNotNil(ss2, "should decapsulate the shared secret: " .. tostring(decapsulate_error))
  lu.assertEquals(ss1, ss2, "shared secrets should match")
  print(string.format("  %s encapsulate/decapsulate round-trip passed", self.kem_alg))
end

-- Negative paths, both of them on purpose:
--
--  * a ciphertext of the wrong length has to fail cleanly (nil plus a message,
--    no Lua error and no bogus secret);
--  * a tampered ciphertext of the right length is *not* an error for ML-KEM: the
--    standard prescribes implicit rejection, so a different secret comes back.
--    What must hold is that it differs.
function TestPQCKEM:test_kem_decapsulate_rejects_bad_ciphertext()
  lu.assertNotNil(self.kem_alg, "Need at least one KEM algorithm available")
  if not self.kem_alg then return end

  local key = pkey.new(self.kem_alg)
  local pub = pkey.get_public(key)
  local ct, ss1 = pkey.encapsulate(pub)
  lu.assertNotNil(ct, "encapsulate failed")
  lu.assertNotNil(ss1)

  local short, err = pkey.decapsulate(key, ct:sub(1, 8))
  lu.assertNil(short, "a truncated ciphertext produced a shared secret")
  lu.assertIsString(err)
  lu.assertTrue(#err > 0, "the failure must carry a message")

  local tampered = ct:sub(1, 1) .. string.char(flip_low_bit(ct:byte(2))) .. ct:sub(3)
  local other = pkey.decapsulate(key, tampered)
  lu.assertNotNil(other, "implicit rejection still returns a secret")
  lu.assertNotEquals(other, ss1,
    "a tampered ciphertext must not yield the original shared secret")
  print(string.format("  %s bad-ciphertext handling passed", self.kem_alg))
end

-- The key kinds are checked: encapsulation takes the public half, decapsulation
-- the private one.  Passing the wrong one reports a message rather than letting
-- OpenSSL produce a secret the other side could not have computed.
function TestPQCKEM:test_kem_wrong_key_kind()
  lu.assertNotNil(self.kem_alg, "Need at least one KEM algorithm available")
  if not self.kem_alg then return end

  local key = pkey.new(self.kem_alg)
  local pub = pkey.get_public(key)

  local ct, err = pkey.encapsulate(key)
  lu.assertNil(ct, "encapsulating to a private key must not succeed")
  lu.assertIsString(err)

  local ss
  ss, err = pkey.decapsulate(pub, string.rep("\0", 32))
  lu.assertNil(ss, "decapsulating with a public key must not succeed")
  lu.assertIsString(err)
end

function TestPQCKEM:test_kem_key_export_import()
  lu.assertNotNil(self.kem_alg, "Need at least one KEM algorithm available")
  if not self.kem_alg then return end

  local key = pkey.new(self.kem_alg)
  lu.assertNotNil(key, "Should generate key")

  -- Export private key as PEM
  local pem_priv = key:export("pem", false)
  lu.assertNotNil(pem_priv, "Should export private key as PEM")

  -- Export public key as PEM
  local pub = pkey.get_public(key)
  local pem_pub = pub:export("pem", false)
  lu.assertNotNil(pem_pub, "Should export public key as PEM")

  -- Re-import and test encapsulate/decapsulate
  local key2 = pkey.read(pem_priv, true)
  lu.assertNotNil(key2, "Should re-import private key")

  local pub2 = pkey.read(pem_pub, false)
  lu.assertNotNil(pub2, "Should re-import public key")

  -- Test with re-imported keys
  local ct, ss1 = pkey.encapsulate(pub2)
  lu.assertNotNil(ct, string.format("%s encapsulate failed after re-import: %s",
    self.kem_alg, tostring(ss1)))
  lu.assertIsString(ss1, "encapsulate should return the shared secret")
  lu.assertEquals(#ss1, 32, "shared secret should be 32 bytes")

  local ss2, decapsulate_error = pkey.decapsulate(key2, ct)
  lu.assertNotNil(ss2, "Should decapsulate with re-imported key: " .. tostring(decapsulate_error))
  lu.assertEquals(ss1, ss2, "Shared secrets should match after re-import")
  print(string.format("  %s KEM export/import round-trip passed", self.kem_alg))
end

--[[
X.509 with a PQC key.

A PQC signature algorithm hashes inside itself: EVP_DigestSignInit() wants a
NULL EVP_MD, not SHA256.  Every X.509 signer used to hand it "sha256" anyway,
so req:sign(), req:to_x509(), cert:sign() and crl:sign() all failed for an
ML-DSA key -- with whatever the provider probes had left in the error queue
("could not load the shared library") as the message -- while pkey:sign()
signed a bare message with the very same key without complaint.

These cases sign the whole X.509 family with the first PQC signature algorithm
this build offers, and assert the failure mode of a digest the key refuses is
still reported as a digest problem.
]]
TestPQCX509 = {}

function TestPQCX509:setUp()
  self.alg = nil
  for _, alg in ipairs(PQC_ALGORITHMS) do
    if is_alg_available(alg) then
      local u = alg:upper()
      if u:match("DILITHIUM") or u:match("ML%-DSA") or u:match("FALCON")
         or u:match("SPHINCS") or u:match("SLH%-DSA") then
        self.alg = alg
        break
      end
    end
  end
end

function TestPQCX509:test_self_signed_certificate()
  lu.assertNotNil(self.alg, "Need at least one PQC signature algorithm available")
  if not self.alg then return end

  local key = pkey.new(self.alg)
  local req = openssl.x509.req.new(openssl.x509.name.new({ { CN = "pqc req" } }))
  req:public(key)

  -- no digest argument at all: the key decides, and it decides "none"
  local ok, err = req:sign(key)
  lu.assertTrue(ok, string.format("%s req:sign failed: %s", self.alg, tostring(err)))
  lu.assertTrue(req:verify(), "the request must verify under its own public key")

  local cert, cerr = req:to_x509(key, 30)
  lu.assertNotNil(cert, string.format("%s req:to_x509 failed: %s", self.alg, tostring(cerr)))
  lu.assertTrue(cert:verify(key), "the certificate must verify under the signing key")

  -- and it survives export/import, i.e. the AlgorithmIdentifier is well formed
  local back = openssl.x509.read(cert:export())
  lu.assertNotNil(back, "the certificate must read back from PEM")
  lu.assertTrue(back:verify(key), "the re-read certificate must verify")
end

function TestPQCX509:test_certificate_signed_by_pqc_ca()
  lu.assertNotNil(self.alg, "Need at least one PQC signature algorithm available")
  if not self.alg then return end

  local cakey = pkey.new(self.alg)
  local careq = openssl.x509.req.new(openssl.x509.name.new({ { CN = "pqc ca" } }))
  careq:public(cakey)
  lu.assertTrue(careq:sign(cakey))
  local cacert = careq:to_x509(cakey, 30)
  lu.assertNotNil(cacert, "the CA certificate must be produced")

  -- a leaf, signed by that CA: X509_sign() rather than X509_REQ_sign()
  local leafkey = pkey.new("ec", "prime256v1")
  local csr = openssl.x509.req.new(openssl.x509.name.new({ { CN = "leaf" } }))
  csr:public(leafkey)
  lu.assertTrue(csr:sign(leafkey), "an ECDSA request is signed with sha256 as before")

  local cert = csr:to_x509(leafkey, 30)
  lu.assertNotNil(cert, "the leaf must be produced")
  lu.assertTrue(cert:sign(cakey, cacert),
    string.format("%s must be able to sign a certificate", self.alg))
  lu.assertTrue(cert:verify(cakey), "the leaf must verify against the PQC CA key")
end

function TestPQCX509:test_crl_signed_by_pqc_key()
  lu.assertNotNil(self.alg, "Need at least one PQC signature algorithm available")
  if not self.alg then return end

  local cakey = pkey.new(self.alg)
  local careq = openssl.x509.req.new(openssl.x509.name.new({ { CN = "pqc crl ca" } }))
  careq:public(cakey)
  lu.assertTrue(careq:sign(cakey))
  local cacert = careq:to_x509(cakey, 30)
  lu.assertNotNil(cacert)

  local crl, err = openssl.x509.crl.new({}, cacert, cakey)
  lu.assertNotNil(crl, string.format("%s crl.new failed: %s", self.alg, tostring(err)))
  lu.assertTrue(crl:verify(cakey), "the CRL must verify against the CA key")
end

function TestPQCX509:test_explicit_null_digest_is_accepted()
  lu.assertNotNil(self.alg, "Need at least one PQC signature algorithm available")
  if not self.alg then return end

  local key = pkey.new(self.alg)
  local req = openssl.x509.req.new(openssl.x509.name.new({ { CN = "null digest" } }))
  req:public(key)
  -- the spelling the OpenSSL command line uses has to be writable in Lua too
  lu.assertTrue(req:sign(key, "NULL"), "md_alg = 'NULL' means no digest")
end

function TestPQCX509:test_refused_digest_reports_the_digest()
  lu.assertNotNil(self.alg, "Need at least one PQC signature algorithm available")
  if not self.alg then return end

  local key = pkey.new(self.alg)
  local req = openssl.x509.req.new(openssl.x509.name.new({ { CN = "wrong digest" } }))
  req:public(key)

  -- SHA256 is not a digest this key can use; the failure must say so.
  local ok, err = req:sign(key, "sha256")
  lu.assertNil(ok, "a digest the key refuses must not be reported as success")
  lu.assertIsString(err)
  lu.assertStrContains(err:lower(), "digest",
    "the error must name the digest check, not a stale provider probe")
  lu.assertNotStrContains(err, "shared library",
    "module-load provider probes must not be reported as this failure")
end
