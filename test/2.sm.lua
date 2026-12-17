--[[
国密 parity (ROADMAP R-07): SM3 and SM4.

SM3/SM4 are not a Tongsuo-only feature.  Upstream OpenSSL ships them since
1.1.1, LibreSSL 4.x has them -- measured on all eight targets of the matrix.
Whether a given 1.0.2 build has them depends on how it was configured: ours
locally does, the 1.0.2u one in CI does not (openssl.features().sm3 is false
there, sm4-cbc and sm4-ecb are unknown names).  So the SM3 cases gate on
features.sm3 and the SM4 ones on cipher.get(), which is the library's own
answer; a build without them skips with that reason instead of raising.
sm4-gcm is the one case that is really missing elsewhere (absent on
1.1.1/3.x/4.0/LibreSSL and present on Tongsuo).

The vectors are the published ones:
  SM3("abc")                  GB/T 32905, appendix A.1
  SM3("abcd" x 16)            GB/T 32905, appendix A.2
  SM4 ECB, key = plaintext    GB/T 32907, appendix A.1
and each was cross-checked against `openssl dgst -sm3` / `openssl enc -sm4-ecb`
from a Tongsuo 8.5.0 build, so a library that agrees with itself still fails
here if it drifts from the standard.
]]

local lu = require("luaunit")

local openssl = require("openssl")
local helper = require("helper")
local digest = openssl.digest
local cipher = openssl.cipher
local hmac = openssl.hmac
local features = openssl.features()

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

-- every hex string these APIs produce is lower case; openssl.hex() is upper
local function hex(s)
  return (openssl.hex(s):lower())
end

local SM3_ABC = "66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0"
local SM3_ABCD16 = "debe9ff92275b8a138604889c18e5a4d6fdb70e5387e5765293dcba39c0c5732"
local SM4_KEY = "0123456789abcdeffedcba9876543210"
local SM4_CT = "681edf34d206965e86b3e94f536e4246"

TestSM3 = {}

function TestSM3:testPublishedVectors()
  if not features.sm3 then
    lu.skip("this build has no SM3 (openssl.features().sm3 is false)")
  end

  lu.assertEquals(digest.digest("sm3", "abc"), SM3_ABC, "SM3('abc')")
  lu.assertEquals(digest.digest("sm3", string.rep("abcd", 16)), SM3_ABCD16,
    "SM3('abcd' x 16): the multi-block vector")
end

function TestSM3:testObjectStreamsLikeOneShot()
  if not features.sm3 then
    lu.skip("this build has no SM3 (openssl.features().sm3 is false)")
  end

  local md = assert(digest.get("sm3"))
  lu.assertEquals(md:info().size, 32, "SM3 digest length")
  -- the method returns the raw digest, the module-level digest.digest() hex
  lu.assertEquals(hex(md:digest("abc")), SM3_ABC, "one-shot through the object")

  local ctx = md:new()
  assert(ctx:update(string.rep("abcd", 8)))
  assert(ctx:update(string.rep("abcd", 8)))
  lu.assertEquals(ctx:final(), SM3_ABCD16, "streaming must agree with one-shot")
end

function TestSM3:testHMAC()
  if not features.sm3 then
    lu.skip("this build has no SM3 (openssl.features().sm3 is false)")
  end

  -- HMAC-SM3, key "abcdefg", message "abcd": computed with
  -- `printf abcd | openssl dgst -sm3 -hmac abcdefg` (Tongsuo 8.5.0).
  local want = "4a8a82681a66bc97db7fdfdd8513085164adfc2accfffbefcba380af4de63106"

  lu.assertEquals(hmac.hmac("sm3", "abcd", "abcdefg", false), want, "one-shot HMAC-SM3")
  lu.assertEquals(hex(hmac.hmac("sm3", "abcd", "abcdefg", true)), want, "binary result")
  lu.assertEquals(#hmac.hmac("sm3", "abcd", "abcdefg", true), 32, "HMAC-SM3 length")

  local h = assert(hmac.new("sm3", "abcdefg"))
  lu.assertEquals(h:size(), 32)
  h:update("abcd")
  lu.assertEquals(h:final(), want, "streaming HMAC must agree with one-shot")
end

TestSM4 = {}

function TestSM4:testECBVector()
  local evp, err, why = cipher.get("sm4-ecb")
  if not evp then
    lu.skip(("sm4-ecb is %s in this build (%s)"):format(why, err))
  end

  local key = openssl.hex(SM4_KEY, false) -- raw 16 bytes, not the hex text
  lu.assertEquals(#key, 16)

  -- no padding: one block in, one block out (GB/T 32907 app. A.1)
  local e = evp:encrypt_new(key)
  e:padding(false)
  local ct = e:update(key) .. e:final()
  lu.assertEquals(hex(ct), SM4_CT, "SM4 ECB test vector")

  local d = evp:decrypt_new(key)
  d:padding(false)
  lu.assertEquals(d:update(ct) .. d:final(), key, "SM4 ECB decrypts back")
end

function TestSM4:testCBCRoundTrip()
  -- the same gate as testECBVector: a 1.0.2 build without SM4 has no such
  -- cipher name at all, and cipher.encrypt() below would raise rather than
  -- let the case skip.
  local evp, err, why = cipher.get("sm4-cbc")
  if not evp then
    lu.skip(("sm4-cbc is %s in this build (%s)"):format(why, err))
  end

  local key, iv = openssl.random(16), openssl.random(16)
  local msg = "the quick brown fox jumps over the lazy dog"

  local ct = assert(cipher.encrypt("sm4-cbc", msg, key, iv))
  lu.assertNotEquals(ct, msg)
  lu.assertEquals(cipher.decrypt("sm4-cbc", ct, key, iv), msg)

  -- a CBC block boundary: 16, 32 and 33 bytes are the interesting lengths
  for _, n in ipairs({ 1, 15, 16, 17, 32, 33 }) do
    local m = msg:sub(1, n)
    local c = assert(cipher.encrypt("sm4-cbc", m, key, iv))
    lu.assertEquals(cipher.decrypt("sm4-cbc", c, key, iv), m, ("%d bytes"):format(n))
  end
end

function TestSM4:testGCMRoundTripAndTagMismatch()
  local evp, err, why = cipher.get("sm4-gcm")
  if not evp then
    -- the only SM4 mode that is not everywhere: present on Tongsuo, absent on
    -- stock OpenSSL 1.1.1/3.x/4.0 and LibreSSL
    lu.skip(("sm4-gcm is %s in this build (%s)"):format(why, err))
  end

  local key = openssl.random(16)
  local iv = openssl.random(12)
  local msg = "hello world"
  local aad = "additional authenticated data"
  local tn = 16

  local e = evp:encrypt_new()
  lu.assertTrue(e:ctrl(openssl.cipher.EVP_CTRL_GCM_SET_IVLEN, #iv))
  lu.assertTrue(e:init(key, iv))
  lu.assertEquals(e:update(aad, true), "", "AAD returns an empty string")
  local ct = e:update(msg) .. e:final()
  local tag = e:ctrl(openssl.cipher.EVP_CTRL_GCM_GET_TAG, tn)
  lu.assertEquals(#tag, tn, "GCM tag length")

  -- returns the plaintext, or nil plus the error final() gave
  local function decrypt(ciphertext, tagbytes)
    local d = evp:decrypt_new()
    d:ctrl(openssl.cipher.EVP_CTRL_GCM_SET_IVLEN, #iv)
    assert(d:init(key, iv))
    assert(d:update(aad, true))
    assert(d:ctrl(openssl.cipher.EVP_CTRL_GCM_SET_TAG, tagbytes))
    local plain = d:update(ciphertext)
    local fin, eerr = d:final()
    if fin == nil then return nil, eerr end
    return plain .. fin
  end

  lu.assertEquals(decrypt(ct, tag), msg, "GCM round trip")

  -- one bit of the tag flipped: final() must refuse, and say something useful.
  -- It used to report whatever was left in the error queue -- in practice
  -- "could not load the shared library" from the probes run at module load.
  local badtag = string.char(flip_low_bit(tag:byte(1))) .. tag:sub(2)
  local bad, eerr = decrypt(ct, badtag)
  lu.assertNil(bad, "a tampered tag must not decrypt")
  lu.assertIsString(eerr)
  lu.assertStrContains(eerr, "tag", "the error must name the check that failed")

  -- the ciphertext, not the tag, is what changed this time
  local badct = string.char(flip_low_bit(ct:byte(1))) .. ct:sub(2)
  lu.assertNil(decrypt(badct, tag), "tampered ciphertext must not decrypt either")
end

--[[
SM2 in X.509.

An SM2 key signs SM3: the algorithm carries its own hash, exactly as EdDSA
and the PQC signature algorithms do, so the X.509 signers must not default it
to sha256 the way RSA and ECDSA are defaulted.  Before this, req:sign(sm2key)
and req:to_x509(sm2key) failed unless every single call spelled "sm3" out,
while `openssl req -x509 -key sm2.key -sm3` -- the same operation from the
command line -- worked.

The cases below mostly do not name a digest: they ask the library for it, and
then check the AlgorithmIdentifier that ended up in the certificate, because
"it returned true" is not the same as "it wrote the right OID".  One case does
name one, to pin the other half of the rule: an explicit md_alg still wins.
]]
TestSM2X509 = {}

-- A key this build can actually generate; the `sm2` feature flag only says the
-- object database knows the name.
--
-- The binding switches its SM2 code on at compile time from
-- OPENSSL_VERSION_NUMBER >= 1.1.1 (private.h: OPENSSL_SUPPORT_SM2), so on
-- 1.0.2 an "SM2" key is an ordinary EC key and sha256 really is the right
-- default for it -- there is nothing to assert there.  LibreSSL has no SM2
-- signing either.
local function sm2_key()
  if helper.libressl or not helper.version_ge(1, 1, 1) then return nil end
  local ok, key = pcall(openssl.pkey.new, "ec", "SM2")
  if ok and key then return key end
  return nil
end

-- Can this build sign SM3 under an SM2 key at all?
--
-- On 1.1.1 the answer is no, and it is the library that says so, not the
-- binding: an SM2 key there is an EC key on the SM2 curve whose pkey method
-- lists the digests it accepts in EVP_PKEY_CTRL_MD -- sha1 to sha512 plus the
-- sha3 family, no SM3 -- so everything that names SM3 fails with
-- "invalid digest type".  The command line is refused the very same way on
-- that version:
--
--   $ openssl req -x509 -key sm2.key -sm3
--   pkey_ec_ctrl:invalid digest type
--
-- Aliasing the key to SM2 first (pkey:as_sm2(), 1.1.1's
-- EVP_PKEY_set_alias_type) does not rescue it either: X509_REQ_sign() with
-- that key then fails outright.  3.x and Tongsuo have the SM2 keymgmt and
-- take SM3 from an SM2 key without being asked, which is what the SM3 cases
-- below assert.  Ask by doing, so no version number is compared here.
local function sm2_sm3_available(key)
  local req = openssl.x509.req.new(openssl.x509.name.new({ { CN = "probe" } }))
  req:public(key)
  return (req:sign(key, "sm3")) and true or false
end

function TestSM2X509:test_self_signed_certificate_signed_with_sm3()
  local key = sm2_key()
  if not key then
    lu.skip("this build cannot generate an SM2 key")
  end
  if not sm2_sm3_available(key) then
    lu.skip("this build refuses SM3 under an SM2 key (1.1.1: pkey_ec_ctrl "
      .. "invalid digest type); test_default_digest_falls_back covers it")
  end

  local x509 = openssl.x509
  local req = x509.req.new(x509.name.new({ { CN = "sm2 self signed" } }))
  req:public(key)

  -- no md_alg argument: the key must choose SM3 for itself
  local ok, err = req:sign(key)
  lu.assertTrue(ok, "SM2 request signing must default to SM3, got: " .. tostring(err))
  lu.assertTrue(req:verify(), "the request must verify under its own public key")

  local cert, cerr = req:to_x509(key, 30)
  lu.assertNotNil(cert, "SM2 certificate: " .. tostring(cerr))
  lu.assertTrue(cert:verify(key), "the certificate must verify under the SM2 key")
  -- the OID, not just "it said true": sm2sign-with-SM3.  Its readable name is
  -- "SM2-with-SM3" on 3.x and "sm3WithSM2Sign" on 1.1.1 (the object database
  -- renamed it), so the assertion is on the digest inside the name.
  local name = cert:parse(true).sig_alg:get():txt():lower()
  lu.assertStrContains(name, "sm3",
    "the certificate must carry sm2sign-with-SM3, not a digestless or sha256 algorithm")
  lu.assertNotStrContains(name, "sha")

  -- X509_sign() rather than X509_REQ_sign(): a leaf signed by an SM2 CA
  local leafkey = openssl.pkey.new("ec", "prime256v1")
  local csr = x509.req.new(x509.name.new({ { CN = "leaf" } }))
  csr:public(leafkey)
  lu.assertTrue(csr:sign(leafkey), "an ECDSA request still defaults to sha256")
  local leaf = csr:to_x509(leafkey, 30)
  lu.assertNotNil(leaf)
  lu.assertTrue(leaf:sign(key, cert), "an SM2 CA must be able to sign a certificate")
  lu.assertTrue(leaf:verify(key))
  lu.assertStrContains(leaf:parse(true).sig_alg:get():txt():lower(), "sm3")
end

-- The other half of the rule: an explicit md_alg still wins over the key's
-- own default -- the helper decides for the key only when the caller said
-- nothing.  An SM2 key + SHA256 is a bad place to check that: 3.x and Tongsuo
-- refuse the pair while 1.1.1 signs ECDSA-with-SHA256 with the curve key, and
-- both are correct for that version.  ECDSA + SHA384 is accepted everywhere in
-- the matrix, so the "explicit argument is respected" half is checked there.
function TestSM2X509:test_explicit_digest_is_still_honoured()
  local key = assert(openssl.pkey.new("ec", "prime256v1"))
  local x509 = openssl.x509

  local req = x509.req.new(x509.name.new({ { CN = "explicit" } }))
  req:public(key)
  lu.assertTrue(req:sign(key, "sha384"))
  local cert = req:to_x509(key, 30, "sha384")
  lu.assertStrContains(cert:parse(true).sig_alg:get():txt():lower(), "sha384",
    "an explicit md_alg must be the digest that is used")

  -- the same key, with no md_alg: sha256 as before
  local dflt = x509.req.new(x509.name.new({ { CN = "default" } }))
  dflt:public(key)
  lu.assertTrue(dflt:sign(key))
  lu.assertStrContains(dflt:to_x509(key, 30):parse(true).sig_alg:get():txt():lower(),
    "sha256", "an ECDSA key still defaults to sha256")
end

function TestSM2X509:test_crl_signed_by_sm2_key()
  local key = sm2_key()
  if not key then
    lu.skip("this build cannot generate an SM2 key")
  end
  if not sm2_sm3_available(key) then
    lu.skip("this build refuses SM3 under an SM2 key")
  end

  local x509 = openssl.x509
  local req = x509.req.new(x509.name.new({ { CN = "sm2 crl ca" } }))
  req:public(key)
  lu.assertTrue(req:sign(key))
  local cacert = req:to_x509(key, 30)
  lu.assertNotNil(cacert)

  local crl, err = x509.crl.new({}, cacert, key)
  lu.assertNotNil(crl, "SM2 CRL: " .. tostring(err))
  lu.assertTrue(crl:verify(key), "the CRL must verify under the SM2 key")
end

-- The other half of "the key picks its digest": where the key cannot sign
-- SM3, the default must not become SM3 anyway -- that would turn signing into
-- an error on a key that has always been signable.  1.1.1 is that case, so
-- there the certificate keeps the ECDSA-with-SHA256 it had before the rule.
function TestSM2X509:test_default_digest_falls_back_when_sm3_is_refused()
  local key = sm2_key()
  if not key then
    lu.skip("this build cannot generate an SM2 key")
  end

  local x509 = openssl.x509
  local req = x509.req.new(x509.name.new({ { CN = "sm2 default" } }))
  req:public(key)
  local ok, err = req:sign(key)
  lu.assertTrue(ok, "signing with no md_alg must work: " .. tostring(err))
  lu.assertTrue(req:verify(), "the request must verify under its own public key")

  local cert, cerr = req:to_x509(key, 30)
  lu.assertNotNil(cert, "SM2 certificate: " .. tostring(cerr))
  lu.assertTrue(cert:verify(key))

  local name = cert:parse(true).sig_alg:get():txt():lower()
  if sm2_sm3_available(key) then
    lu.assertStrContains(name, "sm3", "a key that takes SM3 must default to it")
  else
    lu.assertStrContains(name, "sha256",
      "a key that refuses SM3 must keep the digest it had before")
  end
end
