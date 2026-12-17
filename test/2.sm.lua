--[[
国密 parity (ROADMAP R-07): SM3 and SM4.

SM3/SM4 are not a Tongsuo-only feature.  Upstream OpenSSL ships them since
1.1.1, this tree's 1.0.2 build has them, LibreSSL 4.x has them -- measured on
all eight targets of the matrix -- so these cases *run* on the stock builds
instead of skipping there.  Only sm4-gcm really is missing elsewhere (it is
absent on 1.1.1/3.x/4.0/LibreSSL and present on Tongsuo), and that is the one
case that skips, naming the reason the library itself gave.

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
