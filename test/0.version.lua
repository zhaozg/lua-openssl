--[[
Version interface: openssl.version() / openssl.version_ge()

What is checked here is not "the version number equals X" -- the exact number
varies per environment and hardcoding it would pin the tests to one OpenSSL
release, which is precisely the habit these tests exist to get rid of.

Four criteria:
  1. the numeric version and the textual version describe the same thing;
  2. the fields of the structured form agree with the text and the number;
  3. version_ge agrees with the ordering of version numbers (reflexive,
     monotonic, consistent across major bumps);
  4. the runtime library is at or above the declared support floor, and the
     vendor identity (Tongsuo) and algorithm probes answer for the library
     that is loaded, not for the headers the module was built with.
]]
local lu = require("luaunit")
local openssl = require("openssl")

-- Decode 0xMNNFFPPS / 0xMNN00PP0 into major/minor/patch.
-- patch is "the third number a human sees"; its position differs between the
-- two layouts:
--   3.x     0xMNN00PP0 -> bit4    (3.6.5 -> 5)
--   legacy  0xMNNFFPPS -> bit12   (1.0.2u -> 2)
-- LibreSSL keeps the legacy layout even when its major reaches 3.
local function unpack_version(num, libressl)
  local major = math.floor(num / 2 ^ 28) % 256
  local minor = math.floor(num / 2 ^ 20) % 256
  local patch
  if major >= 3 and not libressl then
    patch = math.floor(num / 2 ^ 4) % 256
  else
    patch = math.floor(num / 2 ^ 12) % 256
  end
  return major, minor, patch
end

--- Support floor (ROADMAP R-05)
---
--- README.md, section "Support floor", declares the oldest library this module
--- supports; src/private.h spells the same numbers in LUAOPENSSL_FLOOR_* and
--- refuses to compile below them.  What a compile-time #error cannot see is
--- the library that actually gets *loaded* (new headers over an old libcrypto),
--- and that is what these tests check: an unsupported runtime has to be reported
--- here, not halfway through some operation.
local DECLARED_FLOOR = {
  OpenSSL  = { 1, 0, 2 },
  LibreSSL = { 3, 3, 6 },
}

--- Same packing as ossl_pack_version() in src/compat.c: the legacy layout keeps
--- the patch number at bit 12, 3.x moves it to bit 4, LibreSSL stays legacy.
local function pack_version(major, minor, patch, libressl)
  local v = major * 2 ^ 28 + minor * 2 ^ 20
  if major >= 3 and not libressl then
    return v + patch * 2 ^ 4
  end
  return v + patch * 2 ^ 12
end

local function declared_floor(info)
  return DECLARED_FLOOR[info.libressl and "LibreSSL" or "OpenSSL"]
end

TestVersion = {}

function TestVersion:testThreeReturnsUnchanged()
  local a, b, c = openssl.version()
  lu.assertIsString(a, "lua-openssl version should be a string")
  lu.assertIsString(b, "lua version should be a string")
  lu.assertIsString(c, "openssl version should be a string")
  lu.assertStrContains(b, "Lua")
  lu.assertNotNil(c:match("OpenSSL") or c:match("LibreSSL"),
    "version text is neither OpenSSL nor LibreSSL: " .. tostring(c))
end

function TestVersion:testNumericForm()
  local a, b, c = openssl.version(true)
  lu.assertIsNumber(a)
  lu.assertIsNumber(b)
  lu.assertIsNumber(c)
  lu.assertTrue(c > 0x10000000, "numeric version looks wrong: " .. tostring(c))
end

--- Key criterion: the text says 3.6.5, the number must say 3.6.5 as well
function TestVersion:testTextAndNumAgree()
  local _, _, text, info = openssl.version()
  local major, minor, patch = unpack_version(info.num, info.libressl)

  lu.assertEquals(info.text, text, "info.text should equal the 3rd return value")
  lu.assertEquals(info.major, major)
  lu.assertEquals(info.minor, minor)
  lu.assertEquals(info.patch, patch)

  -- the same three numbers must appear in the text
  local tmajor, tminor, tpatch = text:match("(%d+)%.(%d+)%.(%d+)")
  lu.assertNotNil(tmajor, "no x.y.z found in the version text: " .. text)
  lu.assertEquals(tonumber(tmajor), major, "major differs between text and number: " .. text)
  lu.assertEquals(tonumber(tminor), minor, "minor differs between text and number: " .. text)
  lu.assertEquals(tonumber(tpatch), patch, "patch differs between text and number: " .. text)
end

--- patch is the third semantic version field, not the legacy patch level
function TestVersion:testPatchIsSemantic()
  local _, _, text, info = openssl.version()
  local _, _, tpatch = text:match("(%d+)%.(%d+)%.(%d+)")
  lu.assertEquals(info.patch, tonumber(tpatch),
    "patch should equal the 3rd field of the text: " .. text .. " vs " .. tostring(info.patch))
  -- 3.x has no notion of patchlevel/status, both must be 0 there
  if info.major >= 3 and not info.libressl then
    lu.assertEquals(info.patchlevel, 0)
    lu.assertEquals(info.status, 0)
  end
end

function TestVersion:testInfoFields()
  local _, _, _, info = openssl.version()
  lu.assertIsNumber(info.num)
  lu.assertIsNumber(info.build_num)
  lu.assertIsString(info.text)
  lu.assertIsString(info.kind)
  lu.assertIsString(info.build_kind)
  lu.assertIsBoolean(info.libressl)
  lu.assertIsBoolean(info.matches_build)
  lu.assertIsBoolean(info.is_3_plus)
  lu.assertIsBoolean(info.tongsuo)
  lu.assertIsNumber(info.floor)
  lu.assertIsString(info.floor_text)

  -- A statement about the API world the runtime library lives in, not about its
  -- major number: LibreSSL reaches major 4 while keeping the legacy API, so
  -- `major >= 3` alone would be wrong there.  The substantive floor check is
  -- testSupportFloorIsMet below.
  lu.assertEquals(info.is_3_plus, info.num >= 0x30000000 and not info.libressl,
    "is_3_plus should be major >= 3 and not LibreSSL")
  if info.libressl then
    lu.assertFalse(info.is_3_plus, "LibreSSL is never 3.x in this sense, whatever its major")
  end
  lu.assertEquals(info.libressl, info.kind == "LibreSSL")
end

--- The library that is loaded must be at or above the floor README.md declares
function TestVersion:testSupportFloorIsMet()
  local _, _, text, info = openssl.version()
  local f = declared_floor(info)

  lu.assertTrue(openssl.version_ge(f[1], f[2], f[3]),
    ("%s is below the declared support floor %d.%d.%d (README.md, Support floor)")
      :format(text, f[1], f[2], f[3]))
  -- info.floor is packed like info.num, so the plain comparison is the right
  -- one here.  version_ge() would read a packed number as a major version.
  lu.assertTrue(info.num >= info.floor,
    ("%s is below the floor this build carries (%s)"):format(text, info.floor_text))
end

--- info.floor / info.floor_text must be the same numbers as README.md declares
--- (LUAOPENSSL_FLOOR_* in src/private.h); change all three together or this fails
function TestVersion:testFloorIsTheDocumentedNumber()
  local _, _, _, info = openssl.version()
  local f = declared_floor(info)

  lu.assertEquals(info.floor, pack_version(f[1], f[2], f[3], info.libressl),
    "info.floor disagrees with the floor README.md declares (see LUAOPENSSL_FLOOR_* in src/private.h)")
  lu.assertEquals(info.floor_text, info.libressl and "LibreSSL 3.3.6" or "OpenSSL 1.0.2",
    "info.floor_text disagrees with the floor README.md declares")
end

--- Tongsuo answers every version question with the upstream strings, so its
--- identity comes from its own OpenSSL_version() info type (ROADMAP R-06)
function TestVersion:testTongsuoIdentity()
  local _, _, text, info = openssl.version()
  lu.assertStrContains(text, info.libressl and "LibreSSL" or "OpenSSL",
    "the version text should name the library family")

  if info.tongsuo then
    -- kind stays "OpenSSL" on purpose: that is what the library reports about
    -- itself and scripts branching on it must keep working.  Branch on
    -- info.tongsuo instead.
    lu.assertEquals(info.kind, "OpenSSL", "Tongsuo reports the upstream kind, it is not a bug")
    lu.assertIsString(info.tongsuo_text, "Tongsuo should report its own version text")
    lu.assertStrContains(info.tongsuo_text, "Tongsuo")
    lu.assertTrue(info.is_3_plus, "Tongsuo is an OpenSSL 3.x fork")
  else
    lu.assertNil(info.tongsuo_text, "tongsuo_text must be nil when the library is not Tongsuo")
  end
end

--- Every field of openssl.features() is a probe of the loaded library, so it has
--- to agree with what the module can actually do (ROADMAP R-06)
function TestVersion:testFeaturesProbeTheLibrary()
  local _, _, _, info = openssl.version()
  local f = openssl.features()
  lu.assertIsTable(f)

  for _, name in ipairs({ "sm2", "sm3", "sm4", "rc2", "rc4" }) do
    lu.assertIsBoolean(f[name], "features." .. name .. " should be a boolean")
  end

  -- cipher.get() raises on a name it cannot resolve, so probe it through pcall:
  -- the probe and the accessor must still answer the same question.
  local function has_cipher(name)
    local ok, c = pcall(openssl.cipher.get, name)
    return ok and c ~= nil
  end

  lu.assertEquals(f.sm3, openssl.digest.get("sm3") ~= nil, "features.sm3 vs digest.get('sm3')")
  lu.assertEquals(f.sm4, has_cipher("sm4-ecb"), "features.sm4 vs cipher.get('sm4-ecb')")
  lu.assertEquals(f.rc2, has_cipher("rc2-ecb"), "features.rc2 vs cipher.get('rc2-ecb')")
  lu.assertEquals(f.rc4, has_cipher("rc4"), "features.rc4 vs cipher.get('rc4')")
  lu.assertEquals(f.sm2, openssl.asn1.txt2nid("SM2") ~= nil, "features.sm2 vs asn1.txt2nid('SM2')")

  -- The contract this field set exists for: Tongsuo must not have RC2 and must
  -- have SM2/SM3/SM4 (ROADMAP R-06 and R-07).
  if info.tongsuo then
    lu.assertTrue(f.sm2, "Tongsuo ships SM2")
    lu.assertTrue(f.sm3, "Tongsuo ships SM3")
    lu.assertTrue(f.sm4, "Tongsuo ships SM4")
    lu.assertFalse(f.rc2, "Tongsuo drops RC2")
  end
end

--- build_num of the structured form must agree with the 2nd calling convention
function TestVersion:testBuildNumConsistent()
  local _, _, num = openssl.version(true)
  local _, _, _, info = openssl.version()
  lu.assertEquals(info.num, num, "version() and version(true) should report the same number")

  -- matches_build() intentionally compares major.minor only for LibreSSL:
  -- its header constant and the runtime version text do not have to share the
  -- patch/status bytes, which would otherwise produce false mismatch alarms.
  local same_build
  if info.libressl then
    same_build = math.floor(info.num / 2 ^ 20) == math.floor(info.build_num / 2 ^ 20)
  else
    same_build = info.num == info.build_num
  end
  lu.assertEquals(info.matches_build, same_build,
    "matches_build should follow the documented build comparison")
end

function TestVersion:testGeSelf()
  local _, _, _, info = openssl.version()
  local major, minor, patch = unpack_version(info.num, info.libressl)
  lu.assertTrue(openssl.version_ge(major, minor, patch),
    "self >= self should hold: " .. info.text)
end

function TestVersion:testGeIsMonotonic()
  local _, _, _, info = openssl.version()
  local major, minor, patch = unpack_version(info.num, info.libressl)

  lu.assertTrue(openssl.version_ge(major, minor, math.max(0, patch - 1)),
    "a lower version should hold")
  lu.assertFalse(openssl.version_ge(major, minor, patch + 1),
    "a higher patch should not hold")
  lu.assertFalse(openssl.version_ge(major + 1, 0, 0),
    "a higher major should not hold")
  if major > 0 then
    lu.assertTrue(openssl.version_ge(major - 1, 99, 0),
      "a lower major should hold")
  end
end

function TestVersion:testGeAcceptsString()
  lu.assertTrue(openssl.version_ge("1.0.0"), "every version is >= 1.0.0")
  lu.assertTrue(openssl.version_ge("0.9.8"))
  lu.assertFalse(openssl.version_ge("99.0.0"), "99.0.0 cannot exist")
  lu.assertEquals(openssl.version_ge("1.0.0"), openssl.version_ge(1, 0, 0),
    "the string form and the numeric form should be equivalent")
  lu.assertErrorMsgContains("bad version string", openssl.version_ge, "abc")
end

function TestVersion:testGeBasicTiers()
  -- these thresholds are historical facts, any OpenSSL/LibreSSL in use meets them
  lu.assertTrue(openssl.version_ge(1, 0, 0), "1.0.0 at the very least")
  lu.assertTrue(openssl.version_ge("1.0.1"))
end
