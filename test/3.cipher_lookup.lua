--[[
cipher.get() / digest.get(): the four outcomes (ROADMAP R-07).

They used to answer every failed lookup with "bad argument #1 ... must be a
string, NID number or asn1_object identity cipher method" -- a type complaint
for a perfectly good string.  Now:

  present    the algorithm object
  absent     nil, message, "absent"   the object database knows the name, this
             build has no implementation (--no-rc4, an unloaded provider, an
             algorithm dropped upstream such as RC2 on Tongsuo)
  misspelled nil, message, "unknown"  nothing knows the name
  wrong type luaL_argerror, unchanged: that one really is a type error

The expectation is derived from the object database (openssl.asn1.txt2nid) at
run time instead of from a version number, so the same file is right on 1.0.2,
3.x, 4.0, LibreSSL and Tongsuo.
]]

local lu = require("luaunit")
local openssl = require("openssl")
local cipher = openssl.cipher
local digest = openssl.digest

TestAlgorithmLookup = {}

function TestAlgorithmLookup:testPresent()
  local c, err, why = cipher.get("aes-128-cbc")
  lu.assertNotNil(c, "aes-128-cbc is in every build")
  lu.assertIsNil(err, "no error message on success")
  lu.assertIsNil(why, "no reason code on success")

  local d, derr, dwhy = digest.get("sha256")
  lu.assertNotNil(d)
  lu.assertIsNil(derr)
  lu.assertIsNil(dwhy)
end

function TestAlgorithmLookup:testMisspelled()
  local c, err, why = cipher.get("aes-128-cbx")
  lu.assertIsNil(c, "a typo must not resolve")
  lu.assertIsString(err)
  lu.assertStrContains(err, "aes-128-cbx", false, "the message must quote the name")
  lu.assertEquals(why, "unknown")

  local d, derr, dwhy = digest.get("no-such-digest-xyz")
  lu.assertIsNil(d)
  lu.assertStrContains(derr, "no-such-digest-xyz", false)
  lu.assertEquals(dwhy, "unknown")

  -- an unknown NID is the same case, not "absent"
  local cn, cerr, cwhy = cipher.get(99999)
  lu.assertIsNil(cn)
  lu.assertEquals(cwhy, "unknown", "cipher.get(99999) must not claim NID 99999 exists")
  lu.assertStrContains(cerr, "99999", false)
end

function TestAlgorithmLookup:testWrongTypeStillRaises()
  -- the one case that is a programming mistake keeps luaL_argerror
  local bad = { {}, true, function() end, openssl.bn.random(16) }
  for i = 1, #bad do
    lu.assertError(function() return cipher.get(bad[i]) end)
    lu.assertError(function() return digest.get(bad[i]) end)
  end
  lu.assertError(function() return cipher.get() end)
  lu.assertError(function() return digest.get() end)
end

function TestAlgorithmLookup:testAbsentIsAbsentNotUnknown()
  -- "absent" is claimed only where the object database knows the name: the
  -- cipher exists as a concept, this build just has no implementation of it.
  -- Which one that is depends on how the library was configured, so the list
  -- is tried in order and every missing one is checked the same way.
  local failed = 0
  -- only cipher names: a digest name like "md5" is the cross-class case below,
  -- where the NID resolves to a digest and the answer is "unknown", not "absent"
  for _, name in ipairs({ "rc5-ecb", "rc5-cbc", "rc2-ecb", "rc2-cbc", "rc4",
                          "bf-ecb", "cast5-ecb", "idea-cbc" }) do
    local c, err, why = cipher.get(name)
    if c then
      lu.assertIsNil(why, name .. " resolved, so there is no reason code")
    else
      lu.assertIsString(err, name .. " failed without a message")
      lu.assertStrContains(err, name, false, "the message must name the algorithm")
      if openssl.asn1.txt2nid(name) then
        -- the object database knows it: the implementation is what is missing
        lu.assertEquals(why, "absent", name)
        lu.assertStrContains(err, "NID", false, name .. " message should name the NID")
        failed = failed + 1
      else
        -- not even the object database knows it (Tongsuo deletes RC2 from its
        -- tables rather than leaving a NID behind)
        lu.assertEquals(why, "unknown", name)
      end
    end
  end
  if failed == 0 then
    lu.skip("this build implements every cipher the absent cases look for")
  end

  -- and the mirror image: "absent" is never reported for a name that the
  -- object database does not know
  local _, _, why = cipher.get("this-is-not-a-cipher-name")
  lu.assertEquals(why, "unknown")
end

function TestAlgorithmLookup:testCrossClassIsNotAbsent()
  -- cipher.get(<a digest's NID>): the NID resolves, but to a digest.  Nothing
  -- this build could add would turn it into a cipher, so it is not "absent".
  local nid = openssl.asn1.txt2nid("sha256")
  if not nid or not digest.get("sha256") then
    lu.skip("this build has no SHA256 to build the case from")
  end
  local c, err, why = cipher.get(nid)
  lu.assertIsNil(c)
  lu.assertEquals(why, "unknown")
  lu.assertStrContains(err, "digest", false, "the message should say what the NID really is")

  local cnid = openssl.asn1.txt2nid("aes-128-cbc")
  if cnid then
    local d, derr, dwhy = digest.get(cnid)
    lu.assertIsNil(d)
    lu.assertEquals(dwhy, "unknown")
    lu.assertStrContains(derr, "cipher", false)
  end
end
