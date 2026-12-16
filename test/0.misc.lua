local openssl = require("openssl")
local helper = require("helper")
local lu = require("luaunit")

local msg = "The quick brown fox jumps over the lazy dog."
-- openssl.FIPS_mode() / openssl.FIPS_mode(bool).
--
-- Before ROADMAP R-03 the whole function body was compiled out above 3.0, so
-- the query returned *nothing at all* on 3.x (select("#", ...) == 0) and was
-- skipped in the suite.  Now it answers on every version: one boolean for the
-- query, true or (nil, message, code) for the switch.  On 3.x the query reports
-- whether the default property query carries fips=yes, since that is what FIPS
-- mode means there; without a fips provider installed the switch fails and says
-- so.
function testFIPSMode()
  -- the query takes no argument and always answers with exactly one boolean
  lu.assertEquals(select("#", openssl.FIPS_mode()), 1)
  lu.assertIsBoolean(openssl.FIPS_mode())

  if helper.libressl then
    -- no FIPS mode at all: the query is false and the switch refuses with a
    -- message instead of pretending to succeed
    lu.assertFalse(openssl.FIPS_mode())
    local res, err = openssl.FIPS_mode(true)
    lu.assertNil(res)
    lu.assertIsString(err)
    return
  end

  -- switching off always works, and is idempotent
  lu.assertTrue(openssl.FIPS_mode(false))
  lu.assertFalse(openssl.FIPS_mode())

  -- switching on either works (a fips provider is installed) or explains itself
  local on, err, code = openssl.FIPS_mode(true)
  if on then
    lu.assertTrue(openssl.FIPS_mode(),
      "FIPS_mode(true) reported success but the query still says off")
    -- leave the process as we found it, or every later operation would be
    -- served by the fips provider
    lu.assertTrue(openssl.FIPS_mode(false))
  else
    lu.assertIsString(err)
    lu.assertTrue(#err > 0, "a failed switch must carry a message")
    lu.assertNotNil(code, "a failed switch must carry the OpenSSL error code")
  end
  lu.assertFalse(openssl.FIPS_mode(), "FIPS mode left enabled")
end

function testHex()
  local ano = openssl.hex(msg)
  lu.assertEquals(openssl.hex(msg, true), ano)
  local raw = openssl.hex(ano, false)
  lu.assertEquals(raw, msg)
  lu.assertEquals(#msg * 2, #ano)
  lu.assertEquals("", openssl.hex(""))
end

function testBase64()
  local ano = openssl.base64(msg)
  -- default without newline
  assert(#ano > #msg)
  assert(not string.find(ano, "\n"))
  lu.assertEquals(openssl.base64(msg, true), ano)
  local raw = openssl.base64(ano, false)
  lu.assertEquals(raw, msg)

  -- without newline
  ano = openssl.base64(msg, true, true)
  assert(#ano > #msg)
  assert(not string.find(ano, "\n"))
  lu.assertEquals(openssl.base64(msg, true, true), ano)
  raw = openssl.base64(ano, false, true)
  lu.assertEquals(raw, msg)

  -- with newline
  ano = openssl.base64(msg, true, false)
  assert(#ano > #msg)
  assert(string.find(ano, "\n"))
  lu.assertEquals(openssl.base64(msg, true, false), ano)
  raw = openssl.base64(ano, false, false)
  lu.assertEquals(raw, msg)

  ano = openssl.base64(msg)
  -- default without newline
  assert(#ano > #msg)
  assert(not string.find(ano, "\n"))
  lu.assertEquals(openssl.base64(msg, true), ano)
  raw = openssl.base64(ano, false)
  lu.assertEquals(raw, msg)

  -- without newline
  ano = openssl.base64(msg, true, true)
  assert(#ano > #msg)
  assert(not string.find(ano, "\n"))
  lu.assertEquals(openssl.base64(msg, true, true), ano)
  raw = openssl.base64(ano, false, true)
  lu.assertEquals(raw, msg)

  -- with newline
  ano = openssl.base64(msg, true, false)
  assert(#ano > #msg)
  assert(string.find(ano, "\n"))
  lu.assertEquals(openssl.base64(msg, true, false), ano)
  raw = openssl.base64(ano, false, false)
  lu.assertEquals(raw, msg)
end

function testAll()
  local t = openssl.list("digests")
  assert(type(openssl.FIPS_mode()) == "boolean")
  local rand = openssl.random(1024)
  openssl.rand_add(rand)
  openssl.random(16, true)

  local f = io.open("certs/ca2.cnf", "r")
  if f then
    local data = f:read("*a")
    f:close()

    if not openssl.lhash_read then
      return
    end

    local conf = assert(openssl.lhash_read(data))
    local t = conf:parse(false)
    lu.assertIsTable(t)
    -- print_r(t)
    t = conf:parse()
    lu.assertIsTable(t)

    t = conf:parse(true)
    lu.assertIsTable(t)

    assert(conf:get_string("ca", "default_ca") == "CA_default")
    assert(conf:get_number("CA_default", "default_crl_days") == 999)
    assert(conf:get_number("req", "default_bits") == 1024)

    local c1 = openssl.lhash_load("certs/ca1.cnf")
    t = c1:parse()
    assert(type(c1:export()) == "string")
    lu.assertIsTable(t)
  end
end
