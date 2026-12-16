-- Testcase
local lu = require("luaunit")
local openssl = require("openssl")
local ssl = openssl.ssl
local helper = require("helper")

local proto = helper.sslProtocol()

local SET = function(t)
  local s = {}
  for _, k in ipairs(t) do
    s[k] = true
  end
  return s
end
local libressl = helper.libressl

TestSSLOptions = {}
function TestSSLOptions:setUp()
  self.ctx = assert(ssl.ctx_new(proto))
end

function TestSSLOptions:testSet()
  local t, e = self.ctx:options()
  assert(type(t) == "table", e or type(t))
  t = SET(t)
  lu.assertIsTable(t)
  lu.assertEquals(0, #t)

  t = self.ctx:options(ssl.no_sslv3, "no_ticket")
  t = SET(t)
  lu.assertIsTable(t)
  assert(libressl or t.no_sslv3)
  assert(t.no_ticket)

  assert(not pcall(self.ctx.options, self.ctx, true, nil))
  lu.assertIsTable(t)
  assert(libressl or t.no_sslv3)
  assert(t.no_ticket)
end

function TestSSLOptions:testClear()
  self.ctx:options(true, ssl.no_sslv3, "no_ticket")

  local t = SET(assert(self.ctx:options()))
  lu.assertIsTable(t)
  assert(not t.no_sslv3)
  assert(not t.no_ticket)
end

function TestSSLOptions:testCiphersuites()
  -- This body used to be just `ctx_new(...)` with no assertion at all: a
  -- vertex that could not fail and proved nothing.
  if not helper.supportTLSv1_3() then
    lu.skip("TLS 1.3 ciphersuites need OpenSSL >= 1.1.1")
  end

  -- A TLS 1.3 suite name only goes through SSL_CTX_set_ciphersuites();
  -- ctx_new() falls back to SSL_CTX_set_cipher_list() which rejects it, so
  -- getting a ctx here proves the ciphersuite branch was taken.
  local ctx = ssl.ctx_new("TLS", "TLS_AES_128_GCM_SHA256")
  lu.assertNotNil(ctx)

  -- one TLS 1.3 suite plus one TLS <= 1.2 suite, as ctx_new() accepts a
  -- combined list
  ctx = ssl.ctx_new("TLS", "TLS_AES_256_GCM_SHA384:ECDHE-RSA-AES128-SHA256")
  lu.assertNotNil(ctx)

  -- a TLS <= 1.2 suite alone must still work through the old path
  ctx = ssl.ctx_new("TLS", "ECDHE-RSA-AES128-SHA256")
  lu.assertNotNil(ctx)

  -- a name that is not a cipher at all must fail loudly rather than hand back
  -- a ctx that silently has no cipher list
  local ok, err = pcall(ssl.ctx_new, "TLS", "THIS-IS-NOT-A-CIPHER-SUITE")
  lu.assertFalse(ok, "ctx_new() accepted a bogus cipher string")
  lu.assertStrContains(tostring(err), "cipher")
end

-- ssl:set_debug is compiled in only for OpenSSL < 1.1.0 (see ssl.c); on 3.x
-- the method is not in the ssl metatable at all.
function TestSSLOptions:testSSLSetDebug()
  local conn = self.ctx:ssl()
  if not conn or not conn.set_debug then
    lu.skip("ssl:set_debug is only built for OpenSSL < 1.1.0")
  end

  -- returns no values; what matters is that it accepts the level
  conn:set_debug(0)
  conn:set_debug(1)
end
