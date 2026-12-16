--[[
Tests for src/ssl_pqc.c -- the PQC (post-quantum) TLS integration layer.

This module is compiled in only for OpenSSL >= 3.0 (non-LibreSSL); ssl.c guards
the registration of the ctx methods and the two module-level functions with
`#if OPENSSL_VERSION_NUMBER >= 0x30000000L && !defined(LIBRESSL_VERSION_NUMBER)`.

Before this file existed none of the six methods
(set_pqc_sigalgs / set_pqc_groups / set_pqc_hybrid_groups / available_pqc_sigalgs /
available_pqc_groups / is_pqc_available) nor the two module functions
(ssl.list_pqc_algorithms / ssl.is_pqc_available) had a single assertion.

Two contracts that were broken until the M2 fixes (ROADMAP R-11) and are
asserted here now:

  * Names are probed against the TLS layer, not against EVP keygen.  TLS group
    names are compact ("MLKEM768", "X25519MLKEM768") while EVP key types are
    hyphenated ("ML-KEM-768"); feeding the second to SSL_CTX_set1_groups_list()
    fails.  Everything list_pqc_algorithms() reports is a name the setters take.

  * The list-returning methods are called available_pqc_sigalgs/groups because
    that is what they answer.  OpenSSL has no API to read a configured sigalgs
    or groups list back off an SSL_CTX, so a "get what I set" round-trip cannot
    be implemented; the old get_pqc_* names are kept as aliases.
]]
local lu = require("luaunit")
local openssl = require("openssl")
local ssl = openssl.ssl
local bio = openssl.bio
local helper = require("helper")

TestSSL_PQC = {}

local CTX_METHODS = {
  "set_pqc_sigalgs",
  "set_pqc_groups",
  "set_pqc_hybrid_groups",
  "available_pqc_sigalgs",
  "available_pqc_groups",
  "is_pqc_available",
}

function TestSSL_PQC:setUp()
  if not helper.openssl3 then
    lu.skip("ssl_pqc methods are compiled in only for OpenSSL >= 3.0 (non-LibreSSL)")
  end
  self.ctx = assert(ssl.ctx_new(helper.sslProtocol()))
end

--- The documented contract of every set_* method: true, or nil + message.
local function assert_set_contract(res, err)
  lu.assertTrue(res == true or (res == nil and type(err) == "string" and #err > 0),
    string.format("expected true or (nil, message), got (%s, %s)", tostring(res), tostring(err)))
  if res == nil then
    -- a one-element return is a bug: callers do `local ok, e = ctx:set_...()`
    lu.assertNotNil(err)
  end
end

function TestSSL_PQC:testMethodsAreRegistered()
  for _, name in ipairs(CTX_METHODS) do
    lu.assertEquals(type(self.ctx[name]), "function",
      "ssl.ctx method missing: " .. name)
  end
  lu.assertEquals(type(ssl.is_pqc_available), "function",
    "module-level ssl.is_pqc_available missing")
  lu.assertEquals(type(ssl.list_pqc_algorithms), "function",
    "module-level ssl.list_pqc_algorithms missing")
end

function TestSSL_PQC:testIsPqcAvailable()
  -- no argument: "is any PQC algorithm available", must be a boolean
  local any = self.ctx:is_pqc_available()
  lu.assertIsBoolean(any)
  lu.assertIsBoolean(ssl.is_pqc_available())

  -- an unknown name is not available, and that must be a clean false, not an error
  lu.assertFalse(ssl.is_pqc_available("NOT-A-REAL-PQC-ALGORITHM"))

  -- ctx method and module function must agree on the general question
  lu.assertEquals(any, ssl.is_pqc_available(),
    "ctx:is_pqc_available() and ssl.is_pqc_available() disagree without an argument")
end

-- The ctx method used to read its algorithm from stack index 1, which is the
-- ctx itself in a method call: lua_tostring() on it yields NULL, the named form
-- was unreachable and the call silently answered the *general* question
-- (ROADMAP R-11).  It has to look at index 2 when called as a method.
function TestSSL_PQC:testCtxIsPqcAvailableChecksItsArgument()
  lu.assertFalse(self.ctx:is_pqc_available("NOT-A-REAL-PQC-ALGORITHM"),
    "ctx:is_pqc_available(name) still ignores its argument")
  -- and agrees with the module-level function on a real name
  for _, name in ipairs(ssl.list_pqc_algorithms().sigalgs) do
    lu.assertTrue(self.ctx:is_pqc_available(name),
      "ctx:is_pqc_available(" .. name .. ") says no, the module function says yes")
  end
end

function TestSSL_PQC:testListPqcAlgorithms()
  local algs = ssl.list_pqc_algorithms()
  lu.assertIsTable(algs)
  lu.assertIsTable(algs.sigalgs, "list_pqc_algorithms().sigalgs")
  lu.assertIsTable(algs.groups, "list_pqc_algorithms().groups")

  for _, kind in ipairs({ "sigalgs", "groups" }) do
    for i, name in ipairs(algs[kind]) do
      lu.assertIsString(name, string.format("%s[%d]", kind, i))
      lu.assertTrue(#name > 0, string.format("%s[%d] is empty", kind, i))
      -- everything listed as available must be reported available by the probe
      lu.assertTrue(ssl.is_pqc_available(name),
        string.format("%s %q listed by list_pqc_algorithms but is_pqc_available() says no", kind, name))
    end
  end

  -- and if nothing is available, the general question must be false too
  if #algs.sigalgs == 0 and #algs.groups == 0 then
    lu.assertFalse(ssl.is_pqc_available())
  else
    lu.assertTrue(ssl.is_pqc_available())
  end
end

-- The advertised invariant: what is listed is what the setters take.  This is
-- the check that would have caught the group-name mismatch of R-11.
function TestSSL_PQC:testEverythingListedIsSettable()
  local algs = ssl.list_pqc_algorithms()
  if #algs.sigalgs == 0 and #algs.groups == 0 then
    lu.skip("no PQC algorithms available in this provider configuration")
  end

  for _, name in ipairs(algs.sigalgs) do
    local ctx = assert(ssl.ctx_new(helper.sslProtocol()))
    local res, err = ctx:set_pqc_sigalgs(name)
    lu.assertTrue(res == true,
      string.format("sigalg %q is listed as available but set_pqc_sigalgs refused it: %s",
        name, tostring(err)))
  end

  for _, name in ipairs(algs.groups) do
    local ctx = assert(ssl.ctx_new(helper.sslProtocol()))
    local res, err = ctx:set_pqc_groups(name)
    lu.assertTrue(res == true,
      string.format("group %q is listed as available but set_pqc_groups refused it: %s",
        name, tostring(err)))
  end
end

-- available_pqc_sigalgs() reports what this build can use, so it agrees with
-- list_pqc_algorithms().sigalgs.  It cannot report "what I configured on this
-- ctx": OpenSSL has no API to read that back.
function TestSSL_PQC:testAvailablePqcSigalgs()
  local got = self.ctx:available_pqc_sigalgs()
  lu.assertIsTable(got)
  lu.assertEquals(got, ssl.list_pqc_algorithms().sigalgs)

  -- the old name is the same function
  lu.assertEquals(self.ctx:get_pqc_sigalgs(), got)
end

function TestSSL_PQC:testAvailablePqcGroups()
  local got = self.ctx:available_pqc_groups()
  lu.assertIsTable(got)
  lu.assertEquals(got, ssl.list_pqc_algorithms().groups)

  lu.assertEquals(self.ctx:get_pqc_groups(), got)
end

-- TLS group names and EVP key type names live in different namespaces; this is
-- the mistake that made every set_pqc_groups() call fail.
function TestSSL_PQC:testTlsNamesAreNotEvpNames()
  local algs = ssl.list_pqc_algorithms()
  local has_mlkem = false
  for _, name in ipairs(algs.groups) do
    if name == "MLKEM768" then has_mlkem = true end
  end
  if not has_mlkem then
    lu.skip("this build does not offer the MLKEM768 group")
  end

  lu.assertTrue(ssl.is_pqc_available("MLKEM768"))
  lu.assertFalse(ssl.is_pqc_available("ML-KEM-768"),
    "the EVP key type name is not a TLS group name")
end

function TestSSL_PQC:testSetPqcSigalgsRejectsUnknownNames()
  -- a list of names that cannot exist must fail, not quietly succeed with an
  -- empty sigalgs list
  local res, err = self.ctx:set_pqc_sigalgs("NO-SUCH-SIGALG-1", "NO-SUCH-SIGALG-2")
  lu.assertNil(res, "set_pqc_sigalgs() accepted a list of unknown algorithms")
  lu.assertIsString(err)
  lu.assertTrue(#err > 0)
end

function TestSSL_PQC:testSetPqcGroupsRejectsUnknownNames()
  local res, err = self.ctx:set_pqc_groups("NO-SUCH-GROUP")
  lu.assertNil(res)
  lu.assertIsString(err)
  lu.assertTrue(#err > 0)

  res, err = self.ctx:set_pqc_hybrid_groups("NO-SUCH-HYBRID-GROUP")
  lu.assertNil(res)
  lu.assertIsString(err)
  lu.assertTrue(#err > 0)
end

-- The auto-detect form (no arguments) must follow the same contract; it is the
-- form documented as "enable everything available".  Both halves now succeed
-- whenever the list is non-empty -- before R-11 the group half could not, in
-- any form at all.
function TestSSL_PQC:testAutoDetectContract()
  local algs = ssl.list_pqc_algorithms()
  local ctx = assert(ssl.ctx_new(helper.sslProtocol()))

  local res, err = ctx:set_pqc_sigalgs()
  assert_set_contract(res, err)
  if #algs.sigalgs > 0 then
    lu.assertTrue(res == true, "set_pqc_sigalgs() failed although algorithms are listed: " .. tostring(err))
  end

  res, err = ctx:set_pqc_groups()
  assert_set_contract(res, err)
  if #algs.groups > 0 then
    lu.assertTrue(res == true, "set_pqc_groups() failed although groups are listed: " .. tostring(err))
  end

  res, err = ctx:set_pqc_hybrid_groups()
  assert_set_contract(res, err)
end

-- A real TLS 1.3 handshake over a memory BIO pair, with both sides restricted
-- to one PQC group.  This is the case R-02 could not write while set_pqc_groups
-- refused every group name.
function TestSSL_PQC:testHandshakeWithPqcGroup()
  local algs = ssl.list_pqc_algorithms()
  if #algs.groups == 0 then
    lu.skip("no PQC groups available in this provider configuration")
  end
  local group = algs.groups[1]

  local cert, key = helper.sign({ { CN = "pqc" } })
  local server_ctx = assert(ssl.ctx_new(helper.sslProtocol(true)))
  local client_ctx = assert(ssl.ctx_new(helper.sslProtocol(false)))
  assert(server_ctx:use(key, cert))
  client_ctx:verify_mode(ssl.none)

  local ok, err = server_ctx:set_pqc_groups(group)
  lu.assertTrue(ok == true, "server refused " .. group .. ": " .. tostring(err))
  ok, err = client_ctx:set_pqc_groups(group)
  lu.assertTrue(ok == true, "client refused " .. group .. ": " .. tostring(err))

  local server_bio, client_bio = bio.pair()
  local server = assert(server_ctx:ssl(server_bio))
  local client = assert(client_ctx:ssl(client_bio))
  server:set_accept_state()
  client:set_connect_state()

  local done = false
  for _ = 1, 16 do
    local client_ok, client_error = client:handshake()
    lu.assertNotNil(client_ok, "client handshake failed: " .. tostring(client_error))
    local server_ok, server_error = server:handshake()
    lu.assertNotNil(server_ok, "server handshake failed: " .. tostring(server_error))
    if client_ok and server_ok then
      done = true
      break
    end
  end
  lu.assertTrue(done, "TLS handshake with " .. group .. " did not complete")

  local cipher = client:current_cipher()
  lu.assertNotNil(cipher, "no negotiated cipher")
  lu.assertEquals(cipher.version, "TLSv1.3",
    "a PQC group is a TLS 1.3 feature, but the connection came up as " .. tostring(cipher.version))
end
