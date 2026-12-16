--[[
Tests for src/ssl_pqc.c -- the PQC (post-quantum) TLS integration layer.

This module is compiled in only for OpenSSL >= 3.0 (non-LibreSSL); ssl.c guards
the registration of the six ctx methods and the two module-level functions with
`#if OPENSSL_VERSION_NUMBER >= 0x30000000L && !defined(LIBRESSL_VERSION_NUMBER)`.

Before this file existed none of the six methods
(set_pqc_sigalgs / set_pqc_groups / set_pqc_hybrid_groups / get_pqc_sigalgs /
get_pqc_groups / is_pqc_available) nor the two module functions
(ssl.list_pqc_algorithms / ssl.is_pqc_available) had a single assertion.

Two notes on what is *not* asserted here, because the implementation does not
do what its LDoc says:

  * get_pqc_sigalgs() / get_pqc_groups() ignore the ctx and return the list of
    algorithms *available* in the current provider configuration, not the list
    that was configured on this ctx.  A set-then-get round-trip therefore
    cannot be asserted; the tests pin the current behaviour instead
    (ROADMAP R-11).

  * set_pqc_groups()/set_pqc_hybrid_groups() feed the SSL layer the names from
    the static tables in ssl_pqc.c ("ML-KEM-768", "X25519+ML-KEM-768"), while
    the TLS layer of OpenSSL 3.5 / Tongsuo 8.5.0 only accepts the compact
    spelling ("mlkem768", "X25519MLKEM768").  pqc_algorithm_available() probes
    EVP keygen availability, not TLS group names, so the probe passes and the
    call fails afterwards.  The positive-path assertions below are therefore
    written against the documented contract -- boolean true, or nil plus a
    non-empty message -- rather than against a specific name (ROADMAP R-11).
]]
local lu = require("luaunit")
local openssl = require("openssl")
local ssl = openssl.ssl
local helper = require("helper")

TestSSL_PQC = {}

local CTX_METHODS = {
  "set_pqc_sigalgs",
  "set_pqc_groups",
  "set_pqc_hybrid_groups",
  "get_pqc_sigalgs",
  "get_pqc_groups",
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

  -- an unknown name is not available, and that must be a clean false, not an error.
  -- This only works for the module-level function: the ctx method reads its
  -- algorithm from stack index 1, which is `self` when called as a method, so
  -- lua_tostring() there yields NULL and the named form is unreachable
  -- (ROADMAP R-11).
  lu.assertFalse(ssl.is_pqc_available("NOT-A-REAL-PQC-ALGORITHM"))

  -- ctx method and module function must agree on the general question
  lu.assertEquals(any, ssl.is_pqc_available(),
    "ctx:is_pqc_available() and ssl.is_pqc_available() disagree without an argument")
end

-- Pinned defect (ROADMAP R-11): the ctx method ignores its argument, so
-- `ctx:is_pqc_available("NOT-A-REAL-PQC-ALGORITHM")` answers the general question
-- instead of checking that one name.  When R-11 is fixed this assertion has to
-- become `lu.assertFalse(...)` and that flip is the point of pinning it here.
function TestSSL_PQC:testCtxIsPqcAvailableIgnoresArgument()
  local any = self.ctx:is_pqc_available()
  local named = self.ctx:is_pqc_available("NOT-A-REAL-PQC-ALGORITHM")
  lu.assertEquals(named, any,
    "ctx:is_pqc_available(name) no longer ignores its argument: update this test")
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

-- get_pqc_sigalgs() returns the *available* signature algorithms (it ignores the
-- ctx), so it must agree with list_pqc_algorithms().sigalgs.  Pinning the actual
-- behaviour until the doc/implementation mismatch is resolved.
function TestSSL_PQC:testGetPqcSigalgs()
  local got = self.ctx:get_pqc_sigalgs()
  lu.assertIsTable(got)
  lu.assertEquals(got, ssl.list_pqc_algorithms().sigalgs)
end

function TestSSL_PQC:testGetPqcGroups()
  local got = self.ctx:get_pqc_groups()
  lu.assertIsTable(got)
  lu.assertEquals(got, ssl.list_pqc_algorithms().groups)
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

-- Positive path: with PQC algorithms present, at least one configuration path
-- must actually reach the SSL layer successfully.  Today set_pqc_groups() always
-- fails on OpenSSL 3.5 / Tongsuo 8.5.0 because of the group-name spelling
-- mismatch described at the top of this file, so this assertion is deliberately
-- weak (>= 1 of 2).  Once ROADMAP R-11 is fixed it should become two separate
-- hard assertions.
function TestSSL_PQC:testAtLeastOneConfigurationPathWorks()
  local algs = ssl.list_pqc_algorithms()
  if #algs.sigalgs == 0 and #algs.groups == 0 then
    lu.skip("no PQC algorithms available in this provider configuration")
  end

  local ctx = assert(ssl.ctx_new(helper.sslProtocol()))
  local successes = 0

  if #algs.sigalgs > 0 then
    local res, err = ctx:set_pqc_sigalgs(algs.sigalgs[1])
    assert_set_contract(res, err)
    if res then successes = successes + 1 end
  end

  if #algs.groups > 0 then
    local res, err = ctx:set_pqc_groups(algs.groups[1])
    assert_set_contract(res, err)
    if res then successes = successes + 1 end
  end

  lu.assertTrue(successes > 0,
    "neither set_pqc_sigalgs() nor set_pqc_groups() configured anything, " ..
    "although list_pqc_algorithms() advertises PQC algorithms")
end

-- The auto-detect form (no arguments) must follow the same contract; it is the
-- form documented as "enable everything available".
function TestSSL_PQC:testAutoDetectContract()
  local ctx = assert(ssl.ctx_new(helper.sslProtocol()))

  local res, err = ctx:set_pqc_sigalgs()
  assert_set_contract(res, err)

  res, err = ctx:set_pqc_groups()
  assert_set_contract(res, err)

  res, err = ctx:set_pqc_hybrid_groups()
  assert_set_contract(res, err)
end
