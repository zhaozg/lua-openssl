--[[
Guard: every *.lua suite in this directory must actually be run by test.lua.

A suite nobody dofile()s is a suite that never runs, and it does not even show up
as a skipped line in the TAP output -- it simply does not exist as far as the
runner is concerned.  That is exactly how 2.param.lua, eddsa.lua, xecdh.lua and
chacha20.lua (40 test cases) sat unreferenced in this directory while
`make test` reported a comfortable 266/266 green.

The four files below are *meant* not to be dofile()d.  Each entry carries the
reason, so adding a new helper is a one-line, self-documenting edit instead of a
silent omission.
]]
local lu = require("luaunit")

TestSuiteWiring = {}

local NOT_A_SUITE = {
  ["test.lua"]         = "the runner itself",
  ["memleaks.lua"]     = "leak-replay driver, run by `make valgrind`",
  ["helper.lua"]       = "shared test helper module",
  ["luaunit.lua"]      = "vendored test framework",
  ["root_ca.lua"]      = "CA fixture module, returns a table",
  ["sslctx.lua"]       = "helper module, returns a table",
  ["sslcli.lua"]       = "standalone manual script, not a suite",
  ["provider_check.lua"] = "standalone diagnostic script, not a suite",

  -- Child processes spawned by the network tests, never dofile()d.
  ["0.tcp_c.lua"]       = "spawned by 0.tcp.lua",
  ["0.tcp_s.lua"]       = "spawned by 0.tcp.lua",
  ["8.bio_c.lua"]       = "spawned by 8.ssl.lua",
  ["8.bio_s.lua"]       = "spawned by 8.ssl.lua",
  ["8.bio_dtls_c.lua"]  = "spawned by 8.ssl.lua",
  ["8.bio_dtls_s.lua"]  = "spawned by 8.ssl.lua",
  ["8.ssl_c.lua"]       = "spawned by 8.ssl.lua",
  ["8.ssl_s.lua"]       = "spawned by 8.ssl.lua",
  ["8.ssl_uv_c.lua"]    = "spawned by 8.ssl.lua",
  ["8.ssl_uv_s.lua"]    = "spawned by 8.ssl.lua",
}

--- Names dofile()d by a runner script, e.g. dofile("0.version.lua").
---@param src string contents of the runner
---@return table<string, boolean>
local function dofile_list(src)
  local wired = {}
  -- luaunit is loaded with require(), the suites with dofile(); only the latter
  -- are of interest here.  Both quote styles are accepted so a formatting pass
  -- over test.lua does not silently defeat the guard.
  for name in src:gmatch('dofile%(%s*"[^"]+"%s*%)') do
    wired[name:match('"([^"]+)"')] = true
  end
  for name in src:gmatch("dofile%(%s*'[^']+'%s*%)") do
    wired[name:match("'([^']+)'")] = true
  end
  return wired
end

--- Basenames of *.lua in the current directory, sorted.
--- Returns nil when the directory cannot be listed (no shell / no ls): the
--- guard then skips rather than reporting a bogus orphan.
local function list_lua_files()
  local p = io.popen("ls *.lua 2>/dev/null")
  if not p then return nil end
  local out = p:read("*a") or ""
  p:close()

  local files = {}
  for line in out:gmatch("[^\r\n]+") do
    local name = line:match("([^/\\]+)$") or line
    if name:sub(-4) == ".lua" then
      files[#files + 1] = name
    end
  end
  if #files == 0 then return nil end
  table.sort(files)
  return files
end

local function read_file(path)
  local f = io.open(path, "r")
  if not f then return nil end
  local s = f:read("*a")
  f:close()
  return s
end

function TestSuiteWiring:testNoOrphanSuite()
  local files = list_lua_files()
  if not files then
    lu.skip("cannot list *.lua in this environment")
  end

  local src = read_file("test.lua")
  lu.assertNotNil(src, "test.lua must be readable from the test directory")
  local wired = dofile_list(src)
  lu.assertNotNil(wired["0.version.lua"], "cannot parse the dofile() list out of test.lua")

  local orphans = {}
  for _, name in ipairs(files) do
    if not wired[name] and not NOT_A_SUITE[name] then
      orphans[#orphans + 1] = name
    end
  end
  lu.assertEquals(#orphans, 0,
    "suite not run by test.lua and not declared in NOT_A_SUITE: " .. table.concat(orphans, ", "))
end

function TestSuiteWiring:testNoGhostEntry()
  local files = list_lua_files()
  if not files then
    lu.skip("cannot list *.lua in this environment")
  end

  local present = {}
  for _, name in ipairs(files) do present[name] = true end

  local ghosts = {}
  for name in pairs(dofile_list(read_file("test.lua") or "")) do
    if not present[name] then ghosts[#ghosts + 1] = name end
  end
  table.sort(ghosts)
  lu.assertEquals(#ghosts, 0,
    "test.lua dofile()s a file that does not exist: " .. table.concat(ghosts, ", "))
end

function TestSuiteWiring:testNotASuiteListIsNotStale()
  local files = list_lua_files()
  if not files then
    lu.skip("cannot list *.lua in this environment")
  end

  local present = {}
  for _, name in ipairs(files) do present[name] = true end

  local stale = {}
  for name in pairs(NOT_A_SUITE) do
    if not present[name] then stale[#stale + 1] = name end
  end
  table.sort(stale)
  lu.assertEquals(#stale, 0,
    "NOT_A_SUITE names a file that no longer exists: " .. table.concat(stale, ", "))
end

-- memleaks.lua replays a *subset* of the suites under valgrind; replaying a name
-- that no longer exists silently drops coverage, so check the list is real.
function TestSuiteWiring:testMemleaksReplayListIsReal()
  local files = list_lua_files()
  if not files then
    lu.skip("cannot list *.lua in this environment")
  end

  local src = read_file("memleaks.lua")
  lu.assertNotNil(src, "memleaks.lua must be readable from the test directory")

  local present = {}
  for _, name in ipairs(files) do present[name] = true end

  local wired = dofile_list(read_file("test.lua") or "")
  local ghosts, unwired = {}, {}
  for name in pairs(dofile_list(src)) do
    if not present[name] then
      ghosts[#ghosts + 1] = name
    elseif not wired[name] then
      unwired[#unwired + 1] = name
    end
  end
  table.sort(ghosts)
  table.sort(unwired)
  lu.assertEquals(#ghosts, 0,
    "memleaks.lua dofile()s a missing file: " .. table.concat(ghosts, ", "))
  lu.assertEquals(#unwired, 0,
    "memleaks.lua replays a suite that test.lua does not run: " .. table.concat(unwired, ", "))
end

-- Child processes: a test that spawns a helper which is not in the tree still
-- reports ok, because the spawn runs inside a libuv callback where the error is
-- swallowed.  That is how 8.ssl.lua kept spawning 8.bio_uv_c.lua for months
-- (ROADMAP R-13).  Checked statically: every "*.lua" literal handed to
-- helper.spawn (or to a local spawn wrapper) must exist.
function TestSuiteWiring:testSpawnedHelpersExist()
  local files = list_lua_files()
  if not files then
    lu.skip("cannot list *.lua in this environment")
  end

  local present = {}
  for _, name in ipairs(files) do present[name] = true end

  local missing, checked = {}, 0
  for _, name in ipairs(files) do
    -- This file only mentions spawn in a comment; skip it so the pattern below
    -- sees real call sites only.
    if name ~= "0.suite.lua" then
      local src = read_file(name) or ""
      -- spawn(LUA, { "x.lua", ... }) and spawn("x.lua", ...) both appear.
      for lit in src:gmatch('spawn%s*%([^\n]-{?%s*"([^"]+%.lua)"') do
        checked = checked + 1
        if not present[lit] then
          missing[#missing + 1] = name .. " spawns " .. lit
        end
      end
    end
  end

  table.sort(missing)
  lu.assertTrue(checked > 0,
    "the spawn sweep found no call site at all -- has the pattern changed?")
  lu.assertEquals(#missing, 0, table.concat(missing, "; "))
end
