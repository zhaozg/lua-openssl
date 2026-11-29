#!/usr/bin/env luajit

--[[
check_readme.lua - Verify the Lua examples embedded in README.md

Extracts every fenced code block from a Markdown file, syntax-checks the Lua
ones and, when the built openssl.so is loadable, executes them against the real
module.

Why a separate script instead of moving the snippets into test/?
  * the test/ suite uses luaunit plus shared caches, while README examples must
    stay copy-pasteable snippets; we only smoke-test them, we do not assert on
    their internals;
  * some examples cannot run unattended (TCP servers, TLS handshakes, fragments
    that expect variables from the surrounding prose).  Those are skipped, but
    the skip has to be *declared inside the document* so the README stays
    honest: with --strict every non-executed Lua block must carry a marker.

Declaring how a block should be treated
---------------------------------------
Any of the following forms, the one closest to the fence wins:

    <!-- readme-check: skip needs a certificate in certasstring -->
    ```lua
    ...
    ```

    ```lua skip: listens on a TCP port
    ...
    ```

    ```lua
    -- readme-check: skip needs a running server
    ...
    ```

`-- readme-check: run` forces execution of a block that the heuristics below
would otherwise skip.

A block that needs a newer library than the one installed declares it, so the
difference between "not supported here" and "broken" stays visible:

    <!-- readme-check: requires openssl>=1.1.1 -->

Such a block is skipped, with both versions named, when the installed library
is older.  On LibreSSL -- whose version numbers are not comparable with
OpenSSL's -- the block still runs, but a failure is reported as unverified
instead of failed, because the requirement says nothing either way.

Automatic skip heuristics (disable with --no-auto-skip): network connections
(bio.connect, bio.accept, :connect()), stdin reads (io.read, io.stdin) and
endless loops (while 1 do, while true do).

Usage
-----
    luajit .github/shell/check_readme.lua [OPTIONS] [README.md]

Options
    -h, --help           Show this help message
    -v, --verbose        Show per-block globals, output and skip origin
    --syntax             Only syntax-check the blocks (no execution)
    --exec               Require execution (fails if openssl.so is not loadable)
    --isolated           Run every block in a fresh environment (no state reuse)
    --strict             Skips must be declared in the document; warnings fail
    --no-auto-skip       Do not apply the automatic skip heuristics
    --timeout=SEC        Per-block execution budget in seconds (default: 10)
    --show-output        Echo what the example prints
    --filter=PATTERN     Only consider blocks whose heading contains PATTERN
    --list               List the blocks and their verdict without running them

Exit codes
    0  all executed examples passed
    1  an example failed, or a --strict violation was found
    2  unusable input (missing file, unbalanced code fence)

Dependencies: Lua standard library only (Lua 5.1+ / LuaJIT 2.x).
]]

local unpack = unpack or table.unpack

----------------------------------------------------------------------------
-- Configuration and command line
----------------------------------------------------------------------------

local config = {
	path = "README.md",
	mode = "auto", -- auto | syntax | exec
	isolated = false,
	strict = false,
	auto_skip = true,
	verbose = false,
	show_output = false,
	timeout = 10,
	filter = nil,
	list = false,
}

-- ANSI colors, kept identical to analyze_ldoc.lua for a consistent CI log
local colors = {
	reset = "\27[0m",
	red = "\27[31m",
	green = "\27[32m",
	yellow = "\27[33m",
	blue = "\27[34m",
	magenta = "\27[35m",
	cyan = "\27[36m",
	bold = "\27[1m",
}

local function printf(fmt, ...)
	print(string.format(fmt, ...))
end

local function colored(color, text)
	return colors[color] .. text .. colors.reset
end

local function show_help()
	printf("README.md example checker")
	printf("Usage: check_readme.lua [OPTIONS] [README.md]")
	printf("")
	printf("Options:")
	printf("  -h, --help           Show this help message")
	printf("  -v, --verbose        Show per-block globals, output and skip origin")
	printf("  --syntax             Only syntax-check the blocks (no execution)")
	printf("  --exec               Require execution (fails without openssl.so)")
	printf("  --isolated           Run every block in a fresh environment")
	printf("  --strict             Non-executed blocks must be declared in the document")
	printf("  --no-auto-skip       Do not apply the automatic skip heuristics")
	printf("  --timeout=SEC        Per-block execution budget (default: 10)")
	printf("  --show-output        Echo what the example prints")
	printf("  --filter=PATTERN     Only check blocks whose heading contains PATTERN")
	printf("  --list               List the blocks without running them")
	printf("")
	printf("Exit codes: 0 ok, 1 example failed or strict violation, 2 bad input")
	printf("")
	printf("Examples:")
	printf("  luajit check_readme.lua                    # check ./README.md")
	printf("  luajit check_readme.lua --syntax           # no openssl.so needed")
	printf("  luajit check_readme.lua -v --strict")
	printf("  luajit check_readme.lua --filter='Example 8'")
end

local function parse_args(args)
	local positional, i = {}, 1
	while i <= #args do
		local arg = args[i]
		if arg == "-h" or arg == "--help" then
			show_help()
			os.exit(0)
		elseif arg == "-v" or arg == "--verbose" then
			config.verbose = true
		elseif arg == "--syntax" then
			config.mode = "syntax"
		elseif arg == "--exec" then
			config.mode = "exec"
		elseif arg == "--isolated" then
			config.isolated = true
		elseif arg == "--strict" then
			config.strict = true
		elseif arg == "--no-auto-skip" then
			config.auto_skip = false
		elseif arg == "--show-output" then
			config.show_output = true
		elseif arg == "--list" then
			config.list = true
		elseif arg:match("^%-%-timeout=") then
			local value = arg:match("^%-%-timeout=(.+)$")
			local seconds = tonumber(value)
			if not seconds or seconds <= 0 then
				printf(colored("red", "Error: invalid --timeout value '%s'"), value)
				os.exit(2)
			end
			config.timeout = seconds
		elseif arg:match("^%-%-filter=") then
			config.filter = arg:match("^%-%-filter=(.+)$")
		elseif arg:sub(1, 1) == "-" then
			printf(colored("red", "Unknown option: %s"), arg)
			show_help()
			os.exit(2)
		else
			positional[#positional + 1] = arg
		end
		i = i + 1
	end
	if positional[1] then
		config.path = positional[1]
	end
	return config.path
end

----------------------------------------------------------------------------
-- Small utilities
----------------------------------------------------------------------------

local function trim(s)
	return (s:gsub("^%s*(.-)%s*$", "%1"))
end

local function sorted_keys(t)
	local keys = {}
	for k in pairs(t) do
		keys[#keys + 1] = k
	end
	table.sort(keys)
	return keys
end

-- Split into lines, dropping a trailing CR so CRLF documents behave.
local function split_lines(text)
	local lines, pos, total = {}, 1, #text
	while pos <= total do
		local nl = text:find("\n", pos, true)
		local line
		if nl then
			line = text:sub(pos, nl - 1)
			pos = nl + 1
		else
			line = text:sub(pos)
			pos = total + 1
		end
		lines[#lines + 1] = (line:gsub("\r$", ""))
	end
	return lines
end

-- Remove the indentation introduced by an indented fence (lists, quotes).
local function strip_indent(line, indent)
	if indent == "" then
		return line
	end
	local matched = 0
	while matched < #indent and matched < #line do
		local a = line:sub(matched + 1, matched + 1)
		if a == indent:sub(matched + 1, matched + 1) and (a == " " or a == "\t") then
			matched = matched + 1
		else
			break
		end
	end
	return line:sub(matched + 1)
end

-- Cross-version load(): Lua 5.2+ and LuaJIT accept (chunk, name, mode, env).
local HAS_LOAD_ENV = pcall(function()
	local f = load("return true", "=probe", "t", {})
	return f ~= nil and f() == true
end)

local function load_with_env(chunk, name, env)
	if HAS_LOAD_ENV then
		return load(chunk, name, "t", env or _G)
	end
	local f, err = loadstring(chunk, name)
	if f and env then
		setfenv(f, env)
	end
	return f, err
end

----------------------------------------------------------------------------
-- Markdown fence extraction
----------------------------------------------------------------------------

-- Look for an HTML comment marker in the lines immediately above a fence.
local function find_marker(lines, fence_index)
	for back = 1, 3 do
		local line = lines[fence_index - back]
		if not line then
			break
		end
		if trim(line) ~= "" then
			local inner = line:match("<!%-%-%s*readme%-check:%s*(.-)%s*%-%->")
			if inner then
				return inner
			end
			-- A non-empty line that is not a marker means prose: stop looking.
			break
		end
	end
	return nil
end

-- Parse a directive payload ("skip because ..." / "run") into action+reason.
local function parse_directive(text)
	if not text then
		return nil
	end
	local action, reason = text:match("^(%S+)%s*(.-)$")
	if not action then
		return nil
	end
	-- Accept both the bare and the colon-suffixed spelling: `skip: reason`
	-- on a fence info string would otherwise leave the colon glued to the verb.
	action = action:lower():gsub(":$", "")
	reason = trim(reason or ""):gsub("^:%s*", "")
	if action ~= "skip" and action ~= "run" and action ~= "ignore" then
		return nil
	end
	if reason == "" then
		reason = nil
	end
	return action, reason
end

-- Harvest a `-- readme-check: ...` directive from the leading comment lines.
local function find_code_directive(code)
	for line in (code .. "\n"):gmatch("([^\n]*)\n") do
		local payload = line:match("^%s*%-%-%s*readme%-check:%s*(.-)%s*$")
		if payload then
			return payload
		end
		if trim(line) ~= "" and not line:match("^%s*%-%-") then
			break
		end
	end
	return nil
end

-- Collect the `requires <lib><op><version>` payload from whichever of the
-- three directive sites carries it.  Kept separate from parse_directive:
-- a requirement says what a block needs, not whether to run it.
local function find_requirement(block)
	-- A fixed-size list, not ipairs: find_code_directive() returns nil for a
	-- block that does not start with a comment, and ipairs would stop there
	-- before ever looking at the HTML marker.
	local sources = { block.info_rest, find_code_directive(block.code), block.marker }
	for i = 1, 3 do
		local text = sources[i]
		local payload = text and text:match("^%s*requires%s+(.+)$")
		if payload then
			return trim(payload)
		end
	end
	return nil
end

----------------------------------------------------------------------------
-- Library requirements
--
-- An example that needs a newer library than the one that happens to be
-- installed is not a broken example, and failing it teaches the reader the
-- wrong lesson.  Declaring the requirement in the document keeps the
-- distinction visible:
--
--     <!-- readme-check: requires openssl>=1.1.1 -->
--     ```lua
--     ...
--     ```
--
-- Too old  -> skipped, with the versions named in the reason.
-- LibreSSL -> executed, but a failure is reported as a skip rather than a
--             FAIL: its version numbers are not comparable with OpenSSL's,
--             so the requirement says nothing about whether the code works.
----------------------------------------------------------------------------

local runtime = { text = nil, numbers = nil, is_libressl = false, probed = false }

-- First three numeric components of the runtime library, read out of the text
-- reported by openssl.version() ("OpenSSL 1.0.2v-dev 17 Feb 2023").  Parsing
-- the text avoids depending on openssl.version_ge, which not every branch of
-- this repository provides.
local function probe_runtime()
	if runtime.probed then
		return runtime
	end
	runtime.probed = true

	local ok, mod = pcall(require, "openssl")
	if not ok or type(mod) ~= "table" then
		return runtime
	end
	local okv, _, _, text = pcall(mod.version)
	if not okv or type(text) ~= "string" then
		return runtime
	end

	runtime.text = text
	runtime.is_libressl = text:find("LibreSSL", 1, true) ~= nil

	local numbers = {}
	for digits in text:gmatch("%d+") do
		numbers[#numbers + 1] = tonumber(digits)
		if #numbers == 3 then
			break
		end
	end
	runtime.numbers = numbers
	return runtime
end

local function compare_numbers(a, b)
	for i = 1, math.max(#a, #b) do
		local x, y = a[i] or 0, b[i] or 0
		if x ~= y then
			return x < y and -1 or 1
		end
	end
	return 0
end

-- Decide whether `spec` ("openssl>=1.1.1") holds for this library.
-- Returns "met" | "unmet" | "unknown" | "invalid", plus a reason.
local function check_requirement(spec)
	local lib, op, want = spec:match("^(%a[%w_]*)%s*([<>=]+)%s*([%w%.%-]+)$")
	if not lib then
		return "invalid", string.format("cannot parse requirement %q", spec)
	end
	if lib:lower() ~= "openssl" then
		return "invalid", string.format("unknown library %q in requirement", lib)
	end

	local info = probe_runtime()
	if not info.text then
		return "unknown", string.format("%s unverified: cannot read the library version", spec)
	end
	-- LibreSSL reports numbers numerically larger than 1.1.1 while not being
	-- version compatible with OpenSSL: never compare the two.
	if info.is_libressl then
		return "unknown", string.format(
			"%s unverified: runtime is LibreSSL (%s)", spec, info.text)
	end

	local want_numbers = {}
	for digits in want:gmatch("%d+") do
		want_numbers[#want_numbers + 1] = tonumber(digits)
	end
	local cmp = compare_numbers(info.numbers, want_numbers)
	local satisfied =
		(op:find(">=", 1, true) and cmp >= 0) or
		(op:find("<=", 1, true) and cmp <= 0) or
		(op == "==" and cmp == 0) or
		(op == "=" and cmp == 0) or
		(op == ">" and cmp > 0) or
		(op == "<" and cmp < 0)

	if satisfied then
		return "met", nil
	end
	return "unmet", string.format("requires %s, runtime is %s", spec, info.text)
end

local function extract_blocks(text)
	local lines = split_lines(text)
	local blocks, errors = {}, {}
	local heading = "(top of document)"
	local i = 1

	while i <= #lines do
		local line = lines[i]

		local hashes, title = line:match("^(#+)%s+(.-)%s*$")
		if hashes then
			heading = title
		end

		local indent, fence = line:match("^([ \t]*)(`+)[^`]*$")
		if not (fence and #fence >= 3) then
			indent, fence = line:match("^([ \t]*)(~+)")
			if not (fence and #fence >= 3) then
				indent, fence = nil, nil
			end
		end

		if fence then
			local info = trim(line:sub(#indent + #fence + 1))
			local fence_char = fence:sub(1, 1)
			local body, j, closed = {}, i + 1, false
			while j <= #lines do
				local closing = lines[j]:match("^[ \t]*(`+)%s*$") or lines[j]:match("^[ \t]*(~+)%s*$")
				if closing and closing:sub(1, 1) == fence_char and #closing >= #fence then
					closed = true
					break
				end
				body[#body + 1] = strip_indent(lines[j], indent)
				j = j + 1
			end

			local lang = (info:match("^(%S*)") or ""):lower()
			blocks[#blocks + 1] = {
				index = #blocks + 1,
				lang = lang,
				info = info,
				info_rest = trim(info:sub(#lang + 1)),
				code = table.concat(body, "\n"),
				start_line = i,
				end_line = closed and j or #lines,
				heading = heading,
				marker = find_marker(lines, i),
			}

			if not closed then
				errors[#errors + 1] = string.format("unclosed code fence opened at line %d", i)
				i = #lines + 1
			else
				i = j + 1
			end
		else
			i = i + 1
		end
	end

	return blocks, errors
end

----------------------------------------------------------------------------
-- Classification
----------------------------------------------------------------------------

-- Only the patterns that cannot possibly run unattended.
local AUTO_SKIP_RULES = {
	{ pattern = "bio%.connect%s*%(", reason = "opens a real TCP connection" },
	{ pattern = "bio%.accept%s*%(", reason = "listens on a TCP port" },
	{ pattern = ":connect%s*%(%s*%)", reason = "performs a TLS handshake" },
	{ pattern = "io%.read%s*%(", reason = "reads from stdin" },
	{ pattern = "io%.stdin", reason = "reads from stdin" },
	{ pattern = "while%s+1%s+do", reason = "loops forever (server example)" },
	{ pattern = "while%s+true%s+do", reason = "loops forever" },
}

local function is_lua_lang(lang)
	return lang == "lua" or lang == "luajit" or lang:match("^lua%d+%.?%d*$") ~= nil
end

-- Decide what to do with one block: kind is "run" or "skip".
-- Returns kind, reason, origin ("declared" | "auto").
local function classify(block)
	local action, reason = parse_directive(block.info_rest)
	if not action then
		action, reason = parse_directive(find_code_directive(block.code))
	end
	if not action then
		action, reason = parse_directive(block.marker)
	end

	if action == "run" then
		return "run", nil, "declared"
	end
	if action == "skip" or action == "ignore" then
		return "skip", reason or "declared in the document", "declared"
	end

	if trim(block.code) == "" then
		return "skip", "empty block", "auto"
	end

	if config.auto_skip then
		for _, rule in ipairs(AUTO_SKIP_RULES) do
			if block.code:find(rule.pattern) then
				return "skip", rule.reason, "auto"
			end
		end
	end

	return "run", nil
end

----------------------------------------------------------------------------
-- Sandboxed environment
----------------------------------------------------------------------------

-- Globals provided by the Lua runtime: not worth reporting in verbose mode.
local QUIET_GLOBALS = {
	_G = true, _VERSION = true, arg = true, assert = true, bit = true,
	coroutine = true, debug = true, error = true, getmetatable = true,
	ipairs = true, jit = true, load = true, loadstring = true, math = true,
	next = true, os = true, pairs = true, pcall = true, print = true,
	rawequal = true, rawget = true, rawlen = true, rawset = true,
	require = true, select = true, setmetatable = true, string = true,
	table = true, tonumber = true, tostring = true, type = true,
	unpack = true, utf8 = true, xpcall = true,
}

-- Build the environment used to run the examples.
--
-- Globals assigned by an example live in `store`, so a later block can reuse
-- them: that is how a reader consumes the document top-to-bottom.  The
-- metatable records reads, which lets verbose mode tell whether a block
-- silently depends on an earlier block or on host globals.
local function new_sandbox()
	local sandbox = {
		store = {},
		owner = {},
		current = "?",
		access = { assigned = {}, from_readme = {}, from_globals = {} },
		output = {},
		output_lines = 0,
	}

	local function print_sink(...)
		local parts = {}
		for k = 1, select("#", ...) do
			parts[#parts + 1] = tostring((select(k, ...)))
		end
		local text = table.concat(parts, "\t")
		if sandbox.output_lines < 200 then
			sandbox.output[#sandbox.output + 1] = text
			sandbox.output_lines = sandbox.output_lines + 1
		end
		if config.show_output then
			printf("%s %s", colored("cyan", "      |"), text)
		end
	end
	sandbox.print_sink = print_sink

	sandbox.env = setmetatable({}, {
		__index = function(_, key)
			local value = sandbox.store[key]
			if value ~= nil then
				sandbox.access.from_readme[key] = sandbox.owner[key] or "?"
				return value
			end
			if key == "print" then
				return print_sink
			end
			value = _G[key]
			if value ~= nil and not QUIET_GLOBALS[key] then
				sandbox.access.from_globals[key] = true
			end
			return value
		end,
		__newindex = function(_, key, value)
			sandbox.store[key] = value
			sandbox.owner[key] = sandbox.current
			sandbox.access.assigned[key] = true
		end,
	})

	-- Called before each block: reset the per-block observation state.
	function sandbox.begin(label)
		sandbox.current = label
		sandbox.access = { assigned = {}, from_readme = {}, from_globals = {} }
		sandbox.output = {}
		sandbox.output_lines = 0
		if config.isolated then
			sandbox.store = {}
			sandbox.owner = {}
		end
	end

	return sandbox
end

-- Execute a chunk while watching the clock, so a runaway example cannot hang
-- CI.  Blocking I/O inside C is not interruptible, which is exactly why such
-- blocks are skipped up front.
--
-- Note the jit.off(): a LuaJIT trace compiled from a tight loop never calls the
-- count hook, so without turning the JIT off first the guard below would never
-- fire and `while true do end` would spin forever.  Correctness beats speed in
-- a checker.
local function guarded_call(fn, budget)
	if not (debug and debug.sethook) then
		return pcall(fn)
	end
	if jit and jit.off then
		jit.off()
	end
	local started = os.clock()
	local function hook()
		if os.clock() - started > budget then
			error(string.format("exceeded the %.1fs execution budget (endless loop?)", budget), 0)
		end
	end
	debug.sethook(hook, "", 10000)
	local results = { pcall(fn) }
	debug.sethook()
	return unpack(results)
end

----------------------------------------------------------------------------
-- Runner
----------------------------------------------------------------------------

local module_state = { cached = nil, describe = nil }

local function module_loadable()
	if module_state.cached ~= nil then
		return module_state.cached
	end
	local ok, mod = pcall(require, "openssl")
	module_state.cached = ok and mod ~= nil
	if ok and mod then
		local okv, a, b, c = pcall(mod.version)
		if okv then
			module_state.describe = string.format("lua-openssl %s, openssl %s, %s",
				tostring(a), tostring(c), tostring(b))
		end
	end
	return module_state.cached
end

local function label_of(block)
	return string.format("%s (L%d)", block.heading, block.start_line)
end

local function run_block(block, sandbox, mode)
	-- Pad the chunk with the empty lines that precede it in the document, so
	-- that error line numbers are absolute file lines and a reader can jump
	-- straight to the offending line.
	local source = string.rep("\n", block.start_line) .. block.code
	local chunkname = "@" .. config.path
	local chunk, err = load_with_env(source, chunkname, (mode == "exec") and sandbox.env or nil)
	if not chunk then
		return false, "syntax error: " .. tostring(err)
	end
	if mode == "syntax" then
		return true
	end
	return guarded_call(chunk, config.timeout)
end

local function describe_access(sandbox)
	local extra = {}

	local assigned = sorted_keys(sandbox.access.assigned)
	if #assigned > 0 then
		extra[#extra + 1] = "defines " .. table.concat(assigned, ",")
	end

	-- Only names inherited from *earlier* blocks count as reuse; a block
	-- reading back its own globals is just normal script behaviour.
	local shared = {}
	for name, where in pairs(sandbox.access.from_readme) do
		if where ~= sandbox.current then
			shared[#shared + 1] = string.format("%s(%s)", name, where)
		end
	end
	table.sort(shared)
	if #shared > 0 then
		extra[#extra + 1] = "reuses " .. table.concat(shared, ",")
	end

	local host = sorted_keys(sandbox.access.from_globals)
	if #host > 0 then
		extra[#extra + 1] = "host globals " .. table.concat(host, ",")
	end

	return #extra > 0 and table.concat(extra, "; ") or nil
end

local function main()
	local path = parse_args(arg)

	local file = io.open(path, "r")
	if not file then
		printf(colored("red", "Error: cannot open %s"), path)
		os.exit(2)
	end
	local text = file:read("*a")
	file:close()

	printf(colored("bold", "README example checker"))
	printf("Document: %s", path)

	local blocks, errors = extract_blocks(text)
	if #errors > 0 then
		for _, message in ipairs(errors) do
			printf(colored("red", "Structure error: %s"), message)
		end
		os.exit(2)
	end
	if #blocks == 0 then
		printf(colored("red", "Error: no fenced code block found in %s"), path)
		os.exit(2)
	end

	-- Resolve the execution mode.
	local mode = config.mode
	if mode == "auto" then
		if module_loadable() then
			mode = "exec"
		else
			mode = "syntax"
			printf(colored("yellow", "Note: 'require(\"openssl\")' failed, syntax check only"))
			printf(colored("yellow", "      run 'make' first to also execute the examples"))
		end
	elseif mode == "exec" and not module_loadable() then
		printf(colored("red", "Error: --exec requested but 'require(\"openssl\")' failed"))
		printf(colored("red", "       build the module first (make) or run with --syntax"))
		os.exit(1)
	end
	printf("Mode: %s%s", mode,
		(mode == "exec" and module_state.describe) and ("  (" .. module_state.describe .. ")") or "")
	printf("")

	-- A syntax run compiles the blocks but never calls them: the counts end up
	-- identical to a full run, the claim does not.  Every user-facing wording
	-- below is derived from `action` so the summary cannot overstate what was
	-- verified.
	local action = (mode == "syntax") and "Compiled" or "Executed"

	local sandbox = (mode == "exec") and new_sandbox() or nil

	local stats = {
		blocks = #blocks,
		lua_blocks = 0,
		considered = 0,
		executed = 0,
		passed = 0,
		failed = 0,
		skipped = 0,
		skipped_declared = 0,
		skipped_auto = 0,
		ignored = {},
		failures = {},
		warnings = {},
	}

	for _, block in ipairs(blocks) do
		if is_lua_lang(block.lang) then
			stats.lua_blocks = stats.lua_blocks + 1
		else
			local key = block.lang == "" and "(untagged)" or block.lang
			stats.ignored[key] = (stats.ignored[key] or 0) + 1
		end
	end

	-- --filter narrows the report only: the blocks above a match still run, so
	-- the shared state an example depends on is always established (otherwise
	-- --filter would report false failures for snippets that reuse a variable).
	local position = 0
	for _, block in ipairs(blocks) do
		if is_lua_lang(block.lang) then
			position = position + 1
			local label = label_of(block)
			local shown = not config.filter or label:lower():find(config.filter:lower(), 1, true)

			stats.considered = stats.considered + 1
			local kind, reason, origin = classify(block)
			-- A requirement is advisory metadata about the library, not a
			-- verdict on the snippet, so it is evaluated separately from
			-- classify() and only gates execution.
			local spec = find_requirement(block)
			local req_status, req_reason
			if spec then
				req_status, req_reason = check_requirement(spec)
				if req_status == "invalid" then
					stats.warnings[#stats.warnings + 1] =
						string.format("L%d %s", block.start_line, req_reason)
					req_status = "met"
				end
			end
			local verdict, detail, color

			if kind == "skip" then
				verdict, detail = "SKIP", reason
				stats.skipped = stats.skipped + 1
				if origin == "auto" then
					stats.skipped_auto = stats.skipped_auto + 1
					color = "yellow"
				else
					stats.skipped_declared = stats.skipped_declared + 1
					color = "blue"
				end
			elseif req_status == "unmet" then
				verdict, detail, color = "SKIP", req_reason, "blue"
				stats.skipped = stats.skipped + 1
				stats.skipped_declared = stats.skipped_declared + 1
			elseif config.list then
				verdict = "WOULD-RUN"
				color = "green"
			else
				-- Counted in both modes: this is how many blocks reached
				-- run_block(), which only differs in what it does with them.
				stats.executed = stats.executed + 1
				local block_label = string.format("%s:%d", path, block.start_line)
				if sandbox then
					sandbox.begin(block_label)
				end
				local ok, err = run_block(block, sandbox, mode)
				if ok then
					verdict, color = "PASS", "green"
					stats.passed = stats.passed + 1
					if config.verbose and sandbox then
						detail = describe_access(sandbox)
					end
				elseif req_status == "unknown" then
					-- The requirement could not be evaluated (LibreSSL), so a
					-- failure says nothing about the snippet being wrong.
					-- Report it, but do not blame the document.
					verdict, color = "SKIP", "yellow"
					stats.skipped = stats.skipped + 1
					stats.skipped_declared = stats.skipped_declared + 1
					detail = string.format("%s; it failed with: %s", req_reason, tostring(err))
					stats.warnings[#stats.warnings + 1] = string.format(
						"L%d could not be verified: %s", block.start_line, req_reason)
				else
					verdict, color = "FAIL", "red"
					stats.failed = stats.failed + 1
					detail = tostring(err)
					stats.failures[#stats.failures + 1] = {
						line = block.start_line,
						label = label,
						message = detail,
					}
				end
			end

			-- A filtered-out failure still breaks the document, so it is
			-- always shown; everything else honours the filter.
			if shown or verdict == "FAIL" then
				printf("[%2d/%2d] %s L%-4d %-4s %s%s",
					position, stats.lua_blocks,
					colored(color, string.format("%-9s", verdict)),
					block.start_line, block.lang,
					label,
					detail and ("  " .. detail) or "")

				if verdict == "FAIL" then
					printf("         %s", colored("yellow",
						"hint: a fragment that needs ambient state must be marked with"))
					printf("         %s", colored("yellow",
						"      <!-- readme-check: skip <reason> -->   right above the fence"))
				end
			end

			if verdict == "SKIP" and origin == "auto" and config.strict then
				stats.warnings[#stats.warnings + 1] = string.format(
					"L%d auto-skipped (%s) without an explicit marker", block.start_line, reason)
			end
		end
	end

	------------------------------------------------------------------
	-- Summary
	------------------------------------------------------------------
	printf(colored("bold", "\n" .. string.rep("=", 60)))
	printf(colored("bold", "SUMMARY"))
	printf(colored("bold", string.rep("=", 60)))
	printf("Fenced blocks        : %d", stats.blocks)
	printf("Lua blocks           : %d (checked: %d)", stats.lua_blocks, stats.considered)
	printf("%-20s : %d", action, stats.executed)
	printf(colored(stats.passed > 0 and "green" or "reset", "  passed             : %d"), stats.passed)
	printf(colored(stats.failed > 0 and "red" or "reset", "  failed             : %d"), stats.failed)
	printf(colored("yellow", "Skipped              : %d (declared: %d, automatic: %d)"),
		stats.skipped, stats.skipped_declared, stats.skipped_auto)

	local ignored = {}
	for _, key in ipairs(sorted_keys(stats.ignored)) do
		ignored[#ignored + 1] = string.format("%s=%d", key, stats.ignored[key])
	end
	if #ignored > 0 then
		printf("Ignored non-Lua      : %s", table.concat(ignored, ", "))
	end

	if stats.failed > 0 then
		printf(colored("red", "\nFAILED EXAMPLES:"))
		for _, failure in ipairs(stats.failures) do
			printf(colored("red", "  L%d %s"), failure.line, failure.label)
			printf(colored("red", "    %s"), failure.message)
		end
	end

	if #stats.warnings > 0 then
		printf(colored("yellow", "\nWARNINGS:"))
		for _, warning in ipairs(stats.warnings) do
			printf(colored("yellow", "  %s"), warning)
		end
	end

	if config.list then
		printf(colored("yellow", "\n--list was given, nothing was executed"))
		os.exit(0)
	end

	if stats.failed > 0 then
		printf(colored("red", "\nREADME examples are broken, please fix them."))
		os.exit(1)
	elseif config.strict and (#stats.warnings > 0 or stats.skipped_auto > 0) then
		printf(colored("yellow", "\nStrict mode: declare every non-executed example in the document."))
		os.exit(1)
	else
		printf(colored("green", "\nAll checked README examples " ..
			(mode == "syntax" and "compile." or "passed.")))
		os.exit(0)
	end
end

main()
