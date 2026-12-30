-- Embedded, isolated Lua 5.3 helper for Rust-CheatEngine-MCP (XoRLiO - https://xorlio.net)
-- Loaded once into global table __ce_mcp_internal without polluting other globals.

local M = {}

local function escape_str(s)
    local replacements = {
        ['"']  = '\\"',
        ['\\'] = '\\\\',
        ['\b'] = '\\b',
        ['\f'] = '\\f',
        ['\n'] = '\\n',
        ['\r'] = '\\r',
        ['\t'] = '\\t',
    }
    return (s:gsub('[%z\1-\31\\"]', function(c)
        return replacements[c] or string.format('\\u%04x', c:byte())
    end))
end

local function is_array(t)
    local max = 0
    local count = 0
    for k in pairs(t) do
        if type(k) ~= "number" or k <= 0 or k == math.huge or math.floor(k) ~= k then
            return false, 0
        end
        if k > max then max = k end
        count = count + 1
    end
    return max == count, max
end

local function json_encode(v, depth)
    depth = depth or 0
    if depth > 32 then return '"<max_depth>"' end
    local tv = type(v)
    if v == nil then
        return "null"
    elseif tv == "boolean" then
        return v and "true" or "false"
    elseif tv == "number" then
        if v ~= v or v == math.huge or v == -math.huge then
            return "null"
        end
        if math.type and math.type(v) == "integer" then
            return tostring(v)
        end
        return string.format("%.17g", v)
    elseif tv == "string" then
        return '"' .. escape_str(v) .. '"'
    elseif tv == "table" then
        local arr, len = is_array(v)
        if arr and len > 0 then
            local parts = {}
            for i = 1, len do
                parts[i] = json_encode(v[i], depth + 1)
            end
            return "[" .. table.concat(parts, ",") .. "]"
        elseif next(v) == nil then
            return "{}"
        else
            local parts = {}
            for k, val in pairs(v) do
                parts[#parts + 1] = '"' .. escape_str(tostring(k)) .. '":' .. json_encode(val, depth + 1)
            end
            return "{" .. table.concat(parts, ",") .. "}"
        end
    else
        return '"' .. escape_str(tostring(v)) .. '"'
    end
end

-- Minimal RFC 8259 JSON decoder with nesting cap and UTF-16 surrogate pair support
local function json_decode(str)
    if type(str) ~= "string" or str == "" then return {} end
    local pos = 1
    local len = #str
    local MAX_DEPTH = 64

    local function skip_ws()
        local _, e = str:find("^[ \t\r\n]+", pos)
        if e then pos = e + 1 end
    end

    local parse_value

    local function parse_string()
        pos = pos + 1 -- skip opening quote
        local out = {}
        while pos <= len do
            local c = str:sub(pos, pos)
            if c == '"' then
                pos = pos + 1
                return table.concat(out)
            elseif c == '\\' then
                pos = pos + 1
                if pos > len then error("unterminated escape sequence") end
                local esc = str:sub(pos, pos)
                pos = pos + 1
                if esc == '"' or esc == '\\' or esc == '/' then out[#out + 1] = esc
                elseif esc == 'b' then out[#out + 1] = '\b'
                elseif esc == 'f' then out[#out + 1] = '\f'
                elseif esc == 'n' then out[#out + 1] = '\n'
                elseif esc == 'r' then out[#out + 1] = '\r'
                elseif esc == 't' then out[#out + 1] = '\t'
                elseif esc == 'u' then
                    local hex = str:sub(pos, pos + 3)
                    if #hex < 4 then error("incomplete \\u escape") end
                    pos = pos + 4
                    local code = tonumber(hex, 16)
                    if not code then error("invalid \\u escape: " .. hex) end
                    -- Decode UTF-16 surrogate pair into a single Unicode scalar value
                    if code >= 0xD800 and code <= 0xDBFF and str:sub(pos, pos + 1) == "\\u" then
                        local lo_hex = str:sub(pos + 2, pos + 5)
                        local lo = tonumber(lo_hex, 16)
                        if lo and lo >= 0xDC00 and lo <= 0xDFFF then
                            pos = pos + 6
                            code = 0x10000 + ((code - 0xD800) * 0x400) + (lo - 0xDC00)
                        end
                    end
                    if utf8 and utf8.char and (code < 0xD800 or code > 0xDFFF) then
                        out[#out + 1] = utf8.char(code)
                    elseif code < 128 then
                        out[#out + 1] = string.char(code)
                    else
                        out[#out + 1] = "?"
                    end
                else
                    out[#out + 1] = esc
                end
            else
                out[#out + 1] = c
                pos = pos + 1
            end
        end
        error("unterminated JSON string")
    end

    local function parse_number()
        local s, e = str:find("^-?%d+%.?%d*[eE]?[+-]?%d*", pos)
        if not s then error("invalid JSON number at " .. pos) end
        local n = tonumber(str:sub(s, e))
        if n == nil then error("invalid JSON number syntax at " .. pos) end
        pos = e + 1
        return n
    end

    local function parse_array(depth)
        pos = pos + 1
        local arr = {}
        skip_ws()
        if str:sub(pos, pos) == ']' then
            pos = pos + 1
            return arr
        end
        while true do
            skip_ws()
            arr[#arr + 1] = parse_value(depth + 1)
            skip_ws()
            local c = str:sub(pos, pos)
            if c == ']' then
                pos = pos + 1
                return arr
            elseif c == ',' then
                pos = pos + 1
            else
                error("expected ',' or ']' in array at " .. pos)
            end
        end
    end

    local function parse_object(depth)
        pos = pos + 1
        local obj = {}
        skip_ws()
        if str:sub(pos, pos) == '}' then
            pos = pos + 1
            return obj
        end
        while true do
            skip_ws()
            if str:sub(pos, pos) ~= '"' then error("expected string key at " .. pos) end
            local k = parse_string()
            skip_ws()
            if str:sub(pos, pos) ~= ':' then error("expected ':' at " .. pos) end
            pos = pos + 1
            skip_ws()
            obj[k] = parse_value(depth + 1)
            skip_ws()
            local c = str:sub(pos, pos)
            if c == '}' then
                pos = pos + 1
                return obj
            elseif c == ',' then
                pos = pos + 1
            else
                error("expected ',' or '}' in object at " .. pos)
            end
        end
    end

    parse_value = function(depth)
        depth = depth or 0
        if depth > MAX_DEPTH then error("JSON nesting too deep") end
        skip_ws()
        local c = str:sub(pos, pos)
        if c == '"' then return parse_string()
        elseif c == '{' then return parse_object(depth)
        elseif c == '[' then return parse_array(depth)
        elseif c == 't' and str:sub(pos, pos + 3) == 'true' then pos = pos + 4; return true
        elseif c == 'f' and str:sub(pos, pos + 4) == 'false' then pos = pos + 5; return false
        elseif c == 'n' and str:sub(pos, pos + 3) == 'null' then pos = pos + 4; return nil
        else return parse_number() end
    end

    return parse_value(0)
end

local function to_hex(n)
    if type(n) ~= "number" then return nil end
    if math.type and math.type(n) == "integer" then
        return string.format("0x%X", n)
    end
    return string.format("0x%X", math.floor(n))
end

local function parse_addr(v)
    if type(v) == "number" then return v end
    if type(v) == "string" then
        local trimmed = v:match("^%s*(.-)%s*$")
        local hex = trimmed:match("^0[xX](%x+)$")
        if hex then return tonumber(hex, 16) end
        return tonumber(trimmed, 10)
    end
    return nil
end

M.json_encode = json_encode
M.json_decode = json_decode
M.to_hex = to_hex
M.parse_addr = parse_addr

local handlers = {}

handlers.ping = function(_params)
    local pid = 0
    if getOpenedProcessID then
        local ok, v = pcall(getOpenedProcessID)
        if ok and type(v) == "number" then pid = v end
    end
    local ce_ver = nil
    if getCEVersion then
        local ok, v = pcall(getCEVersion)
        if ok then ce_ver = v end
    end
    return {
        success = true,
        lua_version = _VERSION,
        ce_version = ce_ver,
        attached_pid = pid,
    }
end

handlers.evaluate_lua = function(params)
    local code = params and params.code
    if type(code) ~= "string" or code == "" then
        return {
            success = false,
            error_code = "INVALID_PARAMS",
            error = "Missing or empty 'code' parameter",
            hint = "Provide a non-empty Lua code string in 'code'",
        }
    end
    local fn, load_err = load(code, "ce_mcp_eval", "t")
    if not fn then
        return {
            success = false,
            error_code = "LUA_ERROR",
            error = tostring(load_err),
        }
    end
    local err_handler = (debug and debug.traceback) or tostring
    local packed = table.pack(xpcall(fn, err_handler))
    if not packed[1] then
        return {
            success = false,
            error_code = "LUA_ERROR",
            error = tostring(packed[2]),
        }
    end
    if packed.n <= 1 then
        return { success = true, result = nil }
    elseif packed.n == 2 then
        local out = { success = true, result = packed[2] }
        if type(packed[2]) == "number" and math.type and math.type(packed[2]) == "integer" then
            out.result_hex = to_hex(packed[2])
        end
        return out
    else
        local values = {}
        for i = 2, packed.n do
            values[#values + 1] = packed[i]
        end
        return { success = true, result = values }
    end
end

handlers.open_process = function(params)
    if not openProcess then
        return { success = false, error_code = "INTERNAL_ERROR", error = "openProcess unavailable" }
    end
    local target = params and (params.process or params.pid or params.name)
    if target == nil then
        return { success = false, error_code = "INVALID_PARAMS", error = "Missing 'process' parameter" }
    end
    openProcess(target)
    local pid = (getOpenedProcessID and getOpenedProcessID()) or 0
    if pid == 0 then
        return {
            success = false,
            error_code = "NO_PROCESS",
            error = "Failed to open process: " .. tostring(target),
            hint = "Verify the process name or PID exists and CE has permission to open it",
        }
    end
    return { success = true, pid = pid }
end

-- Helper state for persistent scans and structures
local persistent_scans = {}
local default_scan_id = "__default__"

local function map_vartype(vt)
    local t = tostring(vt or "4bytes"):lower()
    if t == "byte" or t == "1byte" then return vtByte or 0
    elseif t == "2bytes" or t == "word" then return vtWord or 1
    elseif t == "4bytes" or t == "dword" then return vtDword or 2
    elseif t == "8bytes" or t == "qword" then return vtQword or 3
    elseif t == "float" or t == "single" then return vtSingle or 4
    elseif t == "double" then return vtDouble or 5
    elseif t == "string" then return vtString or 6
    elseif t == "aob" or t == "bytearray" then return vtByteArray or 8
    end
    return vtDword or 2
end

local function map_scanopt(opt)
    local o = tostring(opt or "exact"):lower()
    if o == "exact" then return soExactValue or 0
    elseif o == "between" then return soValueBetween or 1
    elseif o == "bigger" then return soBiggerThan or 2
    elseif o == "smaller" then return soSmallerThan or 3
    elseif o == "increased" then return soIncreasedValue or 4
    elseif o == "decreased" then return soDecreasedValue or 6
    elseif o == "changed" then return soChanged or 8
    elseif o == "unchanged" then return soUnchanged or 9
    elseif o == "unknown" then return soUnknownValue or 10
    end
    return soExactValue or 0
end

local function ensure_scan(scan_id)
    local id = scan_id or default_scan_id
    local s = persistent_scans[id]
    if not s then
        if not createMemScan then
            return nil, "createMemScan unavailable"
        end
        local ms = createMemScan()
        local fl = createFoundList(ms)
        s = { ms = ms, fl = fl, id = id }
        persistent_scans[id] = s
    end
    return s, nil
end

handlers.allocate_memory = function(params)
    if not allocateMemory then
        return { success = false, error_code = "INTERNAL_ERROR", error = "allocateMemory unavailable" }
    end
    local sz = tonumber(params.size) or 4096
    local near = parse_addr(params.near_address)
    local addr = near and allocateMemory(sz, near) or allocateMemory(sz)
    if not addr or addr == 0 then
        return { success = false, error_code = "INTERNAL_ERROR", error = "allocateMemory failed" }
    end
    return { success = true, address = to_hex(addr), size = sz }
end

handlers.free_memory = function(params)
    if not deAlloc then
        return { success = false, error_code = "INTERNAL_ERROR", error = "deAlloc unavailable" }
    end
    local addr = parse_addr(params.address)
    if not addr then return { success = false, error_code = "INVALID_ADDRESS", error = "Invalid address" } end
    local ok = deAlloc(addr)
    return { success = ok ~= false, address = to_hex(addr) }
end

handlers.set_memory_protection = function(params)
    if not fullAccess then
        return { success = false, error_code = "INTERNAL_ERROR", error = "fullAccess unavailable" }
    end
    local addr = parse_addr(params.address)
    local sz = tonumber(params.size) or 4096
    if not addr then return { success = false, error_code = "INVALID_ADDRESS", error = "Invalid address" } end
    local ok = fullAccess(addr, sz)
    return { success = ok ~= false, address = to_hex(addr), size = sz, protection = params.protection }
end

handlers.memscan_persistent_create = function(params)
    local id = (params and params.scan_id) or ("scan_" .. tostring(os.time()))
    if persistent_scans[id] then
        pcall(function() persistent_scans[id].fl.destroy() end)
        pcall(function() persistent_scans[id].ms.destroy() end)
        persistent_scans[id] = nil
    end
    local s, err = ensure_scan(id)
    if not s then return { success = false, error_code = "INTERNAL_ERROR", error = err } end
    return { success = true, scan_id = id }
end

handlers.memscan_persistent_destroy = function(params)
    local id = params and params.scan_id
    if not id or not persistent_scans[id] then
        return { success = false, error_code = "NOT_FOUND", error = "Scan session not found" }
    end
    pcall(function() persistent_scans[id].fl.destroy() end)
    pcall(function() persistent_scans[id].ms.destroy() end)
    persistent_scans[id] = nil
    return { success = true, destroyed = id }
end

handlers.memscan_first = function(params)
    local s, err = ensure_scan(params.scan_id)
    if not s then return { success = false, error_code = "INTERNAL_ERROR", error = err } end
    local opt = map_scanopt(params.scan_option or (params.value == nil and "unknown" or "exact"))
    local vt = map_vartype(params.value_type)
    local val1 = params.value ~= nil and tostring(params.value) or ""
    local val2 = params.value2 ~= nil and tostring(params.value2) or ""
    local start_addr = parse_addr(params.start_address) or 0
    local stop_addr = parse_addr(params.stop_address) or 0x7FFFFFFFFFFF
    local is_hex = params.hex == true
    s.ms.firstScan(opt, vt, rtRounded or 0, val1, val2, start_addr, stop_addr, "+W-C", fsmNotAligned or 0, "", is_hex, false, false, false)
    s.ms.waitTillDone()
    s.fl.initialize()
    return { success = true, scan_id = s.id, found = s.fl.Count or 0 }
end

handlers.memscan_next = function(params)
    local s = persistent_scans[params.scan_id or default_scan_id]
    if not s then
        return { success = false, error_code = "NOT_FOUND", error = "No active MemScan; call memscan_first first" }
    end
    local opt = map_scanopt(params.scan_option)
    local val1 = params.value ~= nil and tostring(params.value) or ""
    local val2 = params.value2 ~= nil and tostring(params.value2) or ""
    local is_hex = params.hex == true
    s.ms.nextScan(opt, rtRounded or 0, val1, val2, is_hex, false, false, false, false)
    s.ms.waitTillDone()
    s.fl.initialize()
    return { success = true, scan_id = s.id, found = s.fl.Count or 0 }
end

handlers.memscan_get_results = function(params)
    local s = persistent_scans[params.scan_id or default_scan_id]
    if not s then
        return { success = false, error_code = "NOT_FOUND", error = "No active MemScan" }
    end
    local total = s.fl.Count or 0
    local offset = math.max(0, tonumber(params.offset) or 0)
    local limit = math.min(1000, math.max(1, tonumber(params.limit) or 100))
    local items = {}
    local last = math.min(total - 1, offset + limit - 1)
    for i = offset, last do
        items[#items + 1] = {
            address = "0x" .. tostring(s.fl.getAddress(i)),
            value = tostring(s.fl.getValue(i)),
        }
    end
    return { success = true, offset = offset, limit = limit, total = total, returned = #items, results = items }
end

handlers.get_symbol_address = function(params)
    if not getAddressSafe then
        return { success = false, error_code = "INTERNAL_ERROR", error = "getAddressSafe unavailable" }
    end
    local sym = params and params.symbol
    local addr = getAddressSafe(tostring(sym or ""))
    if not addr then
        return { success = false, error_code = "NOT_FOUND", error = "Symbol not found: " .. tostring(sym) }
    end
    return { success = true, symbol = sym, address = to_hex(addr) }
end

handlers.get_address_info = function(params)
    local addr = parse_addr(params and params.address)
    if not addr then return { success = false, error_code = "INVALID_ADDRESS", error = "Invalid address" } end
    local name = getNameFromAddress and getNameFromAddress(addr, true, true) or to_hex(addr)
    local in_mod = inModule and inModule(addr) or false
    return { success = true, address = to_hex(addr), name = name, in_module = in_mod }
end

handlers.register_symbol = function(params)
    if not registerSymbol then return { success = false, error_code = "INTERNAL_ERROR", error = "registerSymbol unavailable" } end
    local addr = parse_addr(params.address)
    if not addr then return { success = false, error_code = "INVALID_ADDRESS", error = "Invalid address" } end
    registerSymbol(tostring(params.name), addr)
    return { success = true, name = params.name, address = to_hex(addr) }
end

handlers.unregister_symbol = function(params)
    if not unregisterSymbol then return { success = false, error_code = "INTERNAL_ERROR", error = "unregisterSymbol unavailable" } end
    unregisterSymbol(tostring(params.name))
    return { success = true, unregistered = params.name }
end

handlers.enum_registered_symbols = function(_params)
    local list = enumRegisteredSymbols and enumRegisteredSymbols() or {}
    local out = {}
    for k, v in pairs(list) do
        if type(v) == "table" then
            local sym_name = v.symbolname or v.SymbolName or v.name or v.Name or tostring(k)
            out[#out + 1] = {
                name = tostring(sym_name),
                address = to_hex(v.address or v.Address),
                alloc_size = v.allocsize,
                process_id = v.processid,
            }
        else
            out[#out + 1] = { name = tostring(k), address = to_hex(v) }
        end
    end
    return { success = true, count = #out, symbols = out }
end

handlers.reinitialize_symbols = function(_params)
    if reinitializeSymbolhandler then reinitializeSymbolhandler(true) end
    return { success = true }
end

handlers.enable_windows_symbols = function(params)
    local want = params.enable ~= false
    if want then
        if enableWindowsSymbols then
            enableWindowsSymbols()
            return { success = true, enabled = true }
        end
        return {
            success = false,
            error_code = "INTERNAL_ERROR",
            error = "enableWindowsSymbols API unavailable in this Cheat Engine version",
        }
    end
    -- CE exposes enableWindowsSymbols() for enabling; attempt disabling via settings form or releaseDebugFiles
    local toggled = false
    if getSettingsForm then
        pcall(function()
            local sf = getSettingsForm()
            if sf and sf.cbWindowsSymbols then
                sf.cbWindowsSymbols.Checked = false
                toggled = true
            end
        end)
    end
    if releaseDebugFiles then pcall(releaseDebugFiles) end
    if reinitializeSymbolhandler then pcall(reinitializeSymbolhandler, false) end
    return {
        success = true,
        enabled = false,
        settings_checkbox_updated = toggled,
        note = toggled and nil or "Released loaded PDB debug files (CE does not expose a dedicated disableWindowsSymbols() API)",
    }
end

handlers.enable_kernel_symbols = function(params)
    local want = params.enable ~= false
    if want then
        if enableKernelSymbols then
            enableKernelSymbols()
            return { success = true, enabled = true }
        end
        return {
            success = false,
            error_code = "INTERNAL_ERROR",
            error = "enableKernelSymbols API unavailable in this Cheat Engine version",
        }
    end
    local toggled = false
    if getSettingsForm then
        pcall(function()
            local sf = getSettingsForm()
            if sf and sf.cbKernelSymbols then
                sf.cbKernelSymbols.Checked = false
                toggled = true
            end
        end)
    end
    if reinitializeSymbolhandler then pcall(reinitializeSymbolhandler, false) end
    return {
        success = true,
        enabled = false,
        settings_checkbox_updated = toggled,
        note = toggled and nil or "Reinitialized symbol handler (CE does not expose a dedicated disableKernelSymbols() API)",
    }
end

local function find_structure(name)
    if not getStructureCount or not getStructure then return nil end
    for i = 0, getStructureCount() - 1 do
        local st = getStructure(i)
        if st and st.Name == name then return st end
    end
    return nil
end

handlers.create_structure = function(params)
    if not createStructure then return { success = false, error_code = "INTERNAL_ERROR", error = "createStructure unavailable" } end
    local st = createStructure(tostring(params.name))
    st.addToGlobalStructureList()
    if type(params.elements) == "table" then
        for _, el in ipairs(params.elements) do
            local e = st.addElement()
            e.Offset = parse_addr(el.offset) or 0
            e.Name = tostring(el.name or "field")
            e.Vartype = map_vartype(el.vartype)
            if el.bytesize then e.Bytesize = tonumber(el.bytesize) end
        end
    end
    return { success = true, name = st.Name, count = st.Count or 0 }
end

handlers.get_structure_elements = function(params)
    local st = find_structure(tostring(params.name))
    if not st then return { success = false, error_code = "NOT_FOUND", error = "Structure not found" } end
    local elems = {}
    for i = 0, (st.Count or 0) - 1 do
        local e = st.Element[i]
        elems[#elems + 1] = {
            offset = e.Offset,
            offset_hex = to_hex(e.Offset),
            name = e.Name,
            vartype = e.Vartype,
            bytesize = e.Bytesize,
        }
    end
    return { success = true, name = st.Name, count = #elems, elements = elems }
end

handlers.add_structure_element = function(params)
    local st = find_structure(tostring(params.structure_name))
    if not st then return { success = false, error_code = "NOT_FOUND", error = "Structure not found" } end
    local e = st.addElement()
    e.Offset = parse_addr(params.offset) or 0
    e.Name = tostring(params.name)
    e.Vartype = map_vartype(params.vartype)
    if params.bytesize then e.Bytesize = tonumber(params.bytesize) end
    return { success = true, structure_name = st.Name, offset = to_hex(e.Offset), name = e.Name }
end

handlers.dissect_structure = function(params)
    if not createStructure then return { success = false, error_code = "INTERNAL_ERROR", error = "createStructure unavailable" } end
    local addr = parse_addr(params.address)
    if not addr then return { success = false, error_code = "INVALID_ADDRESS", error = "Invalid address" } end
    local sz = tonumber(params.size) or 256
    local st = createStructure(tostring(params.name))
    st.autoGuess(addr, 0, sz)
    st.addToGlobalStructureList()
    local elems = {}
    for i = 0, (st.Count or 0) - 1 do
        local e = st.Element[i]
        elems[#elems + 1] = { offset = to_hex(e.Offset), name = e.Name, vartype = e.Vartype, bytesize = e.Bytesize }
    end
    return { success = true, name = st.Name, count = #elems, elements = elems }
end

handlers.export_structure_xml = function(params)
    local st = find_structure(tostring(params.name))
    if not st then return { success = false, error_code = "NOT_FOUND", error = "Structure not found" } end
    local lines = { string.format('<Structure Name="%s">', tostring(st.Name)) }
    lines[#lines + 1] = "  <Elements>"
    for i = 0, (st.Count or 0) - 1 do
        local e = st.Element[i]
        lines[#lines + 1] = string.format('    <Element Offset="%d" Vartype="%d" Bytesize="%d" Description="%s"/>', e.Offset or 0, e.Vartype or 0, e.Bytesize or 4, tostring(e.Name or ""))
    end
    lines[#lines + 1] = "  </Elements>"
    lines[#lines + 1] = "</Structure>"
    return { success = true, name = st.Name, xml = table.concat(lines, "\n") }
end

handlers.delete_structure = function(params)
    local st = find_structure(tostring(params.name))
    if not st then return { success = false, error_code = "NOT_FOUND", error = "Structure not found" } end
    st.removeFromGlobalStructureList()
    st.destroy()
    return { success = true, deleted = params.name }
end

local function find_memrec(params)
    local al = getAddressList and getAddressList()
    if not al then return nil, "getAddressList unavailable" end
    if params.id ~= nil then
        return al.getMemoryRecordByID(tonumber(params.id)), nil
    elseif params.description then
        return al.getMemoryRecordByDescription(tostring(params.description)), nil
    end
    return nil, "Provide 'id' or 'description'"
end

handlers.get_address_list = function(params)
    local al = getAddressList and getAddressList()
    if not al then return { success = false, error_code = "INTERNAL_ERROR", error = "getAddressList unavailable" } end
    local total = al.Count or 0
    local offset = math.max(0, tonumber(params.offset) or 0)
    local limit = math.min(500, math.max(1, tonumber(params.limit) or 100))
    local recs = {}
    local last = math.min(total - 1, offset + limit - 1)
    for i = offset, last do
        local mr = al[i]
        recs[#recs + 1] = {
            id = mr.ID,
            description = mr.Description,
            address = mr.Address,
            type = mr.Type,
            value = mr.Value,
            active = mr.Active,
        }
    end
    return { success = true, offset = offset, limit = limit, total = total, returned = #recs, records = recs }
end

handlers.create_memory_record = function(params)
    local al = getAddressList and getAddressList()
    if not al then return { success = false, error_code = "INTERNAL_ERROR", error = "getAddressList unavailable" } end
    local mr = al.createMemoryRecord()
    mr.Description = tostring(params.description)
    if params.script then
        mr.Type = vtAutoAssembler or 11
        mr.Script = tostring(params.script)
    else
        if params.address then mr.Address = tostring(params.address) end
        if params.type then mr.Type = map_vartype(params.type) end
        if type(params.offsets) == "table" and #params.offsets > 0 then
            mr.OffsetCount = #params.offsets
            for idx, off in ipairs(params.offsets) do
                mr.Offset[idx - 1] = parse_addr(off) or 0
            end
        end
    end
    return { success = true, id = mr.ID, description = mr.Description }
end

handlers.get_memory_record_value = function(params)
    local mr, err = find_memrec(params)
    if not mr then return { success = false, error_code = "NOT_FOUND", error = err or "Memory record not found" } end
    return { success = true, id = mr.ID, description = mr.Description, value = mr.Value, active = mr.Active, address = mr.Address }
end

handlers.set_memory_record_value = function(params)
    local mr, err = find_memrec(params)
    if not mr then return { success = false, error_code = "NOT_FOUND", error = err or "Memory record not found" } end
    if params.value ~= nil then mr.Value = tostring(params.value) end
    if params.active ~= nil then mr.Active = params.active == true end
    return { success = true, id = mr.ID, value = mr.Value, active = mr.Active }
end

handlers.delete_memory_record = function(params)
    local mr, err = find_memrec(params)
    if not mr then return { success = false, error_code = "NOT_FOUND", error = err or "Memory record not found" } end
    local id = mr.ID
    mr.destroy()
    return { success = true, deleted_id = id }
end

handlers.load_table = function(params)
    if not loadTable then return { success = false, error_code = "INTERNAL_ERROR", error = "loadTable unavailable" } end
    loadTable(tostring(params.path))
    return { success = true, path = params.path }
end

handlers.save_table = function(params)
    if not saveTable then return { success = false, error_code = "INTERNAL_ERROR", error = "saveTable unavailable" } end
    saveTable(tostring(params.path))
    return { success = true, path = params.path }
end

handlers.assemble_instruction = function(params)
    if not assemble then return { success = false, error_code = "INTERNAL_ERROR", error = "assemble unavailable" } end
    local addr = parse_addr(params.address)
    if not addr then return { success = false, error_code = "INVALID_ADDRESS", error = "Invalid address" } end
    local ok, err = assemble(tostring(params.instruction), addr)
    if not ok then return { success = false, error_code = "LUA_ERROR", error = tostring(err or "assemble failed") } end
    return { success = true, address = to_hex(addr), instruction = params.instruction }
end

local aa_disable_infos = {}
local aa_next_id = 0

local function serialize_disable_info(di)
    if type(di) ~= "table" then return nil, nil end
    local allocs_out = {}
    if type(di.allocs) == "table" then
        for k, v in pairs(di.allocs) do
            if type(v) == "table" then
                allocs_out[tostring(k)] = {
                    address = to_hex(v.address),
                    size = v.size,
                }
            else
                allocs_out[tostring(k)] = to_hex(v) or tostring(v)
            end
        end
    end
    local syms_out = {}
    if type(di.symbols) == "table" then
        for k, v in pairs(di.symbols) do
            syms_out[tostring(k)] = to_hex(v) or tostring(v)
        end
    end
    return allocs_out, syms_out
end

handlers.auto_assemble = function(params)
    if not autoAssemble then return { success = false, error_code = "INTERNAL_ERROR", error = "autoAssemble unavailable" } end
    local script = tostring(params.script or "")
    if script == "" then
        return { success = false, error_code = "INVALID_PARAMS", error = "Missing 'script' parameter" }
    end
    local target_self = params.target_self == true
    local lower_script = script:lower()
    local has_enable_tag = lower_script:find("%[enable%]") ~= nil
    local has_disable_tag = lower_script:find("%[disable%]") ~= nil
    local di_id = params.disable_info_id
    if di_id == nil and type(params.disable_info) == "string" and params.disable_info ~= "" then
        di_id = params.disable_info
    end
    local want_disable = (params.disable == true)
        or (params.enable == false)
        or (di_id ~= nil)
        or (has_disable_tag and not has_enable_tag)

    if want_disable then
        local saved_di = nil
        if di_id ~= nil then
            saved_di = aa_disable_infos[tostring(di_id)]
            if not saved_di then
                return {
                    success = false,
                    error_code = "NOT_FOUND",
                    error = "Unknown disable_info_id: " .. tostring(di_id),
                    hint = "Pass the disable_info_id returned when the script was enabled",
                }
            end
        else
            saved_di = {}
        end
        local ok, info = autoAssemble(script, target_self, saved_di)
        if not ok then
            return {
                success = false,
                error_code = "LUA_ERROR",
                error = tostring(info or "autoAssemble [DISABLE] failed"),
                hint = "Pass disable_info_id returned by the original enable call if the script references alloc/symbol state",
            }
        end
        if di_id ~= nil then
            aa_disable_infos[tostring(di_id)] = nil
        end
        return {
            success = true,
            assembled = true,
            mode = "disable",
            disable_info_id = di_id,
        }
    end

    local ok, di = autoAssemble(script, target_self)
    if not ok then
        return { success = false, error_code = "LUA_ERROR", error = tostring(di or "autoAssemble failed") }
    end
    local out = {
        success = true,
        assembled = true,
        mode = "enable",
    }
    if type(di) == "table" then
        aa_next_id = aa_next_id + 1
        local new_id = "aa_" .. tostring(aa_next_id)
        aa_disable_infos[new_id] = di
        local allocs_out, syms_out = serialize_disable_info(di)
        out.disable_info_id = new_id
        out.allocs = allocs_out
        out.symbols = syms_out
    end
    return out
end

handlers.auto_assemble_check = function(params)
    if not autoAssembleCheck then return { success = false, error_code = "INTERNAL_ERROR", error = "autoAssembleCheck unavailable" } end
    local script = tostring(params.script or "")
    if script:upper():find("ERROR:%s*COULD NOT FIND UNIQUE AOB") then
        return {
            success = false,
            valid = false,
            error = "Script contains unresolved CE AOB generator error marker (ERROR: Could not find unique AOB)",
        }
    end
    local ok, err = autoAssembleCheck(script, params.enable ~= false)
    return { success = ok == true, valid = ok == true, error = (not ok) and tostring(err) or nil }
end

handlers.generate_code_injection_script = function(params)
    local raw_addr = tostring(params.address or "")
    local addr_num = parse_addr(params.address)
    if not addr_num and getAddressSafe then
        addr_num = getAddressSafe(raw_addr)
    end
    if not addr_num or addr_num == 0 then
        return { success = false, error_code = "INVALID_ADDRESS", error = "Invalid or unresolved address: " .. raw_addr }
    end
    local addr_expr = (getNameFromAddress and getNameFromAddress(addr_num, true, true)) or to_hex(addr_num)
    local want_aob = params.aob == true
    local sym_name = tostring(params.symbol_name or "INJECT")
    local comment_radius = tonumber(params.comment_radius) or 10
    local far_jmp = params.far_jmp == true

    if createStringList and ((want_aob and generateAOBInjectionScript) or (not want_aob and generateCodeInjectionScript)) then
        local sl = createStringList()
        local ok, err = pcall(function()
            if want_aob then
                generateAOBInjectionScript(sl, sym_name, addr_expr, comment_radius, far_jmp)
            else
                generateCodeInjectionScript(sl, addr_expr, far_jmp)
            end
        end)
        local text = ok and sl.Text or nil
        pcall(function() sl.destroy() end)
        if not ok then
            return { success = false, error_code = "LUA_ERROR", error = "Failed to generate injection script: " .. tostring(err) }
        end
        if type(text) == "string" and text:match("%S") then
            return {
                success = true,
                address = to_hex(addr_num),
                symbol_expression = addr_expr,
                aob = want_aob,
                script = text,
            }
        end
    end
    return {
        success = false,
        error_code = "INTERNAL_ERROR",
        error = "Cheat Engine injection script generator API unavailable or returned empty script",
        hint = "Ensure target process is attached and address points to readable executable code",
    }
end

handlers.generate_api_hook_script = function(params)
    if generateAPIHookScript then
        local s = generateAPIHookScript(tostring(params.address), tostring(params.target_function))
        return { success = true, script = s }
    end
    return { success = false, error_code = "INTERNAL_ERROR", error = "generateAPIHookScript unavailable" }
end

handlers.execute_code = function(params)
    if not executeCodeEx then return { success = false, error_code = "INTERNAL_ERROR", error = "executeCodeEx unavailable" } end
    local addr = parse_addr(params.address)
    if not addr then return { success = false, error_code = "INVALID_ADDRESS", error = "Invalid address" } end
    local call_method = tonumber(params.call_method) or 0
    local timeout = tonumber(params.timeout_ms) or 5000
    local args = params.params or {}
    local ret = executeCodeEx(call_method, timeout, addr, table.unpack(args))
    return { success = true, return_value = ret, return_hex = to_hex(ret) }
end

handlers.inject_dll = function(params)
    if not injectDLL then return { success = false, error_code = "INTERNAL_ERROR", error = "injectDLL unavailable" } end
    local path = tostring(params.path or "")
    if path == "" then
        return { success = false, error_code = "INVALID_PARAMS", error = "Missing 'path' parameter" }
    end
    local f = io.open(path, "rb")
    if not f then
        return {
            success = false,
            error_code = "NOT_FOUND",
            error = "DLL file not found: " .. path,
            hint = "Verify the DLL path exists and is readable",
        }
    end
    f:close()
    local ok, err = pcall(injectDLL, path)
    if not ok then
        return { success = false, error_code = "LUA_ERROR", error = "injectDLL failed: " .. tostring(err) }
    end
    if err == false then
        return { success = false, error_code = "INTERNAL_ERROR", error = "injectDLL returned false for: " .. path }
    end
    return { success = true, path = path }
end

handlers.compile_c_code = function(params)
    if not compile then return { success = false, error_code = "INTERNAL_ERROR", error = "compile (TCC) unavailable" } end
    local addr = parse_addr(params.address)
    local syms, err = compile(tostring(params.code), addr)
    if not syms then return { success = false, error_code = "LUA_ERROR", error = tostring(err or "TCC compile failed") } end
    local out = {}
    if type(syms) == "table" then
        for k, v in pairs(syms) do out[tostring(k)] = to_hex(v) or tostring(v) end
    end
    return { success = true, symbols = out }
end

handlers.show_message = function(params)
    if print then print("[Rust-CE-MCP] " .. tostring(params.message or "")) end
    return { success = true }
end

handlers.get_ce_window_info = function(_params)
    local mf = getMainForm and getMainForm()
    return {
        success = true,
        caption = mf and mf.Caption or nil,
        ce_version = getCEVersion and getCEVersion() or nil,
        attached_pid = getOpenedProcessID and getOpenedProcessID() or 0,
    }
end

handlers.set_progress_state = function(params)
    local mf = getMainForm and getMainForm()
    if mf and mf.ProgressBar then
        pcall(function() mf.ProgressBar.Position = tonumber(params.percent) or 0 end)
    end
    return { success = true, percent = tonumber(params.percent) or 0 }
end

local function is_dbk_ready()
    return dbk_initialized ~= nil and dbk_initialized() == true
end

local function is_dbvm_ready()
    return dbvm_initialized ~= nil and dbvm_initialized() == true
end

handlers.dbk_get_cr3 = function(_params)
    if not is_dbk_ready() and not is_dbvm_ready() then
        return {
            success = false,
            error_code = "INTERNAL_ERROR",
            error = "DBK driver and DBVM hypervisor are not initialized in Cheat Engine",
            hint = "Load DBK or DBVM in Cheat Engine settings before calling dbk_get_cr3",
        }
    end
    local cr3 = nil
    if dbk_getCR3 then
        local ok, v = pcall(dbk_getCR3)
        if ok then cr3 = v end
    elseif dbvm_getCR3 then
        local ok, v = pcall(dbvm_getCR3)
        if ok then cr3 = v end
    end
    if type(cr3) ~= "number" or cr3 == 0 then
        return {
            success = false,
            error_code = "INTERNAL_ERROR",
            error = "Failed to read target process CR3 (driver returned nil/0)",
            hint = "Ensure DBK/DBVM is loaded and a target process is attached",
        }
    end
    return { success = true, cr3 = to_hex(cr3) }
end

handlers.dbk_get_physical_address = function(params)
    if not is_dbk_ready() and not is_dbvm_ready() then
        return {
            success = false,
            error_code = "INTERNAL_ERROR",
            error = "DBK driver is not initialized in Cheat Engine",
            hint = "Load DBK in Cheat Engine settings before calling dbk_get_physical_address",
        }
    end
    if not dbk_getPhysicalAddress then
        return { success = false, error_code = "INTERNAL_ERROR", error = "dbk_getPhysicalAddress unavailable" }
    end
    local addr = parse_addr(params.address)
    if not addr then return { success = false, error_code = "INVALID_ADDRESS", error = "Invalid address" } end
    local ok, pa = pcall(dbk_getPhysicalAddress, addr)
    if not ok or type(pa) ~= "number" or pa == 0 then
        return {
            success = false,
            error_code = "INTERNAL_ERROR",
            error = "dbk_getPhysicalAddress failed or returned nil/0 (page may be paged out or DBK not loaded)",
            hint = "Ensure DBK is loaded and the virtual page is resident in RAM",
        }
    end
    return { success = true, virtual_address = to_hex(addr), physical_address = to_hex(pa) }
end

handlers.dbk_read_physical = function(params)
    if not is_dbk_ready() and not is_dbvm_ready() then
        return {
            success = false,
            error_code = "INTERNAL_ERROR",
            error = "DBK driver and DBVM hypervisor are not initialized in Cheat Engine",
            hint = "Load DBK or DBVM in Cheat Engine settings before calling dbk_read_physical",
        }
    end
    local pa = parse_addr(params.physical_address)
    local sz = math.min(65536, math.max(1, tonumber(params.size) or 16))
    if not pa then return { success = false, error_code = "INVALID_ADDRESS", error = "Invalid physical address" } end
    local reader = (is_dbk_ready() and dbk_readPhysicalMemory) or (is_dbvm_ready() and dbvm_readPhysicalMemory)
    if not reader then
        return { success = false, error_code = "INTERNAL_ERROR", error = "Physical memory read API unavailable" }
    end
    local ok, b = pcall(reader, pa, sz)
    if not ok or type(b) ~= "table" then
        return { success = false, error_code = "INTERNAL_ERROR", error = "Physical memory read failed: " .. tostring(b) }
    end
    return { success = true, physical_address = to_hex(pa), size = #b, bytes = b }
end

handlers.dbvm_start_watch = function(params)
    if not is_dbvm_ready() then
        return {
            success = false,
            error_code = "INTERNAL_ERROR",
            error = "DBVM hypervisor is not active/initialized in Cheat Engine",
            hint = "Enable and start DBVM in Cheat Engine before using dbvm_* watch tools",
        }
    end
    local addr = parse_addr(params.address)
    if not addr then return { success = false, error_code = "INVALID_ADDRESS", error = "Invalid address" } end
    local phys_addr = addr
    if params.is_physical ~= true then
        if not dbk_getPhysicalAddress then
            return {
                success = false,
                error_code = "INTERNAL_ERROR",
                error = "dbk_getPhysicalAddress unavailable to translate virtual address for DBVM watch",
                hint = "Pass is_physical=true with a physical address or ensure DBK is loaded",
            }
        end
        local ok_pa, pa = pcall(dbk_getPhysicalAddress, addr)
        if not ok_pa or type(pa) ~= "number" or pa == 0 then
            return {
                success = false,
                error_code = "INTERNAL_ERROR",
                error = "Failed to translate virtual address to physical address for DBVM watch",
                hint = "Ensure the target page is resident in RAM or pass is_physical=true with a physical address",
            }
        end
        phys_addr = pa
    end
    local mode = tostring(params.mode or "write"):lower()
    local max_e = tonumber(params.max_entries) or 256
    local fn = (mode == "execute" and dbvm_watch_executes) or (mode == "access" and dbvm_watch_reads) or dbvm_watch_writes
    if not fn then return { success = false, error_code = "INTERNAL_ERROR", error = "DBVM watch API unavailable" } end
    local ok, id = pcall(fn, phys_addr, 1, 0, max_e)
    if not ok or type(id) ~= "number" or id < 0 then
        return {
            success = false,
            error_code = "INTERNAL_ERROR",
            error = "DBVM watch failed to start (returned " .. tostring(id) .. ")",
            hint = "Verify DBVM is running with sufficient memory and the target physical address is valid",
        }
    end
    return {
        success = true,
        watch_id = id,
        address = to_hex(addr),
        physical_address = to_hex(phys_addr),
        mode = mode,
    }
end

handlers.dbvm_poll_watch = function(params)
    if not is_dbvm_ready() then
        return {
            success = false,
            error_code = "INTERNAL_ERROR",
            error = "DBVM hypervisor is not active/initialized in Cheat Engine",
            hint = "Enable and start DBVM in Cheat Engine before calling dbvm_poll_watch",
        }
    end
    local wid = tonumber(params and params.watch_id)
    if not wid or wid < 0 then
        return {
            success = false,
            error_code = "INVALID_PARAMS",
            error = "Invalid watch_id (must be a non-negative integer)",
            hint = "Pass a valid watch_id returned by dbvm_start_watch",
        }
    end
    if not dbvm_watch_retrievelog then return { success = false, error_code = "INTERNAL_ERROR", error = "DBVM unavailable" } end
    local ok, entries = pcall(dbvm_watch_retrievelog, wid)
    if not ok then
        return { success = false, error_code = "LUA_ERROR", error = "dbvm_watch_retrievelog failed: " .. tostring(entries) }
    end
    entries = type(entries) == "table" and entries or {}
    return { success = true, watch_id = wid, count = #entries, entries = entries }
end

handlers.dbvm_stop_watch = function(params)
    if not is_dbvm_ready() then
        return {
            success = false,
            error_code = "INTERNAL_ERROR",
            error = "DBVM hypervisor is not active/initialized in Cheat Engine",
            hint = "Enable and start DBVM in Cheat Engine before calling dbvm_stop_watch",
        }
    end
    local wid = tonumber(params and params.watch_id)
    if not wid or wid < 0 then
        return {
            success = false,
            error_code = "INVALID_PARAMS",
            error = "Invalid watch_id (must be a non-negative integer)",
            hint = "Pass a valid watch_id returned by dbvm_start_watch",
        }
    end
    if not dbvm_watch_disable then return { success = false, error_code = "INTERNAL_ERROR", error = "DBVM unavailable" } end
    local ok, err = pcall(dbvm_watch_disable, wid)
    if not ok then
        return { success = false, error_code = "LUA_ERROR", error = "dbvm_watch_disable failed: " .. tostring(err) }
    end
    return { success = true, watch_id = wid }
end

-- Safe Debugger & Trace-Mode Breakpoint Handlers
local bp_hits = {}
local bp_halted = false

local function capture_regs()
    return {
        RIP = to_hex(RIP or EIP),
        RSP = to_hex(RSP or ESP),
        RBP = to_hex(RBP or EBP),
        RAX = to_hex(RAX or EAX),
        RBX = to_hex(RBX or EBX),
        RCX = to_hex(RCX or ECX),
        RDX = to_hex(RDX or EDX),
        RSI = to_hex(RSI or ESI),
        RDI = to_hex(RDI or EDI),
        R8  = R8 and to_hex(R8) or nil,
        R9  = R9 and to_hex(R9) or nil,
        R10 = R10 and to_hex(R10) or nil,
        R11 = R11 and to_hex(R11) or nil,
    }
end

handlers.debug_process = function(params)
    if not debugProcess then return { success = false, error_code = "INTERNAL_ERROR", error = "debugProcess unavailable" } end
    if getOpenedProcessID and getOpenedProcessID() == 0 then
        return { success = false, error_code = "NO_PROCESS", error = "No process attached in Cheat Engine", hint = "Call open_process first" }
    end
    local iface = params and params.interface
    if iface ~= nil then debugProcess(tonumber(iface)) else debugProcess() end
    return { success = true, debugging = debug_isDebugging and debug_isDebugging() or true }
end

handlers.debug_detach = function(_params)
    bp_halted = false
    if debug_isDebugging and debug_isDebugging() then
        pcall(function()
            if debug_getBreakpointList then
                for _, a in ipairs(debug_getBreakpointList() or {}) do
                    pcall(debug_removeBreakpoint, a)
                end
            end
        end)
        pcall(function()
            if debug_isBroken and debug_isBroken() and debug_continueFromBreakpoint then
                debug_continueFromBreakpoint(co_run or 0)
            end
        end)
    end
    return { success = true }
end

handlers.debug_setBreakpoint = function(params)
    if not debug_setBreakpoint then
        return { success = false, error_code = "INTERNAL_ERROR", error = "debug_setBreakpoint unavailable" }
    end
    local addr = parse_addr(params.address)
    if not addr then return { success = false, error_code = "INVALID_ADDRESS", error = "Invalid breakpoint address" } end
    -- Ensure debugger is attached silently via debugProcess() so debug_setBreakpoint never opens a modal confirmation dialog
    if debug_isDebugging and not debug_isDebugging() then
        if debugProcess then
            pcall(debugProcess)
        end
        if not debug_isDebugging() then
            return {
                success = false,
                error_code = "INTERNAL_ERROR",
                error = "Debugger is not attached to the target process",
                hint = "Call debug_process first before setting breakpoints",
            }
        end
    end
    local size = tonumber(params.size) or 1
    local trig_s = tostring(params.trigger or "execute"):lower()
    local trig = (trig_s == "write" and bptWrite) or (trig_s == "access" and bptAccess) or bptExecute or 0
    local meth_s = tostring(params.method or "hardware"):lower()
    local meth = (meth_s == "software" and bpmInt3) or (meth_s == "pageexception" and bpmException) or bpmDebugRegister or 1
    local mode = tostring(params.mode or "trace"):lower()
    local key = to_hex(addr)
    bp_hits[key] = bp_hits[key] or {}

    local cb = function()
        if mode == "trace" then
            -- Trace mode MUST ALWAYS return 1 (continue) even if logging fails
            pcall(function()
                local list = bp_hits[key]
                if #list < 512 then
                    list[#list + 1] = {
                        rip = to_hex(RIP or EIP),
                        regs = capture_regs(),
                    }
                end
            end)
            return 1
        else
            bp_halted = true
            return 0
        end
    end
    debug_setBreakpoint(addr, size, trig, meth, cb)
    return { success = true, address = key, mode = mode }
end

handlers.debug_removeBreakpoint = function(params)
    if not debug_removeBreakpoint then
        return { success = false, error_code = "INTERNAL_ERROR", error = "debug_removeBreakpoint unavailable" }
    end
    local addr = parse_addr(params.address)
    if not addr then return { success = false, error_code = "INVALID_ADDRESS", error = "Invalid address" } end
    if debug_isDebugging and not debug_isDebugging() then
        return { success = true, address = to_hex(addr), note = "Debugger is not attached" }
    end
    debug_removeBreakpoint(addr)
    return { success = true, address = to_hex(addr) }
end

handlers.debug_getBreakpointHits = function(params)
    local key = params.address and to_hex(parse_addr(params.address)) or nil
    if key then
        local hits = bp_hits[key] or {}
        if params.clear then bp_hits[key] = {} end
        return { success = true, address = key, count = #hits, hits = hits }
    end
    local out = {}
    for k, v in pairs(bp_hits) do
        out[k] = { count = #v, hits = v }
        if params.clear then bp_hits[k] = {} end
    end
    return { success = true, breakpoints = out }
end

handlers.debug_getHaltedState = function(_params)
    local broken = (debug_isBroken and debug_isBroken()) or bp_halted
    return { success = true, halted = broken == true, rip = broken and to_hex(RIP or EIP) or nil }
end

handlers.debug_continue = function(params)
    bp_halted = false
    if not debug_continueFromBreakpoint then
        return { success = true, continued = false, note = "debug_continueFromBreakpoint unavailable" }
    end
    if debug_isBroken and not debug_isBroken() then
        return { success = true, continued = false, note = "Target is not currently halted at a breakpoint" }
    end
    local opt_s = tostring((params and params.option) or "run"):lower()
    local opt = (opt_s == "step_into" and co_stepinto)
        or (opt_s == "step_over" and co_stepover)
        or (opt_s == "step_out" and co_runtill)
        or co_run or 0
    pcall(debug_continueFromBreakpoint, opt)
    return { success = true, continued = true, option = opt_s }
end

handlers.debug_getContext = function(_params)
    if debug_isBroken and not debug_isBroken() then
        return {
            success = false,
            error_code = "INTERNAL_ERROR",
            error = "Target is not currently halted at a breakpoint",
            hint = "Set a mode='break' breakpoint and wait until get_halted_state reports halted=true before reading CPU context",
        }
    end
    if debug_getContext then pcall(debug_getContext) end
    return { success = true, registers = capture_regs() }
end

handlers.debug_setContext = function(params)
    local regs = params and params.registers
    if type(regs) ~= "table" then
        return { success = false, error_code = "INVALID_PARAMS", error = "Missing 'registers' object" }
    end
    if debug_isBroken and not debug_isBroken() then
        return {
            success = false,
            error_code = "INTERNAL_ERROR",
            error = "Target is not currently halted at a breakpoint",
            hint = "Registers can only be modified while halted at a breakpoint",
        }
    end
    for k, v in pairs(regs) do
        local num = parse_addr(v)
        if num ~= nil then
            _G[tostring(k):upper()] = num
        end
    end
    if debug_setContext then pcall(debug_setContext) end
    return { success = true }
end

-- Mono / Unity / .NET Introspection Handlers
local function mono_active()
    if mono_isValid then
        local ok, v = pcall(mono_isValid)
        return ok and v == true
    end
    return false
end

local function resolve_mono_class(params)
    if params.class_handle then
        return parse_addr(params.class_handle)
    end
    if mono_findClass then
        return mono_findClass(tostring(params.namespace or ""), tostring(params.class_name or ""))
    end
    return nil
end

handlers.mono_status = function(_params)
    local valid = mono_active()
    local domains = {}
    if valid and mono_enumDomains then
        local ok, ds = pcall(mono_enumDomains)
        if ok and type(ds) == "table" then
            for _, d in ipairs(ds) do domains[#domains + 1] = to_hex(d) end
        end
    end
    local is_il2cpp = false
    if valid and mono_isil2cpp then
        local ok, v = pcall(mono_isil2cpp)
        if ok then is_il2cpp = v == true end
    end
    local ver = nil
    if valid and mono_getMonoDatacollectorDLLVersion then
        local ok, v = pcall(mono_getMonoDatacollectorDLLVersion)
        if ok then ver = v end
    end
    return {
        success = true,
        attached = valid,
        mono_valid = valid,
        il2cpp = is_il2cpp,
        collector_version = ver,
        domains = domains,
        unityscript_available = type(unity) == "table",
    }
end

handlers.mono_attach = function(params)
    if not LaunchMonoDataCollector then
        return { success = false, error_code = "INTERNAL_ERROR", error = "monoscript.lua (LaunchMonoDataCollector) not loaded in CE" }
    end
    if mono_active() then
        return handlers.mono_status({})
    end
    if isPaused and isPaused() then
        return {
            success = false,
            error_code = "INTERNAL_ERROR",
            error = "Cannot attach Mono collector while target process is paused/frozen",
            hint = "Resume the target process before calling mono_attach",
        }
    end
    if not (params and params.force) and enumModules then
        local mods = enumModules() or {}
        local found = false
        for _, m in ipairs(mods) do
            local n = tostring(m.Name or ""):lower()
            if n == "gameassembly.dll" or n == "mono.dll" or n:find("mono%-2%.0") then
                found = true
                break
            end
        end
        if not found then
            return {
                success = false,
                error_code = "MONO_NOT_ATTACHED",
                error = "Target process does not appear to load Mono or IL2CPP modules",
                hint = "Pass force=true if the game uses a renamed Mono/IL2CPP runtime",
            }
        end
    end
    local ok, res = pcall(LaunchMonoDataCollector)
    if not ok or res == 0 or res == nil then
        return {
            success = false,
            error_code = "MONO_NOT_ATTACHED",
            error = "LaunchMonoDataCollector failed: " .. tostring(res),
        }
    end
    return handlers.mono_status({})
end

handlers.mono_enum_domains = function(_params)
    if not mono_active() then
        return { success = false, error_code = "MONO_NOT_ATTACHED", error = "Mono not attached", hint = "Call mono_attach first" }
    end
    local ds = (mono_enumDomains and mono_enumDomains()) or {}
    local out = {}
    for _, d in ipairs(ds) do out[#out + 1] = to_hex(d) end
    return { success = true, count = #out, domains = out }
end

handlers.mono_enum_assemblies = function(params)
    if not mono_active() then
        return { success = false, error_code = "MONO_NOT_ATTACHED", error = "Mono not attached", hint = "Call mono_attach first" }
    end
    local filter = params.filter and tostring(params.filter):lower() or nil
    local offset = math.max(0, tonumber(params.offset) or 0)
    local limit = math.min(500, math.max(1, tonumber(params.limit) or 100))
    local asms = (mono_enumAssemblies and mono_enumAssemblies()) or {}
    local all = {}
    for _, a in ipairs(asms) do
        local img = mono_getImageFromAssembly and mono_getImageFromAssembly(a)
        local name = (img and mono_image_get_name and mono_image_get_name(img)) or ""
        if not filter or name:lower():find(filter, 1, true) then
            all[#all + 1] = { assembly = to_hex(a), image = to_hex(img), name = name }
        end
    end
    local page = {}
    for i = offset + 1, math.min(#all, offset + limit) do page[#page + 1] = all[i] end
    return { success = true, offset = offset, limit = limit, total = #all, returned = #page, assemblies = page }
end

handlers.mono_enum_classes = function(params)
    if not mono_active() then
        return { success = false, error_code = "MONO_NOT_ATTACHED", error = "Mono not attached", hint = "Call mono_attach first" }
    end
    local filter = params.filter and tostring(params.filter):lower() or nil
    local want_asm = params.assembly and tostring(params.assembly):lower() or nil
    local offset = math.max(0, tonumber(params.offset) or 0)
    local limit = math.min(500, math.max(1, tonumber(params.limit) or 100))
    local asms = (mono_enumAssemblies and mono_enumAssemblies()) or {}
    local all = {}
    for _, a in ipairs(asms) do
        local img = mono_getImageFromAssembly and mono_getImageFromAssembly(a)
        local img_name = (img and mono_image_get_name and mono_image_get_name(img)) or ""
        if not want_asm or img_name:lower():find(want_asm, 1, true) then
            local classes = (img and mono_image_enumClasses and mono_image_enumClasses(img)) or {}
            for _, c in ipairs(classes) do
                local cname = tostring(c.classname or "")
                local ns = tostring(c.namespace or "")
                if not filter or cname:lower():find(filter, 1, true) or ns:lower():find(filter, 1, true) then
                    all[#all + 1] = {
                        class_handle = to_hex(c.class),
                        namespace = ns,
                        class_name = cname,
                        assembly = img_name,
                    }
                end
            end
        end
    end
    local page = {}
    for i = offset + 1, math.min(#all, offset + limit) do page[#page + 1] = all[i] end
    return { success = true, offset = offset, limit = limit, total = #all, returned = #page, classes = page }
end

handlers.mono_find_class = function(params)
    if not mono_active() then
        return { success = false, error_code = "MONO_NOT_ATTACHED", error = "Mono not attached", hint = "Call mono_attach first" }
    end
    local cls = resolve_mono_class(params)
    if not cls or cls == 0 then
        return { success = false, error_code = "NOT_FOUND", error = "Mono class not found" }
    end
    return {
        success = true,
        class_handle = to_hex(cls),
        namespace = mono_class_getNamespace and mono_class_getNamespace(cls) or params.namespace,
        class_name = mono_class_getName and mono_class_getName(cls) or params.class_name,
    }
end

handlers.mono_get_class_fields = function(params)
    if not mono_active() then
        return { success = false, error_code = "MONO_NOT_ATTACHED", error = "Mono not attached", hint = "Call mono_attach first" }
    end
    local cls = resolve_mono_class(params)
    if not cls or cls == 0 then return { success = false, error_code = "NOT_FOUND", error = "Class not found" } end
    local raw = (mono_class_enumFields and mono_class_enumFields(cls, true)) or {}
    local fields = {}
    for _, f in ipairs(raw) do
        fields[#fields + 1] = {
            name = f.name,
            type_name = f.typename,
            monotype = f.monotype,
            offset = f.offset,
            offset_hex = to_hex(f.offset),
            is_static = f.isStatic == true,
            is_const = f.isConst == true,
        }
    end
    return { success = true, class_handle = to_hex(cls), count = #fields, fields = fields }
end

handlers.mono_get_class_methods = function(params)
    if not mono_active() then
        return { success = false, error_code = "MONO_NOT_ATTACHED", error = "Mono not attached", hint = "Call mono_attach first" }
    end
    local cls = resolve_mono_class(params)
    if not cls or cls == 0 then return { success = false, error_code = "NOT_FOUND", error = "Class not found" } end
    local raw = (mono_class_enumMethods and mono_class_enumMethods(cls)) or {}
    local methods = {}
    for _, m in ipairs(raw) do
        local sig = mono_method_getSignature and select(1, pcall(mono_method_getSignature, m.method)) and mono_method_getSignature(m.method) or nil
        methods[#methods + 1] = {
            name = m.name,
            method_handle = to_hex(m.method),
            signature = sig,
        }
    end
    return { success = true, class_handle = to_hex(cls), count = #methods, methods = methods }
end

handlers.mono_compile_method = function(params)
    if not mono_active() then
        return { success = false, error_code = "MONO_NOT_ATTACHED", error = "Mono not attached", hint = "Call mono_attach first" }
    end
    local mh = parse_addr(params.method_handle)
    if not mh and mono_findMethod then
        mh = mono_findMethod(tostring(params.namespace or ""), tostring(params.class_name or ""), tostring(params.method_name or ""))
    end
    if not mh or mh == 0 then return { success = false, error_code = "NOT_FOUND", error = "Method not found" } end
    local addr = mono_compile_method and mono_compile_method(mh)
    if not addr or addr == 0 then return { success = false, error_code = "LUA_ERROR", error = "mono_compile_method returned 0" } end
    return { success = true, method_handle = to_hex(mh), address = to_hex(addr) }
end

handlers.mono_find_method = function(params)
    if not mono_active() then
        return { success = false, error_code = "MONO_NOT_ATTACHED", error = "Mono not attached", hint = "Call mono_attach first" }
    end
    local mh = mono_findMethod and mono_findMethod(tostring(params.namespace or ""), tostring(params.class_name or ""), tostring(params.method_name or ""))
    if not mh or mh == 0 then return { success = false, error_code = "NOT_FOUND", error = "Method not found" } end
    return { success = true, method_handle = to_hex(mh), class_name = params.class_name, method_name = params.method_name }
end

handlers.mono_get_object_class = function(params)
    if not mono_active() then
        return { success = false, error_code = "MONO_NOT_ATTACHED", error = "Mono not attached", hint = "Call mono_attach first" }
    end
    local addr = parse_addr(params.address)
    if not addr then return { success = false, error_code = "INVALID_ADDRESS", error = "Invalid object address" } end
    local cls, name = mono_object_getClass(addr)
    if not cls then return { success = false, error_code = "NOT_FOUND", error = "Unable to resolve Mono class for object" } end
    return { success = true, address = to_hex(addr), class_handle = to_hex(cls), class_name = name }
end

handlers.mono_dissect_object = function(params)
    if not mono_active() then
        return { success = false, error_code = "MONO_NOT_ATTACHED", error = "Mono not attached", hint = "Call mono_attach first" }
    end
    local addr = parse_addr(params.address)
    if not addr then return { success = false, error_code = "INVALID_ADDRESS", error = "Invalid object address" } end
    local cls, cname = mono_object_getClass(addr)
    if not cls then return { success = false, error_code = "NOT_FOUND", error = "Unable to resolve object class" } end
    local raw = (mono_class_enumFields and mono_class_enumFields(cls, true)) or {}
    local fields = {}
    for _, f in ipairs(raw) do
        if not f.isStatic and type(f.offset) == "number" then
            local faddr = addr + f.offset
            local val = nil
            local tn = tostring(f.typename or ""):lower()
            if tn:find("single") or tn == "float" then val = readFloat and readFloat(faddr)
            elseif tn:find("double") then val = readDouble and readDouble(faddr)
            elseif tn:find("boolean") or tn == "bool" then val = readBytes and (readBytes(faddr, 1) ~= 0)
            elseif tn:find("int32") or tn == "int" then val = readInteger and readInteger(faddr)
            elseif tn:find("int64") then val = readQword and readQword(faddr)
            else val = readPointer and to_hex(readPointer(faddr)) end
            fields[#fields + 1] = { name = f.name, type_name = f.typename, offset = to_hex(f.offset), value = val }
        end
    end
    return { success = true, address = to_hex(addr), class_name = cname, fields = fields }
end

handlers.mono_get_static_field = function(params)
    if not mono_active() then
        return { success = false, error_code = "MONO_NOT_ATTACHED", error = "Mono not attached", hint = "Call mono_attach first" }
    end
    local cls = resolve_mono_class(params)
    if not cls or cls == 0 then return { success = false, error_code = "NOT_FOUND", error = "Class not found" } end
    local ds = mono_enumDomains and mono_enumDomains() or {}
    local base = ds[1] and mono_class_getStaticFieldAddress and mono_class_getStaticFieldAddress(ds[1], cls)
    if not base or base == 0 then return { success = false, error_code = "NOT_FOUND", error = "Static field storage unavailable" } end
    local fields = mono_class_enumFields and mono_class_enumFields(cls, true) or {}
    for _, f in ipairs(fields) do
        if f.isStatic and f.name == params.field_name then
            local faddr = base + (f.offset or 0)
            return {
                success = true,
                field_name = f.name,
                type_name = f.typename,
                address = to_hex(faddr),
                value_qword = readQword and readQword(faddr),
                value_i32 = readInteger and readInteger(faddr),
                value_f32 = readFloat and readFloat(faddr),
            }
        end
    end
    return { success = false, error_code = "NOT_FOUND", error = "Static field not found: " .. tostring(params.field_name) }
end

handlers.mono_set_static_field = function(params)
    local cur = handlers.mono_get_static_field(params)
    if not cur.success then return cur end
    local addr = parse_addr(cur.address)
    local ty = tostring(params.value_type or cur.type_name or "i32"):lower()
    if ty:find("float") or ty:find("single") or ty == "f32" then writeFloat(addr, tonumber(params.value))
    elseif ty:find("double") or ty == "f64" then writeDouble(addr, tonumber(params.value))
    elseif ty:find("64") or ty == "u64" or ty == "i64" then writeQword(addr, tonumber(params.value))
    else writeInteger(addr, tonumber(params.value)) end
    return { success = true, address = cur.address, field_name = params.field_name, value = params.value }
end

handlers.mono_invoke_method = function(params)
    if not mono_active() then
        return { success = false, error_code = "MONO_NOT_ATTACHED", error = "Mono not attached", hint = "Call mono_attach first" }
    end
    local mh = parse_addr(params.method_handle)
    if not mh and mono_findMethod then
        mh = mono_findMethod(tostring(params.namespace or ""), tostring(params.class_name or ""), tostring(params.method_name or ""))
    end
    if not mh or mh == 0 then return { success = false, error_code = "NOT_FOUND", error = "Method not found" } end
    local ds = mono_enumDomains and mono_enumDomains() or {}
    local inst = parse_addr(params.instance) or 0
    local ret = mono_invoke_method(ds[1] or 0, mh, inst, params.args or {})
    return { success = true, method_handle = to_hex(mh), result = ret, result_hex = to_hex(ret) }
end

handlers.mono_export_class_to_ce_structure = function(params)
    if not mono_active() then
        return { success = false, error_code = "MONO_NOT_ATTACHED", error = "Mono not attached", hint = "Call mono_attach first" }
    end
    local full_name = (params.namespace and params.namespace ~= "") and (params.namespace .. "." .. params.class_name) or params.class_name
    if mono_createStructureFromName then
        local st = mono_createStructureFromName(full_name)
        if st then
            return { success = true, structure_name = st.Name, count = st.Count or 0 }
        end
    end
    return { success = false, error_code = "NOT_FOUND", error = "Failed to export Mono class to CE structure: " .. tostring(full_name) }
end

handlers.unity_find_gameobjects = function(params)
    if not mono_active() then
        return { success = false, error_code = "MONO_NOT_ATTACHED", error = "Mono not attached", hint = "Call mono_attach first" }
    end
    local limit = math.min(500, math.max(1, tonumber(params.limit) or 100))
    local filter = params.filter and tostring(params.filter):lower() or nil
    if type(unity) == "table" and unity.findObjectsOfType then
        local cls_name = tostring(params.class_name or "UnityEngine.GameObject")
        local ok, objs = pcall(unity.findObjectsOfType, cls_name, params.include_inactive == true)
        if ok and type(objs) == "table" then
            local out = {}
            for _, o in ipairs(objs) do
                local name = (unity.getName and select(2, pcall(unity.getName, o))) or ""
                if not filter or tostring(name):lower():find(filter, 1, true) then
                    out[#out + 1] = { address = to_hex(o), name = name }
                    if #out >= limit then break end
                end
            end
            return { success = true, unityscript_available = true, count = #out, objects = out }
        end
    end
    -- Safe read-only fallback when unityscript.lua is absent (no foreign-thread Unity API calls)
    local cls_res = handlers.mono_enum_classes({ assembly = "Assembly-CSharp", filter = params.filter, limit = limit })
    return {
        success = true,
        unityscript_available = false,
        fallback = "mono_readonly",
        count = cls_res.returned or 0,
        objects = cls_res.classes or {},
    }
end

handlers.unity_get_components = function(params)
    if not mono_active() then
        return { success = false, error_code = "MONO_NOT_ATTACHED", error = "Mono not attached", hint = "Call mono_attach first" }
    end
    local go = parse_addr(params.game_object)
    if not go then return { success = false, error_code = "INVALID_ADDRESS", error = "Invalid game_object address" } end
    if type(unity) == "table" and unity.getComponents then
        local ok, comps = pcall(unity.getComponents, go)
        if ok and type(comps) == "table" then
            local out = {}
            for _, c in ipairs(comps) do
                local cls, cname = mono_object_getClass(c)
                out[#out + 1] = { address = to_hex(c), class_handle = to_hex(cls), class_name = cname }
            end
            return { success = true, unityscript_available = true, game_object = to_hex(go), components = out }
        end
    end
    local cls, cname = mono_object_getClass(go)
    return {
        success = true,
        unityscript_available = false,
        fallback = "mono_readonly",
        game_object = to_hex(go),
        object_class = cname,
        class_handle = to_hex(cls),
        components = {},
    }
end

handlers.dotnet_enum_classes = function(params)
    if not getDotNetDataCollector then
        return { success = false, error_code = "INTERNAL_ERROR", error = "getDotNetDataCollector unavailable" }
    end
    local dc = getDotNetDataCollector()
    if not dc or not dc.Attached then
        return { success = false, error_code = "MONO_NOT_ATTACHED", error = ".NET DataCollector is not attached to target process" }
    end
    local filter = params.filter and tostring(params.filter):lower() or nil
    local offset = math.max(0, tonumber(params.offset) or 0)
    local limit = math.min(500, math.max(1, tonumber(params.limit) or 100))
    local all = {}
    local domains = dc.enumDomains() or {}
    for _, d in ipairs(domains) do
        local mods = dc.enumModuleList(d.DomainHandle) or {}
        for _, m in ipairs(mods) do
            local types = dc.enumTypeDefs(m.ModuleHandle) or {}
            for _, t in ipairs(types) do
                local tn = tostring(t.Name or "")
                if not filter or tn:lower():find(filter, 1, true) then
                    all[#all + 1] = { name = tn, token = to_hex(t.TypeDefToken), module = m.Name }
                end
            end
        end
    end
    local page = {}
    for i = offset + 1, math.min(#all, offset + limit) do page[#page + 1] = all[i] end
    return { success = true, offset = offset, limit = limit, total = #all, returned = #page, classes = page }
end

-- =============================================================================
-- Native Cheat Engine UI integration: status dot next to ProcessLabel + styled Plugins menu
-- =============================================================================
local ui_state = {
    installed = false,
    icons = {},
    bmp_icons = {},
    menu_icons = {},
    image_list = nil,
    owns_image_list = false,
    icon_indices = {},
    dot = nil,
    timer = nil,
    selftest_form = nil,
    menu_parent = nil,
    items = {},
    extras = {},
    last_dot_key = nil,
    last_status_running = false,
}

local function find_menu_index(parent, item)
    if not parent or not item then return -1 end
    local count = parent.Count or 0
    for i = 0, count - 1 do
        if parent.Item[i] == item then
            return i
        end
    end
    return -1
end

local function hex_to_bytes_table(hex)
    if type(hex) ~= "string" or #hex < 2 then return nil end
    local bytes = {}
    local n = 1
    for i = 1, #hex - 1, 2 do
        bytes[n] = tonumber(hex:sub(i, i + 1), 16) or 0
        n = n + 1
    end
    return bytes
end

local function load_png_into_picture(pic, hex)
    if not pic or not hex or not createMemoryStream then return false end
    local bytes = hex_to_bytes_table(hex)
    if not bytes or #bytes == 0 then return false end
    local ok, res = pcall(function()
        local ms = createMemoryStream()
        if ms.write then
            ms.write(bytes, #bytes)
        elseif ms.writeByte then
            for i = 1, #bytes do ms.writeByte(bytes[i]) end
        else
            ms.destroy()
            return false
        end
        local loaded = false
        if pic.PNG and pic.PNG.loadFromStream then
            ms.Position = 0
            local ok1 = pcall(function() pic.PNG.loadFromStream(ms) end)
            if ok1 and (pic.Width or 0) > 0 and (pic.Height or 0) > 0 then
                loaded = true
            end
        end
        if not loaded and pic.loadFromStream then
            ms.Position = 0
            local ok2 = pcall(function() pic.loadFromStream(ms) end)
            if ok2 and (pic.Width or 0) > 0 and (pic.Height or 0) > 0 then
                loaded = true
            end
        end
        ms.destroy()
        return loaded
    end)
    return ok and res == true
end

local function draw_fallback_dot_on_image(img, color_rgb)
    if not img then return end
    pcall(function()
        local w = img.Width > 0 and img.Width or 20
        local h = img.Height > 0 and img.Height or 20
        local bmp = createBitmap(w, h)
        local bg = 0xFF00FF -- clFuchsia transparency key
        local use_transparent = true
        pcall(function()
            if img.Parent and type(img.Parent.Color) == "number" and img.Parent.Color >= 0 and img.Parent.Color <= 0xFFFFFF then
                bg = img.Parent.Color
                use_transparent = false
            end
        end)
        local c = bmp.Canvas
        c.Brush.Color = bg
        c.FillRect(0, 0, w, h)
        c.Pen.Color = 0x1E1E1E
        c.Brush.Color = color_rgb
        c.Ellipse(2, 2, w - 2, h - 2)
        img.Picture.assign(bmp)
        bmp.destroy()
        img.Transparent = use_transparent
    end)
end

local function load_bmp_from_hex(hex, icon_size)
    if type(hex) ~= "string" or #hex < 54 or not createMemoryStream or not createBitmap then
        return nil
    end
    local bytes = hex_to_bytes_table(hex)
    if not bytes or #bytes < 54 then return nil end
    local sz = icon_size or 16
    local ok, bmp = pcall(function()
        local ms = createMemoryStream()
        ms.write(bytes, #bytes)
        ms.Position = 0
        local b = createBitmap(sz, sz)
        b.loadFromStream(ms)
        ms.destroy()
        return b
    end)
    if ok and bmp and bmp.Width > 0 and bmp.Height > 0 then
        return bmp
    end
    if ok and bmp then
        pcall(function() bmp.destroy() end)
    end
    return nil
end

local function load_icon_into_image_list(il, icon_key, icon_size)
    local hex_bmp = ui_state.bmp_icons[icon_key]
    if hex_bmp then
        local bmp = load_bmp_from_hex(hex_bmp, icon_size)
        if bmp then
            local ok, idx = pcall(function()
                return il.add(bmp, nil)
            end)
            pcall(function() bmp.destroy() end)
            if ok and type(idx) == "number" and idx >= 0 then
                return idx
            end
        end
    end
    local hex_png = ui_state.menu_icons[icon_key] or ui_state.icons[icon_key]
    if hex_png and createPicture then
        local ok, idx = pcall(function()
            local pic = createPicture()
            local added = -1
            if load_png_into_picture(pic, hex_png) and pic.Bitmap and pic.Bitmap.Width > 0 then
                added = il.add(pic.Bitmap, nil)
            end
            pic.destroy()
            return added
        end)
        if ok and type(idx) == "number" and idx >= 0 then
            return idx
        end
    end
    return -1
end

local function ensure_menu_image_list(parent)
    if ui_state.image_list then return ui_state.image_list end
    if not parent then return nil end
    local mf = getMainForm and getMainForm() or nil
    local keys = { "dot_green", "dot_amber", "dot_red", "play", "stop", "restart", "dashboard", "copy", "test", "folder", "info" }

    -- Primary path: append 16x16 icons into Cheat Engine's native MainForm.Menu.Images (mfImageList)
    -- and keep parent.SubMenuImages = nil so Windows/Lazarus renders Plugins with the exact same
    -- native dark-mode border, thin 1px dark separators, and DPI-scaled spacing as Table/File/Edit.
    local shared_il = nil
    pcall(function()
        if mf and mf.Menu and mf.Menu.Images then
            shared_il = mf.Menu.Images
        end
    end)
    if shared_il then
        pcall(function() parent.SubMenuImages = nil end)
        local icon_sz = 16
        pcall(function()
            if type(shared_il.Width) == "number" and shared_il.Width > 0 then
                icon_sz = shared_il.Width
            end
        end)
        local cache = _G.__rce_mcp_shared_il_cache
        local can_reuse = false
        if type(cache) == "table" and cache.il == shared_il and type(cache.indices) == "table" then
            local il_count = 0
            pcall(function() il_count = shared_il.Count or 0 end)
            can_reuse = true
            for _, k in ipairs(keys) do
                local idx = cache.indices[k]
                if type(idx) ~= "number" or idx < 0 or idx >= il_count then
                    can_reuse = false
                    break
                end
            end
        end
        ui_state.image_list = shared_il
        ui_state.owns_image_list = false
        ui_state.icon_indices = {}
        if can_reuse then
            for _, k in ipairs(keys) do
                ui_state.icon_indices[k] = cache.indices[k]
            end
        else
            for _, k in ipairs(keys) do
                local idx = load_icon_into_image_list(shared_il, k, icon_sz)
                if idx >= 0 then
                    ui_state.icon_indices[k] = idx
                end
            end
            _G.__rce_mcp_shared_il_cache = {
                il = shared_il,
                indices = ui_state.icon_indices,
            }
        end
        return shared_il
    end

    -- Fallback: only if MainForm.Menu.Images is unavailable (non-standard CE build)
    if not createImageList then return nil end
    local icon_sz = 16
    local ok, il = pcall(function()
        local list = createImageList(mf)
        list.Width = icon_sz
        list.Height = icon_sz
        pcall(function() list.Scaled = true end)
        pcall(function() list.Masked = false end)
        pcall(function() list.ColorDepth = 6 end) -- cd32Bit
        parent.SubMenuImages = list
        return list
    end)
    if not ok or not il then return nil end
    ui_state.image_list = il
    ui_state.owns_image_list = true
    ui_state.icon_indices = {}
    for _, k in ipairs(keys) do
        local idx = load_icon_into_image_list(il, k, icon_sz)
        if idx >= 0 then
            ui_state.icon_indices[k] = idx
        end
    end
    return il
end

local function set_menu_item_icon(item, icon_key)
    if not item then return end
    local cap = nil
    pcall(function() cap = item.Caption end)
    if cap == "-" then
        pcall(function() item.ImageIndex = -1 end)
        return
    end
    -- Prefer shared MainForm.Menu.Images TImageList (native dark-mode-safe menu icons in CE 7.5/7.6/7.7+)
    local idx = ui_state.icon_indices[icon_key]
    if type(idx) == "number" and idx >= 0 and ui_state.image_list then
        pcall(function() item.ImageIndex = idx end)
        return
    end
    -- Fallback: direct 32-bit BMP on TMenuItem.Bitmap
    local hex_bmp = ui_state.bmp_icons[icon_key]
    if hex_bmp then
        local bmp = load_bmp_from_hex(hex_bmp, 16)
        if bmp then
            pcall(function() item.Bitmap.assign(bmp) end)
            pcall(function() bmp.destroy() end)
            return
        end
    end
    -- Last resort: PNG stream fallback
    local hex = ui_state.menu_icons[icon_key] or ui_state.icons[icon_key]
    if not hex then return end
    pcall(function()
        if createPicture then
            local pic = createPicture()
            if load_png_into_picture(pic, hex) then
                if item.Bitmap and pic.Graphic then
                    item.Bitmap.assign(pic.Graphic)
                elseif pic.Bitmap then
                    item.Bitmap.assign(pic.Bitmap)
                end
            end
            pic.destroy()
        end
    end)
end

local function find_menu_item_any(root, captions)
    if not root then return nil, nil end
    local count = root.Count or 0
    for i = 0, count - 1 do
        local child = root.Item[i]
        if child then
            local cap = tostring(child.Caption or "")
            for _, target in ipairs(captions) do
                if cap == target then
                    return child, root
                end
            end
            local found, parent = find_menu_item_any(child, captions)
            if found then return found, parent end
        end
    end
    return nil, nil
end

local function find_menu_item_prefix(root, prefixes)
    if not root then return nil, nil end
    local count = root.Count or 0
    for i = 0, count - 1 do
        local child = root.Item[i]
        if child then
            local cap = tostring(child.Caption or "")
            for _, pref in ipairs(prefixes) do
                if cap:sub(1, #pref) == pref then
                    return child, root
                end
            end
        end
    end
    return nil, nil
end

local function find_process_label(mf)
    if not mf then return nil end
    local pl = nil
    pcall(function() pl = mf.ProcessLabel end)
    if pl then return pl end
    pcall(function()
        for i = 0, (mf.ComponentCount or 0) - 1 do
            local comp = mf.Component[i]
            if comp and comp.Name == "ProcessLabel" then
                pl = comp
                break
            end
        end
    end)
    return pl
end

local function position_status_dot()
    local dot = ui_state.dot
    if not dot or not getMainForm then return end
    pcall(function()
        local mf = getMainForm()
        local pl = find_process_label(mf)
        if not pl then return end
        local parent = pl.Parent or mf
        if dot.Parent ~= parent then
            dot.Parent = parent
        end
        local caption = tostring(pl.Caption or "")
        local text_w = 0
        pcall(function()
            if caption ~= "" and pl.Canvas and pl.Canvas.getTextWidth then
                text_w = pl.Canvas.getTextWidth(caption)
            end
        end)
        pcall(function()
            if caption ~= "" and mf.Canvas and mf.Canvas.getTextWidth and pl.Font then
                mf.Canvas.Font.assign(pl.Font)
                local w2 = mf.Canvas.getTextWidth(caption)
                if w2 and w2 > text_w then text_w = w2 end
            end
        end)
        local pl_left = pl.Left or 0
        local pl_width = pl.Width or 0
        local text_left = pl_left
        local align = pl.Alignment
        -- Lazarus TAlignment: 0=taLeftJustify, 1=taRightJustify, 2=taCenter
        local is_center = (align == 2) or (align == "taCenter")
        local is_right = (align == 1) or (align == "taRightJustify")
        if text_w > 0 and pl_width > text_w then
            if is_center then
                text_left = pl_left + math.floor((pl_width - text_w) / 2)
            elseif is_right then
                text_left = pl_left + pl_width - text_w
            end
        end
        local pl_h = pl.Height or 22
        local sz = math.max(16, math.min(20, pl_h - 5))
        if dot.Width ~= sz then dot.Width = sz end
        if dot.Height ~= sz then dot.Height = sz end
        local desired_left = text_left - sz - 12
        if desired_left < 2 then desired_left = 2 end
        local desired_top = (pl.Top or 0) + math.floor((pl_h - sz) / 2)
        if dot.Left ~= desired_left then dot.Left = desired_left end
        if dot.Top ~= desired_top then dot.Top = desired_top end
        dot.Visible = true
        if dot.bringToFront then dot.bringToFront() end
    end)
end

local function make_extra_menu_item(parent, caption, enabled, on_click)
    local mi = createMenuItem(parent)
    mi.Caption = caption
    mi.Enabled = enabled ~= false
    if caption == "-" then
        pcall(function() mi.ImageIndex = -1 end)
    end
    if on_click then
        mi.OnClick = on_click
    end
    ui_state.extras[#ui_state.extras + 1] = mi
    return mi
end

local function cleanup_ui()
    if ui_state.timer then
        pcall(function()
            ui_state.timer.Enabled = false
            ui_state.timer.destroy()
        end)
        ui_state.timer = nil
    end
    if ui_state.dot then
        pcall(function() ui_state.dot.destroy() end)
        ui_state.dot = nil
    end
    if ui_state.selftest_form then
        pcall(function() ui_state.selftest_form.destroy() end)
        ui_state.selftest_form = nil
    end
    for _, mi in ipairs(ui_state.extras) do
        pcall(function()
            if mi.Parent then
                local idx = find_menu_index(mi.Parent, mi)
                if idx >= 0 then mi.Parent.delete(idx) end
            end
            mi.destroy()
        end)
    end
    if ui_state.owns_image_list then
        if ui_state.menu_parent and ui_state.image_list then
            pcall(function()
                if ui_state.menu_parent.SubMenuImages == ui_state.image_list then
                    ui_state.menu_parent.SubMenuImages = nil
                end
            end)
        end
        if ui_state.image_list then
            pcall(function() ui_state.image_list.destroy() end)
        end
    end
    ui_state.image_list = nil
    ui_state.owns_image_list = false
    ui_state.icon_indices = {}
    ui_state.extras = {}
    ui_state.items = {}
    ui_state.menu_parent = nil
    ui_state.last_dot_key = nil
    ui_state.installed = false
end

local function apply_ui_status(status)
    if not status then return end
    local running = status.running == true
    local fallback = status.port_fallback == true
    local port = tonumber(status.port) or 8765
    local cfg_port = tonumber(status.configured_port) or port
    local mcp_url = tostring(status.mcp_url or ("http://127.0.0.1:" .. tostring(port) .. "/mcp"))
    local proc_name = status.process_name and tostring(status.process_name) or nil
    local attached_pid = status.attached_pid and tonumber(status.attached_pid) or nil
    local req_count = tonumber(status.request_count) or 0
    local sse_clients = tonumber(status.active_sse_clients) or 0
    local fallback_reason = status.port_fallback_reason and tostring(status.port_fallback_reason) or nil
    local last_error = status.last_error and tostring(status.last_error) or nil

    ui_state.last_status_running = running

    local dot_key = "dot_red"
    local fallback_bgr = 0x4444EF -- #EF4444 in Delphi BGR
    local state_headline = "STOPPED"
    if running and fallback then
        dot_key = "dot_amber"
        fallback_bgr = 0x0B9EF5 -- #F59E0B in Delphi BGR
        state_headline = "ONLINE (FALLBACK PORT)"
    elseif running then
        dot_key = "dot_green"
        fallback_bgr = 0x5EC522 -- #22C55E in Delphi BGR
        state_headline = "ONLINE"
    elseif last_error and last_error ~= "" then
        dot_key = "dot_red"
        fallback_bgr = 0x4444EF
        state_headline = "ERROR"
    elseif not attached_pid or attached_pid == 0 then
        dot_key = "dot_red"
        fallback_bgr = 0x4444EF
        state_headline = "STANDBY (NO PROCESS)"
    end

    -- Build rich multi-line tooltip for the status dot
    local lines = { "Rust-CheatEngine-MCP — " .. state_headline }
    if running then
        lines[#lines + 1] = "Endpoint: " .. mcp_url
        if fallback then
            lines[#lines + 1] = "Port " .. tostring(cfg_port) .. " was busy (used fallback port " .. tostring(port) .. ")"
            if fallback_reason and fallback_reason ~= "" then
                lines[#lines + 1] = fallback_reason
            end
        end
        if attached_pid and attached_pid > 0 then
            local pdesc = proc_name and (proc_name .. " (PID " .. tostring(attached_pid) .. ")") or ("PID " .. tostring(attached_pid))
            lines[#lines + 1] = "Process: " .. pdesc
        else
            lines[#lines + 1] = "Process: None attached"
        end
        lines[#lines + 1] = "Requests: " .. tostring(req_count) .. "  |  Active SSE: " .. tostring(sse_clients)
        lines[#lines + 1] = "Click to open Web Dashboard"
    else
        lines[#lines + 1] = "Configured port: " .. tostring(cfg_port)
        if last_error and last_error ~= "" then
            lines[#lines + 1] = "Error: " .. last_error
            lines[#lines + 1] = "Click to retry starting MCP server"
        elseif not attached_pid or attached_pid == 0 then
            lines[#lines + 1] = "Auto-starts when you attach to a process"
            lines[#lines + 1] = "Click to start manually now"
        else
            lines[#lines + 1] = "Click to start MCP server"
        end
    end
    local hint = table.concat(lines, "\n")

    if ui_state.dot then
        pcall(function()
            if ui_state.last_dot_key ~= dot_key then
                local loaded = false
                -- Primary: RGBA PNG directly into TCEImage.Picture (native alpha blend on dark/light CE themes)
                local hex_png = ui_state.icons[dot_key]
                if hex_png and ui_state.dot.Picture then
                    loaded = load_png_into_picture(ui_state.dot.Picture, hex_png)
                end
                -- Fallback: 32-bit BMP via Picture.assign(bmp) (TBitmap in CE Lua has no .assign!)
                if not loaded then
                    local hex_bmp = ui_state.bmp_icons[dot_key]
                    if hex_bmp then
                        local bmp = load_bmp_from_hex(hex_bmp, 16)
                        if bmp then
                            local ok_a = pcall(function() ui_state.dot.Picture.assign(bmp) end)
                            bmp.destroy()
                            loaded = ok_a and (ui_state.dot.Picture.Width or 0) > 0
                        end
                    end
                end
                if loaded then
                    ui_state.dot.Stretch = true
                    ui_state.dot.Proportional = true
                    ui_state.dot.Transparent = false
                else
                    draw_fallback_dot_on_image(ui_state.dot, fallback_bgr)
                end
                ui_state.last_dot_key = dot_key
            end
        end)
        -- Always update tooltip in its own pcall so picture issues can never hide hints
        pcall(function()
            ui_state.dot.Hint = hint
            ui_state.dot.ParentShowHint = false
            ui_state.dot.ShowHint = true
            if Application then Application.ShowHint = true end
        end)
        position_status_dot()
    end

    -- Update styled Plugins menu items & icons
    local it = ui_state.items
    pcall(function()
        if it.status_header then
            if running and fallback then
                it.status_header.Caption = string.format("MCP: Fallback (127.0.0.1:%d • %d busy)", port, cfg_port)
            elseif running then
                it.status_header.Caption = string.format("MCP: Online (127.0.0.1:%d)", port)
            elseif last_error and last_error ~= "" then
                it.status_header.Caption = string.format("MCP: Error (Port %d unavailable)", cfg_port)
            elseif not attached_pid or attached_pid == 0 then
                it.status_header.Caption = "MCP: Standby (Attach a process)"
            else
                it.status_header.Caption = string.format("MCP: Stopped (Port %d)", cfg_port)
            end
            it.status_header.Hint = hint
            set_menu_item_icon(it.status_header, dot_key)
        end
        if it.start_stop then
            if running then
                it.start_stop.Caption = "Stop MCP Server"
                set_menu_item_icon(it.start_stop, "stop")
            else
                it.start_stop.Caption = "Start MCP Server"
                set_menu_item_icon(it.start_stop, "play")
            end
        end
        if it.dashboard then
            it.dashboard.Caption = "Open Web Dashboard"
            set_menu_item_icon(it.dashboard, "dashboard")
        end
        if it.copy_url then
            it.copy_url.Caption = string.format("Copy MCP URL (127.0.0.1:%d/mcp)", port)
            set_menu_item_icon(it.copy_url, "copy")
        end
        if it.restart then
            if fallback or (not running and last_error and last_error ~= "") then
                it.restart.Caption = string.format("Restart Server (Retry port %d)", cfg_port)
            else
                it.restart.Caption = "Restart MCP Server"
            end
            set_menu_item_icon(it.restart, "restart")
        end
        if it.test_bridge then
            it.test_bridge.Caption = "Test Bridge (Self-Test)"
            set_menu_item_icon(it.test_bridge, "test")
        end
        if it.open_logs then
            it.open_logs.Caption = "Open Logs && Config Folder"
            set_menu_item_icon(it.open_logs, "folder")
        end
        if it.about then
            set_menu_item_icon(it.about, "info")
        end
    end)
end

handlers.ui_install = function(params)
    cleanup_ui()
    if type(params) == "table" and type(params.icons) == "table" then
        ui_state.icons = params.icons
    end
    if type(params) == "table" and type(params.bmp_icons) == "table" then
        ui_state.bmp_icons = params.bmp_icons
    end
    if type(params) == "table" and type(params.menu_icons) == "table" then
        ui_state.menu_icons = params.menu_icons
    end
    local mf = getMainForm and getMainForm() or nil
    if not mf then
        return { success = false, error_code = "INTERNAL_ERROR", error = "MainForm unavailable" }
    end

    -- 1. Create status indicator circle next to MainForm.ProcessLabel
    local dot_created = false
    local pl = find_process_label(mf)
    if pl and createImage then
        pcall(function()
            local parent = pl.Parent or mf
            local img = createImage(parent)
            img.Name = "CeMcpStatusDot"
            img.Width = 20
            img.Height = 20
            img.Stretch = true
            img.Proportional = true
            img.ParentShowHint = false
            img.ShowHint = true
            img.Cursor = -21 -- crHandPoint
            img.OnClick = function()
                if ui_state.last_status_running and ui_state.items.dashboard then
                    pcall(function() ui_state.items.dashboard.doClick() end)
                elseif ui_state.items.start_stop then
                    pcall(function() ui_state.items.start_stop.doClick() end)
                end
            end
            ui_state.dot = img
            dot_created = true
        end)
    end

    -- 2. Enhance SDK-registered Plugins menu items with custom icons, status header & separators
    local menu_styled = false
    pcall(function()
        local menu_root = mf.Menu and mf.Menu.Items
        if not menu_root then return end
        local mi_start, parent = find_menu_item_any(menu_root, {
            "MCP: Start / Stop",
            "Stop MCP Server",
            "Start MCP Server",
        })
        if not mi_start or not parent then return end
        local mi_dash = find_menu_item_any(parent, { "MCP: Open Dashboard", "Open Web Dashboard" })
        local mi_copy = find_menu_item_prefix(parent, { "MCP: Copy MCP URL", "Copy MCP URL" })
        local mi_restart = find_menu_item_prefix(parent, { "MCP: Restart Server", "Restart MCP Server", "Restart Server" })
        local mi_test = find_menu_item_any(parent, { "MCP: Test Bridge", "Test Bridge (Self-Test)" })
        local mi_logs = find_menu_item_any(parent, { "MCP: Open Logs Folder", "Open Logs && Config Folder" })

        ui_state.menu_parent = parent
        ui_state.items.start_stop = mi_start
        ui_state.items.dashboard = mi_dash
        ui_state.items.copy_url = mi_copy
        ui_state.items.restart = mi_restart
        ui_state.items.test_bridge = mi_test
        ui_state.items.open_logs = mi_logs

        ensure_menu_image_list(parent)

        -- Insert header, separators, and about link around our items (CE TMenuItem has no indexOf!)
        local idx = find_menu_index(parent, mi_start)
        if idx >= 0 then
            -- Keep header Enabled=true so Windows renders the green/amber/red status dot in vivid color (not greyed out!)
            local header = make_extra_menu_item(parent, "MCP: Initializing...", true, function()
                if ui_state.last_status_running and ui_state.items.dashboard then
                    pcall(function() ui_state.items.dashboard.doClick() end)
                elseif ui_state.items.start_stop then
                    pcall(function() ui_state.items.start_stop.doClick() end)
                end
            end)
            local sep1 = make_extra_menu_item(parent, "-", true, nil)
            parent.insert(idx, header)
            parent.insert(idx + 1, sep1)
            ui_state.items.status_header = header

            local sep2_anchor = mi_logs or mi_restart or mi_copy or mi_dash or mi_start
            local after_idx = find_menu_index(parent, sep2_anchor)
            if mi_logs and after_idx >= 0 then
                local sep2 = make_extra_menu_item(parent, "-", true, nil)
                parent.insert(after_idx, sep2)
                after_idx = find_menu_index(parent, mi_logs) + 1
            else
                after_idx = (after_idx >= 0 and after_idx or (parent.Count - 1)) + 1
            end
            local about = make_extra_menu_item(parent, "About — XoRLiO (xorlio.net)", true, function()
                if shellExecute then
                    pcall(shellExecute, "https://xorlio.net")
                end
            end)
            parent.insert(after_idx, about)
            ui_state.items.about = about
            menu_styled = true
        end
    end)

    -- 3. Keep status dot glued to ProcessLabel on resize / process attach changes
    if dot_created and createTimer then
        pcall(function()
            local t = createTimer(mf)
            t.Interval = 750
            t.OnTimer = function()
                position_status_dot()
            end
            t.Enabled = true
            ui_state.timer = t
        end)
    end

    ui_state.installed = true
    if type(params) == "table" and type(params.status) == "table" then
        apply_ui_status(params.status)
    end
    return {
        success = true,
        dot_created = dot_created,
        menu_styled = menu_styled,
    }
end

handlers.ui_ensure = function(params)
    local dot_ok = false
    if ui_state.dot then
        pcall(function() dot_ok = ui_state.dot.Parent ~= nil end)
    end
    local menu_ok = ui_state.items.status_header ~= nil and ui_state.image_list ~= nil
    if not ui_state.installed or not dot_ok or not menu_ok then
        return handlers.ui_install(params)
    end
    return handlers.ui_update(params)
end

handlers.ui_update = function(params)
    if type(params) == "table" and type(params.status) == "table" then
        apply_ui_status(params.status)
    end
    return { success = true }
end

handlers.ui_show_selftest = function(params)
    if type(params) ~= "table" or not createForm then
        return { success = false, error_code = "INTERNAL_ERROR", error = "CE form API unavailable" }
    end
    local ok, err = pcall(function()
        if ui_state.selftest_form then
            pcall(function() ui_state.selftest_form.destroy() end)
            ui_state.selftest_form = nil
        end

        local mf = getMainForm and getMainForm() or nil
        local is_dark = true
        local form_bg = 0x222222
        local text_fg = 0xEDEDED
        if mf then
            pcall(function()
                local c = mf.Color
                if type(c) == "number" and c >= 0 and c <= 0xFFFFFF then
                    form_bg = c
                    local r = c % 256
                    local g = math.floor(c / 256) % 256
                    local b = math.floor(c / 65536) % 256
                    is_dark = (r + g + b) < 384
                end
                if mf.Font and type(mf.Font.Color) == "number" and mf.Font.Color >= 0 and mf.Font.Color <= 0xFFFFFF then
                    text_fg = mf.Font.Color
                elseif not is_dark then
                    text_fg = 0x181818
                end
            end)
        end

        local memo_bg = is_dark and 0x161616 or 0xFFFFFF
        local memo_fg = is_dark and 0xE8E8E8 or 0x181818
        local muted_fg = is_dark and 0xA6A1A1 or 0x555555
        local all_passed = params.all_passed == true
        local passed_cnt = tonumber(params.passed_count) or 0
        local total_cnt = tonumber(params.total_count) or 6
        local mcp_url = tostring(params.mcp_url or "")
        local report_text = tostring(params.report_text or "")
        local agent_prompt = tostring(params.agent_prompt or "")

        local f = createForm(false)
        f.Name = "CeMcpSelfTestForm"
        f.Caption = "Rust-CheatEngine-MCP — Bridge Self-Test"
        f.Color = form_bg
        pcall(function() f.Font.Color = text_fg end)
        f.OnClose = function()
            ui_state.selftest_form = nil
            return caFree
        end

        -- Measure real DPI & font metrics on the form canvas (works accurately at 100%, 125%, 150%, 175%, 200% DPI)
        local dpi = 96
        pcall(function()
            if getScreenDPI then
                local d = getScreenDPI()
                if type(d) == "number" and d > dpi then dpi = d end
            end
        end)
        pcall(function()
            if Screen and type(Screen.PixelsPerInch) == "number" and Screen.PixelsPerInch > dpi then
                dpi = Screen.PixelsPerInch
            end
        end)

        local mono_font_size = 9
        local mono_w = 8
        local mono_h = 18
        local ui_h = 18
        local title_h = 24
        pcall(function()
            if mf and mf.Font then f.Canvas.Font.assign(mf.Font) end
            ui_h = math.max(16, f.Canvas.getTextHeight("Ag") + 2)
            f.Canvas.Font.Size = 11
            pcall(function() f.Canvas.Font.Style = "[fsBold]" end)
            title_h = math.max(22, f.Canvas.getTextHeight("Ag") + 4)
            f.Canvas.Font.Style = "[]"
            f.Canvas.Font.Name = "Consolas"
            f.Canvas.Font.Size = mono_font_size
            mono_w = math.max(7, f.Canvas.getTextWidth("0123456789ABCDEF") / 16)
            mono_h = math.max(16, f.Canvas.getTextHeight("Ag") + 3)
        end)

        local scale = math.max(dpi / 96.0, ui_h / 16.0)
        local function sc(v) return math.floor(v * scale + 0.5) end

        -- Measure content bounds so all 6 checks + agent prompt fit cleanly with zero horizontal scroll
        local rep_lines, max_rep_chars = 0, 74
        for line in (report_text .. "\n"):gmatch("(.-)\r?\n") do
            rep_lines = rep_lines + 1
            if #line > max_rep_chars then max_rep_chars = #line end
        end
        local prm_lines, max_prm_chars = 0, 64
        for line in (agent_prompt .. "\n"):gmatch("(.-)\r?\n") do
            prm_lines = prm_lines + 1
            if #line > max_prm_chars then max_prm_chars = #line end
        end

        local scr_w, scr_h = 1920, 1080
        pcall(function()
            if getScreenWidth then scr_w = getScreenWidth() end
            if getScreenHeight then scr_h = getScreenHeight() end
            if Screen and Screen.WorkAreaWidth and Screen.WorkAreaWidth > 0 then scr_w = Screen.WorkAreaWidth end
            if Screen and Screen.WorkAreaHeight and Screen.WorkAreaHeight > 0 then scr_h = Screen.WorkAreaHeight end
        end)

        local pad = sc(18)
        local gap = sc(12)
        local lbl_gap = sc(6)
        local banner_h = title_h + ui_h + sc(22)
        local btn_h = math.max(sc(34), ui_h + sc(14))

        local needed_w = math.floor((math.max(max_rep_chars, 78) + 4) * mono_w) + pad * 2 + sc(28)
        local form_w = math.max(sc(760), math.min(needed_w, scr_w - sc(80)))

        local rep_h = math.max(sc(180), math.min(sc(360), (rep_lines + 1) * mono_h + sc(18)))
        -- Estimate wrapped lines for prompt box
        local chars_per_row = math.max(40, math.floor((form_w - pad * 2 - sc(26)) / mono_w))
        local wrapped_prm = 0
        for line in (agent_prompt .. "\n"):gmatch("(.-)\r?\n") do
            wrapped_prm = wrapped_prm + math.max(1, math.ceil(#line / chars_per_row))
        end
        local prm_h = math.max(sc(110), math.min(sc(220), (wrapped_prm + 1) * mono_h + sc(18)))

        local total_h = pad + banner_h + gap + ui_h + lbl_gap + rep_h + gap + ui_h + lbl_gap + prm_h + gap + btn_h + pad
        local form_h = math.min(total_h, scr_h - sc(90))
        if form_h < total_h then
            local deficit = total_h - form_h
            local cut_rep = math.floor(deficit * 0.6)
            rep_h = math.max(sc(120), rep_h - cut_rep)
            prm_h = math.max(sc(88), prm_h - (deficit - cut_rep))
        end

        f.ClientWidth = form_w
        f.ClientHeight = form_h
        pcall(function()
            f.Constraints.MinWidth = sc(600)
            f.Constraints.MinHeight = sc(440)
        end)

        -- 1. Styled top status banner card with colored accent rail
        local accent_bgr = all_passed and 0x5EC522 or 0x4444EF
        local banner_bg = is_dark and (all_passed and 0x1D281E or 0x1D1D2B) or (all_passed and 0xEAF8EE or 0xFDECEC)
        local banner = createPanel(f)
        pcall(function() banner.BevelOuter = "bvNone" end)
        banner.Color = banner_bg
        banner.Caption = ""

        local rail = createPanel(banner)
        pcall(function() rail.BevelOuter = "bvNone" end)
        rail.Color = accent_bgr
        rail.Caption = ""
        rail.Left = 0
        rail.Top = 0
        rail.Width = sc(5)
        rail.Height = banner_h

        local lbl_status = createLabel(banner)
        lbl_status.Left = sc(16)
        lbl_status.Top = sc(9)
        lbl_status.Font.Size = 11
        pcall(function() lbl_status.Font.Style = "[fsBold]" end)
        lbl_status.Font.Color = accent_bgr
        if all_passed then
            lbl_status.Caption = string.format("PASS — All %d/%d live MCP bridge checks passed", passed_cnt, total_cnt)
        else
            lbl_status.Caption = string.format("ATTENTION — %d/%d live MCP bridge checks passed", passed_cnt, total_cnt)
        end

        local lbl_sub = createLabel(banner)
        lbl_sub.Left = sc(16)
        lbl_sub.Top = sc(11) + title_h
        lbl_sub.Font.Color = muted_fg
        lbl_sub.Caption = string.format("Endpoint: %s   •   Verified over live loopback HTTP & CE Lua", mcp_url)

        -- 2. Diagnostic report section
        local lbl_rep = createLabel(f)
        lbl_rep.Caption = "Live Diagnostic Report"
        lbl_rep.Font.Color = text_fg
        pcall(function() lbl_rep.Font.Style = "[fsBold]" end)

        local memo_rep = createMemo(f)
        memo_rep.ReadOnly = true
        memo_rep.WordWrap = false
        memo_rep.Color = memo_bg
        memo_rep.Font.Color = memo_fg
        memo_rep.Font.Name = "Consolas"
        memo_rep.Font.Size = mono_font_size
        pcall(function() memo_rep.ScrollBars = "ssAutoBoth" end)
        memo_rep.Lines.Text = report_text

        -- 3. AI Agent verification prompt section
        local lbl_prompt = createLabel(f)
        lbl_prompt.Caption = "AI Agent Verification Prompt (paste into Antigravity / Claude / Cursor)"
        lbl_prompt.Font.Color = text_fg
        pcall(function() lbl_prompt.Font.Style = "[fsBold]" end)

        local memo_prompt = createMemo(f)
        memo_prompt.ReadOnly = true
        memo_prompt.WordWrap = true
        memo_prompt.Color = memo_bg
        memo_prompt.Font.Color = is_dark and 0xFCD37D or 0x1E3A8A
        memo_prompt.Font.Name = "Consolas"
        memo_prompt.Font.Size = mono_font_size
        pcall(function() memo_prompt.ScrollBars = "ssAutoVertical" end)
        memo_prompt.Lines.Text = agent_prompt

        -- 4. DPI-scaled buttons measured against actual UI text width
        local function btn_width_for(text, min_base)
            local tw = sc(min_base)
            pcall(function()
                if mf and mf.Font then f.Canvas.Font.assign(mf.Font) end
                tw = math.max(tw, f.Canvas.getTextWidth(text) + sc(34))
            end)
            return tw
        end

        local btn_prompt = createButton(f)
        btn_prompt.Caption = "Copy Agent Prompt"
        btn_prompt.Width = btn_width_for("Copy Agent Prompt", 150)
        btn_prompt.Height = btn_h
        btn_prompt.OnClick = function()
            if writeToClipboard then pcall(writeToClipboard, agent_prompt) end
            btn_prompt.Caption = "Prompt Copied!"
        end

        local btn_report = createButton(f)
        btn_report.Caption = "Copy Report"
        btn_report.Width = btn_width_for("Copy Report", 115)
        btn_report.Height = btn_h
        btn_report.OnClick = function()
            if writeToClipboard then pcall(writeToClipboard, report_text) end
            btn_report.Caption = "Report Copied!"
        end

        local btn_rerun = createButton(f)
        btn_rerun.Caption = "Re-run Test"
        btn_rerun.Width = btn_width_for("Re-run Test", 110)
        btn_rerun.Height = btn_h
        btn_rerun.OnClick = function()
            if ui_state.items.test_bridge then
                pcall(function() ui_state.items.test_bridge.doClick() end)
            end
        end

        local btn_close = createButton(f)
        btn_close.Caption = "Close"
        btn_close.Width = btn_width_for("Close", 92)
        btn_close.Height = btn_h
        btn_close.OnClick = function()
            f.close()
        end

        -- Responsive layout function (called initially and on any window resize)
        local rep_ratio = rep_h / math.max(1, rep_h + prm_h)
        local function layout()
            local cw = f.ClientWidth
            local ch = f.ClientHeight
            local inner_w = math.max(sc(300), cw - pad * 2)

            banner.Left = pad
            banner.Top = pad
            banner.Width = inner_w
            banner.Height = banner_h
            rail.Height = banner_h

            local y = pad + banner_h + gap
            local fixed_other = y + ui_h + lbl_gap + gap + ui_h + lbl_gap + gap + btn_h + pad
            local avail_memos = math.max(sc(180), ch - fixed_other)
            local cur_rep_h = math.max(sc(100), math.floor(avail_memos * rep_ratio))
            local cur_prm_h = math.max(sc(76), avail_memos - cur_rep_h)

            lbl_rep.Left = pad
            lbl_rep.Top = y
            y = y + ui_h + lbl_gap

            memo_rep.Left = pad
            memo_rep.Top = y
            memo_rep.Width = inner_w
            memo_rep.Height = cur_rep_h
            y = y + cur_rep_h + gap

            lbl_prompt.Left = pad
            lbl_prompt.Top = y
            y = y + ui_h + lbl_gap

            memo_prompt.Left = pad
            memo_prompt.Top = y
            memo_prompt.Width = inner_w
            memo_prompt.Height = cur_prm_h

            local by = ch - pad - btn_h
            local bgap = sc(10)
            btn_prompt.Left = pad
            btn_prompt.Top = by
            btn_report.Left = btn_prompt.Left + btn_prompt.Width + bgap
            btn_report.Top = by
            btn_rerun.Left = btn_report.Left + btn_report.Width + bgap
            btn_rerun.Top = by
            btn_close.Left = cw - pad - btn_close.Width
            btn_close.Top = by
        end

        layout()
        f.OnResize = function()
            pcall(layout)
        end

        ui_state.selftest_form = f
        pcall(function() f.centerScreen() end)
        f.show()
        pcall(function() f.bringToFront() end)
    end)
    if not ok then
        return { success = false, error_code = "LUA_ERROR", error = tostring(err) }
    end
    return { success = true }
end

handlers.ui_uninstall = function(_params)
    cleanup_ui()
    return { success = true }
end

-- Intercepts blocking CE modal dialogs during automated MCP dispatch so CE's main thread never hangs.
local function with_no_modal_dialogs(fn)
    local captured = {}
    local orig_msg_dlg = _G.messageDialog
    local orig_show_msg = _G.showMessage
    local orig_input_q = _G.inputQuery
    _G.messageDialog = function(msg, ...)
        captured[#captured + 1] = tostring(msg or "")
        return mrCancel or 2
    end
    _G.showMessage = function(msg, ...)
        captured[#captured + 1] = tostring(msg or "")
    end
    _G.inputQuery = function(caption, prompt, default_val)
        captured[#captured + 1] = tostring(caption or "") .. ": " .. tostring(prompt or "")
        return nil
    end
    local err_handler = (debug and debug.traceback) or tostring
    local ok, result = xpcall(fn, err_handler)
    _G.messageDialog = orig_msg_dlg
    _G.showMessage = orig_show_msg
    _G.inputQuery = orig_input_q
    return ok, result, captured
end

function M.dispatch(method, params_json)
    local ok, result, captured = with_no_modal_dialogs(function()
        local handler = handlers[method]
        if not handler then
            return {
                success = false,
                error_code = "NOT_FOUND",
                error = "Unknown Lua method: " .. tostring(method),
            }
        end
        local params = json_decode(params_json or "{}")
        return handler(params)
    end)

    if not ok then
        local msg = tostring(result)
        if #captured > 0 then
            msg = msg .. " (suppressed CE dialog: " .. table.concat(captured, "; ") .. ")"
        end
        return json_encode({
            success = false,
            error_code = "LUA_ERROR",
            error = msg,
        })
    end
    if type(result) == "table" and result.success == false and #captured > 0 then
        result.suppressed_dialogs = captured
    end
    return json_encode(result)
end

__ce_mcp_internal = M
