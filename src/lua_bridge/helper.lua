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
            out[#out + 1] = { name = v.name or tostring(k), address = to_hex(v.address) }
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
    if setProperty and getSettingsForm then
        pcall(function() reinitializeSymbolhandler(true) end)
    end
    return { success = true, enabled = params.enable ~= false }
end

handlers.enable_kernel_symbols = function(params)
    if reinitializeSymbolhandler then pcall(function() reinitializeSymbolhandler(true) end) end
    return { success = true, enabled = params.enable ~= false }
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

handlers.auto_assemble = function(params)
    if not autoAssemble then return { success = false, error_code = "INTERNAL_ERROR", error = "autoAssemble unavailable" } end
    local ok, info = autoAssemble(tostring(params.script))
    if not ok then
        return { success = false, error_code = "LUA_ERROR", error = tostring(info or "autoAssemble failed") }
    end
    return { success = true, assembled = true }
end

handlers.auto_assemble_check = function(params)
    if not autoAssembleCheck then return { success = false, error_code = "INTERNAL_ERROR", error = "autoAssembleCheck unavailable" } end
    local ok, err = autoAssembleCheck(tostring(params.script), params.enable ~= false)
    return { success = ok == true, valid = ok == true, error = (not ok) and tostring(err) or nil }
end

handlers.generate_code_injection_script = function(params)
    local addr = tostring(params.address or "")
    local script = params.aob and
        string.format("[ENABLE]\naobscanmodule(INJECT,%s,90 90)\nalloc(newmem,$1000,%s)\nlabel(code)\nlabel(return)\nnewmem:\ncode:\n  jmp return\nINJECT:\n  jmp newmem\nreturn:\n[DISABLE]\nINJECT:\n  db 90 90\ndealloc(newmem)", addr, addr) or
        string.format("[ENABLE]\nalloc(newmem,$1000,%s)\nlabel(returnhere)\nlabel(originalcode)\nnewmem:\noriginalcode:\n  jmp returnhere\n%s:\n  jmp newmem\nreturnhere:\n[DISABLE]\ndealloc(newmem)", addr, addr)
    return { success = true, script = script }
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
    local ok = injectDLL(tostring(params.path))
    return { success = ok ~= false, path = params.path }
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

handlers.dbk_get_cr3 = function(_params)
    if not dbk_getCR3 then return { success = false, error_code = "INTERNAL_ERROR", error = "DBK driver not loaded (dbk_getCR3 unavailable)" } end
    local cr3 = dbk_getCR3()
    return { success = true, cr3 = to_hex(cr3) }
end

handlers.dbk_get_physical_address = function(params)
    if not dbk_getPhysicalAddress then return { success = false, error_code = "INTERNAL_ERROR", error = "DBK driver not loaded" } end
    local addr = parse_addr(params.address)
    if not addr then return { success = false, error_code = "INVALID_ADDRESS", error = "Invalid address" } end
    local pa = dbk_getPhysicalAddress(addr)
    return { success = true, virtual_address = to_hex(addr), physical_address = to_hex(pa) }
end

handlers.dbk_read_physical = function(params)
    if not readBytes then return { success = false, error_code = "INTERNAL_ERROR", error = "readBytes unavailable" } end
    local pa = parse_addr(params.physical_address)
    local sz = math.min(65536, math.max(1, tonumber(params.size) or 16))
    if not pa then return { success = false, error_code = "INVALID_ADDRESS", error = "Invalid physical address" } end
    local b = dbk_readPhysicalMemory and dbk_readPhysicalMemory(pa, sz)
    if not b then return { success = false, error_code = "INTERNAL_ERROR", error = "dbk_readPhysicalMemory unavailable or failed" } end
    return { success = true, physical_address = to_hex(pa), size = #b, bytes = b }
end

handlers.dbvm_start_watch = function(params)
    local addr = parse_addr(params.address)
    if not addr then return { success = false, error_code = "INVALID_ADDRESS", error = "Invalid address" } end
    local mode = tostring(params.mode or "write"):lower()
    local max_e = tonumber(params.max_entries) or 256
    local fn = (mode == "execute" and dbvm_watch_executes) or (mode == "access" and dbvm_watch_reads) or dbvm_watch_writes
    if not fn then return { success = false, error_code = "INTERNAL_ERROR", error = "DBVM watch API unavailable" } end
    local id = fn(addr, 1, 0, max_e)
    return { success = id ~= nil, watch_id = id, address = to_hex(addr), mode = mode }
end

handlers.dbvm_poll_watch = function(params)
    if not dbvm_watch_retrievelog then return { success = false, error_code = "INTERNAL_ERROR", error = "DBVM unavailable" } end
    local entries = dbvm_watch_retrievelog(tonumber(params.watch_id)) or {}
    return { success = true, watch_id = params.watch_id, count = #entries, entries = entries }
end

handlers.dbvm_stop_watch = function(params)
    if not dbvm_watch_disable then return { success = false, error_code = "INTERNAL_ERROR", error = "DBVM unavailable" } end
    dbvm_watch_disable(tonumber(params.watch_id))
    return { success = true, watch_id = params.watch_id }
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
        pcall(function() if debug_continueFromBreakpoint then debug_continueFromBreakpoint(co_run or 0) end end)
    end
    return { success = true }
end

handlers.debug_setBreakpoint = function(params)
    if not debug_setBreakpoint then
        return { success = false, error_code = "INTERNAL_ERROR", error = "debug_setBreakpoint unavailable" }
    end
    local addr = parse_addr(params.address)
    if not addr then return { success = false, error_code = "INVALID_ADDRESS", error = "Invalid breakpoint address" } end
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
    local opt_s = tostring((params and params.option) or "run"):lower()
    local opt = (opt_s == "step_into" and co_stepinto)
        or (opt_s == "step_over" and co_stepover)
        or (opt_s == "step_out" and co_runtill)
        or co_run or 0
    pcall(debug_continueFromBreakpoint, opt)
    return { success = true, option = opt_s }
end

handlers.debug_getContext = function(_params)
    if debug_getContext then pcall(debug_getContext) end
    return { success = true, registers = capture_regs() }
end

handlers.debug_setContext = function(params)
    local regs = params and params.registers
    if type(regs) ~= "table" then
        return { success = false, error_code = "INVALID_PARAMS", error = "Missing 'registers' object" }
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

function M.dispatch(method, params_json)
    local err_handler = (debug and debug.traceback) or tostring
    local ok, result = xpcall(function()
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
    end, err_handler)

    if not ok then
        return json_encode({
            success = false,
            error_code = "LUA_ERROR",
            error = tostring(result),
        })
    end
    return json_encode(result)
end

__ce_mcp_internal = M
