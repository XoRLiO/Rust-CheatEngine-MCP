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
