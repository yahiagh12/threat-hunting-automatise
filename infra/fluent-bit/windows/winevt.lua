-- BF-03 normalisation for Windows event logs (VM1).
--
-- winevtlog runs with render_event_as_xml, so each record carries the raw <Event> XML.
-- This filter turns it into the flat JSON frozen in docs/contracts/loki-labels.md:
--   * every <Data Name="X">v</Data> becomes a top-level field X (Image, CommandLine,
--     TargetImage, ScriptBlockText, SubjectUserName, ...)
--   * `source` (from the tag) and `event_id` are set for the Loki labels
--   * the raw XML and the rendered Message are dropped — they triple the volume
--     and every useful value is already a field.
--
-- Fluent Bit embeds LuaJIT (Lua 5.1): no utf8 library, no goto.

local ENTITIES = { amp = "&", lt = "<", gt = ">", quot = '"', apos = "'" }

local function unescape(s)
    s = s:gsub("&#x(%x+);", function(h)
        local n = tonumber(h, 16)
        if n < 128 then return string.char(n) end
        return "&#x" .. h .. ";"
    end)
    s = s:gsub("&#(%d+);", function(d)
        local n = tonumber(d)
        if n < 128 then return string.char(n) end
        return "&#" .. d .. ";"
    end)
    return (s:gsub("&(%a+);", function(name)
        return ENTITIES[name] or ("&" .. name .. ";")
    end))
end

local function find_xml(record)
    for _, v in pairs(record) do
        if type(v) == "string" and v:find("<Event", 1, true) then
            return v
        end
    end
    return nil
end

function normalise(tag, timestamp, record)
    local out = {}
    out.source = tag:match("^win%.(.+)$") or "windows"

    local xml = find_xml(record)
    if xml == nil then
        -- Fallback (render_event_as_xml off, or an unexpected record): keep what we have.
        for k, v in pairs(record) do out[k] = v end
        out.source = tag:match("^win%.(.+)$") or "windows"
        out.event_id = tostring(record.EventID or "")
        return 2, timestamp, out
    end

    local system = xml:match("<System>(.-)</System>") or xml
    out.event_id = system:match("<EventID[^>]*>(%d+)</EventID>") or ""
    out.Computer = system:match("<Computer>(.-)</Computer>")
    out.Channel = system:match("<Channel>(.-)</Channel>")
    out.Provider = system:match("<Provider Name=['\"](.-)['\"]")
    out.EventRecordID = system:match("<EventRecordID>(%d+)</EventRecordID>")
    out.SystemTime = system:match("SystemTime=['\"](.-)['\"]")

    local fields = 0
    for name, value in xml:gmatch("<Data Name=['\"]([^'\"]+)['\"]>(.-)</Data>") do
        out[name] = unescape(value)
        fields = fields + 1
    end
    for name in xml:gmatch("<Data Name=['\"]([^'\"]+)['\"]%s*/>") do
        if out[name] == nil then out[name] = "" end
    end

    -- Events without named EventData (rare: classic "Windows PowerShell" channel) keep
    -- their rendered text so nothing is lost.
    if fields == 0 and type(record.Message) == "string" then
        out.Message = record.Message
    end

    return 2, timestamp, out
end
