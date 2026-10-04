-- BF-03 normalisation for Linux logs (VM2).
--
-- Runs after the regex parsers. Sets `source` from the tag (label), and lifts the few
-- fields hunts need to the top level with the contract's names (docs/contracts/loki-labels.md):
--   authlog  sshd lines  -> ssh_event, User, SourceIp, SourcePort, auth_method
--   auditd   key=value   -> one field per key; User from AUID/UID (enriched format);
--                           proctitle, EXECVE a0..aN and USER_CMD cmd hex-decoded to clear text
--
-- Fluent Bit embeds LuaJIT (Lua 5.1).

local function parse_sshd(record)
    local msg = record.message
    if record.ident ~= "sshd" or type(msg) ~= "string" then return end

    local method, user, ip, port = msg:match("^Accepted (%S+) for (%S+) from (%S+) port (%d+)")
    if method then
        record.ssh_event, record.auth_method = "accepted", method
        record.User, record.SourceIp, record.SourcePort = user, ip, port
        return
    end

    method, user, ip, port = msg:match("^Failed (%S+) for invalid user (%S*) from (%S+) port (%d+)")
    if method then
        record.ssh_event, record.auth_method = "failed_invalid_user", method
        record.User, record.SourceIp, record.SourcePort = user, ip, port
        return
    end

    method, user, ip, port = msg:match("^Failed (%S+) for (%S+) from (%S+) port (%d+)")
    if method then
        record.ssh_event, record.auth_method = "failed", method
        record.User, record.SourceIp, record.SourcePort = user, ip, port
        return
    end

    user, ip, port = msg:match("^Invalid user (%S*) from (%S+) port (%d+)")
    if ip then
        record.ssh_event = "invalid_user"
        record.User, record.SourceIp, record.SourcePort = user, ip, port
    end
end

-- auditd logs "untrusted strings" (proctitle, EXECVE a0..aN, sudo's USER_CMD cmd) quoted when printable,
-- hex-encoded and unquoted otherwise — always the case for proctitle with arguments,
-- since argv is NUL-separated. NUL becomes a space so the result reads as a command line.
local function hex_decode(s)
    if #s % 2 == 1 or s:find("[^%x]") then return nil end
    local out = {}
    for i = 1, #s, 2 do
        local b = tonumber(s:sub(i, i + 1), 16)
        out[#out + 1] = (b == 0) and " " or string.char(b)
    end
    return (table.concat(out):gsub("%s+$", ""))
end

local function is_untrusted(key)
    return key == "proctitle" or key == "cmd" or key:match("^a%d+$") ~= nil
end

local function parse_audit(record)
    local body = record.audit_body
    if type(body) ~= "string" then return end
    -- ENRICHED log_format appends interpreted fields after a 0x1d separator
    body = body:gsub("\29", " ")
    -- USER_* records wrap their payload in msg='...': unwrap so its keys are parsed too
    body = body:gsub("msg='", ""):gsub("'", " ")

    for key, quoted, bare in body:gmatch("([%w_]+)=(\"?)([^\"%s]*)") do
        if quoted == "\"" then
            -- value was quoted: re-read up to the closing quote (may contain spaces)
            local full = body:match(key .. "=\"([^\"]*)\"")
            record[key] = full or bare
        elseif record[key] == nil then
            record[key] = is_untrusted(key) and hex_decode(bare) or bare
        end
    end
    record.audit_body = nil

    local user = record.AUID or record.UID or record.acct
    if user ~= nil and user ~= "unset" then record.User = user end
end

function normalise(tag, timestamp, record)
    local source = tag:match("^linux%.(.+)$") or "linux"
    -- access and error logs share the `nginx` label; the payload keeps the distinction
    if source == "nginx" then
        record.nginx_log = "access"
    elseif source == "nginx_error" then
        source, record.nginx_log = "nginx", "error"
    end
    record.source = source

    if source == "authlog" then
        parse_sshd(record)
    elseif source == "auditd" then
        parse_audit(record)
    end

    return 2, timestamp, record
end
