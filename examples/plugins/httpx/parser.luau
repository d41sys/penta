-- Turns httpx's JSON lines into a table: one row for each address that answered.

local function text(value)
    return if value == nil then "" else tostring(value)
end

function parse(output)
    local rows = {}
    for line in output:gmatch("[^\r\n]+") do
        local ok, found = pcall(penta.json_decode, line)
        if ok and type(found) == "table" and found.url ~= nil then
            local tech = if type(found.tech) == "table" then table.concat(found.tech, ", ") else ""
            table.insert(rows, {
                text(found.url),
                text(found.status_code),
                text(found.title),
                text(found.webserver),
                tech,
            })
        end
    end
    if #rows == 0 then
        return nil
    end
    return {
        kind = "table",
        props = {
            columns = { "Address", "Status", "Title", "Server", "Technology" },
            rows = rows,
        },
    }
end
