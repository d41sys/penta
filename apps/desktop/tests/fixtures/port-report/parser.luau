function parse(output)
    local rows = {}
    for port, state, service in output:gmatch("(%d+) (%a+) ([%w-]+)") do
        table.insert(rows, { port, state, service })
    end
    return { kind = "table", props = { columns = { "Port", "State", "Service" }, rows = rows } }
end
