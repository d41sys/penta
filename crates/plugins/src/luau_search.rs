//! `string.find` and `string.split` for long texts. Luau's own plain search compares the
//! needle at every place of the text without ever asking the interrupt, so one call on two
//! strings a script builds itself can hold a core for hours that no limit and no Stop ends.
//! Past [`LONG`] the search is one of linear time, with the same results.

use memchr::memmem;
use mlua::{BorrowedBytes, Function, IntoLuaMulti, Lua, MultiValue, Table, Value};

/// Bytes compared at the most, text times needle, for which Luau's own search is kept: well
/// under a millisecond.
const LONG: usize = 1 << 20;

/// Put both into `string`, before the globals are frozen.
pub(crate) fn bound_plain_search(lua: &Lua) -> Result<(), mlua::Error> {
    let string: Table = lua.globals().get("string")?;

    let find: Function = string.get("find")?;
    let find = lua.create_function(move |lua, args: MultiValue| match long_find(lua, &args)? {
        Some(found) => Ok(found),
        None => find
            .call::<MultiValue>(args)
            .map_err(|err| at_caller(lua, err)),
    })?;
    string.set("find", find)?;

    let split: Function = string.get("split")?;
    let split =
        lua.create_function(move |lua, args: MultiValue| match long_split(lua, &args)? {
            Some(pieces) => Ok(pieces),
            None => split
                .call::<MultiValue>(args)
                .map_err(|err| at_caller(lua, err)),
        })?;
    string.set("split", split)
}

/// The text and the needle, when a plain search of one for the other would take long.
fn long(args: &MultiValue) -> Option<(BorrowedBytes<'_>, BorrowedBytes<'_>)> {
    let (Some(Value::String(text)), Some(Value::String(needle))) = (args.front(), args.get(1))
    else {
        return None;
    };
    let (text, needle) = (text.as_bytes(), needle.as_bytes());
    (text.len().saturating_mul(needle.len()) > LONG).then_some((text, needle))
}

/// What `string.find` answers, when it is a long plain search.
fn long_find(lua: &Lua, args: &MultiValue) -> Result<Option<MultiValue>, mlua::Error> {
    let Some((text, needle)) = long(args) else {
        return Ok(None);
    };
    let plain = args
        .get(3)
        .is_some_and(|plain| !matches!(plain, Value::Nil | Value::Boolean(false)));
    if !plain && needle.iter().any(|byte| b"^$*+?.([%-".contains(byte)) {
        return Ok(None);
    }
    let from = match args.get(2) {
        None | Some(Value::Nil) => 1,
        // What is no number is for Luau's own to refuse.
        Some(from) => match lua.coerce_number(from.clone())? {
            Some(from) => from as i64,
            None => return Ok(None),
        },
    };
    // A negative place counts from the end; one before the start is the start.
    let from = if from < 0 {
        usize::try_from(from.unsigned_abs())
            .map_or(0, |back| text.len().saturating_sub(back.saturating_sub(1)))
            .max(1)
            - 1
    } else {
        usize::try_from(from.max(1) - 1).unwrap_or(usize::MAX)
    };
    let found = text
        .get(from..)
        .and_then(|rest| memmem::find(rest, &needle))
        .map(|at| from + at);
    match found {
        Some(at) => (at + 1, at + needle.len()).into_lua_multi(lua),
        None => Value::Nil.into_lua_multi(lua),
    }
    .map(Some)
}

/// What `string.split` answers, when its search is a long one.
fn long_split(lua: &Lua, args: &MultiValue) -> Result<Option<MultiValue>, mlua::Error> {
    let Some((text, needle)) = long(args) else {
        return Ok(None);
    };
    let pieces = lua.create_table()?;
    let mut from = 0;
    for at in memmem::find_iter(&text, &needle) {
        pieces.raw_push(lua.create_string(&text[from..at])?)?;
        from = at + needle.len();
    }
    pieces.raw_push(lua.create_string(&text[from..])?)?;
    pieces.into_lua_multi(lua).map(Some)
}

/// An error of Luau's own function with the line that called it, which Luau names only when
/// the script calls it directly.
fn at_caller(lua: &Lua, err: mlua::Error) -> mlua::Error {
    let mlua::Error::RuntimeError(said) = err else {
        return err;
    };
    let caller = lua.inspect_stack(1).and_then(|caller| {
        let name = caller.source().short_src?.into_owned();
        Some(format!("{name}:{}: ", caller.curr_line()))
    });
    mlua::Error::RuntimeError(format!("{}{said}", caller.unwrap_or_default()))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Runs `script` with Luau's own functions as `find` and `split`, and ours in `string`.
    fn differences(script: &str) -> Result<Vec<String>, mlua::Error> {
        let lua = Lua::new();
        lua.load("find, split = string.find, string.split").exec()?;
        bound_plain_search(&lua)?;
        lua.load(script).eval()
    }

    #[test]
    fn a_long_search_answers_as_luaus_own_does() -> Result<(), mlua::Error> {
        // Long enough for our own search, and short enough for Luau's.
        let wrong = differences(
            r#"
            local wrong = {}
            local function same(what, a, b)
                if a.n ~= b.n then table.insert(wrong, what .. ": count") end
                for i = 1, a.n do
                    if a[i] ~= b[i] then table.insert(wrong, what .. ": " .. tostring(a[i]) .. " " .. tostring(b[i])) end
                end
            end
            local needle = string.rep("x", 1500) .. "\0y"
            local text = "head," .. needle .. ",mid" .. needle .. needle .. "tail"
            local n = #text
            for _, from in { 1, 2, 6, 7, 1.9, 0, -1, -5, -#needle - 4, -n, -n - 1, -n - 50, n, n + 1, n + 2, "7" } do
                same("from " .. from, table.pack(string.find(text, needle, from, true)),
                    table.pack(find(text, needle, from, true)))
            end
            same("no from", table.pack(text:find(needle)), table.pack(find(text, needle)))
            same("nil from", table.pack(text:find(needle, nil, true)), table.pack(find(text, needle, nil, true)))
            same("whole", table.pack(text:find(text)), table.pack(find(text, text)))
            same("past", table.pack(text:find(text .. "z")), table.pack(find(text, text .. "z")))
            local pattern = "(" .. string.rep("x", 1500) .. ")%z"
            same("pattern", table.pack(text:find(pattern)), table.pack(find(text, pattern)))
            same("not plain", table.pack(text:find(pattern, 1, false)), table.pack(find(text, pattern, 1, false)))
            same("pattern as text", table.pack(text:find(pattern, 1, true)), table.pack(find(text, pattern, 1, true)))
            for _, by in { needle, text, text .. "z", string.rep("x", 700) } do
                same("split", table.pack(table.unpack(text:split(by))), table.pack(table.unpack(split(text, by))))
            end
            same("short", table.pack(("a,b"):find(",")), table.pack(find("a,b", ",")))
            same("default", ("a,b"):split() and table.pack(table.unpack(("a,b"):split())),
                table.pack(table.unpack(split("a,b"))))
            return wrong
            "#,
        )?;
        assert_eq!(wrong, Vec::<String>::new());
        Ok(())
    }
}
