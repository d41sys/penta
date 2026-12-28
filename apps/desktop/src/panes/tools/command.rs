//! The command a tool's run form stands for: an action's argument template filled with the
//! values typed in the form, each argument quoted the way a POSIX shell reads it, so a value
//! with a space or a `;` stays one argument when the line is pasted at the prompt.

use std::collections::BTreeMap;

use plugins::{ActionParam, ParamKind, quote_command};

use super::registry::ToolAction;

/// A parameter's name as the form's label: `target_url` is "Target url".
pub(super) fn label(key: &str) -> String {
    let mut words = key.replace(['_', '-'], " ");
    if let Some(first) = words.get(..1) {
        words = first.to_uppercase() + &words[1..];
    }
    // The initialism is written whole, wherever it sits in the name.
    words
        .split(' ')
        .map(|w| {
            if w.eq_ignore_ascii_case("url") {
                "URL"
            } else {
                w
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// The first character of `text` that may not be pasted, by the one rule the Terminal's paste
/// applies (`pty::first_unreviewable_char`): a control character or tab, a space that is
/// not the ASCII one, a bidirectional control, a zero-width, tag or variation character, a filler
/// or a blank braille cell. What the preview refuses is exactly what the paste would refuse.
pub(super) fn unprintable(text: &str) -> Option<char> {
    pty::first_unreviewable_char(text).map(|(_, c)| c)
}

/// `text` with every character [`unprintable`] writes as `\u{..}`, so it shows as it is.
pub(super) fn visible(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if unprintable(c.encode_utf8(&mut [0; 4])).is_some() {
            out.push_str(&format!("\\u{{{:x}}}", u32::from(c)));
        } else {
            out.push(c);
        }
    }
    out
}

/// Why `command` may not be put at the prompt, naming the character: the line under the preview.
pub(super) fn refusal(command: &str) -> Option<String> {
    unprintable(command)
        .map(|c| crate::i18n::format("tools.cmd.invisible", &[("code", &code_point(c))]))
}

/// `U+202E`, as a refusal names a character.
fn code_point(c: char) -> String {
    format!("U+{:04X}", u32::from(c))
}

/// "Fill in Target URL.", the field named as its label writes it, for a required value left blank.
fn fill_in(key: &str) -> String {
    say("tools.cmd.fill", &label(key))
}

fn say(words: &str, name: &str) -> String {
    crate::i18n::format(words, &[("name", &name)])
}

/// One value of a form, checked against what its parameter declares. A value that begins with
/// `-` is refused for every tool: the tool would read it as an option.
fn checked(key: &str, spec: &ActionParam, value: &str) -> Result<(), String> {
    if unprintable(value).is_some() {
        return Err(say("tools.cmd.control", &label(key)));
    }
    if value.starts_with('-') && spec.kind() != ParamKind::Integer {
        return Err(say("tools.cmd.dash", &label(key)));
    }
    match spec.kind() {
        ParamKind::Integer if value.parse::<i64>().is_err() => {
            Err(say("tools.cmd.integer", &label(key)))
        }
        ParamKind::Enum if !spec.values.iter().any(|v| v == value) => Err(crate::i18n::format(
            "tools.cmd.one_of",
            &[("name", &label(key)), ("values", &spec.values.join(", "))],
        )),
        ParamKind::Url if !(value.starts_with("http://") || value.starts_with("https://")) => {
            Err(say("tools.cmd.url", &label(key)))
        }
        _ => Ok(()),
    }
}

/// The values of a list parameter: one per line, blanks left out.
pub(super) fn list_items(text: &str) -> Vec<&str> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect()
}

/// The text of `key` as typed, trimmed; `None` when blank.
fn typed<'a>(values: &'a BTreeMap<String, String>, key: &str) -> Option<&'a str> {
    values.get(key).map(|v| v.trim()).filter(|v| !v.is_empty())
}

/// The command line of `action` over the typed `values`, or what is still to fill in. It runs at
/// the user's own prompt, so an argument that names the Penta proxy (`-proxy={{proxy_url}}`,
/// filled for a sandboxed run) is left out.
pub(super) fn render(
    action: &ToolAction,
    values: &BTreeMap<String, String>,
) -> Result<String, String> {
    let spec = |key: &str| action.params.iter().find(|(k, _)| k == key).map(|(_, p)| p);
    let mut args: Vec<String> = action.command.iter().skip(1).cloned().collect();
    for template in &action.args_template {
        let whole = template
            .strip_prefix("{{")
            .and_then(|s| s.strip_suffix("}}"))
            .map(str::trim)
            .and_then(|key| spec(key).map(|p| (key, p)));
        if let Some((key, param)) = whole {
            let flag = param.flag.iter().cloned();
            match param.kind() {
                ParamKind::Bool => {
                    if typed(values, key) == Some("true") {
                        args.extend(flag);
                    }
                }
                ParamKind::List => {
                    let items = values.get(key).map(|v| list_items(v)).unwrap_or_default();
                    if items.is_empty() {
                        if param.required {
                            return Err(fill_in(key));
                        }
                        continue;
                    }
                    for item in &items {
                        checked(key, param, item)?;
                    }
                    args.extend(flag);
                    args.extend(items.into_iter().map(str::to_string));
                }
                _ => match typed(values, key) {
                    None if param.required => {
                        return Err(fill_in(key));
                    }
                    None => {}
                    Some(value) => {
                        checked(key, param, value)?;
                        args.extend(flag);
                        args.push(value.to_string());
                    }
                },
            }
            continue;
        }
        // A placeholder inside a longer argument: an optional parameter left blank drops the
        // whole argument.
        let mut arg = template.clone();
        let mut dropped = false;
        while let Some(start) = arg.find("{{") {
            let Some(len) = arg[start + 2..].find("}}") else {
                return Err(crate::i18n::format(
                    "tools.cmd.unclosed",
                    &[("template", template)],
                ));
            };
            let key = arg[start + 2..start + 2 + len].trim().to_string();
            if key == plugins::manifest::PROXY_PLACEHOLDER {
                dropped = true;
                break;
            }
            let Some(param) = spec(&key) else {
                return Err(crate::i18n::format("tools.cmd.no_param", &[("key", &key)]));
            };
            let value = match typed(values, &key) {
                Some(value) => {
                    checked(&key, param, value)?;
                    value.to_string()
                }
                None if param.required => {
                    return Err(fill_in(&key));
                }
                None => {
                    dropped = true;
                    String::new()
                }
            };
            arg.replace_range(start..start + len + 4, &value);
        }
        if !dropped {
            args.push(arg);
        }
    }
    let program = action.command.first().map_or("", String::as_str);
    // The values are checked above; the manifest's own words are not, and `quote_command`
    // would write such a character out, so the line would name something else.
    if let Some(c) = std::iter::once(program)
        .chain(args.iter().map(String::as_str))
        .find_map(unprintable)
    {
        return Err(crate::i18n::format(
            "tools.cmd.unrunnable",
            &[("code", &code_point(c))],
        ));
    }
    Ok(quote_command(program, &args))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn param(kind: &str, required: bool, flag: Option<&str>, values: &[&str]) -> ActionParam {
        ActionParam {
            param_type: kind.to_string(),
            required,
            scope_checked: false,
            values: values.iter().map(|v| (*v).to_string()).collect(),
            flag: flag.map(str::to_string),
            description: None,
        }
    }

    /// `ffuf -u {{target_url}}/FUZZ -w {{wordlist}} {{rate}} {{verbose}} {{codes}}`
    fn fuzz() -> ToolAction {
        ToolAction {
            name: "fuzz".to_string(),
            description: "Fuzz paths".to_string(),
            command: vec!["ffuf".to_string()],
            args_template: [
                "-u",
                "{{target_url}}/FUZZ",
                "-w",
                "{{wordlist}}",
                "{{rate}}",
                "{{verbose}}",
                "{{codes}}",
            ]
            .map(String::from)
            .to_vec(),
            params: vec![
                (
                    "codes".into(),
                    param("enum", false, Some("-mc"), &["200", "403"]),
                ),
                ("rate".into(), param("integer", false, Some("-rate"), &[])),
                ("target_url".into(), param("string", true, None, &[])),
                ("verbose".into(), param("bool", false, Some("-v"), &[])),
                ("wordlist".into(), param("string", true, None, &[])),
            ],
        }
    }

    fn values(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect()
    }

    #[test]
    fn a_blank_required_option_is_named_and_a_blank_optional_one_is_left_out() {
        let a = fuzz();
        assert_eq!(
            render(&a, &values(&[("wordlist", "w.txt")])),
            Err("Fill in Target URL.".to_string())
        );
        assert_eq!(
            render(
                &a,
                &values(&[
                    ("target_url", "http://127.0.0.1:3000"),
                    ("wordlist", "w.txt")
                ])
            ),
            Ok("ffuf -u http://127.0.0.1:3000/FUZZ -w w.txt".to_string())
        );
    }

    #[test]
    fn a_command_the_quoting_would_alter_is_refused() {
        // Every character `quote_command` would write as `\u{..}` instead of passing it on,
        // and the emoji selector, which the Terminal's paste does not take.
        let altered = (1..=u32::from(char::MAX))
            .filter_map(char::from_u32)
            .filter(|c| c.is_control() || policy::is_invisible_format_char(*c));
        let base = values(&[("target_url", "http://h"), ("wordlist", "w.txt")]);
        for c in altered {
            let mut in_template = fuzz();
            in_template.args_template.push(format!("\u{2714}{c}.log"));
            let mut in_program = fuzz();
            in_program.command = vec![format!("ffuf{c}")];
            for action in [in_template, in_program] {
                let why = render(&action, &base);
                assert!(
                    why.as_ref()
                        .is_err_and(|w| w.contains(&format!("U+{:04X}", u32::from(c)))),
                    "U+{:04X}: {why:?}",
                    u32::from(c)
                );
            }
        }
    }

    #[test]
    fn an_option_changes_the_command() {
        let a = fuzz();
        let base = [("target_url", "http://h"), ("wordlist", "w.txt")];
        let plain = render(&a, &values(&base));
        let mut more = values(&base);
        more.insert("verbose".into(), "true".into());
        more.insert("codes".into(), "403".into());
        more.insert("rate".into(), "20".into());
        assert_eq!(plain, Ok("ffuf -u http://h/FUZZ -w w.txt".to_string()));
        assert_eq!(
            render(&a, &more),
            Ok("ffuf -u http://h/FUZZ -w w.txt -rate 20 -v -mc 403".to_string())
        );
    }

    #[test]
    fn a_value_with_shell_metacharacters_stays_one_quoted_argument() {
        let line = render(
            &fuzz(),
            &values(&[
                ("target_url", "http://h/a b;$(id)"),
                ("wordlist", "it's `x` | y > z"),
            ]),
        );
        assert_eq!(
            line,
            Ok("ffuf -u 'http://h/a b;$(id)/FUZZ' -w 'it'\\''s `x` | y > z'".to_string())
        );
    }

    #[test]
    fn a_value_that_does_not_fit_its_type_is_refused() {
        let a = fuzz();
        let base = [("target_url", "http://h"), ("wordlist", "w")];
        let with = |key: &str, value: &str| {
            let mut v = values(&base);
            v.insert(key.into(), value.into());
            v
        };
        assert_eq!(
            render(&a, &with("rate", "fast")),
            Err("Rate must be a whole number.".to_string())
        );
        assert!(render(&a, &with("wordlist", "bad\nline")).is_err_and(|e| e.contains("control")));
        assert!(render(&a, &with("codes", "500")).is_err());
        // A value that begins with '-' is refused whatever the tool's tier.
        assert!(render(&a, &with("wordlist", "-o")).is_err_and(|e| e.contains("option")));
        assert!(
            render(&a, &with("rate", "-5")).is_ok(),
            "a negative number is a number"
        );
    }

    #[test]
    fn invisible_characters_are_named_and_shown_as_escapes() {
        for c in [
            '\u{202e}', '\u{200b}', '\u{2066}', '\u{feff}', '\t', '\u{7}',
        ] {
            let line = format!("ls {c}x");
            assert_eq!(unprintable(&line), Some(c), "{c:?}");
            assert!(refusal(&line).is_some_and(|m| m.contains("invisible character")));
            assert!(!visible(&line).contains(c), "{c:?} is written out");
        }
        assert_eq!(visible("a\u{202e}b\tc"), "a\\u{202e}b\\u{9}c");
        assert_eq!(refusal("httpx -u http://h/é"), None);
        assert!(
            render(
                &fuzz(),
                &values(&[("target_url", "http://h\u{202e}"), ("wordlist", "w")])
            )
            .is_err()
        );
    }
}
