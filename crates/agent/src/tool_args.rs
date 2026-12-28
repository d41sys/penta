//! Checks a model's tool-call arguments against the tool's JSON schema before the tool starts.
//!
//! Covers the subset the tool schemas use: `type`, `required`, `properties`, `enum` and `items`.
//! Any other keyword is ignored. A failure names the field and what was expected, so the model
//! can fix the call; nothing is defaulted silently.

use serde_json::Value;

use crate::autonomous::ToolSchema;

/// `Ok` when `args` satisfies the schema of `tool`, else the message to give the model.
pub(crate) fn validate_arguments(tool: &ToolSchema, args: &Value) -> Result<(), String> {
    let schema = &tool.parameters;
    let Some(object) = args.as_object() else {
        return Err(format!(
            "invalid arguments for {}: expected a JSON object of named fields, got {}",
            tool.name,
            describe(args)
        ));
    };
    if let Some(required) = schema.get("required").and_then(Value::as_array) {
        for name in required.iter().filter_map(Value::as_str) {
            if !object.contains_key(name) {
                let expected = schema["properties"][name]
                    .get("type")
                    .map_or_else(|| "a value".to_string(), expected_type);
                return Err(format!(
                    "invalid arguments for {}: field '{name}' is required ({expected}); got missing",
                    tool.name
                ));
            }
        }
    }
    if let Some(properties) = schema.get("properties").and_then(Value::as_object) {
        for (name, value) in object {
            if let Some(property) = properties.get(name) {
                check_value(&tool.name, name, property, value)?;
            }
        }
    }
    Ok(())
}

fn check_value(tool: &str, path: &str, schema: &Value, value: &Value) -> Result<(), String> {
    if let Some(ty) = schema.get("type")
        && !type_matches(ty, value)
    {
        return Err(format!(
            "invalid arguments for {tool}: field '{path}' must be {}; got {}",
            expected_type(ty),
            describe(value)
        ));
    }
    if let Some(allowed) = schema.get("enum").and_then(Value::as_array)
        && !allowed.contains(value)
    {
        let list: Vec<String> = allowed.iter().map(Value::to_string).collect();
        return Err(format!(
            "invalid arguments for {tool}: field '{path}' must be one of {}; got {value}",
            list.join(", ")
        ));
    }
    if let (Some(items), Some(array)) = (schema.get("items"), value.as_array()) {
        for (i, item) in array.iter().enumerate() {
            check_value(tool, &format!("{path}[{i}]"), items, item)?;
        }
    }
    Ok(())
}

fn type_matches(ty: &Value, value: &Value) -> bool {
    match ty {
        Value::String(name) => single_type_matches(name, value),
        Value::Array(names) => names
            .iter()
            .filter_map(Value::as_str)
            .any(|name| single_type_matches(name, value)),
        _ => true,
    }
}

fn single_type_matches(name: &str, value: &Value) -> bool {
    match name {
        "string" => value.is_string(),
        "boolean" => value.is_boolean(),
        "object" => value.is_object(),
        "array" => value.is_array(),
        "null" => value.is_null(),
        "number" => value.is_number(),
        "integer" => {
            value.is_i64()
                || value.is_u64()
                || value
                    .as_f64()
                    .is_some_and(|f| f.fract() == 0.0 && f.is_finite())
        }
        _ => true,
    }
}

fn expected_type(ty: &Value) -> String {
    match ty {
        Value::String(name) => format!("a {name}"),
        Value::Array(names) => {
            let list: Vec<&str> = names.iter().filter_map(Value::as_str).collect();
            format!("one of: {}", list.join(", "))
        }
        _ => "a value".to_string(),
    }
}

fn describe(value: &Value) -> String {
    let kind = match value {
        Value::Null => "null",
        Value::Bool(_) => "a boolean",
        Value::Number(_) => "a number",
        Value::String(_) => "a string",
        Value::Array(_) => "an array",
        Value::Object(_) => "an object",
    };
    let mut shown = value.to_string();
    if shown.len() > 80 {
        let mut end = 80;
        while !shown.is_char_boundary(end) {
            end -= 1;
        }
        shown.truncate(end);
        shown.push('…');
    }
    format!("{kind} ({shown})")
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn http_request() -> ToolSchema {
        ToolSchema {
            name: "http_request".to_string(),
            description: String::new(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "url": { "type": "string" },
                    "headers": { "type": "object" },
                    "role": { "type": "string", "enum": ["anon", "user_a", "user_b", "admin"] }
                },
                "required": ["url"]
            }),
        }
    }

    #[test]
    fn wrong_field_type_names_the_field() {
        let err = validate_arguments(&http_request(), &json!({ "url": 5 }))
            .err()
            .unwrap_or_default();
        assert!(err.contains("field 'url' must be a string"), "{err}");
    }

    #[test]
    fn missing_required_field_is_named() {
        let err = validate_arguments(&http_request(), &json!({ "method": "GET" }))
            .err()
            .unwrap_or_default();
        assert!(err.contains("field 'url' is required (a string)"), "{err}");
    }

    #[test]
    fn non_object_arguments_are_refused() {
        let err = validate_arguments(&http_request(), &json!("{not json"))
            .err()
            .unwrap_or_default();
        assert!(err.contains("expected a JSON object"), "{err}");
    }

    #[test]
    fn enum_violation_lists_the_choices() {
        let err = validate_arguments(
            &http_request(),
            &json!({ "url": "http://x/", "role": "root" }),
        )
        .err()
        .unwrap_or_default();
        assert!(err.contains("'role' must be one of"), "{err}");
        assert!(err.contains("\"user_a\""), "{err}");
    }

    #[test]
    fn valid_arguments_pass() {
        assert!(
            validate_arguments(
                &http_request(),
                &json!({ "url": "http://x/", "headers": { "A": "b" }, "role": "admin" })
            )
            .is_ok()
        );
    }
}
