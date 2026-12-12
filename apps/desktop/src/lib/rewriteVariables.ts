/** Placeholders the proxy fills itself; mirrors `BUILTIN_VARIABLES` in penta-proxy rewrite.rs. */
export const REWRITE_BUILTIN_VARIABLES = ["timestamp", "timestamp_ms", "uuid", "random"] as const;

const MAX_VARIABLES = 200;
const MAX_NAME_LENGTH = 64;
const MAX_VALUE_BYTES = 8 * 1024;
const NAME_PATTERN = /^[A-Za-z_][A-Za-z0-9_]*$/;

export interface RewriteVariableRow {
  name: string;
  value: string;
}

/**
 * Client-side mirror of `validate_rewrite_variables`, plus a duplicate-name check the editable
 * table needs. Returns the first problem, or the map to send to `set_rewrite_variables`.
 */
export function validateRewriteVariables(
  rows: readonly RewriteVariableRow[],
): { ok: true; variables: Record<string, string> } | { ok: false; error: string } {
  if (rows.length > MAX_VARIABLES)
    return { ok: false, error: `At most ${MAX_VARIABLES} variables` };
  const variables: Record<string, string> = {};
  const encoder = new TextEncoder();
  for (const { name, value } of rows) {
    if (name.length > MAX_NAME_LENGTH || !NAME_PATTERN.test(name)) {
      return {
        ok: false,
        error: `Variable name '${name}' must be letters, digits and _, starting with a letter or _`,
      };
    }
    if ((REWRITE_BUILTIN_VARIABLES as readonly string[]).includes(name)) {
      return { ok: false, error: `'${name}' is a built-in variable` };
    }
    if (Object.hasOwn(variables, name)) {
      return { ok: false, error: `Variable '${name}' is defined twice` };
    }
    if (encoder.encode(value).length > MAX_VALUE_BYTES) {
      return { ok: false, error: `Variable '${name}' is longer than ${MAX_VALUE_BYTES} bytes` };
    }
    variables[name] = value;
  }
  return { ok: true, variables };
}
