import {
  type CaseRule,
  DEFAULT_URL_ENCODE_CHARS,
  defaultPayloadSource,
  defaultProcessingRule,
  type EditablePayloadSet,
  type EditableRule,
  type PayloadCodec,
  type PayloadHash,
  type PayloadSource,
  type PayloadSourceType,
  type ProcessingRule,
  type ProcessingRuleKind,
} from "../../lib/intruder";
import { isTauriRuntime } from "../../lib/ipc";
import { ProSelect } from "../ProSelect";
import { CollaboratorGenerator } from "./CollaboratorGenerator";
import { Check, LinesField, NumField, TextField } from "./fields";

const SOURCE_LABELS: Record<PayloadSourceType, string> = {
  list: "Simple list",
  file: "Runtime file",
  numbers: "Numbers",
  brute_force: "Brute forcer",
  dates: "Dates",
  case_variants: "Case modification",
  substitutions: "Character substitution",
  null: "Null payloads",
  blocks: "Character blocks",
  frobber: "Character frobber",
  bit_flip: "Bit flipper",
};

const RULE_LABELS: Record<ProcessingRuleKind, string> = {
  prefix: "Add prefix",
  suffix: "Add suffix",
  match_replace: "Match / replace",
  substring: "Substring",
  reverse_substring: "Reverse substring",
  case: "Modify case",
  encode: "Encode",
  decode: "Decode",
  hash: "Hash",
  skip_if_matches: "Skip if matches regex",
};

const CASES: CaseRule[] = ["original", "lower", "upper", "capitalize"];
const CODECS: PayloadCodec[] = ["url", "html", "base64", "base64_url", "hex", "unicode"];
const HASHES: PayloadHash[] = ["md5", "sha1", "sha256", "sha512"];

function options<T extends string>(values: readonly T[], labels?: Record<T, string>) {
  return values.map((value) => ({ value, label: labels?.[value] ?? value }));
}

interface Props {
  set: EditablePayloadSet;
  onChange: (set: EditablePayloadSet) => void;
  presets: Record<string, string[]>;
}

export function PayloadSetEditor({ set, onChange, presets }: Props) {
  const setSource = (source: PayloadSource) => onChange({ ...set, source });
  const setRules = (processing: EditableRule[]) => onChange({ ...set, processing });
  const moveRule = (index: number, delta: number) => {
    const next = [...set.processing];
    const [rule] = next.splice(index, 1);
    if (rule) next.splice(index + delta, 0, rule);
    setRules(next);
  };

  return (
    <div className="wb-stack">
      <div className="wb-row-wrap">
        <ProSelect<PayloadSourceType>
          ariaLabel="Payload type"
          value={set.source.type}
          options={options(Object.keys(SOURCE_LABELS) as PayloadSourceType[], SOURCE_LABELS)}
          onChange={(type) => setSource(defaultPayloadSource(type))}
        />
      </div>
      <SourceFields source={set.source} onChange={setSource} presets={presets} />

      <div className="wb-card-title">Payload processing</div>
      {set.processing.length === 0 && (
        <span className="wb-muted">Payloads are sent as generated. Rules run top to bottom.</span>
      )}
      {set.processing.map((entry, index) => (
        <div
          // Rules have no identity beyond their position.
          // biome-ignore lint/suspicious/noArrayIndexKey: reorderable list without stable ids
          key={index}
          className="wb-row-wrap"
          style={{ borderLeft: "2px solid var(--border-subtle)", paddingLeft: 6 }}
        >
          <Check
            label={RULE_LABELS[entry.rule.rule]}
            checked={entry.enabled}
            onChange={(enabled) =>
              setRules(set.processing.map((r, i) => (i === index ? { ...r, enabled } : r)))
            }
          />
          <RuleFields
            rule={entry.rule}
            onChange={(rule) =>
              setRules(set.processing.map((r, i) => (i === index ? { ...r, rule } : r)))
            }
          />
          <button
            type="button"
            className="wb-btn wb-btn-xs"
            aria-label="Move rule up"
            disabled={index === 0}
            onClick={() => moveRule(index, -1)}
          >
            ↑
          </button>
          <button
            type="button"
            className="wb-btn wb-btn-xs"
            aria-label="Move rule down"
            disabled={index === set.processing.length - 1}
            onClick={() => moveRule(index, 1)}
          >
            ↓
          </button>
          <button
            type="button"
            className="wb-btn wb-btn-xs wb-btn-danger"
            aria-label="Remove rule"
            onClick={() => setRules(set.processing.filter((_, i) => i !== index))}
          >
            ×
          </button>
        </div>
      ))}
      <div className="wb-row-wrap">
        <ProSelect<ProcessingRuleKind | "">
          ariaLabel="Add processing rule"
          value=""
          options={[
            { value: "", label: "Add rule…" },
            ...options(Object.keys(RULE_LABELS) as ProcessingRuleKind[], RULE_LABELS),
          ]}
          onChange={(kind) => {
            if (kind)
              setRules([...set.processing, { enabled: true, rule: defaultProcessingRule(kind) }]);
          }}
        />
      </div>

      <div className="wb-row-wrap">
        <TextField
          label="URL-encode these characters"
          value={set.urlEncodeChars}
          onChange={(urlEncodeChars) => onChange({ ...set, urlEncodeChars })}
        />
        <button
          type="button"
          className="wb-btn wb-btn-xs"
          onClick={() => onChange({ ...set, urlEncodeChars: DEFAULT_URL_ENCODE_CHARS })}
        >
          Default
        </button>
        <button
          type="button"
          className="wb-btn wb-btn-xs"
          onClick={() => onChange({ ...set, urlEncodeChars: "" })}
        >
          None
        </button>
      </div>
    </div>
  );
}

function ListTools({
  items,
  onChange,
  presets,
}: {
  items: string[];
  onChange: (items: string[]) => void;
  presets: Record<string, string[]>;
}) {
  return (
    <div className="wb-row-wrap">
      <ProSelect
        ariaLabel="Add preset payloads"
        value=""
        options={[
          { value: "", label: "Add preset…" },
          ...Object.keys(presets).map((key) => ({ value: key, label: key })),
        ]}
        onChange={(key) => {
          const preset = presets[key];
          if (preset) onChange([...items.filter((i) => i !== ""), ...preset]);
        }}
      />
      <label className="wb-btn wb-btn-xs">
        Load file…
        <input
          type="file"
          accept=".txt,.lst,text/plain"
          hidden
          onChange={(event) => {
            const file = event.currentTarget.files?.[0];
            event.currentTarget.value = "";
            if (file)
              void file.text().then((text) => {
                const loaded = text.split(/\r?\n/).filter((line) => line !== "");
                onChange([...items.filter((i) => i !== ""), ...loaded]);
              });
          }}
        />
      </label>
      <button
        type="button"
        className="wb-btn wb-btn-xs"
        onClick={() => onChange([...new Set(items.filter((i) => i !== ""))])}
      >
        Deduplicate
      </button>
      <button type="button" className="wb-btn wb-btn-xs" onClick={() => onChange([])}>
        Clear
      </button>
      <span className="wb-muted">{items.filter((i) => i !== "").length} items</span>
    </div>
  );
}

function SourceFields({
  source,
  onChange,
  presets,
}: {
  source: PayloadSource;
  onChange: (source: PayloadSource) => void;
  presets: Record<string, string[]>;
}) {
  switch (source.type) {
    case "list":
      return (
        <>
          <ListTools
            items={source.items}
            onChange={(items) => onChange({ ...source, items })}
            presets={presets}
          />
          {isTauriRuntime() && (
            <CollaboratorGenerator
              onAdd={(lines) =>
                onChange({ ...source, items: [...source.items.filter((i) => i !== ""), ...lines] })
              }
            />
          )}
          <LinesField
            label="Payloads (one per line)"
            lines={source.items}
            onChange={(items) => onChange({ ...source, items })}
          />
        </>
      );
    case "file":
      return (
        <TextField
          label="File path (read line by line when the attack starts)"
          value={source.path}
          placeholder="/path/to/wordlist.txt"
          onChange={(path) => onChange({ ...source, path })}
        />
      );
    case "numbers":
      return (
        <div className="wb-row-wrap">
          <NumField
            label="From"
            value={source.from}
            onChange={(from) => onChange({ ...source, from })}
          />
          <NumField label="To" value={source.to} onChange={(to) => onChange({ ...source, to })} />
          <NumField
            label="Step"
            value={source.step}
            onChange={(step) => onChange({ ...source, step })}
          />
          <NumField
            label="Min digits"
            value={source.min_digits}
            min={0}
            onChange={(min_digits) => onChange({ ...source, min_digits })}
          />
          <div className="wb-field">
            Base
            <ProSelect<"decimal" | "hex">
              ariaLabel="Number base"
              value={source.format}
              options={options(["decimal", "hex"] as const)}
              onChange={(format) => onChange({ ...source, format })}
            />
          </div>
        </div>
      );
    case "brute_force":
      return (
        <div className="wb-row-wrap">
          <TextField
            label="Character set"
            value={source.charset}
            onChange={(charset) => onChange({ ...source, charset })}
          />
          <NumField
            label="Min length"
            value={source.min_len}
            min={0}
            onChange={(min_len) => onChange({ ...source, min_len })}
          />
          <NumField
            label="Max length"
            value={source.max_len}
            min={0}
            max={64}
            onChange={(max_len) => onChange({ ...source, max_len })}
          />
        </div>
      );
    case "dates":
      return (
        <div className="wb-row-wrap">
          <TextField
            label="From (YYYY-MM-DD)"
            value={source.from}
            width={120}
            onChange={(from) => onChange({ ...source, from })}
          />
          <TextField
            label="To (YYYY-MM-DD)"
            value={source.to}
            width={120}
            onChange={(to) => onChange({ ...source, to })}
          />
          <NumField
            label="Step (days)"
            value={source.step_days}
            onChange={(step_days) => onChange({ ...source, step_days })}
          />
          <TextField
            label="Format (yyyy, yy, MM, dd)"
            value={source.format}
            width={140}
            onChange={(format) => onChange({ ...source, format })}
          />
        </div>
      );
    case "case_variants":
      return (
        <>
          <div className="wb-row-wrap">
            {CASES.map((variant) => (
              <Check
                key={variant}
                label={variant}
                checked={source.variants.includes(variant)}
                onChange={(on) =>
                  onChange({
                    ...source,
                    variants: on
                      ? CASES.filter((c) => c === variant || source.variants.includes(c))
                      : source.variants.filter((c) => c !== variant),
                  })
                }
              />
            ))}
          </div>
          <LinesField
            label="Base words"
            lines={source.items}
            onChange={(items) => onChange({ ...source, items })}
          />
        </>
      );
    case "substitutions":
      return (
        <div className="wb-row-wrap" style={{ alignItems: "stretch" }}>
          <LinesField
            label="Base words"
            lines={source.items}
            onChange={(items) => onChange({ ...source, items })}
          />
          <LinesField
            label="Substitutions (a=4 per line)"
            lines={source.rules.map((r) => `${r.from}=${r.to}`)}
            onChange={(lines) =>
              onChange({
                ...source,
                rules: lines.flatMap((line) => {
                  const [from, ...rest] = line.split("=");
                  return from && [...from].length === 1 ? [{ from, to: rest.join("=") }] : [];
                }),
              })
            }
          />
        </div>
      );
    case "null":
      return (
        <NumField
          label="Number of requests (each sends the base request unchanged)"
          value={source.count}
          min={0}
          width={100}
          onChange={(count) => onChange({ ...source, count })}
        />
      );
    case "blocks":
      return (
        <div className="wb-row-wrap">
          <TextField
            label="Fill"
            value={source.fill}
            width={100}
            onChange={(fill) => onChange({ ...source, fill })}
          />
          <NumField
            label="Min length"
            value={source.min_len}
            min={0}
            onChange={(min_len) => onChange({ ...source, min_len })}
          />
          <NumField
            label="Max length"
            value={source.max_len}
            min={0}
            onChange={(max_len) => onChange({ ...source, max_len })}
          />
          <NumField
            label="Step"
            value={source.step}
            min={1}
            onChange={(step) => onChange({ ...source, step })}
          />
        </div>
      );
    case "frobber":
    case "bit_flip":
      return (
        <TextField
          label={
            source.type === "frobber"
              ? "Base value (each character bumped in turn)"
              : "Base value (each bit flipped in turn)"
          }
          value={source.base}
          onChange={(base) => onChange({ ...source, base })}
        />
      );
  }
}

function RuleFields({
  rule,
  onChange,
}: {
  rule: ProcessingRule;
  onChange: (rule: ProcessingRule) => void;
}) {
  switch (rule.rule) {
    case "prefix":
    case "suffix":
      return (
        <TextField
          label="Text"
          value={rule.value}
          onChange={(value) => onChange({ ...rule, value })}
        />
      );
    case "match_replace":
      return (
        <>
          <TextField
            label="Regex"
            value={rule.pattern}
            onChange={(pattern) => onChange({ ...rule, pattern })}
          />
          <TextField
            label="Replace with"
            value={rule.replacement}
            onChange={(replacement) => onChange({ ...rule, replacement })}
          />
        </>
      );
    case "substring":
    case "reverse_substring":
      return (
        <>
          <NumField
            label="Start"
            value={rule.start}
            min={0}
            onChange={(start) => onChange({ ...rule, start })}
          />
          <NumField
            label="End (blank = to end)"
            value={rule.end ?? Number.NaN}
            min={0}
            onChange={(end) =>
              onChange({ ...rule, end: Number.isFinite(end) && end > 0 ? end : null })
            }
          />
        </>
      );
    case "case":
      return (
        <ProSelect<CaseRule>
          ariaLabel="Case"
          value={rule.case}
          options={options(CASES)}
          onChange={(value) => onChange({ ...rule, case: value })}
        />
      );
    case "encode":
    case "decode":
      return (
        <ProSelect<PayloadCodec>
          ariaLabel="Codec"
          value={rule.codec}
          options={options(CODECS)}
          onChange={(codec) => onChange({ ...rule, codec })}
        />
      );
    case "hash":
      return (
        <ProSelect<PayloadHash>
          ariaLabel="Hash algorithm"
          value={rule.algorithm}
          options={options(HASHES)}
          onChange={(algorithm) => onChange({ ...rule, algorithm })}
        />
      );
    case "skip_if_matches":
      return (
        <TextField
          label="Regex"
          value={rule.pattern}
          onChange={(pattern) => onChange({ ...rule, pattern })}
        />
      );
  }
}
