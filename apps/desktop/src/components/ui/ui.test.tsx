import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { CloseIcon } from "../PentaIcons";
import {
  Button,
  Checkbox,
  Chip,
  Field,
  FilePicker,
  IconButton,
  Pressable,
  RadioGroup,
  SegmentedControl,
  Select,
  Switch,
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeaderCell,
  TableRow,
  TextArea,
  TextInput,
} from "./index";

const noop = () => {};

describe("ui primitives", () => {
  it("Button maps variant, size, icon-only and busy onto the shared button classes", () => {
    expect(renderToStaticMarkup(<Button>Save</Button>)).toBe(
      '<button type="button" class="wb-btn">Save</button>',
    );
    expect(
      renderToStaticMarkup(
        <Button variant="primary" size="sm" type="submit">
          Send
        </Button>,
      ),
    ).toBe('<button type="submit" class="wb-btn wb-btn-primary wb-btn-xs">Send</button>');

    const icon = renderToStaticMarkup(
      <Button variant="ghost" icon={<CloseIcon size={14} />} aria-label="Clear filter" />,
    );
    expect(icon).toContain('class="wb-btn wb-btn-ghost wb-btn-icon"');
    expect(icon).toContain('aria-label="Clear filter"');
    expect(icon).toContain("<svg");

    const busy = renderToStaticMarkup(
      <Button variant="danger" busy>
        Purge
      </Button>,
    );
    expect(busy).toContain('class="wb-btn wb-btn-danger busy"');
    expect(busy).toContain('disabled=""');
    expect(busy).toContain('aria-busy="true"');
  });

  it("TextInput and TextArea render the field classes, mono on request", () => {
    expect(renderToStaticMarkup(<TextInput aria-label="Name" value="a" onChange={noop} />)).toBe(
      '<input aria-label="Name" type="text" class="wb-input" value="a"/>',
    );
    expect(
      renderToStaticMarkup(<TextInput mono type="url" aria-label="URL" className="grow" />),
    ).toBe('<input aria-label="URL" type="url" class="wb-input mono grow"/>');
    expect(renderToStaticMarkup(<TextArea aria-label="Payloads" rows={4} />)).toBe(
      '<textarea aria-label="Payloads" rows="4" class="wb-textarea"></textarea>',
    );
  });

  it("Select renders a labelled combobox showing the chosen option, its list closed", () => {
    const html = renderToStaticMarkup(
      <Select
        label="Saved filters"
        value="b"
        onChange={noop}
        options={[
          { value: "a", label: "Errors" },
          { value: "b", label: "Posts" },
        ]}
      />,
    );
    expect(html).toContain('role="combobox"');
    expect(html).toContain('aria-label="Saved filters"');
    expect(html).toContain('aria-expanded="false"');
    expect(html).toContain('class="wb-select "');
    expect(html).toContain(">Posts<");
    expect(html).not.toContain('role="listbox"');
  });

  it("Switch reports its state and name", () => {
    const html = renderToStaticMarkup(<Switch label="Intercept" checked onChange={noop} />);
    expect(html).toContain('role="switch"');
    expect(html).toContain('aria-checked="true"');
    expect(html).toContain('aria-label="Intercept"');
    expect(html).toContain('class="pro-switch checked"');
  });

  it("Checkbox labels a real checkbox and reflects checked/disabled", () => {
    const html = renderToStaticMarkup(
      <Checkbox checked disabled onChange={noop}>
        XSS template
      </Checkbox>,
    );
    expect(html).toMatch(/^<label class="ui-check disabled">/);
    expect(html).toContain('type="checkbox"');
    expect(html).toContain('checked=""');
    expect(html).toContain('<span class="ui-check-label">XSS template</span>');
  });

  it("Field shows the hint, or the error in its place", () => {
    const hinted = renderToStaticMarkup(
      <Field label="Allowed hosts" hint="Comma-separated">
        {(control) => <TextInput {...control} />}
      </Field>,
    );
    const id = /<label class="wb-field-label" for="([^"]+)">Allowed hosts<\/label>/.exec(
      hinted,
    )?.[1];
    expect(id).toBeTruthy();
    expect(hinted).toContain(`<input id="${id}" aria-describedby="${id}-note"`);
    expect(hinted).toContain(`<span id="${id}-note" class="wb-field-hint">Comma-separated</span>`);

    const failed = renderToStaticMarkup(
      <Field label="Allowed hosts" hint="Comma-separated" error="Not a host">
        {(control) => <TextInput {...control} />}
      </Field>,
    );
    expect(failed).toMatch(
      /<span id="[^"]+-note" class="wb-field-error" role="alert">Not a host<\/span>/,
    );
    expect(failed).not.toContain("wb-field-hint");
  });

  it("SegmentedControl marks exactly the chosen segment", () => {
    const html = renderToStaticMarkup(
      <SegmentedControl
        label="Theme"
        value="dark"
        onChange={noop}
        options={[
          { value: "system", label: "System" },
          { value: "dark", label: "Dark" },
        ]}
      />,
    );
    expect(html).toContain('role="tablist" aria-label="Theme"');
    expect(html).toContain(
      '<button type="button" role="tab" aria-selected="false" class="wb-seg-btn">System</button>',
    );
    expect(html).toContain(
      '<button type="button" role="tab" aria-selected="true" class="wb-seg-btn active">Dark</button>',
    );
  });

  it("Table parts render a wb-table with column headers and a tone-selected row", () => {
    const html = renderToStaticMarkup(
      <Table className="dense">
        <TableHead>
          <TableRow>
            <TableHeaderCell>Method</TableHeaderCell>
          </TableRow>
        </TableHead>
        <TableBody>
          <TableRow selected>
            <TableCell>GET</TableCell>
          </TableRow>
          <TableRow>
            <TableCell>POST</TableCell>
          </TableRow>
        </TableBody>
      </Table>,
    );
    expect(html).toBe(
      '<table class="wb-table dense"><thead><tr><th scope="col">Method</th></tr></thead>' +
        '<tbody><tr class="selected" aria-selected="true"><td>GET</td></tr><tr><td>POST</td></tr></tbody></table>',
    );
  });

  it("Pressable adds no class; IconButton and Chip carry their own and their state", () => {
    expect(renderToStaticMarkup(<Pressable className="wb-stat-card">5xx</Pressable>)).toBe(
      '<button class="wb-stat-card" type="button">5xx</button>',
    );
    const icon = renderToStaticMarkup(
      <IconButton icon={<CloseIcon size={14} />} aria-label="Close pane" />,
    );
    expect(icon).toContain('class="wb-term-icon-btn"');
    expect(icon).toContain('title="Close pane"');
    expect(renderToStaticMarkup(<Chip pressed>Hide static</Chip>)).toBe(
      '<button type="button" aria-pressed="true" class="pro-chip active">Hide static</button>',
    );
    expect(
      renderToStaticMarkup(
        <Chip variant="pill" pressed={false}>
          All
        </Chip>,
      ),
    ).toBe('<button type="button" aria-pressed="false" class="wb-chip">All</button>');
  });

  it("RadioGroup checks only the chosen option, all under one name", () => {
    const html = renderToStaticMarkup(
      <RadioGroup
        label="Mode"
        value="b"
        onChange={noop}
        options={[
          { value: "a", label: "Replace" },
          { value: "b", label: "Append" },
        ]}
      />,
    );
    expect(html).toContain('role="radiogroup" aria-label="Mode"');
    expect(html.match(/type="radio"/g)).toHaveLength(2);
    expect(html.match(/checked=""/g)).toHaveLength(1);
    expect(html).toMatch(/<input(?=[^>]*value="b")[^>]*checked=""/);
    const names = [...html.matchAll(/name="([^"]+)"/g)].map((m) => m[1] ?? "");
    expect(new Set(names).size).toBe(1);
  });

  it("FilePicker hides the file input behind a labelled button", () => {
    const html = renderToStaticMarkup(
      <FilePicker size="sm" accept=".har" onFiles={noop}>
        Load HAR…
      </FilePicker>,
    );
    expect(html).toContain('<input type="file" hidden="" accept=".har"/>');
    expect(html).toContain('class="wb-btn wb-btn-xs">Load HAR…</button>');
  });

  it("TableRow marks only the selected row aria-selected, where ⌘R/⌘I look for the message", () => {
    // App's shortcut fallback: [data-message-actions][aria-selected="true"] in the focused pane.
    const bind = (id: string) => ({ "data-message-actions": "", "data-id": id });
    const html = renderToStaticMarkup(
      <Table>
        <TableBody>
          <TableRow {...bind("a")} selected={false}>
            <TableCell>a</TableCell>
          </TableRow>
          <TableRow {...bind("b")} selected>
            <TableCell>b</TableCell>
          </TableRow>
        </TableBody>
      </Table>,
    );
    const rows = [...html.matchAll(/<tr([^>]*)>/g)].map((m) => m[1] ?? "");
    const hits = rows.filter(
      (r) => r.includes('data-message-actions=""') && r.includes('aria-selected="true"'),
    );
    expect(hits).toHaveLength(1);
    expect(hits[0]).toContain('data-id="b"');
  });
});
