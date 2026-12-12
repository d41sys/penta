import type {
  HTMLAttributes,
  Ref,
  TableHTMLAttributes,
  TdHTMLAttributes,
  ThHTMLAttributes,
} from "react";

const withClass = (base: string, extra: string | undefined) => (extra ? `${base} ${extra}` : base);

/**
 * Data table: compact rows, a header that sticks while the body scrolls, rows that tint on
 * hover. Compose it from the parts below; native table attributes pass through.
 *
 * @example
 * <Table>
 *   <TableHead>
 *     <TableRow><TableHeaderCell>Method</TableHeaderCell><TableHeaderCell>URL</TableHeaderCell></TableRow>
 *   </TableHead>
 *   <TableBody>
 *     {rows.map((r) => (
 *       <TableRow key={r.id} selected={r.id === selectedId} onClick={() => select(r.id)}>
 *         <TableCell>{r.method}</TableCell><TableCell className="mono">{r.url}</TableCell>
 *       </TableRow>
 *     ))}
 *   </TableBody>
 * </Table>
 */
export function Table({
  bare = false,
  className,
  ...rest
}: TableHTMLAttributes<HTMLTableElement> & {
  /** No data-table look: for a table styled entirely by its own class (rendered documents). */
  bare?: boolean;
  ref?: Ref<HTMLTableElement>;
}) {
  return <table {...rest} className={bare ? className : withClass("wb-table", className)} />;
}

/** The header row group (`thead`). */
export function TableHead(props: HTMLAttributes<HTMLTableSectionElement>) {
  return <thead {...props} />;
}

/** The body row group (`tbody`). */
export function TableBody(
  props: HTMLAttributes<HTMLTableSectionElement> & { ref?: Ref<HTMLTableSectionElement> },
) {
  return <tbody {...props} />;
}

/**
 * A row; `selected` gives it the selection tone (tone only, no bar or outline) and
 * `aria-selected`, which the window's ⌘R/⌘I look for, so it is set here and nowhere else.
 */
export function TableRow({
  selected = false,
  className,
  ...rest
}: Omit<HTMLAttributes<HTMLTableRowElement>, "aria-selected"> & {
  selected?: boolean;
  ref?: Ref<HTMLTableRowElement>;
}) {
  const classes = selected ? withClass("selected", className) : className;
  return <tr {...rest} className={classes} aria-selected={selected || undefined} />;
}

/** A column heading (`th`, `scope="col"` unless given). */
export function TableHeaderCell({
  scope = "col",
  ...rest
}: ThHTMLAttributes<HTMLTableCellElement>) {
  return <th {...rest} scope={scope} />;
}

/** A data cell (`td`). */
export function TableCell(props: TdHTMLAttributes<HTMLTableCellElement>) {
  return <td {...props} />;
}
