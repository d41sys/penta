/**
 * React keys for entries whose position is their identity (kv pairs, keycaps, JSON entries): the
 * label, numbered when it repeats, so equal neighbours stay distinct and a changed label remounts.
 */
export function positionalKeys(labels: readonly string[]): string[] {
  const seen = new Map<string, number>();
  return labels.map((label) => {
    const count = seen.get(label) ?? 0;
    seen.set(label, count + 1);
    return `${label}#${count}`;
  });
}
