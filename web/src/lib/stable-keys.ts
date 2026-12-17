export interface StableEntry<T> {
  item: T;
  key: string;
}

// stableEntries assigns a deterministic React key to each item without using
// its array position: the key is the item's own key plus an occurrence counter
// for duplicates. Reordering or inserting items therefore keeps the identity of
// unchanged entries, unlike an index key.
export function stableEntries<T>(items: readonly T[], keyOf: (item: T) => string): StableEntry<T>[] {
  const seen = new Map<string, number>();
  return items.map((item) => {
    const base = keyOf(item);
    const occurrence = seen.get(base) ?? 0;
    seen.set(base, occurrence + 1);
    return { item, key: `${base}#${occurrence}` };
  });
}
