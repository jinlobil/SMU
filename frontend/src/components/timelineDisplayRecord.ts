// Timeline-only supplement. Sensitive's shared path extraction stays unchanged.
export function timelineDisplayRecord(record: Record<string, unknown>): Record<string, unknown> {
  const details: string[] = [];
  const visit = (value: unknown, depth = 0) => {
    if (!value || typeof value !== "object" || depth > 5) return;
    if (Array.isArray(value)) { value.forEach(item => visit(item, depth + 1)); return; }
    for (const [key, item] of Object.entries(value)) {
      if (key.replaceAll("_", "").toLowerCase() === "destinationdetails" && typeof item === "string" && item) details.push(item);
      else if (item && typeof item === "object") visit(item, depth + 1);
    }
  };
  visit(record);
  if (!details.length) return record;
  return { ...record, paths: [...(Array.isArray(record.paths) ? record.paths : []), ...details] };
}
