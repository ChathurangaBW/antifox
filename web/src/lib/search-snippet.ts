export interface SearchSnippetPart {
  text: string;
  highlighted: boolean;
}

// The traffic API surrounds search hits with SOH/STX markers. Scan those
// delimiters without treating the untrusted body as HTML or a regex pattern.
export function splitSearchSnippet(text: string): SearchSnippetPart[] {
  const startMarker = String.fromCharCode(1);
  const endMarker = String.fromCharCode(2);
  const parts: SearchSnippetPart[] = [];
  let last = 0;
  let start = text.indexOf(startMarker);
  while (start !== -1) {
    const end = text.indexOf(endMarker, start + 1);
    if (end === -1) break;
    if (start > last) parts.push({ text: text.slice(last, start), highlighted: false });
    parts.push({ text: text.slice(start + 1, end), highlighted: true });
    last = end + 1;
    start = text.indexOf(startMarker, last);
  }
  if (last < text.length) parts.push({ text: text.slice(last), highlighted: false });
  return parts;
}
