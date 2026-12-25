// Matching of names, paths and URIs. No regular expressions, because the text comes from outside and
// a pattern with several stars would need polynomial time.

/** Whether a text matches a pattern in which * stands for any characters. Case matters. */
export function matchesWildcard(pattern: string, text: string): boolean {
  const star = pattern.indexOf("*");
  if (star === -1) return text === pattern;
  // Most patterns end here, before the slower part.
  if (!text.startsWith(pattern.slice(0, star))) return false;
  const [first = "", ...parts] = pattern.split("*");
  const last = parts.pop()!;
  if (text.length < first.length + last.length || !text.endsWith(last)) return false;
  const end = text.length - last.length;
  let from = first.length;
  for (const part of parts) {
    const index = text.indexOf(part, from);
    if (index === -1 || index + part.length > end) return false;
    from = index + part.length;
  }
  return true;
}

/** The same for parts separated by /, where * stays within one part and ** stands for any number of parts. */
export function matchesGlob(pattern: string, text: string): boolean {
  const [globs, parts] = [pattern.split("/"), text.split("/")];
  let [g, p] = [0, 0];
  // Where to continue if what follows the last ** does not fit. Earlier ones never need another try.
  let retry: [g: number, p: number] | undefined;
  while (p < parts.length) {
    if (globs[g] === "**") {
      retry = [++g, p];
    } else if (g < globs.length && matchesWildcard(globs[g]!, parts[p]!)) {
      g++;
      p++;
    } else if (retry) {
      g = retry[0];
      p = ++retry[1];
    } else {
      return false;
    }
  }
  while (globs[g] === "**") g++;
  return g === globs.length;
}
