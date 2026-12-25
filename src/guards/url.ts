// The URL allowlist from SPEC.md section 5.3.
import type { Rule } from "../policy/schema.js";
import type { Failure } from "./args.js";

export type UrlAllowlist = NonNullable<NonNullable<Rule["constraints"]>["url_allowlist"]>;

const denied = (message: string): Failure => ({ reason: "url_not_allowed", message });

export function checkUrl(text: string, { allowed_domains }: UrlAllowlist): Failure | undefined {
  // Parsers disagree about these: some drop a line break, or read \ as /.
  if (/[\s\p{Cc}\p{Cf}\\]/u.test(text)) return denied("the URL contains a space, a backslash or an invisible character.");
  const authority = /^https?:\/\/([^/?#]+)/i.exec(text)?.[1];
  if (!authority || !URL.canParse(text)) return denied("only complete http and https URLs are allowed.");
  if (authority.includes("@")) return denied("URLs with a user name or password are not allowed.");

  const { hostname } = new URL(text);
  // Written as %61.com, 0x7f.1 or in full-width letters, a host could mean something else to the server.
  if (authority.replace(/:\d*$/, "").toLowerCase() !== hostname) {
    return denied("the host is written in an unusual way. Write it as in allowed_domains.");
  }
  if (!allowed_domains.some((domain) => covers(domain, hostname))) {
    return denied("the URL's host is not in allowed_domains.");
  }
  return undefined;
}

function covers(domain: string, hostname: string): boolean {
  return domain.startsWith("*.") ? hostname.endsWith(domain.slice(1)) && hostname.length >= domain.length : hostname === domain;
}
