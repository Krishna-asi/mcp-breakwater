// Finds PII and secrets in one text.
//
// The text can be 10 MB long and can come from anywhere, so every pattern here runs in linear time:
// it starts only where a token starts, or gives up after a bounded number of characters.
//
// V8 throws when a group, or a pattern such as \w{36,}, repeats millions of times. So a group has a
// limit, and atLeast() writes the other in a way that is safe.
import type { Policy } from "../policy/load.js";
import type { DETECTORS } from "../policy/schema.js";

type Range = [start: number, end: number];
type Find = (text: string) => Range[];

export interface Match {
  start: number;
  end: number;
  /** What to write in its place, such as [REDACTED:EMAIL]. */
  tag: string;
}

/** Like text.matchAll(regex), but quick when nothing matches: matchAll always copies the pattern. */
function matches(text: string, regex: RegExp): Iterable<RegExpExecArray> {
  return text.search(regex) < 0 ? [] : text.matchAll(regex);
}

/** Finds what a pattern matches. If it has a group, that is the part to mask, and it must come last. */
function pattern(regex: RegExp, accept: (value: string, whole: string) => boolean = () => true): Find {
  return (text) => {
    const found: Range[] = [];
    for (const match of matches(text, regex)) {
      const [whole, value = whole] = match;
      const end = match.index + whole.length;
      if (accept(value, whole)) found.push([end - value.length, end]);
    }
    return found;
  };
}

function all(...finds: Find[]): Find {
  return (text) => finds.flatMap((find) => find(text));
}

/** The same as `${chars}{${count},}`. */
const atLeast = (count: number, chars: string) => `${chars}{${count}}${chars}*`;

// --- Personal data ---

const WORD = String.raw`\p{L}\p{M}\p{N}`;
/** What may stand between a label and its value, as in `"ssn":"123456789"` or `SSN is 123456789`. */
const GAP = String.raw`(?:[ _-]?(?:number|num|no|nr)\.?|s|\d(?!\d))?[^${WORD}\n]{0,12}?(?:(?:is|at)[^${WORD}\n]{1,3}?)?`;

const LATIN = String.raw`\p{Script=Latin}\p{Script=Cyrillic}\p{Script=Greek}\p{M}\p{N}`;
// Starts at the @, which is rare, and then looks back. The name is in Latin letters if it can be,
// because Chinese and Japanese put no space between a word and the address after it.
const EMAIL = new RegExp(
  String.raw`@(?<=([${LATIN}_][${LATIN}._%+-]{0,63}|[${WORD}][${WORD}._%+-]{0,63})@)` +
    String.raw`((?:[${WORD}](?:[${WORD}-]{0,61}[${WORD}])?\.){1,8}(?:xn--[a-z\d-]{2,59}|[\p{L}\p{M}]{2,24}))(?![\p{L}\p{M}])`,
  "giu",
);
/** Versions (react@18.2.0-rc.next), files (icon@2x.png) and system units (user@1000.service). */
const NOT_A_DOMAIN =
  /^v?\d+\.\d|\.(?:png|jpe?g|gif|webp|svg|ico|[cm]?[jt]sx?|json|s?css|html?|xml|ya?ml|txt|log|lock|pdf|service|socket|timer|slice|mount|target)$/i;

function findEmails(text: string): Range[] {
  const found: Range[] = [];
  for (const match of matches(text, EMAIL)) {
    const [whole, name, domain] = match as unknown as [string, string, string];
    const start = match.index - name.length;
    if (name === "git" || NOT_A_DOMAIN.test(domain)) continue;
    // In postgres://readonly@staging.internal, it is a login. With a password, it is masked.
    const isLogin = /(?<!mail|mailto):\/\/$/i.test(text.slice(Math.max(0, start - 9), start));
    if (isLogin && /^[\w.-]{1,32}$/.test(name)) continue;
    found.push([start, match.index + whole.length]);
  }
  return found;
}

/** Latin letters make it an ID. Others do not, because Chinese puts no space between a word and a number. */
const NOT_IN_NUMBER = String.raw`(?<![A-Za-z\p{N}]|\p{N}[.-])`;
const PHONE_US = new RegExp(
  `${NOT_IN_NUMBER}(?:` +
    [
      String.raw`\+1[ .-]{0,2}\(?[2-9]\d\d\)?[ .-]{0,2}[2-9]\d\d[ .-]{0,2}\d{4}`,
      String.raw`(?:1[ .-]?)?\([2-9]\d\d\)[ .-]?[2-9]\d\d[ .-]\d{4}`,
      String.raw`(?:1-)?[2-9]\d\d-[2-9]\d\d-\d{4}`,
      String.raw`(?:1\.)?[2-9]\d\d\.[2-9]\d\d\.\d{4}`,
    ].join("|") +
    String.raw`)(?!-?\p{N})`,
  "giu",
);
const PHONE_INTERNATIONAL = /(?<![A-Za-z\p{N}+])\+[2-9](?:[ .()/-]{0,3}\d){8,14}(?!\d)/gu;
const PHONE_LABELLED = new RegExp(
  String.raw`(?:phone|mobile?|m[oó]vil|whatsapp|fax|cell|(?<!\p{L})t[eé]l(?:[eé]fo\p{L}{1,3})?)${GAP}` +
    String.raw`([+(]{0,2}(?:(?:1[ .-]?)?[2-9]\d\d\)?[ .-]?[2-9]\d\d[ .-]?\d{4}|\d[\d ().\/-]{5,18}\d)(?!\p{N}))`,
  "giu",
);
const isDecimal = (value: string) => /^\+?\d+\.\d+$/.test(value);

/** Groups of one digit are a list of numbers, except for the area code in +33 6 12 34 56 78. */
function isInternationalPhone(value: string): boolean {
  return !isDecimal(value) && value.match(/\d+/g)!.every((group, i) => i < 2 || group.length > 1);
}

function isLabelledPhone(value: string, whole: string): boolean {
  const digits = value.replace(/\D/g, "").length;
  if (digits > 15 || isDecimal(value) || /^\d{4}[./-]\d\d?[./-]\d/.test(value)) return false;
  // Shorter numbers under these words are often counts, as in { "desktop": 2345678, "mobile": 1234567 }.
  return digits >= (/^(?:m|cell)/i.test(whole) && digits === value.length ? 10 : 7);
}

const SSN = new RegExp(
  String.raw`${NOT_IN_NUMBER}(?!000|666)\d{3} ?- ?(?!00)\d\d ?- ?(?!0000)\d{4}(?!-?\p{N})`,
  "gu",
);
// A JSON number has no leading zeros, so it can be shorter than nine digits.
const SSN_LABELLED = new RegExp(
  String.raw`(?:ssn|social[ _-]?security)${GAP}(\d{7,9}(?!\p{N})|\d{3}[ .-]\d\d[ .-]\d{4}(?!\p{N}))`,
  "giu",
);

const CARD = new RegExp(
  `^(?:${[
    String.raw`4\d{15}(?:\d{3})?`, // Visa
    String.raw`(?:5\d\d\d|222[1-9]|22[3-9]\d|2[3-6]\d\d|27[01]\d|2720)\d{12}`, // Mastercard
    String.raw`3[47]\d{13}`, // American Express
    String.raw`3[0689]\d{12}|35\d{14}`, // Diners Club, JCB
    String.raw`6\d{15,18}`, // Discover, UnionPay, Maestro, RuPay
    String.raw`(?:220[0-4]|8[12]\d\d|9792)\d{12}`, // Mir, RuPay, Troy
  ].join("|")})$`,
);
/** 14 to 19 digits in one piece, or in groups after the first 4. Never the decimals of a number. */
const CARD_START =
  /[2-689](?<![A-Za-z\p{N}]\d|\d[.,]\d)(?=(\d{13,18}|\d{3}([ .-])\d{3,6}(?:\2\d{1,7}){1,3})(?!\p{N}))/gu;

function findCards(text: string): Range[] {
  const found: Range[] = [];
  for (const { 0: first, 1: more, 2: separator = " ", index } of matches(text, CARD_START)) {
    // The last group may be an expiry date or a security code, so try again without it.
    for (const groups = (first + more).split(separator); groups.length > 0; groups.pop()) {
      const digits = groups.join("");
      if (!isCard(digits)) continue;
      found.push([index, index + digits.length + groups.length - 1]);
      break;
    }
  }
  return found;
}

function isCard(digits: string): boolean {
  if (digits.length < 14 || !CARD.test(digits)) return false;
  let sum = 0;
  for (let i = 0; i < digits.length; i++) {
    const digit = Number(digits[digits.length - 1 - i]) * (i % 2 === 0 ? 1 : 2);
    sum += digit > 9 ? digit - 9 : digit;
  }
  return sum % 10 === 0;
}

// --- Secrets with a known format ---

const ALNUM = "[A-Za-z0-9]";
const BASE64 = "[A-Za-z0-9+/]";
const BASE64URL = "[A-Za-z0-9_-]";
const secret = (...formats: string[]) => new RegExp(`(?<!${ALNUM})(?:${formats.join("|")})`, "g");

const AWS_KEY = secret(
  `(?:AKIA|ASIA|ABIA|ACCA)[A-Z0-9]{16}(?!${ALNUM})`,
  `ABSK${atLeast(100, BASE64)}={0,2}`,
  `bedrock-api-key-${atLeast(20, "[A-Za-z0-9+/=_-]")}`,
);
const AWS_SECRET = new RegExp(
  String.raw`(?:secret[ _-]?access[ _-]?key|aws[ _-]?secret(?:[ _-]?key)?|aws[ _-]?session[ _-]?token)` +
    String.raw`[^${WORD}\n]{1,12}?(${atLeast(40, BASE64)}={0,2})`,
  "giu",
);
const SLACK_TOKEN = secret(
  `xox[baprs]-[0-9]{12}-[0-9]{13}-${atLeast(24, ALNUM)}`,
);

const GITHUB_TOKEN = secret(
  `gh[pour]_${atLeast(36, ALNUM)}`,
  // Installation tokens can hold a JWT, with its dots and dashes.
  `ghs_${atLeast(35, "[A-Za-z0-9_.-]")}[A-Za-z0-9_]`,
  `github_pat_${atLeast(36, "[A-Za-z0-9_]")}`,
);
const STRIPE_KEY = secret(
  `[sr]k_(?:org_)?(?:live|test|prod)_${atLeast(16, ALNUM)}`,
  `whsec_${atLeast(24, BASE64)}={0,2}`,
);
const ANTHROPIC_KEY = secret(`sk-ant-${atLeast(20, BASE64URL)}`);
const OPENAI_KEY = secret(
  `sk-(?:proj|svcacct|admin|None|or-v1)-${atLeast(20, BASE64URL)}`,
  `sk-(?=[A-Za-z]*[0-9])${atLeast(32, ALNUM)}`,
);
/**
 * Encrypted (five parts), signed (header.payload.signature), or cut off after the payload. A prefix
 * such as token_ can stand before it.
 */
const JWT = new RegExp(
  String.raw`eyJ(?<=(?<!${BASE64URL})(?:${ALNUM}{0,20}[_-]){0,3}eyJ)${atLeast(8, BASE64URL)}\.` +
    `(?:${[
      String.raw`${BASE64URL}*(?:\.${BASE64URL}+){3}`,
      String.raw`eyJ${atLeast(8, BASE64URL)}(?:\.${BASE64URL}+)?`,
      String.raw`${BASE64URL}+\.${BASE64URL}+`,
    ].join("|")})`,
  "g",
);

const SPACE = "[ +]";
const KEY_MARKER = new RegExp(
  String.raw`-{2,5} ?(BEGIN|END)${SPACE}(?:[A-Z\d]{1,20}${SPACE}){0,3}PRIVATE${SPACE}KEY(?:${SPACE}BLOCK)? ?-{2,5}`,
  "gi",
);
const KEY_LINE = new RegExp(atLeast(20, "[A-Za-z0-9+/=]"), "g");
/** The last line of a key can be short, but the others have 64 characters or more. Names in code are shorter. */
const FULL_KEY_LINE = 40;
/** The most that may stand between two lines of a key: quotes, line numbers, headers such as DEK-Info. */
const MAX_KEY_GAP = 150;

/** Private key blocks, also with one end cut off. Code that only names the markers has no key in it. */
function findPrivateKeys(text: string): Range[] {
  const found: Range[] = [];
  const markers = [...matches(text, KEY_MARKER)].map(({ 0: whole, 1: kind, index }) => ({
    begins: kind!.toUpperCase() === "BEGIN",
    start: index,
    end: index + whole.length,
  }));
  const keyLines = (from: number, to: number) =>
    [...text.slice(from, to).matchAll(KEY_LINE)].map(
      ({ 0: line, index }): Range => [from + index, from + index + line.length],
    );
  for (const [i, { begins, start, end }] of markers.entries()) {
    const [before, after] = [markers[i - 1], markers[i + 1]];
    if (begins) {
      const last = lastLine(keyLines(end, after?.start ?? text.length), [start, end]);
      if (last) found.push([start, after && !after.begins ? after.end : last[1]]);
    } else if (!before?.begins) {
      const first = lastLine(keyLines(before?.end ?? 0, start).reverse(), [start, end]);
      if (first) found.push([first[0], end]);
    }
  }
  return found;
}

/** Follows the lines of a key away from a marker, as far as they go. */
function lastLine(lines: Range[], marker: Range): Range | undefined {
  let last = marker;
  let isKey = false;
  for (const line of lines) {
    if (Math.max(line[0] - last[1], last[0] - line[1]) > MAX_KEY_GAP) break;
    last = line;
    isKey ||= line[1] - line[0] >= FULL_KEY_LINE;
  }
  return isKey ? last : undefined;
}

// --- Random-looking tokens ---

/** Longer tokens are encoded files, not secrets. */
const TOKEN = /(?<![A-Za-z\d+/_-])[A-Za-z\d+/_-]{32,4096}(?![A-Za-z\d+/_-])={0,2}/g;
const MIN_TOKEN = 32;
/** UUIDs, and hex as long as an MD5 or SHA hash. */
const HEX_ID =
  /(?<![A-Za-z\d])(?:[\da-f]{8}-(?:[\da-f]{4}-){3}[\da-f]{12}|(?:0x)?(?:[\da-f]{32}|[\da-f]{40}|[\da-f]{56}|[\da-f]{64}|[\da-f]{96}|[\da-f]{128}))(?![A-Za-z\d])/gi;
/** A part of a path that is no token, such as documents or v2. */
const PATH_WORD = /^(?:[A-Z]?[a-z_-]*|v?\d{1,4})$/;

/**
 * The start of a path to a file, up to the token: a drive, or a folder that systems have. Any other
 * text with slashes can be base64, or a URL whose parts are one secret, such as Slack's webhooks.
 */
const FILE_PATH =
  /(?:^|[\s"'`(<[{=,:])(?:file:\/\/)?(?:(?<![A-Za-z])[a-z]:|\/(?:private|var|tmp|home|users|root|usr|opt|etc|srv|mnt|media|run|library|applications|volumes|workspaces?))\/[^\s"'`?&=:;,<>|]*$/i;

/** Public values: hashes in lock files, data URIs, SSH public keys, Google documents, Stripe's publishable keys. */
const PUBLIC_PREFIX =
  /(?:^|[^A-Za-z\d])(?:sha\d{1,3}|h1)[-:]$|;base64,$|(?:ssh|ecdsa|sk)-[\w.@-]{3,40} $|\/\/(?:docs|drive)\.google\.com\/(?:[\w-]+\/)+$/i;
const PUBLIC_TOKEN = /^(?:sha\d{1,3}-|pk_(?:live|test)_)/;
/** Certificates, public keys and signatures. */
const PUBLIC_BLOCK = /-----BEGIN (?![^-]{0,60}PRIVATE)[A-Z\d ]{3,60}-----[^-]*-----END/g;

/** The name of a value, as in `fileId: x`, `"file_id":"x"`, `?id=x` or `"uri":"gdrive:///x"`. */
const NAME = /([A-Za-z][\w-]*)["'`]?\s{0,3}[:=]\s{0,3}["'`]?(?:[a-z][a-z\d+.-]*:\/\/[^\s"'`?=]*)?$/i;
/** How much text before a token can hold its name. */
const NAME_LENGTH = 120;

/** Values that a later call needs unchanged. Without them, a model could not open the files it found. */
function isIdentifier(name = ""): boolean {
  if (/(?:cursor|(?:page|next|sync|continuation)_?token)$/i.test(name)) return true;
  if (/sess|secret|token|auth(?!or)/i.test(name)) return false;
  return /(?:^|[_-])(?:id|uri|uritemplate|parent)s?$/i.test(name) || /[a-z](?:Id|ID|Uri|URI)s?$/.test(name);
}

function findRandomTokens(text: string): Range[] {
  const tokens: Range[] = [];
  let blocks: Range[] | undefined;
  let nextBlock = 0;
  for (const { 0: run, index: offset } of matches(text, TOKEN)) {
    const rest = run.replace(HEX_ID, (id) => " ".repeat(id.length));
    for (const { 0: part, index } of rest.matchAll(/[^ ]+/g)) {
      const [from, to] = trimPath(part);
      const start = offset + index + from;
      const token = part.slice(from, to);
      if (token.length < MIN_TOKEN || PUBLIC_TOKEN.test(token) || !looksRandom(token)) continue;
      const before = text.slice(Math.max(0, start - NAME_LENGTH), start);
      // Short names in a path look random together, but each of them is too short for a key.
      if (token.includes("/") && FILE_PATH.test(before)) {
        let at = start;
        for (const name of token.split("/")) {
          if (name.length >= MIN_TOKEN && looksRandom(name)) tokens.push([at, at + name.length]);
          at += name.length + 1;
        }
        continue;
      }
      if (PUBLIC_PREFIX.test(before) || isIdentifier(NAME.exec(before)?.[1])) continue;
      blocks ??= [...text.matchAll(PUBLIC_BLOCK)].map(({ 0: block, index }) => [index, index + block.length]);
      while (nextBlock < blocks.length && blocks[nextBlock]![1] <= start) nextBlock++;
      if (nextBlock === blocks.length || start < blocks[nextBlock]![0]) tokens.push([start, start + token.length]);
    }
  }
  return tokens;
}

/** Finds the token in a path such as document/d/<token>/edit. Base64 can contain / too. */
function trimPath(path: string): Range {
  let [start, end] = [0, path.length];
  const parts = path.split("/");
  while (parts.length > 1 && PATH_WORD.test(parts[0]!)) start += parts.shift()!.length + 1;
  while (parts.length > 1 && PATH_WORD.test(parts.at(-1)!)) end -= parts.pop()!.length + 1;
  return [start, end];
}

/** Two letters as one number, the same in upper and lower case. */
const toPair = (first: number, second: number) => (first | 32) * 128 + (second | 32);
/** The 144 most common pairs of letters in English text. */
const COMMON_PAIRS = new Set(
  (
    "th he in er an re on at en nd ti es or te of ed is it al ar st to nt ng se ha as ou io le ve co me de hi ri ro " +
    "ic ne ea ra ce li ch ll be ma si om ur ca el ta la ns di fo ho pe ec pr no ct us ac ot il tr ly nc et ut ss so " +
    "rs un lo wa ge ie wh ee wi em ad ol rt po we na ul ni ts mo ow pa im mi ai sh ir su id os iv ia am fi ci vi pl " +
    "ig tu ev ld ry mp fe bl ab gh ty op wo sa ay ex ke fr oo av ag if ap gr od bo sp rd do uc bu ei ov"
  )
    .split(" ")
    .map((pair) => toPair(pair.charCodeAt(0), pair.charCodeAt(1))),
);

/**
 * Tells random tokens from long names and paths. Entropy alone cannot: many names score as high as
 * a 32-character key. Random text keeps switching between letters and digits, and few of its letter
 * pairs are common in words.
 */
export function looksRandom(token: string): boolean {
  if (!/\d/.test(token) || !/[A-Za-z]/.test(token)) return false;
  const counts = new Uint16Array(128);
  let [pairs, switches, letterPairs, commonPairs] = [0, 0, 0, 0];
  let last = 0;
  for (let i = 0; i < token.length; i++) {
    const char = token.charCodeAt(i);
    counts[char]!++;
    const [kind, lastKind] = [kindOf(char), kindOf(last)];
    if (kind && lastKind) {
      pairs++;
      if (kind !== lastKind) switches++;
      if (kind !== "digit" && lastKind !== "digit") {
        letterPairs++;
        if (COMMON_PAIRS.has(toPair(last, char))) commonPairs++;
      }
    }
    last = char;
  }
  let entropy = 0;
  for (const count of counts) if (count) entropy -= (count / token.length) * Math.log2(count / token.length);

  if (/^(?:0x)?[\da-f]+$/i.test(token)) return entropy >= 3;
  return entropy >= 3.5 && switches >= 0.2 * pairs && commonPairs <= 0.45 * letterPairs;
}

/** The kind of a character of a token. Of the characters after Z, a token has only _ and letters. */
function kindOf(char: number): "digit" | "lower" | "upper" | "" {
  if (char >= 97) return "lower";
  if (char >= 65 && char <= 90) return "upper";
  return char >= 48 && char <= 57 ? "digit" : "";
}

// --- Putting it together ---

type Group = Partial<Record<(typeof DETECTORS)[number], [tag: string, find: Find]>>;
const SECRETS: Group = {
  private_key_pem: ["PRIVATE_KEY", findPrivateKeys],
  aws_access_key: ["AWS_KEY", all(pattern(AWS_KEY), pattern(AWS_SECRET))],
  github_token: ["GITHUB_TOKEN", pattern(GITHUB_TOKEN)],
  slack_token: ["SLACK_TOKEN", pattern(SLACK_TOKEN)],
  stripe_key: ["STRIPE_KEY", pattern(STRIPE_KEY)],
  anthropic_key: ["ANTHROPIC_KEY", pattern(ANTHROPIC_KEY)],
  openai_key: ["OPENAI_KEY", pattern(OPENAI_KEY)],
  jwt: ["JWT", pattern(JWT)],
};
/** The detectors of secrets with a known format. They hardly ever match anything else. */
export const SECRET_DETECTORS = Object.keys(SECRETS) as (typeof DETECTORS)[number][];
const PERSONAL_DATA: Group = {
  credit_card_luhn: ["CREDIT_CARD", findCards],
  ssn: ["SSN", all(pattern(SSN), pattern(SSN_LABELLED))],
  email: ["EMAIL", findEmails],
  phone: [
    "PHONE",
    all(pattern(PHONE_US), pattern(PHONE_INTERNATIONAL, isInternationalPhone), pattern(PHONE_LABELLED, isLabelledPhone)),
  ],
};
const RANDOM: Group = { high_entropy: ["HIGH_ENTROPY", findRandomTokens] };

/** For each ASCII character: 1 if it is a digit, 2 if a long token can have it, 4 if fold() has to look at it. */
const TRAITS = Uint8Array.from({ length: 128 }, (_, code) => {
  const char = String.fromCharCode(code);
  return (/\d/.test(char) ? 1 : 0) | (/[\w.+/=-]/.test(char) ? 2 : 0) | (/[\\%&\x1B]/.test(char) ? 4 : 0);
});

/**
 * Whether a built-in detector could match. Every match has an @, seven digits, "eyJ", or 20 characters
 * of a token in a row. Nearly every text stops here, so this is a loop: a regex takes several times as long.
 */
export function mayMatch(text: string): boolean {
  let [digits, run] = [0, 0];
  for (let i = 0; i < text.length; i++) {
    const code = text.charCodeAt(i);
    if (code === 64) return true;
    const traits = code < 128 ? TRAITS[code]! : 0;
    if (traits & 1 && ++digits === 7) return true;
    run = traits & 2 ? run + 1 : 0;
    if (run === 20) return true;
    // "eyJ" in any case. Setting this bit makes an ASCII letter lower case.
    if ((code | 32) === 106 && run >= 3 && (text.charCodeAt(i - 1) | 32) === 121 && (text.charCodeAt(i - 2) | 32) === 101) return true;
  }
  return false;
}

/** Whether fold() would return a text as it is. */
function isPlain(text: string): boolean {
  for (let i = 0; i < text.length; i++) {
    const code = text.charCodeAt(i);
    if (code >= 128 || TRAITS[code]! & 4) return false;
  }
  return true;
}

export type Finder = (text: string, options?: { label?: string; skipRandom?: boolean }) => Match[];

/**
 * Returns a function that finds everything to mask in a text, in order and without overlaps. The
 * label is the key that the text belongs to: 123456789 is an SSN under "ssn" and nothing without it.
 */
export function createFinder({ detectors, custom_patterns }: Policy["egress_redaction"]): Finder {
  const custom = custom_patterns.map(({ regex, replacement }) => ({
    tag: replacement,
    regex: new RegExp(regex.source, "gu"),
  }));
  const enabled = (group: Group) => detectors.flatMap((name) => (group[name] ? [group[name]] : []));
  const [secrets, personalData, random] = [enabled(SECRETS), enabled(PERSONAL_DATA), enabled(RANDOM)];

  return (text, { label = "", skipRandom = false } = {}) => {
    const found: Match[] = [];
    for (const { tag, regex } of custom) {
      for (const { 0: match, index } of matches(text, regex)) {
        if (match) found.push({ start: index, end: index + match.length, tag });
      }
    }
    const { plain, locate } = fold(text);
    if (!mayMatch(plain)) return merge(found);

    const head = label && `${label}: `;
    const search = (group: typeof secrets, where: string) =>
      group.flatMap(([tag, find]) =>
        find(where).map(([start, end]) => {
          // What starts in the label is not in the text.
          if (start >= head.length) {
            const [from, to] = locate(start - head.length, end - head.length);
            found.push({ start: from, end: to, tag: `[REDACTED:${tag}]` });
          }
          return { start, end, tag };
        }),
      );
    // A token in a URL, as in https://<token>@github.com, gets its own name, not that of an email.
    const labelled = head + plain;
    const rest = blank(labelled, merge(search(secrets, labelled)));
    search(personalData, rest);
    if (!skipRandom) search(random, rest);
    return merge(found);
  };
}

/** The earliest match names the tag, then the longest, then the first in the list. */
function merge(matches: Match[]): Match[] {
  const merged: Match[] = [];
  for (const match of matches.sort((a, b) => a.start - b.start || b.end - a.end)) {
    const last = merged.at(-1);
    if (last && match.start < last.end) last.end = Math.max(last.end, match.end);
    else merged.push(match);
  }
  return merged;
}

function blank(text: string, matches: Match[]): string {
  return replace(
    text,
    matches.map(({ start, end }) => ({ start, end, text: " ".repeat(end - start) })),
  );
}

export interface Edit {
  start: number;
  end: number;
  text: string;
}

/** Applies edits, which must be in order and must not overlap. */
export function replace(text: string, edits: Edit[]): string {
  const pieces: string[] = [];
  let from = 0;
  for (const edit of edits) {
    pieces.push(text.slice(from, edit.start), edit.text);
    from = edit.end;
  }
  return edits.length > 0 ? pieces.join("") + text.slice(from) : text;
}

/** Characters written as codes of JSON, URLs (also nested, as in %2540) or HTML. */
const CODE =
  /\\(?:u([\da-f]{4})|x([\da-f]{2})|([bfnrtv/]))|%(?:25){0,3}([0-7][\da-f])|&(?:#x([\da-f]{1,5})|#(\d{1,6})|nbsp);/gi;
const LOOKALIKE = /(?![\0-\x7F])[\p{Pd}\p{Zs}\p{Nd}\u2212\uFE6B\uFF01-\uFF5E]/gu;
/** Characters that take no space, and the color codes of terminals. */
const INVISIBLE = /(?:\p{Default_Ignorable_Code_Point}|\x1B\[[\d;]{0,20}[A-Za-z]){1,999}/gu;
/** An invisible character that texts do not use. */
const PADDING = "\u206F";

/**
 * Makes a text easy to search: decodes characters that are written as codes, replaces those that
 * look like ASCII, such as full-width letters and long dashes, and removes invisible ones. Also
 * returns a function that finds a part of the result in the original text.
 */
function fold(text: string): { plain: string; locate: (start: number, end: number) => Range } {
  if (isPlain(text)) return { plain: text, locate: (start, end) => [start, end] };
  // Every replacement is as long as the original. Its padding is invisible, so it is removed below.
  let padded = text;
  if (/[\\%&]/.test(padded)) padded = padded.replace(CODE, decode);
  if (/[^\0-\x1A\x1C-\x7F]/.test(padded)) {
    padded = padded.replace(LOOKALIKE, (char) => toAscii(char).padEnd(char.length, PADDING));
  }
  const plain = padded.replace(INVISIBLE, "");
  if (plain.length === text.length) return { plain, locate: (start, end) => [start, end] };

  /** The place of each visible character in the text. */
  const places = new Uint32Array(plain.length);
  let [from, kept] = [0, 0];
  for (const { 0: invisible, index } of padded.matchAll(INVISIBLE)) {
    while (from < index) places[kept++] = from++;
    from += invisible.length;
  }
  while (from < text.length) places[kept++] = from++;

  const locate = (start: number, end: number): Range => {
    let to = places[end - 1]! + 1;
    while (padded[to] === PADDING) to++;
    return [places[start]!, to];
  };
  return { plain, locate };
}

function decode(
  code: string,
  json?: string,
  short?: string,
  letter?: string,
  url?: string,
  html?: string,
  decimal?: string,
  index = 0,
  text = "",
): string {
  if (url && startsWithNumber(text.slice(index + 1, index + 30))) return code;
  const hex = json ?? short ?? url ?? html;
  const point = hex ? parseInt(hex, 16) : Number(decimal ?? (letter === "/" ? 47 : 32));
  return String.fromCodePoint(point).padEnd(code.length, PADDING);
}

/** In LIKE '%4111111111111111%', %41 is not the letter A, because a whole number follows the percent sign. */
function startsWithNumber(text: string): boolean {
  if (!/^\d{3}(?:\d{11}|\d?[ .-]\d\d)/.test(text)) return false;
  return [findCards, pattern(SSN), pattern(PHONE_US)].some((find) => find(text)[0]?.[0] === 0);
}

/** What toAscii returned before. Unicode has about 900 of these characters. */
const asciiOf = new Map<string, string>();

function toAscii(char: string): string {
  let ascii = asciiOf.get(char);
  if (ascii === undefined) asciiOf.set(char, (ascii = findAscii(char)));
  return ascii;
}

function findAscii(char: string): string {
  const standard = char.normalize("NFKC");
  if (/^[\0-\x7F]$/.test(standard)) return standard;
  if (/\p{Zs}/u.test(char)) return " ";
  if (!/\p{Nd}/u.test(char)) return "-";
  // Unicode lists the digits of a script in a row, from 0 to 9.
  let digit = 0;
  while (/\p{Nd}/u.test(String.fromCodePoint(char.codePointAt(0)! - digit - 1))) digit++;
  return String(digit % 10);
}
