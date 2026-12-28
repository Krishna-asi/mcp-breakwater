import { describe, expect, it } from "vitest";
import { DETECTORS } from "../../src/policy/schema.js";
import { mayMatch } from "../../src/redact/detectors.js";
import { createMasker } from "../../src/redact/masker.js";
import { jwts, keys, pem, random } from "../fixtures/fakes.js";

type Detector = (typeof DETECTORS)[number];
type Pattern = Parameters<typeof createMasker>[0]["custom_patterns"][number];

/** Masks a text the way it comes back from a tool. */
function mask(text: string, detectors: readonly Detector[] = DETECTORS, custom_patterns: Pattern[] = []): string {
  const message = JSON.stringify({ jsonrpc: "2.0", id: 1, result: { content: [{ type: "text", text }] } });
  const masked = createMasker({ enabled: true, detectors: [...detectors], custom_patterns })(message);
  return JSON.parse(masked).result.content[0].text;
}

const wide = (text: string) => text.replace(/[!-~]/g, (char) => String.fromCharCode(char.charCodeAt(0) + 0xfee0));
const digits = (zero: number, text: string) => text.replace(/\d/g, (digit) => String.fromCodePoint(zero + Number(digit)));

interface Examples {
  tag: string;
  /** What must be masked stands between « and ». */
  masks: string[];
  /** The same, written in ways that hide it from a simple search. */
  tricks: string[];
  /** Safe texts that look similar. */
  keeps: string[];
}

const EXAMPLES: Record<Detector, Examples> = {
  email: {
    tag: "EMAIL",
    masks: [
      "Jane Doe <«jane.doe+work@mail.example.co.uk»>, '«bob_99@example.org»' («kim@example.net»).",
      "mailto:«jane@example.com»?subject=Hi",
      "«jörg@müller.de», «иван@почта.рф», «用户@例子.广告», «jane@xn--mller-kva.de», «jane@xn--e1afmkfd.xn--p1ai»",
      "联系方式«jane@example.com»。谢谢",
      "gmail://«jane@example.com»/inbox",
    ],
    tricks: [
      "«JANE@EXAMPLE.COM»",
      "?user=«jane%40example.com»&page=2",
      "<a>«jane&#64;example.com»</a> <a>«jane&#x40;example.com»</a>",
      "«jane\\u0040example.com»",
      "«jane\\x40example.com»",
      `«${wide("jane@example.com")}»`,
      "«ja\u200Bne\u2060@exam\u00ADple.com»",
      "«j\u0430ne@example.com»", // Cyrillic а
      String.raw`Hi,\n«jane@example.com»\t`,
      "«jane@example.combob@example.org»",
      "\x1B[1mFrom:\x1B[0m «jane\x1B[31m@\x1B[0mexample.com»",
      "https://login.example/?next=%2Fuser%3Fmail%3D«jane%40example.com»%26x next%253D«jane%2540example.com»",
      "postgres://admin:«hunter2@db.example.com»/app",
      `https://«${random("login", 40, "0123456789abcdef")}@git.example.com»/org/repo.git`,
    ],
    keeps: [
      "react@18.2.0-rc.next lodash@4.17.21 @scope/pkg@1.0.0 node@v20.1.0 icon@2x.png user@1000.service",
      "postgres://readonly@staging.internal/customers/schema",
      "git@github.com:org/repo.git ssh://git@github.com/org/repo.git",
      "@jane, root@localhost, a @ b.com, 3 @ 5.00, SELECT @@version, user@, @example.com",
      "@Component({ selector: 'app' }) class App {}",
      "decorator@module.aPropertyNameThatIsTooLongForADomain",
    ],
  },
  phone: {
    tag: "PHONE",
    masks: [
      "«+14155550123» «+1 (415) 555-0123» «(415) 555-0123» «415-555-0123» «415.555.0123» «1-415-555-0123»",
      "«+44 20 7946 0958», «+49 (0)30 1234567», «+33 6 12 34 56 78», «+91 98765 43210», «+81-3-1234-5678»",
      "Phone: «020 7946 0958» | tel. «07700 900123» | Telephone number is «9876543210» | fax=«4155550123»",
      `user {"phone_number": "«4155550123»", "mobile": «4155550123»}`,
      "Tél : «06 12 34 56 78» | Telefon: «030 1234567» | teléfono «912 345 678» | Mobil: «0171 1234567»",
      "«415-555-0123»x45, «415-555-0123» ext. 45",
      "Cell: «415 555 0123» | WhatsApp «98765 43210» | Móvil: «612 345 678»",
    ],
    tricks: [
      "?to=«%2B14155550123»",
      "«415\u2011555\u20110123» «+1\u00A0415\u00A0555\u00A00123» «415\u2013555\u20130123» «415\u2212555\u22120123»",
      `«${wide("415-555-0123")}» «+${digits(0x966, "91 98765 43210")}»`,
      "«415-\u200B555-0123» «(415)&nbsp;555-0123» «415&#8209;555&#8209;0123»",
      String.raw`\n«415-555-0123»`,
      "请致电«415-555-0123»或«+44 20 7946 0958»。 LIKE '%«415-555-0123»%' %20«415-555-0123»%20",
    ],
    keeps: [
      "2026-12-25T10:30:45+05:30 12:30:45.123456 192.168.100.200:8080 v1.415.555.0123.7",
      "40.712776, -74.005974 | +40.712776 | +123456789.55 | +2 3 4 5 6 7 8 9 10 11",
      "ISBN 978-3-16-148410-0, order 4155550123, 1766658645123, 550e8400-e29b-41d4-a716-446655440000",
      '{"desktop": 2345678, "mobile": 1234567} telemetry: 4155550123, phone_id: 4155550123',
      "Phone: ask at the desk, then room 4155550123. Mobile 2026-12-25.",
      "415-555-01234 415-555-0123-9 1+442079460958 x+442079460958 +44207946095812345678 +52.5200066",
      "hotel: 4155550123, phone: 1234567890123456, phone 12-34-56, mobile: 1234567.89",
    ],
  },
  ssn: {
    tag: "SSN",
    masks: [
      "«123-45-6789», «987-65-4321».",
      "SSN «123456789» | ssn=«123 45 6789» | Social Security number: «123456789» | SSN is «123.45.6789»",
      `user {"ssn": "«123456789»", "SSN": «1234567»}`,
    ],
    tricks: [
      "«123\u201345\u20136789» «123 - 45 - 6789» «123\u00A0-\u00A045\u00A0-\u00A06789»",
      `«${wide("123-45-6789")}» «${digits(0x660, "123-45-6789")}»`,
      "«1\u200B23-45-67\u200D89»",
      String.raw`\n«123-45-6789»`,
      "番号は«123-45-6789»です LIKE '%«223-45-6789»%' %22«223-45-6789»%22",
    ],
    keeps: [
      "000-12-3456 666-12-3456 123-00-6789 123-45-0000",
      "1123-45-6789 123-45-67890 9-123-45-6789 123-45-6789-1 A123-45-6789",
      "EIN 12-3456789, ZIP 12345-6789, order 123456789, 123 45 6789",
      "SSN: 1234567890, SSN 123 45 67890, ssn=123456",
    ],
  },
  credit_card_luhn: {
    tag: "CREDIT_CARD",
    masks: [
      "«4111111111111111» «4012888888881881» «5555555555554444» «2223003122003222» «378282246310005»",
      "«30569309025904» «3530111333300000» «6011111111111117» «6200000000000005» «2200000000000004» «6304000000000000»",
      "«4111 1111 1111 1111» 12/28 123, «4111-1111-1111-1111», «3782 822463 10005», «3782-8224-6310-005»",
    ],
    tricks: [
      "«4111.1111.1111.1111» «4111\u20111111\u20111111\u20111111» «4111\u00A01111\u00A01111\u00A01111»",
      `«${wide("4111111111111111")}» «${digits(0x660, "4111 1111 1111 1111")}» «${digits(0x1d7ce, "4111111111111111")}»`,
      "«41\u200B11 1111 1111 11\u00AD11»",
      "1 «4111 1111 1111 1111» 1234",
      String.raw`\n«4111111111111111»`,
      "卡号«4111111111111111»。 LIKE '%«4111 1111 1111 1111»%' %20«4111111111111111»%20 %22«2223003122003222»%22",
    ],
    keeps: [
      "4111 1111 1111 1112 5555555555554445 378282246310006",
      "0.4111111111111111 94111111111111111 4111111111111111000 A4111111111111111 1766658645123456",
      "4111 1111-1111 1111, 4111/1111/1111/1111, 41111111-1111-4111-8111-111111111111",
      "1234567890123452 2000000000000006 9000000000000001", // Luhn-valid, but no card starts like this
      "62000000000000000001", // Its first 19 digits are Luhn-valid
    ],
  },
  aws_access_key: {
    tag: "AWS_KEY",
    masks: [
      `«${keys.aws}» «${keys.awsTemporary}» «${keys.awsBedrock}»`,
      `aws_access_key_id = «${keys.aws}»\naws_secret_access_key = «${keys.awsSecret}»`,
      `{"AccessKeyId":"«${keys.aws}»","SecretAccessKey":"«${keys.awsSecret}»"}`,
      `AWS_SECRET=«${keys.awsSecret}» aws secret key: «${keys.awsSecret}» AWS_SESSION_TOKEN=«${random("session", 300)}»`,
      `«bedrock-api-key-${random("short-term", 60)}»`,
    ],
    tricks: [
      `https://s3.example/?AWSAccessKeyId=«${keys.aws}»&Expires=1`,
      `export AWS_SECRET_ACCESS_KEY='«${keys.awsSecret}»'`,
      `"aws_secret_access_key\\": \\"«${random("a", 20)}\\/${random("b", 19)}»`,
      `«${wide(keys.aws)}»`,
      `«${keys.aws.slice(0, 9)}\u200B${keys.aws.slice(9)}» \x1B[32m«${keys.aws}»\x1B[0m «${keys.aws.slice(0, 4)}\x1B[m${keys.aws.slice(4)}»`,
      `callback?query=key%3D«${keys.aws}»%26x \\u0022«${keys.aws}»\\u0022 &#34;«${keys.aws}»&#34;`,
      String.raw`\n«${keys.aws}»`,
    ],
    keeps: ["AKIA AKIASHORT arn:aws:iam::123456789012:user/AKIA", "aws_secret_access_key = your-key-here", `X${keys.aws} ${keys.aws}Y`],
  },
  github_token: {
    tag: "GITHUB_TOKEN",
    masks: [
      `«${keys.github}» «${keys.githubFineGrained}» «${keys.githubApp}».`,
      ...["gho", "ghu", "ghs", "ghr"].map((kind) => `Bearer «${kind}_${random(kind, 36)}»`),
    ],
    tricks: [
      `https://x-access-token:«${keys.github}»@github.com/org/repo.git`,
      `https://«${keys.github}»@github.com/org/repo.git`,
      `GITHUB_TOKEN=«${keys.github}»; ?next=token%3D«${keys.github}»`,
      `«${wide(keys.github)}» «ghp_\u200B${random("github", 36)}»`,
      String.raw`\n«${keys.github}»`,
    ],
    keeps: ["ghp_short github_pat_example my_ghp_token ghost_writer_and_more_than_forty_letters_here"],
  },
  slack_token: {
    tag: "SLACK_TOKEN",
    masks: [
      `«${keys.slack}»`,
      `Bearer «${keys.slack}»`,
    ],
    tricks: [
      `«${wide(keys.slack)}»`,
      `«${keys.slack.slice(0, 12)}​${keys.slack.slice(12)}»`,
      String.raw`
«${keys.slack}»`,
    ],
    keeps: [
      "xoxb-short",
      "xoxb-123456789012-1234567890123-short",
      "xoxbanana-not-a-token",
    ],
  },
  stripe_key: {
    tag: "STRIPE_KEY",
    masks: [`«${keys.stripe}» «${keys.stripeRestricted}» «${keys.stripeWebhook}» «sk_test_${random("test", 24)}» «sk_org_live_${random("org", 24)}»`],
    tricks: [
      `curl -u «${keys.stripe}»: https://api.example`,
      `«${wide(keys.stripe)}» «sk_live_\u200B${random("stripe", 24)}»`,
      String.raw`\n«${keys.stripe}»`,
    ],
    keeps: [keys.stripePublic, `sk_live_ sk_test_yourkey task_live_${random("task", 24)} whsec_here`],
  },
  anthropic_key: {
    tag: "ANTHROPIC_KEY",
    masks: [`«${keys.anthropic}» «${keys.anthropicAdmin}»`, `ANTHROPIC_API_KEY=«${keys.anthropic}»`],
    tricks: [`«${wide(keys.anthropic)}» «sk-ant-\u200B${random("anthropic", 40)}»`, String.raw`\n«${keys.anthropic}»`],
    keeps: ["sk-ant-... sk-ant-your-key task-ant-colony-optimization-in-practice"],
  },
  openai_key: {
    tag: "OPENAI_KEY",
    masks: [`«${keys.openai}» «${keys.openaiService}» «${keys.openaiOld}» «sk-or-v1-${random("router", 64, "0123456789abcdef")}»`],
    tricks: [`«${wide(keys.openai)}» «sk-\u200B${random("old", 48)}»`, String.raw`"key=«${keys.openai}»\n"`],
    keeps: [
      "sk-learn sk-toggleable__content sk-estimator-container-id-1 sk-abcdefghijklmnopqrstuvwxyzabcdefghijkl",
      `risk-proj-${random("risk", 40)}`,
    ],
  },
  private_key_pem: {
    tag: "PRIVATE_KEY",
    masks: [
      ...["PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY", "OPENSSH PRIVATE KEY", "ENCRYPTED PRIVATE KEY", "PGP PRIVATE KEY BLOCK"].map(
        (kind) => `key:\n«${pem(kind)}»\nend`,
      ),
      `«${pem("PRIVATE KEY")}»\n«${pem("RSA PRIVATE KEY")}»\n${pem("CERTIFICATE")}`,
    ],
    tricks: [
      `{"private_key": "«${pem("PRIVATE KEY").replaceAll("\n", "\\n")}\\n»"`.replace("\\n»", "»\\n"),
      `«${pem("PRIVATE KEY").replaceAll("\n", "\r\n")}»`,
      `«${pem("PRIVATE KEY").replaceAll("\n", " ")}»`,
      `«${encodeURIComponent(pem("PRIVATE KEY"))}»`,
      `«${new URLSearchParams({ "": pem("PRIVATE KEY") }).toString().slice(1)}»`,
      `«${pem("private key")}»`,
      `«${pem("PRIVATE KEY").split("\n").join("\n    12\t")}»`,
      `«${pem("PRIVATE KEY").split("\n").slice(0, 6).join("\n")}»\n... (truncated)`,
      `...\n«${pem("PRIVATE KEY").split("\n").slice(6).join("\n")}»\ndone`,
      `«${pem("PRIVATE KEY").split("\n").slice(0, 6).join("\n")}\n${random("last line", 28)}»\n...\n«${pem("EC PRIVATE KEY")}»`,
    ],
    keeps: [
      pem("CERTIFICATE"),
      pem("PUBLIC KEY"),
      'if (privateKeyFromTheFile.startsWith("-----BEGIN PRIVATE KEY-----")) return key.replace("-----END PRIVATE KEY-----", "");',
      'privateKeyFromTheFile = key + "-----END PRIVATE KEY-----";',
      `${random("far", 64)} ${"word ".repeat(40)}-----END PRIVATE KEY----- -----BEGIN PRIVATE KEY----- ${"word ".repeat(40)}${random("away", 64)}`,
      "Paste the text between -----BEGIN PRIVATE KEY----- and -----END PRIVATE KEY-----.",
    ],
  },
  jwt: {
    tag: "JWT",
    masks: [
      `Authorization: Bearer «${jwts.signed}».`,
      `«${jwts.encrypted}» «${jwts.cutOff}»... «${jwts.unsigned.slice(0, -1)}».`,
      `{"access_token":"«${jwts.signed}»"}`,
    ],
    tricks: [
      `?token=«${jwts.signed}»&x=1 token%3D«${jwts.signed}»%26x`,
      `«${jwts.signed.replaceAll(".", ".\u200B")}»`,
      String.raw`\n«${jwts.signed}»`,
      `_«${jwts.encrypted}» session_token_«${jwts.signed}»`,
    ],
    keeps: ["eyJ eyJhbGci.x key.eyJhbGciOiJIUzI1NiJ9 a.b.c", "keyJournal.entryPoint.readableStream", `X${jwts.signed}`],
  },
  high_entropy: {
    tag: "HIGH_ENTROPY",
    masks: [
      `«${random("a", 32)}» «${random("b", 40)}» «${random("c", 64)}»`,
      `password: "«${random("d", 40)}»", session_id=«${random("e", 40)}», secret «${random("f", 48, "0123456789abcdef")}»`,
      `https://example.com/Shared_files/v2/«${random("g", 43)}»/Download/3?key=«${random("h", 40)}»`,
    ],
    tricks: [
      `«${wide(random("i", 40))}» «${random("j", 20)}\u200B${random("k", 20)}»`,
      String.raw`\n«${random("l", 40)}»`,
      `id-token=«${random("m", 40)}» 550e8400-e29b-41d4-a716-446655440000/«${random("n", 40)}»`,
    ],
    keeps: [
      "550e8400-e29b-41d4-a716-446655440000 6BA7B810-9DAD-11D1-80B4-00C04FD430C8",
      ...[32, 40, 64, 128].map((length) => `sha ${random("hash", length, "0123456789abcdef")}`),
      `"integrity": "sha512-${random("sri", 86)}==", h1:${random("go", 43)}=, SHA256:${random("ssh", 43)}`,
      `ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI${random("public", 43)} jane`,
      `<img src="data:image/png;base64,${random("image", 400)}">`,
      `https://docs.google.com/document/d/${random("doc", 44)}/edit https://drive.google.com/drive/folders/${random("folder", 33)}`,
      `fileId: ${random("file", 44)}, "next_cursor": "${random("cursor", 44)}", ?id=${random("id", 44)}&x=1`,
      `"uri": "gdrive:///${random("uri", 44)}", nextPageToken=${random("page", 44)}`,
      `"file_id": "${random("file", 44)}", parent-ids: ${random("parent", 44)}, /files/${random("short", 24)}/download`,
      "src/components/dashboard/widgets/RevenueByRegionChart2.test.tsx com.example.service2.impl.OrderRepositoryImpl",
      "the-10-best-ways-to-improve-your-postgres-query-performance-in-2026 arn_aws_iam_123456789012_role_admin",
      "0123456789012345678901234567890123456789 --------------------------------------- abcdefghijklmnopqrstuvwxyzabcdefghijklmn",
      "Section1Chapter2Verse3Line4Page5Index6 xmlCfgBtnUrlMsgPwdTxtSqlKbdFmtQtyHdr cfg_btn_msg_pwd_txt_sql_kbd_fmt_qty_v2",
      `012345678901234567890123456789012345 ${"x1y2".repeat(9)}`,
      random("file contents", 5_000),
    ],
  },
};

describe.each(Object.entries(EXAMPLES))("%s", (name, { tag, masks, tricks, keeps }) => {
  const detector = name as Detector;
  const plain = (example: string) => example.replace(/[«»]/g, "");
  const expected = (example: string) => example.replace(/«.*?»/gs, `[REDACTED:${tag}]`);

  it.each(masks.map((example, i) => [i + 1, example]))("masks it, example %i", (_, example) => {
    expect(mask(plain(example), [detector])).toBe(expected(example));
  });
  it.each(tricks.map((example, i) => [i + 1, example]))("masks it in disguise, example %i", (_, example) => {
    expect(mask(plain(example), [detector])).toBe(expected(example));
  });
  it.each(keeps.map((text, i) => [i + 1, text]))("leaves safe text alone, example %i", (_, text) => {
    expect(mask(text, [detector])).toBe(text);
  });
  it.each([...masks, ...tricks].map((example, i) => [i + 1, example]))("masks it when every detector is on, example %i", (_, example) => {
    expect(mask(plain(example))).toBe(expected(example));
  });
  it("does nothing when it is off", () => {
    const others = DETECTORS.filter((other) => other !== detector);
    for (const example of [...masks, ...tricks]) expect(mask(plain(example), others)).not.toContain(`[REDACTED:${tag}]`);
  });
});

describe("high_entropy in file paths", () => {
  const id = (seed: string, length = 30) => random(seed, length, "0123456789abcdefghijklmnopqrstuvwxyz_");
  const [temp, run] = [id("mac temp"), random("run", 6)];

  it.each([
    // From a Mac in CI.
    '{"file_path":"/var/folders/td/609dj45d7gl546wl1mn7dsbh0000gn/T/breakwater-D3VGUs/my project/notes.txt"}',
    `/var/folders/td/${temp}/T/breakwater-${run}/received`,
    `/private/var/folders/td/${temp}/T/${run}`,
    `ENOENT: no such file, open '/var/folders/td/${temp}/T/${run}/notes.txt'`,
    `{"path":"/var/folders/td/${temp}/T/${run}/received"}`,
    `file:///var/folders/td/${temp}/T/${run}/received`,
    `C:/Users/jane/AppData/Local/Temp/${id("windows", 24)}/${id("windows 2", 20)}/out`,
    `/Users/jane/.cache/app/${id("dot", 24)}/${id("dot 2", 20)}/x.bin`,
    `/home/jane/build/${id("a", 20)}/${id("b", 20)}/${id("c", 20)}`,
  ])("leaves %s alone", (path) => expect(mask(path)).toBe(path));

  it.each([
    // One long name can still be a key.
    `/home/jane/keys/«${random("long name", 40)}»/x`,
    `/var/folders/td/${temp}/T/«${random("long name 2", 43)}»`,
    // Not a file path, so the slashes may belong to the secret.
    `https://hooks.slack.com/services/«T0${random("team", 8, "ABCDEFGH0123456789")}/B0${random("bot", 8, "ABCDEFGH0123456789")}/${random("hook", 24)}»`,
    `/services/«T0${random("team", 8, "ABCDEFGH0123456789")}/B0${random("bot", 8, "ABCDEFGH0123456789")}/${random("hook", 24)}»`,
    `secret: «${random("x", 19)}/${random("y", 20)}»`,
    `/tmp/app?key=«${random("x", 19)}/${random("y", 20)}»`,
    `/tmp/app «${random("x", 19)}/${random("y", 20)}»`,
    `/tmp/app:«${random("x", 19)}/${random("y", 20)}»`,
    `https://example.com/tmp/«${random("x", 19)}/${random("y", 20)}»`,
  ])("still masks the marked part of %s", (example) => {
    expect(mask(example.replace(/[«»]/g, ""))).toBe(example.replace(/«.*?»/g, "[REDACTED:HIGH_ENTROPY]"));
  });
});

describe("mayMatch", () => {
  /** What it stands for. Slower, but easy to read. */
  const MAYBE = /@|eyJ|(?:\d\D*){7}|[\w.+/=-]{20}/i;

  it.each([
    ["seven digits", "1 2 3 4 5 6 7", "1 2 3 4 5 6 x"],
    ["seven digits on several lines", "1\n23\n4567", "1\n23\n456"],
    ["20 characters of a token", `(${"aZ_.+/=-9b".repeat(2)})`, "aZ_.+/=-9b aZ_.+/=-9"],
    ["an @", "a@b", "a\uFF20b"],
    ["eyJ in any case", "x EYj", "e yJ, eJy, yJ"],
  ])("finds %s", (_, yes, no) => {
    expect([mayMatch(yes), mayMatch(no)]).toEqual([true, false]);
  });

  it("agrees with the regex on every character", () => {
    for (let code = 0; code <= 0xffff; code++) {
      const char = String.fromCharCode(code);
      for (const text of [char, char.repeat(7), char.repeat(20), `ey${char}`, `e${char}j`, `${char}yj`, `${"a".repeat(10)}${char}${"a".repeat(9)}`]) {
        if (mayMatch(text) !== MAYBE.test(text)) expect.fail(`differs for ${JSON.stringify(text)}`);
      }
    }
  });

  it("agrees with the regex on many texts", () => {
    const pieces = ["e", "y", "J", "E", "Y", "j", "1", "23", " ", "\n", "-", "/", "word", "aaaaaaaa", "é", "٣", "\u{1F600}", ",", "@"];
    let seed = 1;
    // The same texts each time, so that a failure can be repeated.
    const next = (below: number) => (seed = (seed * 48271) % 2147483647) % below;
    let found = 0;
    for (let i = 0; i < 50_000; i++) {
      // Without the @ in most texts, because it decides on its own.
      const text = Array.from({ length: next(26) }, () => pieces[next(pieces.length - (i % 10 ? 1 : 0))]).join("");
      if (mayMatch(text) !== MAYBE.test(text)) expect.fail(`differs for ${JSON.stringify(text)}`);
      if (mayMatch(text)) found++;
    }
    expect(found).toBeGreaterThan(5_000);
    expect(found).toBeLessThan(45_000);
  });
});
