// Fake secrets. They are put together when the tests run, so that the repository holds nothing that
// looks like a live key.
import { createHash } from "node:crypto";

const LETTERS = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const BASE62 = `${LETTERS}${LETTERS.toLowerCase()}0123456789`;
const BASE64 = `${BASE62}+/`;
const BASE64URL = `${BASE62}-_`;

/** Random-looking text that depends only on the seed, so that every run tests the same values. */
export function random(seed: string, length: number, alphabet = BASE62): string {
  let text = "";
  for (let i = 0; text.length < length; i++) {
    for (const byte of createHash("sha256").update(`${seed} ${i}`).digest()) text += alphabet[byte % alphabet.length];
  }
  return text.slice(0, length);
}

const encode = (value: object) => Buffer.from(JSON.stringify(value)).toString("base64url");
const unsigned = `${encode({ alg: "HS256", typ: "JWT" })}.${encode({ sub: "1234567890", name: "Jane" })}`;
export const jwt = `${unsigned}.${random("jwt", 43, BASE64URL)}`;

export const keys = {
  aws: `AKIA${random("aws", 16, LETTERS)}`,
  awsTemporary: `ASIA${random("aws temporary", 16, LETTERS)}`,
  awsSecret: random("aws secret", 40, BASE64),
  awsBedrock: `ABSK${random("bedrock", 128, BASE64)}`,
  github: `ghp_${random("github", 36)}`,
  githubFineGrained: `github_pat_${random("fine", 22)}_${random("grained", 59)}`,
  // Since 2026, the tokens of GitHub Apps hold a JWT.
  githubApp: `ghs_123456_${jwt}`,
  stripe: `sk_live_${random("stripe", 24)}`,
  stripeRestricted: `rk_test_${random("restricted", 99)}`,
  stripeWebhook: `whsec_${random("webhook", 32)}`,
  stripePublic: `pk_live_${random("public", 99)}`,
  anthropic: `sk-ant-api03-${random("anthropic", 93, BASE64URL)}AA`,
  anthropicAdmin: `sk-ant-admin01-${random("admin", 93, BASE64URL)}AA`,
  openai: `sk-proj-${random("openai", 156, BASE64URL)}`,
  openaiService: `sk-svcacct-${random("service", 74, BASE64URL)}`,
  openaiOld: `sk-${random("old", 48)}`,
  slack: `xoxb-${random("a", 12, "0123456789")}-${random("b", 13, "0123456789")}-${random("c", 24)}`,
};

export const jwts = {
  signed: jwt,
  cutOff: unsigned,
  unsigned: `${unsigned}.`,
  encrypted: `${encode({ alg: "dir", enc: "A256GCM" })}..${random("iv", 16, BASE64URL)}.${random("text", 80, BASE64URL)}.${random("tag", 22, BASE64URL)}`,
};

/** A PEM block of ten lines, such as a private key or a certificate. */
export function pem(kind: string): string {
  const lines = Array.from({ length: 10 }, (_, i) => random(`${kind} ${i}`, 64, BASE64));
  return [`-----BEGIN ${kind}-----`, ...lines, `-----END ${kind}-----`].join("\n");
}
