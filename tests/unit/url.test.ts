import { expect, it } from "vitest";
import { checkUrl } from "../../src/guards/url.js";

const check = (url: string) => checkUrl(url, { arg_field: ["url"], allowed_domains: ["docs.github.com", "*.example.com", "127.0.0.1", "[::1]"] });

it.each([
  "https://docs.github.com",
  "HTTP://Docs.GitHub.com:8080/a?b=@c#d",
  "https://a.example.com/",
  "https://a.b.example.com",
  "http://127.0.0.1:3000/",
  "http://[::1]/",
])("allows %s", (url) => expect(check(url)).toBeUndefined());

it.each([
  "https://github.com",
  "https://example.com",
  "https://evilexample.com",
  "https://.example.com",
  "https://docs.github.com.evil.com",
  "https://docs.github.com.",
  "https://evil.com/docs.github.com",
  "https://evil.com?docs.github.com",
  "https://evil.com#docs.github.com",
  "https://docs.github.com@evil.com",
  "https://evil.com@docs.github.com",
  "https://user:pass@docs.github.com",
  "https://evil.com\\@docs.github.com",
  "https:\\\\docs.github.com",
  "https:docs.github.com",
  "https:///docs.github.com",
  "https://docs.github.com/a\nb",
  "https://docs.github.com/ https://evil.com",
  "https://docs.github.com/a\\b",
  "https://docs.github.com:8080@evil.com",
  "//docs.github.com",
  "docs.github.com",
  "ftp://docs.github.com",
  "file:///etc/passwd",
  "javascript:alert(1)",
  " https://docs.github.com",
  "https://docs.git\thub.com",
  "https://docs.github.com\n",
  "https://docs.git\u200bhub.com",
  "https://ｄocs.github.com",
  "https://docs%2egithub.com",
  "https://docs。github.com",
  "https://2130706433",
  "https://0x7f.1",
  "https://127.1",
  "https://10.0.0.1",
  "https://[::ffff:127.0.0.1]",
  "",
])("denies %j", (url) => expect(check(url)).toMatchObject({ reason: "url_not_allowed" }));

it("explains a denial without repeating the URL", () => {
  expect(check("https://hunter2:x@docs.github.com")!.message).toBe("URLs with a user name or password are not allowed.");
  expect(check("https://hunter2.com")!.message).toBe("the URL's host is not in allowed_domains.");
});
