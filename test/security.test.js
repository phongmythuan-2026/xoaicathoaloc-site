import test from "node:test";
import assert from "node:assert/strict";
import {
  decryptSecret,
  encryptSecret,
  hashPassword,
  json,
  parseFeed,
  slugify,
  validateFeedUrl,
  verifyPassword,
  verifyTotp
} from "../src/security.js";

test("keeps multiple Set-Cookie headers separate", () => {
  const response = json({ ok: true }, 200, {
    "set-cookie": ["xhl_session=session; HttpOnly", "xhl_trusted=device; HttpOnly"]
  });
  assert.deepEqual(response.headers.getSetCookie(), [
    "xhl_session=session; HttpOnly",
    "xhl_trusted=device; HttpOnly"
  ]);
});

test("parses RSS entries, strips markup and decodes entities", () => {
  const entries = parseFeed(`<?xml version="1.0"?>
    <rss><channel><item>
      <title>Giá xoài &amp; mùa vụ</title>
      <link>https://news.example.vn/story?utm_source=rss</link>
      <description><![CDATA[<p>Nội dung &amp; thông tin nguồn.</p>]]></description>
      <pubDate>Wed, 26 Nov 2026 10:00:00 GMT</pubDate>
    </item></channel></rss>`);

  assert.equal(entries.length, 1);
  assert.equal(entries[0].title, "Giá xoài & mùa vụ");
  assert.equal(entries[0].url, "https://news.example.vn/story");
  assert.equal(entries[0].summary, "Nội dung & thông tin nguồn.");
});

test("parses Atom alternate links and skips non-HTTPS links", () => {
  const entries = parseFeed(`<feed>
    <entry><title>Bài hợp lệ</title><link rel="alternate" href="https://news.example.vn/a"/>
      <summary>Mô tả đủ nội dung.</summary></entry>
    <entry><title>Bài không an toàn</title><link href="http://news.example.vn/b"/>
      <summary>Mô tả.</summary></entry>
  </feed>`);

  assert.equal(entries.length, 1);
  assert.equal(entries[0].url, "https://news.example.vn/a");
});

test("rejects insecure or private feed URLs", () => {
  assert.throws(() => validateFeedUrl("http://news.example.vn/rss"));
  assert.throws(() => validateFeedUrl("https://127.0.0.1/rss"));
  assert.equal(validateFeedUrl("https://news.example.vn/rss"), "https://news.example.vn/rss");
});

test("verifies Authenticator TOTP codes with the RFC 6238 test vector", async () => {
  const secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
  assert.equal(await verifyTotp(secret, "287082", 59_000), true);
  assert.equal(await verifyTotp(secret, "287083", 59_000), false);
});

test("hashes passwords and encrypts stored OTP secrets", async () => {
  const password = "a-long-password-for-tests-2026";
  const passwordHash = await hashPassword(password);
  assert.equal(passwordHash.split("$")[1], "100000");
  assert.equal(await verifyPassword(password, passwordHash), true);
  assert.equal(await verifyPassword("incorrect-password", passwordHash), false);

  const encrypted = await encryptSecret("JBSWY3DPEHPK3PXP", "test-encryption-key-with-at-least-32-characters");
  assert.notEqual(encrypted, "JBSWY3DPEHPK3PXP");
  assert.equal(await decryptSecret(encrypted, "test-encryption-key-with-at-least-32-characters"), "JBSWY3DPEHPK3PXP");
});

test("normalizes Vietnamese titles into stable slugs", () => {
  assert.equal(slugify("Giá xoài Cát Hòa Lộc"), "gia-xoai-cat-hoa-loc");
});
