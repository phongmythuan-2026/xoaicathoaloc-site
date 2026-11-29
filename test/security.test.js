import test from "node:test";
import assert from "node:assert/strict";
import {
  decryptSecret,
  encryptSecret,
  extractArticleImage,
  buildDailyPriceArticle,
  hashPassword,
  json,
  normalizeArticleTerms,
  parseHtmlArticleLinks,
  parseFeed,
  parseMarketPriceTable,
  slugify,
  validateFeedUrl,
  validatePublicHttpsUrl,
  validatePhoneNumber,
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

test("extracts HTTPS images from RSS media and article excerpts", () => {
  const entries = parseFeed(`<rss><channel>
    <item><title>Tin có ảnh</title><link>https://news.example.vn/a</link>
      <description><![CDATA[<p>Nội dung đủ dài cho nguồn tin.</p>]]></description>
      <enclosure url="https://cdn.example.vn/a.jpg?size=large&amp;v=2" type="image/jpeg"/>
    </item>
    <item><title>Tin có ảnh trong mô tả</title><link>https://news.example.vn/b</link>
      <description><![CDATA[<p>Nội dung</p><img src="https://cdn.example.vn/b.webp">]]></description>
    </item>
    <item><title>Tin ảnh không an toàn</title><link>https://news.example.vn/c</link>
      <description><![CDATA[<p>Nội dung</p><img src="http://cdn.example.vn/c.jpg">]]></description>
    </item>
  </channel></rss>`);

  assert.equal(entries[0].image, "https://cdn.example.vn/a.jpg?size=large&v=2");
  assert.equal(entries[1].image, "https://cdn.example.vn/b.webp");
  assert.equal(entries[2].image, null);
});

test("extracts HTTPS social preview images from article pages", () => {
  assert.equal(
    extractArticleImage(`<meta property="og:image" content="https://cdn.example.vn/a.jpg?x=1&amp;y=2">`),
    "https://cdn.example.vn/a.jpg?x=1&y=2"
  );
  assert.equal(
    extractArticleImage(`<meta name='twitter:image' content='http://cdn.example.vn/a.jpg'>`),
    null
  );
});

test("normalizes article keywords and tags", () => {
  assert.deepEqual(
    normalizeArticleTerms(["#Xoài Cát Hòa Lộc", " xoài cát hòa lộc ", "<b>Mùa vụ</b>", 12, "Thị trường"], 3, 40),
    ["Xoài Cát Hòa Lộc", "Mùa vụ", "Thị trường"]
  );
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

test("validates public HTTPS image links", () => {
  assert.equal(validatePublicHttpsUrl("https://cdn.example.vn/images/mango.jpg", "URL ảnh"), "https://cdn.example.vn/images/mango.jpg");
  assert.throws(() => validatePublicHttpsUrl("http://cdn.example.vn/image.jpg", "URL ảnh"));
  assert.throws(() => validatePublicHttpsUrl("https://localhost/image.jpg", "URL ảnh"));
  assert.throws(() => validatePublicHttpsUrl("https://localhost./image.jpg", "URL ảnh"));
});

test("parses market price HTML tables", () => {
  const prices = parseMarketPriceTable(`
    <table><tr><th>Tên nông sản</th><th>Giá (Đ/KG)</th><th>Thay đổi</th></tr>
    <tr><td>Cà phê Robusta</td><td>70.400</td><td>400</td></tr>
    <tr><td>Sầu riêng</td><td>51.000</td><td>0</td></tr></table>
  `);
  assert.deepEqual(prices, [
    { name: "Cà phê Robusta", price: "70.400", change: "400" },
    { name: "Sầu riêng", price: "51.000", change: "0" }
  ]);
});

test("prefixes regional market prices with their commodity", () => {
  const prices = parseMarketPriceTable(`
    <h2>Giá nông sản hôm nay</h2><table><tr><td>Cà phê Robusta</td><td>70.400</td><td>400</td></tr></table>
    <h2>Giá hồ tiêu hôm nay</h2><table><tr><td>Đắk Lắk</td><td>126.000</td><td>2000</td></tr><tr><td>Bà Rịa - Vũng Tàu</td><td>122.500</td><td>2000</td></tr></table>
  `);
  assert.equal(prices.some(item => item.name === "Cà phê Robusta"), true);
  assert.equal(prices.some(item => item.name.includes("Đắk Lắk")), true);
  assert.equal(prices.some(item => item.name.includes("Bà Rịa - Vũng Tàu")), true);
});

test("builds one professional daily market article", () => {
  const article = buildDailyPriceArticle("29/11/2026", [
    { name: "Cà phê Robusta", price: "70.400", change: "400" },
    { name: "Sầu riêng", price: "51.000", change: "0" }
  ]);
  assert.equal(article.title, "Giá nông sản hôm nay 29/11/2026");
  assert.equal(article.category, "Giá nông sản");
  assert.match(article.body, /\| Nông sản \| Giá tham khảo \| Thay đổi \|/);
  assert.match(article.body, /Cà phê Robusta/);
  assert.equal(article.tags.length, 2);
});

test("extracts public HTTPS article links from HTML headings", () => {
  const entries = parseHtmlArticleLinks(`
    <h3><a href="../vn/tID28311_gia-ca-phe.html">Giá cà phê tăng tại Tây Nguyên</a></h3>
  `, "https://thitruongnongsan.gov.vn/vn/default.aspx");
  assert.equal(entries.length, 1);
  assert.equal(entries[0].title, "Giá cà phê tăng tại Tây Nguyên");
  assert.equal(entries[0].url, "https://thitruongnongsan.gov.vn/vn/tID28311_gia-ca-phe.html");
});

test("validates optional contact phone numbers", () => {
  assert.equal(validatePhoneNumber("+84 (912) 345-678"), "+84 (912) 345-678");
  assert.equal(validatePhoneNumber(""), "");
  assert.throws(() => validatePhoneNumber("call-me"));
  assert.throws(() => validatePhoneNumber("123"));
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
