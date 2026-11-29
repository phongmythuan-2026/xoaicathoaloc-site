const encoder = new TextEncoder();
const decoder = new TextDecoder();
const PASSWORD_HASH_ITERATIONS = 100_000;

export class HttpError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

export function json(data, status = 200, headers = {}) {
  const responseHeaders = new Headers({
    "content-type": "application/json; charset=utf-8",
    "cache-control": "no-store"
  });
  for (const [name, value] of Object.entries(headers)) {
    for (const headerValue of Array.isArray(value) ? value : [value]) {
      if (name.toLowerCase() === "set-cookie") responseHeaders.append(name, headerValue);
      else responseHeaders.set(name, headerValue);
    }
  }
  return new Response(JSON.stringify(data), { status, headers: responseHeaders });
}

export async function readJson(request, maxBytes = 16_384) {
  const contentType = request.headers.get("content-type") || "";
  if (!contentType.toLowerCase().includes("application/json")) {
    throw new HttpError(415, "Yêu cầu phải có định dạng JSON.");
  }
  const declaredLength = Number(request.headers.get("content-length") || 0);
  if (declaredLength > maxBytes) throw new HttpError(413, "Dữ liệu gửi lên quá lớn.");
  const text = await request.text();
  if (encoder.encode(text).byteLength > maxBytes) {
    throw new HttpError(413, "Dữ liệu gửi lên quá lớn.");
  }
  try {
    return JSON.parse(text);
  } catch {
    throw new HttpError(400, "Dữ liệu JSON không hợp lệ.");
  }
}

export function randomToken(bytes = 32) {
  const value = crypto.getRandomValues(new Uint8Array(bytes));
  return base64Url(value);
}

function base64Url(value) {
  let binary = "";
  for (const byte of value) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

export async function sha256(value) {
  const digest = await crypto.subtle.digest("SHA-256", encoder.encode(value));
  return Array.from(new Uint8Array(digest), byte => byte.toString(16).padStart(2, "0")).join("");
}

export function constantTimeEqual(left, right) {
  const a = encoder.encode(String(left));
  const b = encoder.encode(String(right));
  let difference = a.length ^ b.length;
  const length = Math.max(a.length, b.length);
  for (let index = 0; index < length; index += 1) {
    difference |= (a[index % (a.length || 1)] || 0) ^ (b[index % (b.length || 1)] || 0);
  }
  return difference === 0;
}

export async function hashPassword(password) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const material = await crypto.subtle.importKey("raw", encoder.encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", salt, iterations: PASSWORD_HASH_ITERATIONS, hash: "SHA-256" },
    material,
    256
  );
  return `pbkdf2-sha256$${PASSWORD_HASH_ITERATIONS}$${base64Url(salt)}$${base64Url(new Uint8Array(bits))}`;
}

function decodeBase64Url(value) {
  const normalized = value.replace(/-/g, "+").replace(/_/g, "/");
  const binary = atob(normalized + "=".repeat((4 - normalized.length % 4) % 4));
  return Uint8Array.from(binary, char => char.charCodeAt(0));
}

export async function verifyPassword(password, storedHash) {
  const [algorithm, iterationsText, saltText, expectedText] = String(storedHash).split("$");
  if (
    algorithm !== "pbkdf2-sha256" ||
    iterationsText !== String(PASSWORD_HASH_ITERATIONS) ||
    !saltText ||
    !expectedText
  ) return false;
  const material = await crypto.subtle.importKey("raw", encoder.encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    {
      name: "PBKDF2",
      salt: decodeBase64Url(saltText),
      iterations: PASSWORD_HASH_ITERATIONS,
      hash: "SHA-256"
    },
    material,
    256
  );
  return constantTimeEqual(base64Url(new Uint8Array(bits)), expectedText);
}

const BASE32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

function base32Encode(bytes) {
  let bits = 0;
  let value = 0;
  let output = "";
  for (const byte of bytes) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      output += BASE32[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) output += BASE32[(value << (5 - bits)) & 31];
  return output;
}

function base32Decode(text) {
  const normalized = text.toUpperCase().replace(/=+$/g, "").replace(/\s/g, "");
  let bits = 0;
  let value = 0;
  const output = [];
  for (const char of normalized) {
    const index = BASE32.indexOf(char);
    if (index < 0) throw new Error("Invalid base32 secret");
    value = (value << 5) | index;
    bits += 5;
    if (bits >= 8) {
      output.push((value >>> (bits - 8)) & 255);
      bits -= 8;
    }
  }
  return new Uint8Array(output);
}

export function createTotpSecret() {
  return base32Encode(crypto.getRandomValues(new Uint8Array(20)));
}

export async function verifyTotp(secret, token, now = Date.now()) {
  if (!/^\d{6}$/.test(String(token))) return false;
  const key = await crypto.subtle.importKey("raw", base32Decode(secret), { name: "HMAC", hash: "SHA-1" }, false, ["sign"]);
  const counter = Math.floor(now / 30_000);
  for (let offset = -1; offset <= 1; offset += 1) {
    const step = counter + offset;
    const message = new Uint8Array(8);
    let remaining = step;
    for (let index = 7; index >= 0; index -= 1) {
      message[index] = remaining & 255;
      remaining = Math.floor(remaining / 256);
    }
    const digest = new Uint8Array(await crypto.subtle.sign("HMAC", key, message));
    const offsetByte = digest[digest.length - 1] & 15;
    const binary =
      ((digest[offsetByte] & 127) << 24) |
      ((digest[offsetByte + 1] & 255) << 16) |
      ((digest[offsetByte + 2] & 255) << 8) |
      (digest[offsetByte + 3] & 255);
    const generated = String(binary % 1_000_000).padStart(6, "0");
    if (constantTimeEqual(generated, token)) return true;
  }
  return false;
}

async function encryptionKey(secret) {
  if (!secret || secret.length < 32) throw new HttpError(503, "Thiếu AUTH_ENCRYPTION_KEY trên Cloudflare.");
  const digest = await crypto.subtle.digest("SHA-256", encoder.encode(secret));
  return crypto.subtle.importKey("raw", digest, { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
}

export async function encryptSecret(value, keyMaterial) {
  const key = await encryptionKey(keyMaterial);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const encrypted = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, encoder.encode(value));
  return `${base64Url(iv)}.${base64Url(new Uint8Array(encrypted))}`;
}

export async function decryptSecret(value, keyMaterial) {
  const [ivText, cipherText] = String(value).split(".");
  if (!ivText || !cipherText) throw new HttpError(500, "Không thể giải mã cấu hình OTP.");
  const key = await encryptionKey(keyMaterial);
  const decrypted = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: decodeBase64Url(ivText) },
    key,
    decodeBase64Url(cipherText)
  );
  return decoder.decode(decrypted);
}

export function normalizeEmail(email) {
  const value = String(email || "").trim().toLowerCase();
  if (value.length > 254 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(value)) {
    throw new HttpError(400, "Địa chỉ email không hợp lệ.");
  }
  return value;
}

export function validatePassword(password) {
  if (typeof password !== "string" || password.length < 14 || password.length > 128) {
    throw new HttpError(400, "Mật khẩu cần dài từ 14 đến 128 ký tự.");
  }
}

export function validatePhoneNumber(value) {
  const phone = String(value || "").trim();
  if (!phone) return "";
  const digits = phone.replace(/\D/g, "");
  if (phone.length > 24 || !/^\+?[0-9][0-9().\s-]*$/.test(phone) || digits.length < 7 || digits.length > 15) {
    throw new HttpError(400, "Số điện thoại cần có từ 7 đến 15 chữ số.");
  }
  return phone;
}

export function validatePublicHttpsUrl(value, label = "URL") {
  let url;
  try {
    url = new URL(String(value));
  } catch {
    throw new HttpError(400, `${label} không hợp lệ.`);
  }
  const host = url.hostname.toLowerCase().replace(/\.$/, "");
  if (
    url.protocol !== "https:" ||
    url.username ||
    url.password ||
    (url.port && url.port !== "443") ||
    host === "localhost" ||
    host.endsWith(".localhost") ||
    host.endsWith(".local") ||
    /^\d{1,3}(\.\d{1,3}){3}$/.test(host) ||
    host.includes(":") ||
    host === "metadata.google.internal"
  ) {
    throw new HttpError(400, `${label} phải là địa chỉ HTTPS công khai.`);
  }
  return url.href;
}

export function validateFeedUrl(value) {
  return validatePublicHttpsUrl(value, "Nguồn RSS");
}

function decodeXmlText(value) {
  return value
    .replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, "$1")
    .replace(/<[^>]*>/g, " ")
    .replace(/&(#x[\da-f]+|#\d+|amp|lt|gt|quot|apos|nbsp);/gi, (match, entity) => {
      const lower = entity.toLowerCase();
      if (lower === "amp") return "&";
      if (lower === "lt") return "<";
      if (lower === "gt") return ">";
      if (lower === "quot") return '"';
      if (lower === "apos") return "'";
      if (lower === "nbsp") return " ";
      const codePoint = lower.startsWith("#x")
        ? Number.parseInt(lower.slice(2), 16)
        : Number.parseInt(lower.slice(1), 10);
      return Number.isFinite(codePoint) && codePoint > 0 && codePoint <= 0x10ffff
        ? String.fromCodePoint(codePoint)
        : match;
    })
    .replace(/\s+/g, " ")
    .trim();
}

function tagText(fragment, names) {
  for (const name of names) {
    const escaped = name.replace(":", "\\:");
    const match = fragment.match(new RegExp(`<${escaped}\\b[^>]*>([\\s\\S]*?)<\\/${escaped}\\s*>`, "i"));
    if (match) return decodeXmlText(match[1]);
  }
  return "";
}

function entryLink(fragment) {
  const linkTag = fragment.match(/<link\b([^>]*)\/?\s*>/i);
  const href = linkTag?.[1]?.match(/\bhref=["']([^"']+)["']/i)?.[1];
  return href || tagText(fragment, ["link", "guid", "id"]);
}

function entryImage(fragment) {
  const mediaTags = /<(enclosure|media:content|media:thumbnail)\b([^>]*)\/?\s*>/gi;
  let match;
  while ((match = mediaTags.exec(fragment))) {
    const attributes = match[2];
    const url = attributes.match(/\b(?:url|href)=["']([^"']+)["']/i)?.[1];
    if (!url) continue;
    const type = attributes.match(/\btype=["']([^"']+)["']/i)?.[1] || "";
    const medium = attributes.match(/\bmedium=["']([^"']+)["']/i)?.[1] || "";
    const hasImageExtension = /\.(?:avif|gif|jpe?g|png|webp)(?:[?#]|$)/i.test(url);
    if (
      match[1].toLowerCase() !== "media:thumbnail" &&
      !type.toLowerCase().startsWith("image/") &&
      medium.toLowerCase() !== "image" &&
      !hasImageExtension
    ) continue;
    try {
      const parsed = new URL(decodeXmlText(url));
      if (parsed.protocol === "https:" && !parsed.username && !parsed.password) return parsed.href.slice(0, 2048);
    } catch {
      continue;
    }
  }
  const imageTags = /<img\b([^>]*)>/gi;
  while ((match = imageTags.exec(fragment))) {
    const src = match[1].match(/\bsrc=["']([^"']+)["']/i)?.[1];
    if (!src) continue;
    try {
      const parsed = new URL(decodeXmlText(src));
      if (parsed.protocol === "https:" && !parsed.username && !parsed.password) return parsed.href.slice(0, 2048);
    } catch {
      continue;
    }
  }
  return null;
}

export function extractArticleImage(html) {
  const tags = html.matchAll(/<meta\b[^>]*>/gi);
  for (const [tag] of tags) {
    const getAttribute = name => tag.match(new RegExp(`(?:^|\\s)${name}\\s*=\\s*(?:"([^"]*)"|'([^']*)'|([^\\s>]+))`, "i"));
    const property = getAttribute("property") || getAttribute("name");
    const key = (property?.[1] || property?.[2] || property?.[3] || "").toLowerCase();
    if (!["og:image", "og:image:url", "twitter:image"].includes(key)) continue;
    const content = getAttribute("content");
    const value = content?.[1] || content?.[2] || content?.[3] || "";
    try {
      const parsed = new URL(decodeXmlText(value));
      if (parsed.protocol === "https:" && !parsed.username && !parsed.password) return parsed.href.slice(0, 2048);
    } catch {
      continue;
    }
  }
  return null;
}

function parseMarketPriceFallback(source) {
  const rows = [];
  for (const match of source.matchAll(/<tr\b[^>]*>([\s\S]*?)<\/tr>/gi)) {
    const cells = [...match[1].matchAll(/<t[hd]\b[^>]*>([\s\S]*?)<\/t[hd]>/gi)]
      .map(cell => decodeXmlText(cell[1]))
      .filter(Boolean);
    if (cells.length < 2) continue;
    const name = cells[0].trim();
    const price = cells[1].trim();
    if (!name || !price || /^(tên nông sản|tên|loại|usd)$/i.test(name)) continue;
    if (!/[0-9]/.test(price)) continue;
    rows.push({ name: name.slice(0, 160), price: price.slice(0, 40), change: String(cells[2] || "").trim().slice(0, 40) });
  }
  return rows;
}

export function parseMarketPriceTable(html) {
  const rows = [];
  const source = String(html || "");
  const headingPattern = /<h[1-6]\b[^>]*>([\s\S]*?)<\/h[1-6]>/gi;
  const headings = [...source.matchAll(headingPattern)];

  const parseTable = (segment, commodity) => {
    for (const match of segment.matchAll(/<tr\b[^>]*>([\s\S]*?)<\/tr>/gi)) {
      const cells = [...match[1].matchAll(/<t[hd]\b[^>]*>([\s\S]*?)<\/t[hd]>/gi)]
        .map(cell => decodeXmlText(cell[1]))
        .filter(Boolean);
      if (cells.length < 2) continue;
      let name = cells[0].trim();
      const price = cells[1].trim();
      if (!name || !price || /^(tên nông sản|tên|loại|usd)$/i.test(name)) continue;
      if (!/[0-9]/.test(price)) continue;
      if (commodity) name = `${commodity} – ${name}`;
      if (!rows.some(row => row.name === name && row.price === price)) {
        rows.push({
          name: name.slice(0, 160),
          price: price.slice(0, 40),
          change: String(cells[2] || "").trim().slice(0, 40)
        });
      }
    }
  };

  for (let index = 0; index < headings.length; index += 1) {
    const heading = decodeXmlText(headings[index][1]);
    const start = headings[index].index + headings[index][0].length;
    const end = index + 1 < headings.length ? headings[index + 1].index : source.length;
    const segment = source.slice(start, end);
    if (!/^giá\b/i.test(heading)) continue;
    const table = segment.match(/<table\b[^>]*>([\s\S]*?)<\/table>/i);
    if (!table) continue;

    if (/giá nông sản hôm nay/i.test(heading)) {
      parseTable(table[1], "");
    } else {
      const commodity = heading
        .replace(/^giá\s+/i, "")
        .replace(/\s+hôm nay.*$/i, "")
        .replace(/\s+/g, " ")
        .trim();
      if (!commodity) continue;
      const normalizedCommodity = /^tiêu$/i.test(commodity) ? "Hồ tiêu" : commodity;
      parseTable(table[1], normalizedCommodity);
    }
  }
  for (const row of rows) {
    if (/^(Bà Rịa - Vũng Tàu|Bình Phước|Tây Nguyên|Đắk Lắk|Gia Lai|Đắk Nông|Lâm Đồng)$/i.test(row.name)) {
      row.name = `Hồ tiêu – ${row.name}`;
    }
  }
  if (!rows.length) return parseMarketPriceFallback(source);
  return rows;
}

export function parseHtmlArticleLinks(html, sourceUrl, limit = 20) {
  const entries = [];
  const seen = new Set();
  const base = new URL(sourceUrl);
  for (const match of String(html || "").matchAll(/<h[1-6]\b[^>]*>([\s\S]*?)<\/h[1-6]>/gi)) {
    const linkMatch = match[1].match(/<a\b[^>]*href=["']([^"']+)["'][^>]*>([\s\S]*?)<\/a>/i);
    if (!linkMatch) continue;
    let url;
    try {
      url = new URL(linkMatch[1].replace(/&amp;/g, "&"), base).href;
    } catch {
      continue;
    }
    if (!/^https:/i.test(url) || seen.has(url)) continue;
    seen.add(url);
    const title = decodeXmlText(linkMatch[2]);
    if (title.length < 10) continue;
    entries.push({
      title,
      url,
      summary: title,
      image: null
    });
    if (entries.length >= limit) break;
  }
  return entries;
}

export function buildDailyPriceArticle(dateLabel, prices) {
  const normalized = [...(Array.isArray(prices) ? prices : [])]
    .filter(item => item && item.name && item.price)
    .sort((left, right) => Number(String(right.change || "0").replace(/[^\d.-]/g, "")) - Number(String(left.change || "0").replace(/[^\d.-]/g, "")));
  if (!normalized.length) return null;

  const topMovers = normalized
    .filter(item => Number(String(item.change || "0").replace(/[^\d.-]/g, "")) !== 0)
    .slice(0, 5);
  const highlights = topMovers.length
    ? topMovers.map(item => `${item.name}: ${item.price} đ/kg${item.change ? `, thay đổi ${item.change}` : ""}`).join("; ")
    : "Các mặt hàng ổn định, chưa ghi nhận mức tăng hoặc giảm nổi bật.";
  const tableRows = normalized.map(item =>
    `| ${item.name} | ${item.price} | ${item.change || "0"} |`
  ).join("\n");

  return {
    title: `Giá nông sản hôm nay ${dateLabel}`,
    summary: `Bảng giá nông sản cập nhật ngày ${dateLabel}. ${highlights}.`,
    body: [
      `Bản tin tổng hợp giá nông sản cập nhật ngày ${dateLabel}. Số liệu dưới đây chỉ mang tính tham khảo và có thể thay đổi theo khu vực, khối lượng giao dịch và thời điểm cập nhật.`,
      `Một số biến động nổi bật: ${highlights}.`,
      `| Nông sản | Giá tham khảo | Thay đổi |\n|---|---:|---:|\n${tableRows}`,
      "Người nông dân, thương lái và doanh nghiệp nên đối chiếu trực tiếp với chợ đầu mối, cơ sở thu mua và đơn vị cung cấp trước khi giao dịch."
    ].join("\n\n"),
    category: "Giá nông sản",
    keywords: ["giá nông sản", "giá hôm nay", normalized[0]?.name, normalized[1]?.name].filter(Boolean).slice(0, 8),
    tags: ["Giá nông sản", dateLabel]
  };
}

export function normalizeArticleTerms(values, limit, maxLength) {
  if (!Array.isArray(values)) return [];
  const seen = new Set();
  const terms = [];
  for (const value of values) {
    if (typeof value !== "string") continue;
    const term = value
      .replace(/<[^>]*>/g, " ")
      .replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F]/g, "")
      .replace(/^#+/, "")
      .replace(/\s+/g, " ")
      .trim()
      .slice(0, maxLength);
    const key = term.toLocaleLowerCase("vi");
    if (term.length < 2 || seen.has(key)) continue;
    seen.add(key);
    terms.push(term);
    if (terms.length === limit) break;
  }
  return terms;
}

export function parseFeed(xml, limit = 20) {
  const entries = [];
  const pattern = /<(item|entry)\b[^>]*>[\s\S]*?<\/\1\s*>/gi;
  let match;
  while ((match = pattern.exec(xml)) && entries.length < limit) {
    const fragment = match[0];
    const title = tagText(fragment, ["title"]);
    const link = entryLink(fragment);
    const summary = tagText(fragment, ["description", "summary", "content:encoded", "content"]);
    const publishedAt = tagText(fragment, ["pubDate", "published", "updated", "dc:date"]);
    if (!title || !link || !summary) continue;
    try {
      const parsed = new URL(link);
      if (parsed.protocol !== "https:" || parsed.username || parsed.password) continue;
      parsed.hash = "";
      for (const key of [...parsed.searchParams.keys()]) {
        if (/^(utm_|fbclid|gclid)/i.test(key)) parsed.searchParams.delete(key);
      }
      entries.push({
        title: title.slice(0, 300),
        url: parsed.href,
        summary: summary.slice(0, 3000),
        publishedAt: publishedAt.slice(0, 80),
        image: entryImage(fragment)
      });
    } catch {
      continue;
    }
  }
  return entries;
}

export function slugify(value) {
  return String(value)
    .toLowerCase()
    .replace(/đ/g, "d")
    .normalize("NFD")
    .replace(/[\u0300-\u036f]/g, "")
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-|-$/g, "")
    .slice(0, 90);
}
