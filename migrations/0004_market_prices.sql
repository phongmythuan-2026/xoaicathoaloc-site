CREATE TABLE IF NOT EXISTS market_prices (
  name TEXT PRIMARY KEY,
  price TEXT NOT NULL,
  change TEXT NOT NULL DEFAULT '',
  source_name TEXT NOT NULL,
  source_url TEXT NOT NULL,
  updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

INSERT OR IGNORE INTO sources (id, name, feed_url, category, enabled)
VALUES
  ('price-nhabeagri', 'Nhà Bè Agri - Giá nông sản', 'https://nhabeagri.com/feed/', 'Giá nông sản', 1),
  ('price-thitruonggov', 'Thị trường nông sản Chính phủ', 'https://thitruongnongsan.gov.vn/vn/default.aspx', 'Giá nông sản', 1);
