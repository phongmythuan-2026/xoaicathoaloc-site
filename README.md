# Xoài Cát Hòa Lộc — Cloudflare Worker

The site now uses a Cloudflare Worker for the public article API, protected admin API, RSS agent, D1 storage, and Workers AI. The browser never receives an AI key or a database credential.

## Free-tier design

- AI uses the Cloudflare Workers AI binding and a small instruct model. There is no OpenAI/Gemini key and no email sender; admin OTP uses an Authenticator app.
- The agent handles at most two articles per run and six AI calls per UTC day. RSS feeds are fetched only on the configured schedule or when an admin starts a run.
- The owner can pause scheduled and manual agent runs, lower the daily AI-call cap (including setting it to zero), and choose one or two articles per run in **Tài nguyên Agent**. The dashboard tracks application AI calls, enabled RSS sources, and recent run results; it does not report account-wide Workers AI Neurons or Cloudflare billing usage.
- After a successful OTP login, admins can optionally trust that browser for 30 days. Password authentication remains required on later sign-ins; OTP is requested again when the device trust expires. Do not enable this on shared devices.
- Workers AI Free currently includes 10,000 Neurons per day. On the Workers Free plan, requests stop when the allowance is exhausted. Do not switch the Cloudflare account to Workers Paid if the goal is to avoid charges.
- D1 has a free allowance. The app stores image URLs, not image files; RSS images are loaded directly from their publishers. Existing R2-hosted images remain readable for compatibility, but the admin no longer uploads new files.
- Cloudflare plan limits can change. Zero cost cannot be guaranteed if the account is upgraded, other account resources exceed their allowances, or the domain registration/renewal is counted.

## Create Cloudflare resources

Run these commands from the project root after installing the dependencies:

```powershell
npm install
npx wrangler login
npx wrangler d1 create xoaicathoaloc-db
npx wrangler r2 bucket create xoaicathoaloc-media
```

Copy the `database_id` returned by `wrangler d1 create` into `wrangler.jsonc`, replacing `REPLACE_WITH_D1_DATABASE_ID`. Keep the database and bucket names unchanged unless you also update the configuration.

Create two independent random secrets locally; do not put their values in Git:

```powershell
node -e "console.log(require('node:crypto').randomBytes(48).toString('base64url'))"
```

Use one generated value for each command:

```powershell
npx wrangler secret put SETUP_TOKEN
npx wrangler secret put AUTH_ENCRYPTION_KEY
npm run db:remote
npm run deploy
```

Workers AI is bound through `wrangler.jsonc`; it does not need an API key. The scheduled triggers run at 06:30, 11:30, and 17:30 Vietnam time.

## Initialize the owner account

1. Open `https://xoaicathoaloc.vn`, select **Quản trị** → **Thiết lập quản trị viên đầu tiên**.
2. Enter the `SETUP_TOKEN` configured above, the owner email, and a password of at least 14 characters.
3. Add the one-time TOTP secret displayed by the site to Google Authenticator, Microsoft Authenticator, or another compatible app. Confirm with the current six-digit code.
4. After confirming the owner account, remove the bootstrap secret:

```powershell
npx wrangler secret delete SETUP_TOKEN
```

Never share the password or TOTP secret in chat. Admin invitations are one-time links that expire after 48 hours; send them through a private channel.

## Configure feeds and publishing

Sign in, add public RSS/Atom feeds using HTTPS, then run the agent once to verify the sources and review its output. The automatic publishing mode is enabled by default as requested. Automatic publishing requires at least two distinct RSS items from different configured feeds. Articles that lack those sources, are too short, contain figures not found in the RSS excerpts, or cannot be reliably drafted remain for review. The default six-call daily AI cap is adjustable by the owner from **Tài nguyên Agent**, up to six calls per UTC day; Cloudflare's own Workers AI and account limits still apply.

Choose a category when adding each feed. Published articles appear in **Kỹ thuật** for cultivation and post-harvest categories, or in **Thị trường** for market and agricultural-price categories. **Giá nông sản** in the main menu continues to point to the price ticker; RSS articles categorized as agricultural prices also appear under **Thị trường**. **Tin mới** lists all published articles.

The agent reads RSS titles and excerpts only. When a feed supplies an HTTPS image URL in its enclosure, media metadata, or excerpt, the article uses that source-hosted image directly; it is not downloaded or copied to this site. Manually created articles can use a public HTTPS image URL; image-file upload is disabled. Existing R2-hosted image links remain readable for compatibility, but no new image files are written there. In **Quản lý bài viết**, **Lấy lại ảnh từ RSS** checks current feed entries first, then the source article's HTTPS Open Graph image when an older item has rolled off its feed. Its result reports updated, unmatched, and unprocessed items. The agent only drafts a combined story when at least two sources cover the same topic; unrelated items are not joined just because they share a category. Public article details show a lead, separated paragraphs, and linked sources. Confirm that your use of source images is permitted by the publisher. The public price ticker intentionally shows no prices until a verified price source is implemented.

RSS-generated articles receive AI-generated Vietnamese `keywords` and `tags`; manually created articles and existing articles receive title/category-based metadata. Both are stored as JSON arrays in D1 and exposed in the public and admin article APIs. Article details and the admin review view display these terms.

The owner can configure a public phone number, Zalo and Messenger links, and email in **Cài đặt & bảo mật**. The floating **Liên hệ** button only appears when at least one contact method is configured. Phone numbers use a `tel:` link; Zalo and Messenger links must use their HTTPS domains; email is rendered as a `mailto:` link.

## Cloudflare Git deployment

The Worker's deployed name is `xoaicathoaloc-site`, matching the existing project. In Cloudflare Workers & Pages, configure the Git build to run `npm run build` and the deploy command to run `npx wrangler deploy`. Before the first deploy, create the D1 database and R2 bucket (kept only to serve any legacy image URLs), update `database_id`, set both secrets, and apply the remote migration.

For local development, create `.dev.vars` from `.dev.vars.example`, use separate local-only random secrets, and run:

```powershell
npm run db:local
npm run dev
```

Do not commit `.dev.vars`, API tokens, passwords, database dumps, or TOTP secrets.
