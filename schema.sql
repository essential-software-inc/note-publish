-- Bluebook D1 schema for a FRESH database. Run top to bottom, once. (Production already has all of this: do not run it there.)
-- Part A: your migrations/0001-0010, unchanged. Part B: tables the Worker creates itself (columns it adds later already included).
-- Part C: columns the Worker adds to the migration tables. Part D: extra indexes. Verified by running the whole file on an empty SQLite database.

-- ===== Part A: migrations/ =====
-- from migrations/0001_ads.sql
-- Publish-as-Ad schema. Everything else (page HTML, slugs, owner tokens,
-- accounts) stays in KV/R2 exactly as it already is — this only covers the
-- two things KV can't do safely: an atomic round-robin cursor and an
-- atomic view-credit ledger under concurrent requests.

-- One row per ad. slug is the same slug the page is published under via
-- the existing /publish flow (handlePublish) — an ad IS a published page,
-- just also listed here. rotation_order is assigned once at ad-publish
-- time and never reused, so "next after cursor" is a stable, gapless-enough
-- ordering even as ads are added/exhausted/unpublished over time.
CREATE TABLE ads (
  slug TEXT PRIMARY KEY,
  owner_sub TEXT NOT NULL,
  views_total INTEGER NOT NULL,
  views_used INTEGER NOT NULL DEFAULT 0,
  rotation_order INTEGER NOT NULL,
  status TEXT NOT NULL DEFAULT 'active', -- active | unpublished | exhausted
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);
CREATE INDEX idx_ads_rotation ON ads (status, rotation_order);
CREATE INDEX idx_ads_owner ON ads (owner_sub);

-- Monotonic counter ads.rotation_order is assigned from — a single-row
-- table so "next value" is one atomic UPDATE...RETURNING instead of a
-- MAX(rotation_order)+1 race between two simultaneous ad-publish calls.
CREATE TABLE ad_rotation_seq (id INTEGER PRIMARY KEY CHECK (id = 1), next_value INTEGER NOT NULL DEFAULT 1);
INSERT INTO ad_rotation_seq (id, next_value) VALUES (1, 1);

-- Where GET /ads/next remembers its position. Single row, updated in the
-- same transaction as the read that picks the next ad, so two Create taps
-- arriving at once can't both be handed the same ad while the cursor only
-- advances once.
CREATE TABLE ad_rotation_cursor (id INTEGER PRIMARY KEY CHECK (id = 1), position INTEGER NOT NULL DEFAULT 0);
INSERT INTO ad_rotation_cursor (id, position) VALUES (1, 0);

-- View-credit ledger. Balance for a user = SUM(delta) WHERE owner_sub = ?.
-- Positive rows come from verified RevenueCat purchases (reason='purchase',
-- rc_event_id set); negative rows are credits spent allocating views to a
-- specific ad at publish time (reason='allocate', slug set). rc_event_id is
-- UNIQUE so a redelivered webhook (RevenueCat retries on non-2xx, and can
-- occasionally redeliver even after a 200) can't double-credit — the
-- INSERT is done with OR IGNORE keyed on it.
CREATE TABLE view_credits_ledger (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  owner_sub TEXT NOT NULL,
  delta INTEGER NOT NULL,
  reason TEXT NOT NULL, -- purchase | allocate | refund
  rc_event_id TEXT UNIQUE,
  slug TEXT,
  created_at INTEGER NOT NULL
);
CREATE INDEX idx_ledger_owner ON view_credits_ledger (owner_sub);

-- from migrations/0002_ad_viewers.sql
-- Adds unique-viewer tracking for the Publish as Ad tab. Reporting only:
-- this table is never read by anything that gates spend or the existing
-- views_used/views_total counters on `ads` (see handleAdView in the
-- worker) — it exists purely so GET /ads/mine can also return how many
-- distinct devices an ad's edit-time views came from.
--
-- (slug, viewer_id) as the primary key is what makes a repeat view from
-- the same device a no-op: INSERT OR IGNORE against it either adds a new
-- row (first time this device is seen for this slug) or does nothing
-- (device already recorded), so COUNT(*) grouped by slug is always the
-- distinct-device count, no separate dedup logic needed anywhere else.
CREATE TABLE ad_viewers (
  slug TEXT NOT NULL,
  viewer_id TEXT NOT NULL,
  first_seen_at INTEGER NOT NULL,
  PRIMARY KEY (slug, viewer_id)
);

-- Every GET /ads/mine call does one of these subqueries per ad row the
-- account owns, so this index keeps that from becoming a full table scan
-- as ad_viewers grows.
CREATE INDEX idx_ad_viewers_slug ON ad_viewers (slug);

-- from migrations/0003_stories.sql
-- Stories feature: "Show in stories" toggle on publish, subscriptions
-- between accounts, and per-viewer seen-state for the story ring.
--
-- Lives in the same D1 database as 0001_ads.sql/0002_ad_viewers.sql
-- (binding ADS_DB) for the identical reason that DB exists at all: these
-- three tables need real relational queries (feed = join subscriptions
-- against stories; ring state = left-join story_seen) that KV's
-- get/put/list-by-prefix can't do. Page HTML, slugs, and owner tokens
-- stay in SLUGS/NOTES_BUCKET as before — a story IS a published page,
-- just also indexed here for the feed/strip queries.
--
-- Apply with: wrangler d1 execute note-publish-ads --remote --file=migrations/0003_stories.sql

CREATE TABLE IF NOT EXISTS stories (
  slug        TEXT PRIMARY KEY,
  author_sub  TEXT NOT NULL,
  title       TEXT NOT NULL,
  created_at  INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_stories_author_time ON stories(author_sub, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_stories_time ON stories(created_at DESC);

CREATE TABLE IF NOT EXISTS subscriptions (
  subscriber_sub TEXT NOT NULL,
  author_sub     TEXT NOT NULL,
  created_at     INTEGER NOT NULL,
  PRIMARY KEY (subscriber_sub, author_sub)
);
CREATE INDEX IF NOT EXISTS idx_subs_author ON subscriptions(author_sub);

CREATE TABLE IF NOT EXISTS story_seen (
  subscriber_sub TEXT NOT NULL,
  slug           TEXT NOT NULL,
  seen_at        INTEGER NOT NULL,
  PRIMARY KEY (subscriber_sub, slug)
);

-- from migrations/0004_stories_images.sql
-- Adds image_url to stories: the note's first image, extracted and stored
-- server-side at publish/update time (see storeStoryImage in index.js,
-- which itself calls extractFirstImageSrc to pull the raw src), for the
-- story-ring avatar preview. Holds either the sentinel STORY_IMAGE_R2_MARKER
-- (image bytes live in R2, served via GET /stories/image/:slug) or a plain
-- remote URL. NULL means no image (or one too large to be worth storing) —
-- the client falls back to a title-text avatar.
--
-- Apply with: wrangler d1 execute note-publish-ads --remote --file=migrations/0004_stories_image.sql

ALTER TABLE stories ADD COLUMN image_url TEXT;

-- from migrations/0005_stories_card_images.sql
-- Adds image_urls to stories: up to 3 of the note's images, extracted and
-- stored server-side at publish/update time (see storeStoryCardImages in
-- index.js), for the Subscribed-feed note-card thumbnail row — distinct
-- from image_url (0004_stories_image.sql), which holds just the first
-- image for the story-ring avatar in the discovery strip.
--
-- Column holds a JSON object: {"e": [...], "n": <total images in the note>}.
-- "e" is an array of up to 3 preview entries, each either the sentinel
-- STORY_IMAGE_R2_MARKER string or a plain remote URL string (never null; a
-- missing slot is just absent from the array). "n" counts every image in the
-- note, so the Subscribed card can show "+N" for the ones it doesn't preview.
-- An entry's position in "e" is its R2 slot: each STORY_IMAGE_R2_MARKER
-- entry's bytes live in R2 at story-card-images/<slug>/<position>, served via
-- GET /stories/card-image/:slug/:index. Rows written before "n" existed hold a
-- bare JSON array of entries instead; expandStoryImageUrls reads both shapes
-- (the count then falls back to the number of previewable entries). NULL/empty
-- column (or a row from before this migration) means no card images — the
-- client falls back to no thumbnail row, same as a note with no images.
--
-- Apply with: wrangler d1 execute note-publish-ads --remote --file=migrations/0005_stories_card_images.sql

ALTER TABLE stories ADD COLUMN image_urls TEXT;

-- from migrations/0006_likes.sql
-- Likes: a signed-in account can like a published note (by slug). Separate
-- from the app's on-device Favorites, which are private bookmarks and never
-- reach this table.
--
-- One row per (liker, note). author_sub is copied from the note's owner at
-- like time so an author's total ("X likes" on the Account sheet) is a
-- single indexed COUNT instead of a join through KV; it is '' for a note
-- published without an account (those likes are recorded but never counted
-- toward anyone). Rows are removed when the note is unpublished (so a
-- reclaimed slug never inherits old likes) and when either account is
-- deleted — see handleUnpublish and purgeAccountData.
--
-- Same D1 database as the other tables (binding ADS_DB).
-- Apply with: wrangler d1 execute note-publish-ads --remote --file=migrations/0006_likes.sql

CREATE TABLE IF NOT EXISTS likes (
  liker_sub   TEXT NOT NULL,
  slug        TEXT NOT NULL,
  author_sub  TEXT NOT NULL,
  created_at  INTEGER NOT NULL,
  PRIMARY KEY (liker_sub, slug)
);
CREATE INDEX IF NOT EXISTS idx_likes_author ON likes(author_sub);
CREATE INDEX IF NOT EXISTS idx_likes_slug ON likes(slug);

-- from migrations/0007_action_clocks.sql
-- Latest-tap-wins for likes and subscriptions. A like/subscribe that was
-- tapped offline is replayed later with the time it was tapped; without a
-- per-item record of the newest action applied, that old replay would beat a
-- newer tap made on another device in the meantime (an unlike leaves no row
-- behind to compare against, so the clock has to live here).
--
-- One row per (account, kind, item): kind is 'like' (item = slug) or 'sub'
-- (item = author sub). t is the action time in ms, clamped to server time.
-- Rows are removed with the account (see purgeAccountData).
--
-- Apply with: wrangler d1 execute note-publish-ads --remote --file=migrations/0007_action_clocks.sql

CREATE TABLE IF NOT EXISTS action_clocks (
  sub   TEXT NOT NULL,
  kind  TEXT NOT NULL,
  item  TEXT NOT NULL,
  t     INTEGER NOT NULL,
  PRIMARY KEY (sub, kind, item)
);

-- from migrations/0008_authors.sql
-- Opaque public author IDs. Story/feed/subscription responses used to carry
-- the author's Google `sub` (authorSub) to every viewer's device. They now
-- carry author_id instead: a random, unguessable ID that means nothing outside
-- this app. D1 tables keep using `sub` internally; this table is the only
-- place the two meet, translated at the API edge (see authorIdFor /
-- resolveAuthorParam in index.js).
--
-- sub is the primary key so "give me this account's ID" is atomic and
-- race-free (INSERT OR IGNORE, then SELECT); author_id is UNIQUE for the
-- reverse lookup. IDs never change for the life of the account and are
-- removed with it (see purgeAccountData).
--
-- Backfill: every account already appearing as a story author or on either
-- side of a subscription gets an ID here; anyone else gets one lazily.
--
-- Apply with: wrangler d1 execute note-publish-ads --remote --file=migrations/0008_authors.sql

CREATE TABLE IF NOT EXISTS authors (
  sub        TEXT PRIMARY KEY,
  author_id  TEXT NOT NULL UNIQUE,
  created_at INTEGER NOT NULL
);

INSERT OR IGNORE INTO authors (sub, author_id, created_at)
SELECT s, 'a_' || lower(hex(randomblob(16))), CAST(strftime('%s','now') AS INTEGER) * 1000
FROM (
  SELECT author_sub AS s FROM stories
  UNION SELECT author_sub FROM subscriptions
  UNION SELECT subscriber_sub FROM subscriptions
);

-- from migrations/0009_story_card_fields.sql
-- Story card fields shown on Subscribed-feed cards (same info a note card shows in the
-- author's own list): short description, tags (JSON array of strings), and when the
-- note itself was created. All nullable; rows created before this migration simply
-- have no description/tags, and their card time falls back to created_at.
ALTER TABLE stories ADD COLUMN description TEXT;
ALTER TABLE stories ADD COLUMN tags TEXT;
ALTER TABLE stories ADD COLUMN note_created_at INTEGER;

-- from migrations/0010_published_notes.sql
-- Index of currently-live published notes per owner, for GET /account/published-notes
-- (the "Published" tab). The SLUGS KV "owner:<sub>:<slug>" keys remain the source of
-- truth for GET /my/pages and the publish-cap check (ownerAtPageCap); this table exists
-- only so the Published tab can page with real SQL keyset pagination (created_at, slug)
-- instead of listing every owned KV key and calling getMeta on each one per request.
-- Kept in sync at the same three points that touch the KV owner index: handlePublish
-- (insert), handleUnpublish (delete), handlePurge's stale-KV sweep and purgeAccountData
-- (delete) — see index.js.
CREATE TABLE IF NOT EXISTS published_notes (
  slug TEXT PRIMARY KEY,
  author_sub TEXT NOT NULL,
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_published_notes_author_created
  ON published_notes (author_sub, created_at DESC, slug DESC);


-- ===== Part B: tables created by the Worker =====
CREATE TABLE IF NOT EXISTS page_space_ledger (id INTEGER PRIMARY KEY AUTOINCREMENT, owner_sub TEXT NOT NULL, delta INTEGER NOT NULL, reason TEXT NOT NULL, slug TEXT, rc_event_id TEXT UNIQUE, created_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS reserved_slugs (slug TEXT PRIMARY KEY, reserved_at INTEGER NOT NULL, reserved_by TEXT, note TEXT, held_for TEXT, invited_at INTEGER, expires_at INTEGER, claimed_by TEXT, claimed_at INTEGER) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS purge_queue (kind TEXT NOT NULL, id TEXT NOT NULL, due_at INTEGER NOT NULL, PRIMARY KEY (kind, id)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS presence (id TEXT PRIMARY KEY, kind TEXT NOT NULL, first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS activity_daily (day INTEGER NOT NULL, id TEXT NOT NULL, PRIMARY KEY (day, id)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS rate_limits (k TEXT PRIMARY KEY, n INTEGER NOT NULL, reset_at INTEGER NOT NULL) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS ad_view_tokens (token TEXT PRIMARY KEY, slug TEXT NOT NULL, created_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS ad_view_rate (slug TEXT NOT NULL, bucket INTEGER NOT NULL, n INTEGER NOT NULL, est INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (slug, bucket));
CREATE TABLE IF NOT EXISTS page_dup_authors (sub TEXT PRIMARY KEY, on_at INTEGER NOT NULL) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS hidden_pages (slug TEXT PRIMARY KEY, owner_sub TEXT NOT NULL, hidden_at INTEGER NOT NULL) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS team_members (id TEXT PRIMARY KEY, slug TEXT NOT NULL, owner_sub TEXT NOT NULL, member_sub TEXT NOT NULL, status TEXT NOT NULL, invited_at INTEGER NOT NULL, expires_at INTEGER, joined_at INTEGER, token_hash TEXT, last_edit_at INTEGER);
CREATE TABLE IF NOT EXISTS team_save_locks (slug TEXT PRIMARY KEY, holder TEXT NOT NULL, held_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS team_blocks (blocker_sub TEXT NOT NULL, blocked_sub TEXT NOT NULL, created_at INTEGER NOT NULL, PRIMARY KEY (blocker_sub, blocked_sub));
CREATE TABLE IF NOT EXISTS team_messages (id TEXT PRIMARY KEY, slug TEXT NOT NULL, sender_sub TEXT NOT NULL, kind TEXT NOT NULL, body TEXT NOT NULL, reply_to TEXT, created_at INTEGER NOT NULL, version INTEGER, deleted INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS team_reactions (message_id TEXT NOT NULL, member_sub TEXT NOT NULL, emoji TEXT NOT NULL, created_at INTEGER NOT NULL, PRIMARY KEY (message_id, member_sub));
CREATE TABLE IF NOT EXISTS team_chat_reads (slug TEXT NOT NULL, member_sub TEXT NOT NULL, read_at INTEGER NOT NULL, PRIMARY KEY (slug, member_sub));
CREATE TABLE IF NOT EXISTS comments (id TEXT PRIMARY KEY, slug TEXT NOT NULL, author_sub TEXT NOT NULL, author_id TEXT, name TEXT, parent_id TEXT, reply_to TEXT, body TEXT NOT NULL, created_at INTEGER NOT NULL, like_count INTEGER NOT NULL DEFAULT 0, reply_count INTEGER NOT NULL DEFAULT 0, ml_opt_out INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS comment_likes (comment_id TEXT NOT NULL, liker_sub TEXT NOT NULL, created_at INTEGER NOT NULL, PRIMARY KEY (comment_id, liker_sub)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS comment_settings (slug TEXT PRIMARY KEY, enabled INTEGER NOT NULL, allow INTEGER NOT NULL DEFAULT 1);
CREATE TABLE IF NOT EXISTS ad_rotation_cursor_kind (kind TEXT PRIMARY KEY, position INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS purchases (event_id TEXT PRIMARY KEY, owner_sub TEXT NOT NULL, kind TEXT NOT NULL, product_id TEXT, units INTEGER, price_usd REAL, price_local REAL, currency TEXT, store TEXT, environment TEXT, transaction_id TEXT, created_at INTEGER NOT NULL, refunded_at INTEGER);
CREATE TABLE IF NOT EXISTS ad_tier_state (sub TEXT PRIMARY KEY, notified_tier INTEGER NOT NULL DEFAULT 0, checked_at INTEGER NOT NULL DEFAULT 0, last_tier INTEGER, was_held INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS referral_codes (code TEXT PRIMARY KEY, sub TEXT NOT NULL UNIQUE);
CREATE TABLE IF NOT EXISTS referrals (referred_sub TEXT PRIMARY KEY, referrer_sub TEXT NOT NULL, created_at INTEGER NOT NULL, voided_at INTEGER, void_reason TEXT);
CREATE TABLE IF NOT EXISTS alerts (id TEXT PRIMARY KEY, sub TEXT NOT NULL, kind TEXT NOT NULL, message TEXT NOT NULL, ref TEXT, created_at INTEGER NOT NULL, dismissed_at INTEGER, excused_at INTEGER, merge_from INTEGER, merge_key TEXT);
CREATE TABLE IF NOT EXISTS admins (id TEXT PRIMARY KEY, name TEXT NOT NULL, token_hash TEXT NOT NULL UNIQUE, created_at INTEGER NOT NULL, created_by TEXT, revoked_at INTEGER, last_active INTEGER);
CREATE TABLE IF NOT EXISTS report_index (key TEXT PRIMARY KEY, slug TEXT NOT NULL, reason TEXT, is_csam INTEGER NOT NULL DEFAULT 0, reported_at INTEGER NOT NULL, dismissed_at INTEGER);
CREATE TABLE IF NOT EXISTS verif_requests (id TEXT PRIMARY KEY, owner_sub TEXT NOT NULL, slug TEXT NOT NULL, state TEXT NOT NULL, asked INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL, closes_at INTEGER NOT NULL, decided_at INTEGER, name TEXT, answered INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS verif_ballots (req_id TEXT NOT NULL, voter_sub TEXT NOT NULL, answer INTEGER, answered_at INTEGER, PRIMARY KEY (req_id, voter_sub)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS app_flags (key TEXT PRIMARY KEY, value INTEGER NOT NULL, updated_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS chart_optin (sub TEXT PRIMARY KEY);
CREATE TABLE IF NOT EXISTS chart_cache (key TEXT PRIMARY KEY, json TEXT NOT NULL, built_at INTEGER NOT NULL, dirty INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS legal_docs (kind TEXT PRIMARY KEY, html TEXT NOT NULL, version INTEGER NOT NULL, updated_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS legal_history (kind TEXT NOT NULL, version INTEGER NOT NULL, html TEXT NOT NULL, updated_at INTEGER NOT NULL, message TEXT, sent INTEGER, from_version INTEGER, PRIMARY KEY (kind, version));
CREATE TABLE IF NOT EXISTS poll_defs (slug TEXT NOT NULL, poll_id TEXT NOT NULL, cfg TEXT NOT NULL, closed_at INTEGER, deleted_at INTEGER, updated_at INTEGER NOT NULL, PRIMARY KEY (slug, poll_id)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS poll_counts (slug TEXT NOT NULL, poll_id TEXT NOT NULL, opt TEXT NOT NULL, n INTEGER NOT NULL, PRIMARY KEY (slug, poll_id, opt)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS poll_voters (slug TEXT NOT NULL, poll_id TEXT NOT NULL, tok TEXT NOT NULL, choices TEXT NOT NULL, voted_at INTEGER NOT NULL, PRIMARY KEY (slug, poll_id, tok)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS poll_daily (slug TEXT NOT NULL, poll_id TEXT NOT NULL, day INTEGER NOT NULL, opt TEXT NOT NULL, n INTEGER NOT NULL, PRIMARY KEY (slug, poll_id, day, opt)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS textbox_defs (slug TEXT NOT NULL, box_id TEXT NOT NULL, cfg TEXT NOT NULL, closed_at INTEGER, deleted_at INTEGER, updated_at INTEGER NOT NULL, full_at INTEGER, msg_count INTEGER, counted_at INTEGER, PRIMARY KEY (slug, box_id)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS textbox_msgs (id TEXT PRIMARY KEY, slug TEXT NOT NULL, box_id TEXT NOT NULL, body TEXT NOT NULL, created_at INTEGER NOT NULL, sender_id TEXT, sender_name TEXT, sender_pic INTEGER);
CREATE TABLE IF NOT EXISTS pay_accounts (sub TEXT PRIMARY KEY, acct TEXT NOT NULL, ready INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS pay_defs (slug TEXT NOT NULL, box_id TEXT NOT NULL, cfg TEXT NOT NULL, closed_at INTEGER, deleted_at INTEGER, updated_at INTEGER NOT NULL, PRIMARY KEY (slug, box_id)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS pay_payments (id TEXT PRIMARY KEY, slug TEXT NOT NULL, box_id TEXT NOT NULL, amount INTEGER NOT NULL, currency TEXT NOT NULL, created_at INTEGER NOT NULL, pi TEXT, refunded INTEGER NOT NULL DEFAULT 0);

-- indexes
CREATE INDEX IF NOT EXISTS page_space_ledger_owner ON page_space_ledger (owner_sub, slug);
CREATE INDEX IF NOT EXISTS page_space_ledger_slug ON page_space_ledger (slug);
CREATE INDEX IF NOT EXISTS purge_queue_due ON purge_queue (due_at);
CREATE INDEX IF NOT EXISTS presence_kind_seen ON presence (kind, last_seen);
CREATE INDEX IF NOT EXISTS activity_daily_id ON activity_daily (id, day);
CREATE INDEX IF NOT EXISTS rate_limits_reset ON rate_limits (reset_at);
CREATE INDEX IF NOT EXISTS ad_view_tokens_created ON ad_view_tokens (created_at);
CREATE UNIQUE INDEX IF NOT EXISTS team_slug_member ON team_members (slug, member_sub);
CREATE INDEX IF NOT EXISTS team_member_status ON team_members (member_sub, status);
CREATE INDEX IF NOT EXISTS team_token ON team_members (token_hash);
CREATE INDEX IF NOT EXISTS team_owner ON team_members (owner_sub, status);
CREATE INDEX IF NOT EXISTS team_msg_slug ON team_messages (slug, created_at);
CREATE INDEX IF NOT EXISTS comments_slug_parent_time ON comments (slug, parent_id, created_at, id);
CREATE INDEX IF NOT EXISTS comments_slug_parent_likes ON comments (slug, parent_id, like_count DESC, created_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS comments_slug_parent_replies ON comments (slug, parent_id, reply_count DESC, created_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS comments_slug_time ON comments (slug, created_at);
CREATE INDEX IF NOT EXISTS comments_author ON comments (author_sub);
CREATE INDEX IF NOT EXISTS comments_parent ON comments (parent_id);
CREATE INDEX IF NOT EXISTS purchases_owner ON purchases (owner_sub, created_at);
CREATE INDEX IF NOT EXISTS purchases_created ON purchases (created_at);
CREATE INDEX IF NOT EXISTS purchases_txn ON purchases (transaction_id);
CREATE INDEX IF NOT EXISTS referrals_referrer ON referrals (referrer_sub);
CREATE INDEX IF NOT EXISTS activity_id_day ON activity_daily (id, day);
CREATE INDEX IF NOT EXISTS alerts_sub_time ON alerts (sub, dismissed_at, created_at, id);

-- Alerts sent to every account (Terms/Privacy change, admin alert to everyone): ONE row each, not one per account.
-- An account sees those sent after it was created (authors.created_at <= created_at). Deleting one from your list adds a broadcast_dismissed row.
CREATE TABLE IF NOT EXISTS broadcasts (id TEXT PRIMARY KEY, kind TEXT NOT NULL, message TEXT NOT NULL, ref TEXT, created_at INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS broadcasts_time ON broadcasts (created_at, id);
CREATE TABLE IF NOT EXISTS broadcast_dismissed (sub TEXT NOT NULL, bid TEXT NOT NULL, dismissed_at INTEGER NOT NULL, PRIMARY KEY (sub, bid));
CREATE INDEX IF NOT EXISTS broadcast_dismissed_bid ON broadcast_dismissed (bid);
CREATE INDEX IF NOT EXISTS report_index_time ON report_index (dismissed_at, reported_at, key);
CREATE INDEX IF NOT EXISTS report_index_slug ON report_index (slug);
CREATE INDEX IF NOT EXISTS report_index_reason ON report_index (reason);
CREATE INDEX IF NOT EXISTS verif_req_owner ON verif_requests (owner_sub, created_at);
CREATE INDEX IF NOT EXISTS verif_req_state ON verif_requests (state, closes_at);
CREATE INDEX IF NOT EXISTS trend_comments_created ON comments (created_at);
CREATE INDEX IF NOT EXISTS trend_alerts_created ON alerts (created_at);
CREATE INDEX IF NOT EXISTS trend_reports_at ON report_index (reported_at);
CREATE INDEX IF NOT EXISTS poll_defs_deleted ON poll_defs (deleted_at);
CREATE INDEX IF NOT EXISTS textbox_msgs_box_time ON textbox_msgs (slug, box_id, created_at, id);
CREATE INDEX IF NOT EXISTS textbox_defs_deleted ON textbox_defs (deleted_at);
CREATE INDEX IF NOT EXISTS textbox_msgs_sender ON textbox_msgs (sender_id);
CREATE UNIQUE INDEX IF NOT EXISTS pay_accounts_acct ON pay_accounts (acct);
CREATE INDEX IF NOT EXISTS pay_defs_deleted ON pay_defs (deleted_at);
CREATE INDEX IF NOT EXISTS pay_payments_box ON pay_payments (slug, box_id, created_at);
CREATE INDEX IF NOT EXISTS pay_payments_pi ON pay_payments (pi);
CREATE INDEX IF NOT EXISTS pay_payments_amt ON pay_payments (slug, box_id, amount, created_at);



-- ===== Part C: columns the Worker adds to migration tables =====
ALTER TABLE ads ADD COLUMN kind TEXT NOT NULL DEFAULT 'write';
ALTER TABLE published_notes ADD COLUMN ml_opt_out INTEGER NOT NULL DEFAULT 0;

-- ===== Part D: extra indexes the Worker creates =====
CREATE INDEX IF NOT EXISTS ad_viewers_viewer ON ad_viewers (viewer_id, first_seen_at);
CREATE INDEX IF NOT EXISTS ads_kind_status_rotation ON ads (kind, status, rotation_order);
CREATE INDEX IF NOT EXISTS likes_slug_created ON likes (slug, created_at);
CREATE INDEX IF NOT EXISTS charts_subs_author ON subscriptions (author_sub, created_at);
CREATE INDEX IF NOT EXISTS charts_likes_author ON likes (author_sub, created_at);
CREATE INDEX IF NOT EXISTS charts_pub_author ON published_notes (author_sub, created_at);
CREATE INDEX IF NOT EXISTS trend_likes_created ON likes (created_at);
CREATE INDEX IF NOT EXISTS trend_subs_created ON subscriptions (created_at);
CREATE INDEX IF NOT EXISTS trend_stories_created ON stories (created_at);
CREATE INDEX IF NOT EXISTS admin_authors_created ON authors (created_at, sub);
CREATE INDEX IF NOT EXISTS admin_authors_sub_nc ON authors (sub COLLATE NOCASE);
CREATE INDEX IF NOT EXISTS admin_authors_aid_nc ON authors (author_id COLLATE NOCASE);
CREATE INDEX IF NOT EXISTS admin_notes_created ON published_notes (created_at, slug);
CREATE INDEX IF NOT EXISTS admin_notes_slug_nc ON published_notes (slug COLLATE NOCASE);
CREATE INDEX IF NOT EXISTS admin_ads_created ON ads (created_at, slug);
CREATE INDEX IF NOT EXISTS admin_ads_status_created ON ads (status, created_at, slug);
CREATE INDEX IF NOT EXISTS admin_ads_owner ON ads (owner_sub);
CREATE INDEX IF NOT EXISTS admin_ads_rotation ON ads (status, rotation_order);
CREATE INDEX IF NOT EXISTS admin_viewers_slug ON ad_viewers (slug);

-- ===== Part E: indexes removed as redundant =====
-- Each one only repeated the first column of an index that stays, so lookups by that column use the longer index and the extra one cost a write on every insert and delete.
--   idx_subs_author, admin_subs_author   -> charts_subs_author (author_sub, created_at)
--   admin_notes_author                   -> idx_published_notes_author_created, charts_pub_author
--   admin_likes_author                   -> charts_likes_author (author_sub, created_at)
--   admin_likes_slug                     -> likes_slug_created (slug, created_at)
DROP INDEX IF EXISTS idx_subs_author;
DROP INDEX IF EXISTS admin_subs_author;
DROP INDEX IF EXISTS admin_notes_author;
DROP INDEX IF EXISTS admin_likes_author;
DROP INDEX IF EXISTS admin_likes_slug;
