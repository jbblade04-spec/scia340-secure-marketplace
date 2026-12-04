-- =====================================================================
-- SCIA 340 Final Project: Secure Online Marketplace
-- 01_schema.sql : tables, constraints, indexes, integrity triggers
--
-- Run as the MIGRATION/OWNER role (never as the application role).
-- Roles, grants and RLS policies come in later files (02_roles.sql,
-- 03_rls.sql). This file is intentionally RLS-ready: every user-scoped
-- table carries the owner/participant column its policy will need.
-- All data is synthetic. Target: PostgreSQL 14+.
-- =====================================================================



CREATE SCHEMA IF NOT EXISTS market;   -- operational data
CREATE SCHEMA IF NOT EXISTS audit;    -- protected evidence

REVOKE ALL ON SCHEMA market, audit FROM PUBLIC;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;

-- ---------------------------------------------------------------------
-- Shared helper: maintain updated_at
-- ---------------------------------------------------------------------
CREATE FUNCTION market.touch_updated_at() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  NEW.updated_at := now();
  RETURN NEW;
END $$;

-- ---------------------------------------------------------------------
-- users (PRIVATE identity) and profiles (intentionally PUBLIC fields)
-- ---------------------------------------------------------------------
CREATE TABLE market.users (
  user_id            bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  email              text    NOT NULL,
  password_hash      text    NOT NULL,   -- salted slow hash (argon2id/bcrypt) made by the app; never plaintext
  account_type       text    NOT NULL DEFAULT 'member',
  is_seller          boolean NOT NULL DEFAULT false,
  status             text    NOT NULL DEFAULT 'active',
  failed_login_count integer NOT NULL DEFAULT 0,
  created_at         timestamptz NOT NULL DEFAULT now(),
  updated_at         timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT users_email_format  CHECK (email = lower(email) AND email ~ '^[^@\s]+@[^@\s]+\.[^@\s]+$'),
  CONSTRAINT users_email_len     CHECK (length(email) <= 254),
  CONSTRAINT users_hash_len      CHECK (length(password_hash) >= 20),
  CONSTRAINT users_account_type  CHECK (account_type IN ('member','support','auditor','admin')),
  CONSTRAINT users_status        CHECK (status IN ('active','suspended','closed')),
  CONSTRAINT users_failed_logins CHECK (failed_login_count >= 0),
  CONSTRAINT users_staff_not_seller CHECK (NOT (is_seller AND account_type <> 'member')),
  CONSTRAINT users_email_uq      UNIQUE (email)
);
CREATE TRIGGER users_touch BEFORE UPDATE ON market.users
  FOR EACH ROW EXECUTE FUNCTION market.touch_updated_at();

CREATE TABLE market.profiles (
  user_id      bigint PRIMARY KEY REFERENCES market.users(user_id) ON DELETE CASCADE,
  display_name text NOT NULL,
  bio          text,
  updated_at   timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT profiles_name_len CHECK (length(display_name) BETWEEN 2 AND 50),
  CONSTRAINT profiles_bio_len  CHECK (bio IS NULL OR length(bio) <= 500),
  CONSTRAINT profiles_name_uq  UNIQUE (display_name)
);
CREATE TRIGGER profiles_touch BEFORE UPDATE ON market.profiles
  FOR EACH ROW EXECUTE FUNCTION market.touch_updated_at();

-- ---------------------------------------------------------------------
-- categories (admin-managed) and listings (seller-owned)
-- ---------------------------------------------------------------------
CREATE TABLE market.categories (
  category_id integer GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  name        text    NOT NULL,
  is_active   boolean NOT NULL DEFAULT true,
  CONSTRAINT categories_name_len CHECK (length(name) BETWEEN 2 AND 60),
  CONSTRAINT categories_name_uq  UNIQUE (name)
);

CREATE TABLE market.listings (
  listing_id  bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  seller_id   bigint  NOT NULL REFERENCES market.users(user_id),
  category_id integer NOT NULL REFERENCES market.categories(category_id),
  title       text    NOT NULL,
  description text,
  price_cents integer NOT NULL,
  stock       integer NOT NULL DEFAULT 0,
  status      text    NOT NULL DEFAULT 'draft',
  created_at  timestamptz NOT NULL DEFAULT now(),
  updated_at  timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT listings_title_len CHECK (length(title) BETWEEN 3 AND 120),
  CONSTRAINT listings_desc_len  CHECK (description IS NULL OR length(description) <= 4000),
  CONSTRAINT listings_price     CHECK (price_cents BETWEEN 1 AND 100000000),
  CONSTRAINT listings_stock     CHECK (stock >= 0),
  CONSTRAINT listings_status    CHECK (status IN ('draft','active','sold_out','removed')),
  -- lets order_items prove seller ownership with a composite FK
  CONSTRAINT listings_id_seller_uq UNIQUE (listing_id, seller_id)
);
CREATE TRIGGER listings_touch BEFORE UPDATE ON market.listings
  FOR EACH ROW EXECUTE FUNCTION market.touch_updated_at();

-- Only users flagged as sellers may own listings
CREATE FUNCTION market.listings_check_seller() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = market, pg_catalog AS $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM market.users
                 WHERE user_id = NEW.seller_id AND is_seller AND status = 'active') THEN
    RAISE EXCEPTION 'seller_id must reference an active seller account'
      USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER listings_seller_chk BEFORE INSERT OR UPDATE OF seller_id ON market.listings
  FOR EACH ROW EXECUTE FUNCTION market.listings_check_seller();

-- ---------------------------------------------------------------------
-- orders and order_items (price integrity, ownership, state machine)
-- ---------------------------------------------------------------------
CREATE TABLE market.orders (
  order_id     bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  buyer_id     bigint NOT NULL REFERENCES market.users(user_id),
  status       text   NOT NULL DEFAULT 'pending',
  total_cents  bigint NOT NULL DEFAULT 0,
  created_at   timestamptz NOT NULL DEFAULT now(),
  updated_at   timestamptz NOT NULL DEFAULT now(),
  completed_at timestamptz,
  CONSTRAINT orders_status CHECK (status IN ('pending','paid','shipped','completed','cancelled','disputed')),
  CONSTRAINT orders_total  CHECK (total_cents >= 0),
  CONSTRAINT orders_completed_at CHECK ((status = 'completed') = (completed_at IS NOT NULL))
);
CREATE TRIGGER orders_touch BEFORE UPDATE ON market.orders
  FOR EACH ROW EXECUTE FUNCTION market.touch_updated_at();

CREATE TABLE market.order_items (
  order_item_id      bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  order_id           bigint  NOT NULL REFERENCES market.orders(order_id),
  listing_id         bigint  NOT NULL,
  seller_id          bigint  NOT NULL,     -- filled by trigger; used for seller fulfillment scope
  quantity           integer NOT NULL,
  unit_price_cents   integer NOT NULL,     -- price SNAPSHOT filled by trigger, never client-supplied
  fulfillment_status text    NOT NULL DEFAULT 'pending',
  CONSTRAINT order_items_listing_fk FOREIGN KEY (listing_id, seller_id)
    REFERENCES market.listings (listing_id, seller_id),
  CONSTRAINT order_items_qty    CHECK (quantity BETWEEN 1 AND 1000),
  CONSTRAINT order_items_price  CHECK (unit_price_cents BETWEEN 1 AND 100000000),
  CONSTRAINT order_items_fulfil CHECK (fulfillment_status IN ('pending','packed','shipped')),
  CONSTRAINT order_items_one_per_listing UNIQUE (order_id, listing_id)
);

-- BEFORE INSERT: copy trusted seller/price from the listing; order must be pending
-- BEFORE UPDATE/DELETE: commercial fields are immutable; deletes only while pending
CREATE FUNCTION market.order_items_guard() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = market, pg_catalog AS $$
DECLARE
  o_status text;
  l record;
BEGIN
  IF TG_OP = 'INSERT' THEN
    SELECT status INTO o_status FROM market.orders WHERE order_id = NEW.order_id FOR SHARE;
    IF o_status IS DISTINCT FROM 'pending' THEN
      RAISE EXCEPTION 'items can only be added to a pending order' USING ERRCODE = '23514';
    END IF;
    SELECT seller_id, price_cents, status, stock INTO l
      FROM market.listings WHERE listing_id = NEW.listing_id;
    IF NOT FOUND OR l.status <> 'active' OR l.stock < NEW.quantity THEN
      RAISE EXCEPTION 'listing unavailable or insufficient stock' USING ERRCODE = '23514';
    END IF;
    IF l.seller_id = (SELECT buyer_id FROM market.orders WHERE order_id = NEW.order_id) THEN
      RAISE EXCEPTION 'sellers cannot buy their own listing' USING ERRCODE = '23514';
    END IF;
    NEW.seller_id        := l.seller_id;
    NEW.unit_price_cents := l.price_cents;
    RETURN NEW;

  ELSIF TG_OP = 'UPDATE' THEN
    IF NEW.order_id IS DISTINCT FROM OLD.order_id
       OR NEW.listing_id IS DISTINCT FROM OLD.listing_id
       OR NEW.seller_id IS DISTINCT FROM OLD.seller_id
       OR NEW.quantity IS DISTINCT FROM OLD.quantity
       OR NEW.unit_price_cents IS DISTINCT FROM OLD.unit_price_cents THEN
      RAISE EXCEPTION 'order item commercial fields are immutable' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;

  ELSE -- DELETE
    SELECT status INTO o_status FROM market.orders WHERE order_id = OLD.order_id;
    IF o_status IS DISTINCT FROM 'pending' THEN
      RAISE EXCEPTION 'items can only be removed from a pending order' USING ERRCODE = '23514';
    END IF;
    RETURN OLD;
  END IF;
END $$;
CREATE TRIGGER order_items_guard_trg
  BEFORE INSERT OR UPDATE OR DELETE ON market.order_items
  FOR EACH ROW EXECUTE FUNCTION market.order_items_guard();

-- AFTER: recompute the order total from the items (single source of truth)
CREATE FUNCTION market.order_items_recompute_total() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = market, pg_catalog AS $$
DECLARE v_order bigint := COALESCE(NEW.order_id, OLD.order_id);
BEGIN
  UPDATE market.orders o
     SET total_cents = COALESCE((SELECT sum(quantity::bigint * unit_price_cents)
                                   FROM market.order_items WHERE order_id = v_order), 0)
   WHERE o.order_id = v_order;
  RETURN NULL;
END $$;
CREATE TRIGGER order_items_total_trg
  AFTER INSERT OR UPDATE OR DELETE ON market.order_items
  FOR EACH ROW EXECUTE FUNCTION market.order_items_recompute_total();

-- Orders guard: totals only change via the recompute trigger (trigger depth >= 2);
-- buyer cannot be reassigned; status follows an allowed state machine.
CREATE FUNCTION market.orders_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF NEW.buyer_id IS DISTINCT FROM OLD.buyer_id THEN
    RAISE EXCEPTION 'order buyer cannot change' USING ERRCODE = '23514';
  END IF;
  IF NEW.total_cents IS DISTINCT FROM OLD.total_cents AND pg_trigger_depth() < 2 THEN
    RAISE EXCEPTION 'order total is derived from items and cannot be set directly' USING ERRCODE = '23514';
  END IF;
  IF NEW.status IS DISTINCT FROM OLD.status AND NOT (
       (OLD.status = 'pending'  AND NEW.status IN ('paid','cancelled')) OR
       (OLD.status = 'paid'     AND NEW.status IN ('shipped','cancelled','disputed')) OR
       (OLD.status = 'shipped'  AND NEW.status IN ('completed','disputed')) OR
       (OLD.status = 'disputed' AND NEW.status IN ('completed','cancelled'))) THEN
    RAISE EXCEPTION 'illegal order status transition % -> %', OLD.status, NEW.status
      USING ERRCODE = '23514';
  END IF;
  IF NEW.status = 'completed' AND OLD.status <> 'completed' THEN
    NEW.completed_at := now();
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER orders_guard_trg BEFORE UPDATE ON market.orders
  FOR EACH ROW EXECUTE FUNCTION market.orders_guard();

-- ---------------------------------------------------------------------
-- payment_tokens: SYNTHETIC provider references only
-- ---------------------------------------------------------------------
CREATE TABLE market.payment_tokens (
  payment_token_id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  order_id     bigint NOT NULL REFERENCES market.orders(order_id),
  provider_ref text   NOT NULL,
  amount_cents bigint NOT NULL,
  status       text   NOT NULL DEFAULT 'authorized',
  created_at   timestamptz NOT NULL DEFAULT now(),
  -- The format makes a card number (digits only) structurally impossible to store
  CONSTRAINT payment_ref_format CHECK (provider_ref ~ '^synth_[a-z0-9]{8,32}$'),
  CONSTRAINT payment_amount     CHECK (amount_cents > 0),
  CONSTRAINT payment_status     CHECK (status IN ('authorized','captured','refunded','failed')),
  CONSTRAINT payment_ref_uq     UNIQUE (provider_ref)
);
-- at most one live payment per order
CREATE UNIQUE INDEX payment_one_live_per_order
  ON market.payment_tokens (order_id) WHERE status IN ('authorized','captured');

-- ---------------------------------------------------------------------
-- messages: participant-only (enforced by RLS in 03_rls.sql)
-- ---------------------------------------------------------------------
CREATE TABLE market.messages (
  message_id   bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  sender_id    bigint NOT NULL REFERENCES market.users(user_id),
  recipient_id bigint NOT NULL REFERENCES market.users(user_id),
  listing_id   bigint REFERENCES market.listings(listing_id),
  body         text   NOT NULL,
  sent_at      timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT messages_distinct_parties CHECK (sender_id <> recipient_id),
  CONSTRAINT messages_body_len         CHECK (length(body) BETWEEN 1 AND 4000)
);

-- ---------------------------------------------------------------------
-- reviews: only the buyer of a COMPLETED order item, once
-- ---------------------------------------------------------------------
CREATE TABLE market.reviews (
  review_id     bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  order_item_id bigint NOT NULL REFERENCES market.order_items(order_item_id),
  reviewer_id   bigint NOT NULL REFERENCES market.users(user_id),
  rating        smallint NOT NULL,
  body          text,
  created_at    timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT reviews_rating   CHECK (rating BETWEEN 1 AND 5),
  CONSTRAINT reviews_body_len CHECK (body IS NULL OR length(body) <= 2000),
  CONSTRAINT reviews_one_per_item UNIQUE (order_item_id)
);

CREATE FUNCTION market.reviews_guard() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = market, pg_catalog AS $$
DECLARE v_buyer bigint; v_status text;
BEGIN
  IF TG_OP = 'INSERT' THEN
    SELECT o.buyer_id, o.status INTO v_buyer, v_status
      FROM market.order_items oi JOIN market.orders o ON o.order_id = oi.order_id
     WHERE oi.order_item_id = NEW.order_item_id;
    IF NOT FOUND OR v_buyer <> NEW.reviewer_id OR v_status <> 'completed' THEN
      RAISE EXCEPTION 'review requires the buyer of a completed order item' USING ERRCODE = '23514';
    END IF;
  ELSE
    IF NEW.order_item_id IS DISTINCT FROM OLD.order_item_id
       OR NEW.reviewer_id IS DISTINCT FROM OLD.reviewer_id
       OR NEW.created_at IS DISTINCT FROM OLD.created_at THEN
      RAISE EXCEPTION 'review identity fields are immutable' USING ERRCODE = '23514';
    END IF;
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER reviews_guard_trg BEFORE INSERT OR UPDATE ON market.reviews
  FOR EACH ROW EXECUTE FUNCTION market.reviews_guard();

-- ---------------------------------------------------------------------
-- support_cases: reporter, assigned staff, approved reviewers
-- ---------------------------------------------------------------------
CREATE TABLE market.support_cases (
  case_id     bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  reporter_id bigint NOT NULL REFERENCES market.users(user_id),
  order_id    bigint REFERENCES market.orders(order_id),
  assigned_to bigint REFERENCES market.users(user_id),
  status      text   NOT NULL DEFAULT 'open',
  subject     text   NOT NULL,
  description text   NOT NULL,
  created_at  timestamptz NOT NULL DEFAULT now(),
  resolved_at timestamptz,
  CONSTRAINT cases_status     CHECK (status IN ('open','assigned','resolved','closed')),
  CONSTRAINT cases_subject    CHECK (length(subject) BETWEEN 3 AND 120),
  CONSTRAINT cases_desc       CHECK (length(description) BETWEEN 1 AND 4000),
  CONSTRAINT cases_not_self   CHECK (assigned_to IS NULL OR assigned_to <> reporter_id),
  CONSTRAINT cases_assignee_required CHECK (status = 'open' OR assigned_to IS NOT NULL),
  CONSTRAINT cases_resolved_at CHECK ((status IN ('resolved','closed')) = (resolved_at IS NOT NULL))
);

CREATE FUNCTION market.cases_check_assignee() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = market, pg_catalog AS $$
BEGIN
  IF NEW.assigned_to IS NOT NULL AND NOT EXISTS (
       SELECT 1 FROM market.users
        WHERE user_id = NEW.assigned_to AND account_type = 'support' AND status = 'active') THEN
    RAISE EXCEPTION 'assignee must be an active support account' USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER cases_assignee_trg BEFORE INSERT OR UPDATE OF assigned_to ON market.support_cases
  FOR EACH ROW EXECUTE FUNCTION market.cases_check_assignee();

-- ---------------------------------------------------------------------
-- account_actions_ and audit.audit_events evidence and audit_approved
-- ---------------------------------------------------------------------
CREATE TABLE market.account_actions (
  action_id      bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  actor_id       bigint NOT NULL REFERENCES market.users(user_id),
  target_user_id bigint NOT NULL REFERENCES market.users(user_id),
  action_type    text   NOT NULL,
  reason         text   NOT NULL,
  created_at     timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT actions_type   CHECK (action_type IN ('suspend','reinstate','close','role_change','unlock')),
  CONSTRAINT actions_reason CHECK (length(reason) BETWEEN 5 AND 500)
);

CREATE TABLE audit.audit_events (
  event_id      bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  occurred_at   timestamptz NOT NULL DEFAULT now(),
  event_type    text NOT NULL,
  actor_db_role text NOT NULL DEFAULT session_user,
  actor_user_id bigint,              -- marketplace user (from trusted session context), nullable
  object_type   text,
  object_id     text,
  outcome       text NOT NULL DEFAULT 'success',
  details       jsonb NOT NULL DEFAULT '{}'::jsonb,
  CONSTRAINT audit_outcome  CHECK (outcome IN ('success','denied','error')),
  CONSTRAINT audit_details_obj CHECK (jsonb_typeof(details) = 'object'),
  -- sensitive-logging guard: refuse obviously secret-bearing keys
  CONSTRAINT audit_no_secrets CHECK (NOT (details ?| ARRAY['password','password_hash','token','secret','card_number','connection_uri']))
);

-- Append-only: block UPDATE, DELETE, TRUNCATE for everyone (including the owner)
CREATE FUNCTION audit.deny_modification() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'audit_events is append-only' USING ERRCODE = '42501';
END $$;
CREATE TRIGGER audit_no_update_delete BEFORE UPDATE OR DELETE ON audit.audit_events
  FOR EACH ROW EXECUTE FUNCTION audit.deny_modification();
CREATE TRIGGER audit_no_truncate BEFORE TRUNCATE ON audit.audit_events
  FOR EACH STATEMENT EXECUTE FUNCTION audit.deny_modification();

-- Every account action automatically produces an audit event
CREATE FUNCTION market.account_actions_audit() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = market, audit, pg_catalog AS $$
BEGIN
  INSERT INTO audit.audit_events (event_type, actor_user_id, object_type, object_id, details)
  VALUES ('account_action', NEW.actor_id, 'user', NEW.target_user_id::text,
          jsonb_build_object('action_type', NEW.action_type, 'action_id', NEW.action_id));
  RETURN NEW;
END $$;
CREATE TRIGGER marketplace_actions_audit_trg AFTER INSERT ON market.account_actions
  FOR EACH ROW EXECUTE FUNCTION market.account_actions_audit();

CREATE TABLE audit.approved (
event_id bigint PRIMARY KEY REFERENCES audit.audit_events(event_id),
approved_by bigint NOT NULL REFERENCES market.users(user_id),
approved_at timestamptz NOT NULL DEFAULT now()
);

-- ---------------------------------------------------------------------
-- Indexes (FK lookups, RLS predicates, and audit queries)
-- ---------------------------------------------------------------------
CREATE INDEX listings_seller_idx        ON market.listings (seller_id);
CREATE INDEX listings_browse_idx        ON market.listings (category_id, status);
CREATE INDEX orders_buyer_idx           ON market.orders (buyer_id);
CREATE INDEX order_items_seller_idx     ON market.order_items (seller_id);
CREATE INDEX order_items_listing_idx    ON market.order_items (listing_id);
CREATE INDEX messages_sender_idx        ON market.messages (sender_id);
CREATE INDEX messages_recipient_idx     ON market.messages (recipient_id);
CREATE INDEX reviews_reviewer_idx       ON market.reviews (reviewer_id);
CREATE INDEX cases_reporter_idx         ON market.support_cases (reporter_id);
CREATE INDEX cases_assigned_idx         ON market.support_cases (assigned_to);
CREATE INDEX marketplace_actions_target_idx ON market.account_actions (target_user_id);
CREATE INDEX audit_time_idx             ON audit.audit_events (occurred_at);
CREATE INDEX audit_type_idx             ON audit.audit_events (event_type, occurred_at);

