-- =====================================================================
-- SCIA 340 Final Project: Secure Online Marketplace
-- 04_RLS.sql : Test data 
-- =====================================================================


SET ROLE marketplace_Owner; 

-- #'ing market categories

INSERT INTO market.categories (category_id, name) OVERRIDING SYSTEM VALUE VALUES
(1,'Video Games'),(2, 'Clothing'),(3, 'Appliances'),(4, 'Books'),(5, 'furniture'),(6,'Sports'),(7,'Hunting');

-- profiles, users (fake emails and hashes)

INSERT INTO market.users (user_id, email, password_hash, account_type, is_seller) OVERRIDING SYSTEM VALUE VALUES

(1, 'alice@example.test', 'FAKE-HASH-NOT-A-REAL-PASSWORD-01', 'member',  false),
  (2, 'bob@example.test',   'FAKE-HASH-NOT-A-REAL-PASSWORD-02', 'member',  true),
  (3, 'carol@example.test', 'FAKE-HASH-NOT-A-REAL-PASSWORD-03', 'member',  true),
  (4, 'dave@example.test',  'FAKE-HASH-NOT-A-REAL-PASSWORD-04', 'member',  false),
  (5, 'sam@example.test',   'FAKE-HASH-NOT-A-REAL-PASSWORD-05', 'support', false),
  (6, 'anastasia@example.test',   'FAKE-HASH-NOT-A-REAL-PASSWORD-06', 'support', false),
  (7, 'defne@example.test',   'FAKE-HASH-NOT-A-REAL-PASSWORD-07', 'admin',   false),
  (8, 'tyrone@example.test',  'FAKE-HASH-NOT-A-REAL-PASSWORD-08', 'auditor', false);

INSERT INTO market.profiles (user_id, display_name, bio)
VALUES
(1, 'AliceA',       'Collects retro games'),
  (2, 'BobsRetro',    'Refurbished consoles'),
  (3, 'CarolBOutside', 'Outdoor gear and books'),
  (4, 'DaveD',        NULL),
  (5, 'Support-Sam',  NULL),
  (6, 'Support-Anastasia',  NULL),
  (7, 'Admin-Defne',    NULL),
  (8, 'Auditor-Tyrone', NULL);

-- LISTINGS :)

INSERT INTO market.listings (listing_id, seller_id, category_id, title, description, price_cents, stock, status)
OVERRIDING SYSTEM VALUE VALUES

(101, 2, 1, 'Retro handheld console', 'Refurbished, works', 4500, 5, 'active'), -- make sure the price is filled in by trigger
  (102, 2, 1, 'Prototype cartridge',    'Not yet published',  9900, 1, 'draft'),
  (201, 3, 2, 'Wool hiking jacket',     'Size M',             8900, 3, 'active'),
  (202, 3, 4, 'Used camp cookbook',     'Good condition',     1200, 1, 'active');

--completed paid and pending orders

INSERT INTO market.orders (order_id, buyer_id) OVERRIDING
SYSTEM VALUE VALUES
  (1001, 1), (1002, 4), (1003, 1);

INSERT INTO market.order_items (order_id, listing_id, quantity) VALUES
(1001, 101, 1), (1002, 201, 1),(1003, 202, 1);

INSERT INTO market.payment_tokens (order_id, provider_ref, amount_cents, status) VALUES
  (1001, 'synth_a1b2c3d4e5', 4500, 'captured'),
  (1002, 'synth_f6g7h8j9k0', 8900, 'captured');

UPDATE market.orders SET status = 'paid' WHERE order_id IN (1001, 1002);
UPDATE market.order_items SET fulfillment_status = 'shipped' WHERE order_id = 1001;
UPDATE market.orders SET status = 'shipped'   WHERE order_id = 1001;
UPDATE market.orders SET status = 'completed' WHERE order_id = 1001;

--support cases and review
INSERT INTO market.messages (sender_id, recipient_id, listing_id, body) VALUES
  (1, 2, 101, 'Is the console region-free?'),
  (2, 1, 101, 'Yes, it is region-free.'),
  (4, 3, 201, 'Does the jacket run small?');

INSERT INTO market.reviews (order_item_id, reviewer_id, rating, body)
SELECT order_item_id, 1, 5, 'Works great' FROM market.order_items WHERE order_id = 1001;

INSERT INTO market.support_cases (case_id, reporter_id, order_id, assigned_to, status, subject, description)
OVERRIDING SYSTEM VALUE VALUES
  (1, 1, 1001, 5,    'assigned', 'Console arrived scratched', 'Screen has a scratch.'),
  (2, 4, 1002, NULL, 'open',     'Where is my jacket?',       'No shipping update yet.');

-- Admin action (its trigger writes an audit event), then approve it
INSERT INTO market.account_actions (actor_id, target_user_id, action_type, reason)
VALUES (7, 4, 'unlock', 'seed: routine unlock after support call');

INSERT INTO audit.approved (event_id, approved_by)
SELECT event_id, 7 FROM  audit.audit_events WHERE event_type = 'account_action';

-- Make new IDs start above the fixed ones

ALTER TABLE market.categories    ALTER COLUMN category_id RESTART WITH 100;
ALTER TABLE market.users         ALTER COLUMN user_id     RESTART WITH 100;
ALTER TABLE market.listings      ALTER COLUMN listing_id  RESTART WITH 1000;
ALTER TABLE market.orders        ALTER COLUMN order_id    RESTART WITH 5000;
ALTER TABLE market.support_cases ALTER COLUMN case_id     RESTART WITH 100;
RESET ROLE;
