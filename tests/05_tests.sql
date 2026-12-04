-- =====================================================================
-- SCIA 340 Final Project: Secure Online Marketplace
-- 05_tests.sql : authorized and denied security tests
--
-- Run as the admin login AFTER 01-04, on freshly seeded data.
-- Every test is rolled back, so it never changes the data and can be
-- run again. Results are shown in the last table.
--
-- observed: ok:<value>   the check ran and returned <value>
--           err:<code>   it was blocked (42501 = no permission / RLS,
--                        23514 = trigger rule, 22023 = bad input)
-- RLS hides rows instead of erroring, so a denied read/update = ok:0
-- =====================================================================

-- Let the admin login switch into the app roles for testing
DO $$
BEGIN
  IF current_setting('server_version_num')::int >= 160000 THEN
    EXECUTE 'GRANT marketplace_AppLogin, marketplace_SupportLogin, marketplace_AuditLogin, marketplace_AdminLogin TO CURRENT_USER WITH INHERIT FALSE, SET TRUE';
  ELSE
    EXECUTE 'GRANT marketplace_AppLogin, marketplace_SupportLogin, marketplace_AuditLogin, marketplace_AdminLogin TO CURRENT_USER';
  END IF;
END $$;

DROP TABLE IF EXISTS pg_temp.results;
CREATE TEMP TABLE results (
  seq      serial,
  id       text,
  kind     text,
  identity text,
  action   text,
  expected text,
  observed text,
  result   text
);

-- t(id, kind, role, user id, what it tests, setup SQL, check SQL, expected)
CREATE OR REPLACE FUNCTION pg_temp.t(
  p_id text, p_kind text, p_role text, p_uid int, p_action text,
  p_setup text, p_check text, p_expect text)
RETURNS void LANGUAGE plpgsql AS $f$
DECLARE
  v_val text; v_obs text; v_state text; v_msg text;
BEGIN
  BEGIN
    PERFORM set_config('role', p_role, true);
    PERFORM set_config('app.user_id', coalesce(p_uid::text, ''), true);
    IF p_setup IS NOT NULL THEN EXECUTE p_setup; END IF;
    EXECUTE p_check INTO v_val;
    RAISE EXCEPTION USING ERRCODE = 'TDONE', MESSAGE = coalesce(v_val, 'null');  -- undo the test
  EXCEPTION WHEN OTHERS THEN
    GET STACKED DIAGNOSTICS v_state = RETURNED_SQLSTATE, v_msg = MESSAGE_TEXT;
    v_obs := CASE WHEN v_state = 'TDONE' THEN 'ok:' || v_msg
                  ELSE 'err:' || v_state || ' (' || left(v_msg, 50) || ')' END;
  END;
  INSERT INTO results (id, kind, identity, action, expected, observed, result)
  VALUES (p_id, p_kind,
          p_role || ' / user ' || coalesce(p_uid::text, 'none') || ' / ' || current_database(),
          p_action, p_expect, v_obs,
          CASE WHEN v_obs = p_expect OR v_obs LIKE p_expect || ' (%' THEN 'PASS' ELSE 'FAIL' END);
END $f$;

-- =====================================================================
-- AUTHORIZED (must succeed)
-- Users: 1 alice (buyer), 2 bob (seller), 3 carol (seller), 4 dave (buyer),
--        5 sam (support), 6 anastasia (support), 7 defne (admin), 8 tyrone (auditor)
-- =====================================================================
SELECT pg_temp.t('A01','allow','marketplace_applogin',2,
  'Seller bob updates his own listing 101', NULL,
  $$WITH u AS (UPDATE market.listings SET price_cents = 4200 WHERE listing_id = 101 RETURNING 1) SELECT count(*) FROM u$$,
  'ok:1');

SELECT pg_temp.t('A02','allow','marketplace_applogin',1,
  'Buyer alice places an order (2 x listing 201); total set by trigger',
  $$INSERT INTO market.orders (buyer_id) VALUES (1);
    INSERT INTO market.order_items (order_id, listing_id, quantity)
      SELECT max(order_id), 201, 2 FROM market.orders$$,
  $$SELECT total_cents FROM market.orders WHERE order_id = (SELECT max(order_id) FROM market.orders)$$,
  'ok:17800');

SELECT pg_temp.t('A03','allow','marketplace_applogin',1,
  'Buyer alice views her own order 1001', NULL,
  $$SELECT count(*) FROM market.orders WHERE order_id = 1001$$,
  'ok:1');

SELECT pg_temp.t('A04','allow','marketplace_applogin',3,
  'Seller carol sees only the items she sold', NULL,
  $$SELECT string_agg(listing_id::text, ',' ORDER BY listing_id) FROM market.order_items$$,
  'ok:201,202');

SELECT pg_temp.t('A05','allow','marketplace_applogin',1,
  'Message participant alice reads her conversation with bob', NULL,
  $$SELECT count(*) FROM market.messages WHERE 2 IN (sender_id, recipient_id)$$,
  'ok:2');

SELECT pg_temp.t('A06','allow','marketplace_supportlogin',5,
  'Assigned support agent sam reviews his dispute (case 1)', NULL,
  $$SELECT count(*) FROM market.support_cases WHERE case_id = 1$$,
  'ok:1');

SELECT pg_temp.t('A07','allow','marketplace_auditlogin',NULL,
  'Auditor reads approved audit evidence', NULL,
  $$SELECT count(*) FROM audit.audit_events e JOIN audit.approved a USING (event_id)$$,
  'ok:1');

SELECT pg_temp.t('A08','allow','marketplace_adminlogin',7,
  'Admin defne assigns open case 2 to anastasia', NULL,
  $$WITH u AS (UPDATE market.support_cases SET assigned_to = 6, status = 'assigned' WHERE case_id = 2 RETURNING 1) SELECT count(*) FROM u$$,
  'ok:1');

SELECT pg_temp.t('A09','allow','marketplace_applogin',1,
  'Search with an allowed sort option (price, asc)', NULL,
  $$SELECT string_agg(listing_id::text, ',') FROM market.search_listings(NULL, 'price', 'asc')$$,
  'ok:202,101,201');

SELECT pg_temp.t('A10','allow','marketplace_adminlogin',7,
  'Admin defne records an account action as herself (trigger audits it)', NULL,
  $$WITH i AS (INSERT INTO market.account_actions (actor_id, target_user_id, action_type, reason)
               VALUES (7, 4, 'suspend', 'test: policy breach') RETURNING 1) SELECT count(*) FROM i$$,
  'ok:1');

-- =====================================================================
-- DENIED (must be blocked)
-- =====================================================================
SELECT pg_temp.t('D01','deny','marketplace_applogin',2,
  'Seller bob tries to change carol''s listing 201 (RLS hides it)', NULL,
  $$WITH u AS (UPDATE market.listings SET price_cents = 1 WHERE listing_id = 201 RETURNING 1) SELECT count(*) FROM u$$,
  'ok:0');

SELECT pg_temp.t('D02','deny','marketplace_applogin',2,
  'Seller bob tries to create a listing as carol', NULL,
  $$WITH i AS (INSERT INTO market.listings (seller_id, category_id, title, price_cents, stock)
               VALUES (3, 1, 'Fake', 100, 1) RETURNING 1) SELECT count(*) FROM i$$,
  'err:42501');

SELECT pg_temp.t('D03','deny','marketplace_applogin',4,
  'Buyer dave tries to read alice''s order 1001', NULL,
  $$SELECT count(*) FROM market.orders WHERE order_id = 1001$$,
  'ok:0');

SELECT pg_temp.t('D04','deny','marketplace_applogin',1,
  'App role tries to turn off RLS on orders', NULL,
  $$ALTER TABLE market.orders DISABLE ROW LEVEL SECURITY; SELECT 'done'$$,
  'err:42501');

SELECT pg_temp.t('D05','deny','marketplace_applogin',1,
  'App role tries to drop an RLS policy', NULL,
  $$DROP POLICY buyerReadOwnOrders ON market.orders; SELECT 'done'$$,
  'err:42501');

SELECT pg_temp.t('D06','deny','marketplace_supportlogin',6,
  'Support agent anastasia tries to read case 1 (not hers)', NULL,
  $$SELECT count(*) FROM market.support_cases WHERE case_id = 1$$,
  'ok:0');

SELECT pg_temp.t('D07','deny','marketplace_supportlogin',6,
  'Anastasia tries to close case 1 (not hers)', NULL,
  $$WITH u AS (UPDATE market.support_cases SET status = 'closed', resolved_at = now() WHERE case_id = 1 RETURNING 1) SELECT count(*) FROM u$$,
  'ok:0');

SELECT pg_temp.t('D08','deny','marketplace_applogin',4,
  'Dave (not in the chat) tries to read alice<->bob messages', NULL,
  $$SELECT count(*) FROM market.messages WHERE listing_id = 101$$,
  'ok:0');

SELECT pg_temp.t('D09','deny','marketplace_applogin',1,
  'Alice tries to send a message pretending to be bob', NULL,
  $$WITH i AS (INSERT INTO market.messages (sender_id, recipient_id, body) VALUES (2, 4, 'forged') RETURNING 1) SELECT count(*) FROM i$$,
  'err:42501');

SELECT pg_temp.t('D10','deny','marketplace_applogin',1,
  'Unapproved sort input tries to change the SQL', NULL,
  $$SELECT count(*) FROM market.search_listings(NULL, 'price_cents; DROP TABLE market.orders --', 'asc')$$,
  'err:22023');

SELECT pg_temp.t('D11','deny','marketplace_applogin',1,
  'Injection in the search text is treated as plain text', NULL,
  $$SELECT count(*) FROM market.search_listings($q$' OR 1=1 --$q$, 'price', 'asc')$$,
  'ok:0');

SELECT pg_temp.t('D12','deny','marketplace_applogin',1,
  'Buyer alice tries to set her order total directly', NULL,
  $$WITH u AS (UPDATE market.orders SET total_cents = 1 WHERE order_id = 1003 RETURNING 1) SELECT count(*) FROM u$$,
  'err:42501');

SELECT pg_temp.t('D13','deny','marketplace_adminlogin',7,
  'Admin tries to read password hashes', NULL,
  $$SELECT count(password_hash) FROM market.users$$,
  'err:42501');

SELECT pg_temp.t('D14','deny','marketplace_applogin',1,
  'App role tries to delete audit evidence', NULL,
  $$DELETE FROM audit.audit_events; SELECT 'done'$$,
  'err:42501');

SELECT pg_temp.t('D15','deny','marketplace_owner',NULL,
  'Even the owner cannot change audit evidence (append-only)', NULL,
  $$WITH u AS (UPDATE audit.audit_events SET outcome = 'denied' RETURNING 1) SELECT count(*) FROM u$$,
  'err:42501');

SELECT pg_temp.t('D16','deny','marketplace_applogin',NULL,
  'No user id set: app sees no orders (fails closed)', NULL,
  $$SELECT count(*) FROM market.orders$$,
  'ok:0');

SELECT pg_temp.t('D17','deny','marketplace_applogin',4,
  'Dave tries to read alice''s payment records', NULL,
  $$SELECT count(*) FROM market.payment_tokens WHERE order_id = 1001$$,
  'ok:0');

SELECT pg_temp.t('D18','deny','marketplace_applogin',2,
  'Seller bob tries to buy his own listing',
  $$INSERT INTO market.orders (buyer_id) VALUES (2)$$,
  $$WITH i AS (INSERT INTO market.order_items (order_id, listing_id, quantity)
               SELECT max(order_id), 101, 1 FROM market.orders RETURNING 1) SELECT count(*) FROM i$$,
  'err:23514');

SELECT pg_temp.t('D19','deny','marketplace_applogin',4,
  'Dave tries to review an item from an order that is not completed', NULL,
  $$WITH i AS (INSERT INTO market.reviews (order_item_id, reviewer_id, rating)
               SELECT order_item_id, 4, 1 FROM market.order_items WHERE order_id = 1002 RETURNING 1) SELECT count(*) FROM i$$,
  'err:23514');

SELECT pg_temp.t('D20','deny','marketplace_adminlogin',7,
  'Admin defne tries to log an action as auditor tyrone (forged blame)', NULL,
  $$WITH i AS (INSERT INTO market.account_actions (actor_id, target_user_id, action_type, reason)
               VALUES (8, 4, 'suspend', 'framed') RETURNING 1) SELECT count(*) FROM i$$,
  'err:42501');

SELECT pg_temp.t('D21','deny','marketplace_adminlogin',7,
  'Admin defne tries to approve evidence in tyrone''s name', NULL,
  $$WITH i AS (INSERT INTO audit.approved (event_id, approved_by)
               SELECT max(event_id), 8 FROM audit.audit_events
                WHERE event_id NOT IN (SELECT event_id FROM audit.approved) RETURNING 1) SELECT count(*) FROM i$$,
  'err:42501');

-- Remove the temporary test memberships
REVOKE marketplace_AppLogin, marketplace_SupportLogin, marketplace_AuditLogin, marketplace_AdminLogin FROM CURRENT_USER;

-- =====================================================================
-- RESULTS
-- =====================================================================
SELECT id, kind, identity, action, expected, observed, result
  FROM results ORDER BY seq;