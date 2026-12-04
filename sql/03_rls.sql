-- =====================================================================
-- SCIA 340 Final Project: Secure Online Marketplace
-- 03_RLS.sql : Row Level Security 
--
-- Run as the admin login 
-- =====================================================================

SET ROLE marketplace_Owner; 
-- must make sure the owner still owns everything here
-- =====================================================================
-- setting current user
-- =====================================================================

CREATE OR REPLACE FUNCTION market.app_uid() RETURNS bigint
LANGUAGE sql STABLE AS $$
  SELECT NULLIF(current_setting('app.user_id',true), '')::bigint --dont want an empty value, causes crash
$$;
GRANT EXECUTE ON FUNCTION market.app_uid() TO Buyers, Sellers, SupportStaff, marketplace_Admin;

-- ---------------------------------------------------------------------
-- Listings: everyone can view live listings; sellers manage only their own
-- ------------------------------------------------------------------ ---
ALTER TABLE market.listings ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS buyerMarketListings ON market.listings;
CREATE POLICY buyerMarketListings ON market.listings
  FOR SELECT TO Buyers
  USING (status IN ('active', 'sold_out'));

DROP POLICY IF EXISTS sellerReadOwnListings ON market.listings;
CREATE POLICY sellerReadOwnListings ON market.listings
  FOR SELECT TO Sellers
  USING (seller_id = market.app_uid());

DROP POLICY IF EXISTS sellerCreateListings ON market.listings;
CREATE POLICY sellerCreateListings ON market.listings
  FOR INSERT TO Sellers
  WITH CHECK (seller_id = market.app_uid());

DROP POLICY IF EXISTS sellerUpdateOwnListings ON market.listings;
CREATE POLICY sellerUpdateOwnListings ON market.listings
  FOR UPDATE TO Sellers
  USING (seller_id = market.app_uid())
  WITH CHECK (seller_id = market.app_uid());
-- ---------------------------------------------------------------------
-- Orders
-- ---------------------------------------------------------------------
ALTER TABLE market.orders ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS buyerReadOwnOrders ON market.orders;
CREATE POLICY buyerReadOwnOrders ON market.orders
  FOR SELECT TO Buyers
  USING (buyer_id = market.app_uid());

DROP POLICY IF EXISTS buyerCreateOwnOrders ON market.orders;
CREATE POLICY buyerCreateOwnOrders ON market.orders
  FOR INSERT TO Buyers
  WITH CHECK (buyer_id = market.app_uid()); 
--This stops "alice" from creating a order with a false buyer ID and charging bob

DROP POLICY IF EXISTS supportReadAssignedOrders ON market.orders;
CREATE POLICY supportReadAssignedOrders ON market.orders
  FOR SELECT TO SupportStaff
  USING (EXISTS (SELECT 1 FROM market.support_cases c
                  WHERE c.order_id = orders.order_id
                    AND c.assigned_to = market.app_uid()));
-- ---------------------------------------------------------------------
-- Market Orders items
-- ---------------------------------------------------------------------
ALTER TABLE market.order_items ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS buyerReadOwnItems ON market.order_items;
CREATE POLICY buyerReadOwnItems ON market.order_items 
  FOR SELECT TO Buyers
  USING (EXISTS (SELECT 1 FROM market.orders o
                WHERE o.order_id = order_items.order_id
                  AND o.buyer_id = market.app_uid())); --someone from adding items to another users order


-- buyers add items only to their own orders
DROP POLICY IF EXISTS buyerAddOwnItems ON market.order_items;
CREATE POLICY buyerAddOwnItems ON market.order_items
  FOR INSERT TO Buyers
  WITH CHECK (EXISTS (SELECT 1 FROM market.orders o
                  WHERE o.order_id = order_items.order_id
                    AND o.buyer_id = market.app_uid()) );

--  buyers remove items only from their own orders
DROP POLICY IF EXISTS buyerRemoveOwnItems ON market.order_items;
CREATE POLICY buyerRemoveOwnItems ON market.order_items
  FOR DELETE TO Buyers
  USING (EXISTS (SELECT 1 FROM market.orders o
                  WHERE o.order_id = order_items.order_id
                    AND o.buyer_id = market.app_uid()));

-- sellers see the items they sold
DROP POLICY IF EXISTS sellerReadSoldItems ON market.order_items;
CREATE POLICY sellerReadSoldItems ON market.order_items
  FOR SELECT TO Sellers
  USING (seller_id = market.app_uid());

-- step 6: sellers update fulfillment on their own items
DROP POLICY IF EXISTS sellerUpdateSoldItems ON market.order_items;
CREATE POLICY sellerUpdateSoldItems ON market.order_items
  FOR UPDATE TO Sellers
  USING (seller_id = market.app_uid())
  WITH CHECK (seller_id = market.app_uid());

-- step 7: support sees items on their assigned cases
DROP POLICY IF EXISTS supportReadAssignedItems ON market.order_items;
CREATE POLICY supportReadAssignedItems ON market.order_items
  FOR SELECT TO SupportStaff
  USING (EXISTS (SELECT 1 FROM market.support_cases c
                  WHERE c.order_id = order_items.order_id
                    AND c.assigned_to = market.app_uid()));

ALTER TABLE market.messages ENABLE ROW LEVEL SECURITY;
--makes sure that only the people who are in the chat can read it, only send chats as yourself
DROP POLICY IF EXISTS participantsReadMessages ON market.messages;
CREATE POLICY participantsReadMessages ON market.messages
  FOR SELECT TO Buyers, Sellers
  USING (market.app_uid() IN (sender_id, recipient_id));

DROP POLICY IF EXISTS sendAsSelf ON market.messages;
CREATE POLICY sendAsSelf ON market.messages
  FOR INSERT TO Buyers, Sellers
  WITH CHECK (sender_id = market.app_uid());


-- ---------------------------------------------------------------------
-- Reviews/ make sure that buyer write and edit only thier own
-- ---------------------------------------------------------------------
ALTER TABLE market.reviews ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS reviewsPublicRead ON market.reviews;
CREATE POLICY reviewsPublicRead ON market.reviews
  FOR SELECT TO Buyers, Sellers
  USING (true);

  DROP POLICY IF EXISTS buyerWriteOwnReview ON market.reviews;
CREATE POLICY buyerWriteOwnReview ON market.reviews
  FOR INSERT TO Buyers
  WITH CHECK (reviewer_id = market.app_uid());

DROP POLICY IF EXISTS buyerEditOwnReview ON market.reviews;
CREATE POLICY buyerEditOwnReview ON market.reviews
  FOR UPDATE TO Buyers
  USING (reviewer_id = market.app_uid())
  WITH CHECK (reviewer_id = market.app_uid());

  -- ---------------------------------------------------------------------
-- Support cases: reporter/ assigned staff/ admins 
-- ---------------------------------------------------------------------
ALTER TABLE market.support_cases ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS reporterReadOwnCases ON market.support_cases;
CREATE POLICY reporterReadOwnCases ON market.support_cases
  FOR SELECT TO Buyers
  USING (reporter_id = market.app_uid());

DROP POLICY IF EXISTS reporterCreateCases ON market.support_cases;
CREATE POLICY reporterCreateCases ON market.support_cases
  FOR INSERT TO Buyers
  WITH CHECK (reporter_id = market.app_uid()
              AND (order_id IS NULL
                   OR EXISTS (SELECT 1 FROM market.orders o
                               WHERE o.order_id = support_cases.order_id
                                 AND o.buyer_id = market.app_uid())));

DROP POLICY IF EXISTS supportReadAssignedCases ON market.support_cases;
CREATE POLICY supportReadAssignedCases ON market.support_cases
  FOR SELECT TO SupportStaff
  USING (assigned_to = market.app_uid());

DROP POLICY IF EXISTS supportUpdateAssignedCases ON market.support_cases;
CREATE POLICY supportUpdateAssignedCases ON market.support_cases
  FOR UPDATE TO SupportStaff
  USING (assigned_to = market.app_uid())
  WITH CHECK (assigned_to = market.app_uid());

DROP POLICY IF EXISTS adminManageCases ON market.support_cases;
CREATE POLICY adminManageCases ON market.support_cases
  FOR ALL TO marketplace_Admin
  USING (true)
  WITH CHECK (true);

  ALTER TABLE market.profiles ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS profilesPublicRead ON market.profiles;
CREATE POLICY profilesPublicRead ON market.profiles
  FOR SELECT TO Buyers, Sellers, SupportStaff
  USING (true);

DROP POLICY IF EXISTS editOwnProfile ON market.profiles;
CREATE POLICY editOwnProfile ON market.profiles
  FOR UPDATE TO Buyers
  USING (user_id = market.app_uid())
  WITH CHECK (user_id = market.app_uid());

  ALTER TABLE market.payment_tokens ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS buyerReadOwnPayments ON market.payment_tokens;
CREATE POLICY buyerReadOwnPayments ON market.payment_tokens
  FOR SELECT TO Buyers
  USING (EXISTS (SELECT 1 FROM market.orders o
                  WHERE o.order_id = payment_tokens.order_id
                    AND o.buyer_id = market.app_uid()));

ALTER TABLE market.users ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS adminReadUsers ON market.users;
CREATE POLICY adminReadUsers ON market.users
  FOR SELECT TO marketplace_Admin
  USING (true);


--BACKUPS :)
DROP POLICY IF EXISTS backupReadAll ON market.listings;       CREATE POLICY backupReadAll ON market.listings       FOR SELECT TO marketplace_Backup USING (true);
DROP POLICY IF EXISTS backupReadAll ON market.orders;         CREATE POLICY backupReadAll ON market.orders         FOR SELECT TO marketplace_Backup USING (true);
DROP POLICY IF EXISTS backupReadAll ON market.order_items;    CREATE POLICY backupReadAll ON market.order_items    FOR SELECT TO marketplace_Backup USING (true);
DROP POLICY IF EXISTS backupReadAll ON market.messages;       CREATE POLICY backupReadAll ON market.messages       FOR SELECT TO marketplace_Backup USING (true);
DROP POLICY IF EXISTS backupReadAll ON market.reviews;        CREATE POLICY backupReadAll ON market.reviews        FOR SELECT TO marketplace_Backup USING (true);
DROP POLICY IF EXISTS backupReadAll ON market.support_cases;  CREATE POLICY backupReadAll ON market.support_cases  FOR SELECT TO marketplace_Backup USING (true);
DROP POLICY IF EXISTS backupReadAll ON market.profiles;       CREATE POLICY backupReadAll ON market.profiles       FOR SELECT TO marketplace_Backup USING (true);
DROP POLICY IF EXISTS backupReadAll ON market.payment_tokens; CREATE POLICY backupReadAll ON market.payment_tokens FOR SELECT TO marketplace_Backup USING (true);
DROP POLICY IF EXISTS backupReadAll ON market.users;          CREATE POLICY backupReadAll ON market.users          FOR SELECT TO marketplace_Backup USING (true);

CREATE OR REPLACE FUNCTION market.search_listings(p_text text, p_sort text, p_dir text)
RETURNS TABLE (listing_id bigint, title text, price_cents integer)
LANGUAGE plpgsql STABLE AS $$
DECLARE
  v_col text;
  v_dir text;
BEGIN
  v_col := CASE p_sort WHEN 'price'  THEN 'l.price_cents'
                       WHEN 'title'  THEN 'l.title'
                       WHEN 'newest' THEN 'l.created_at' END;
  v_dir := CASE lower(p_dir) WHEN 'asc' THEN 'ASC' WHEN 'desc' THEN 'DESC' END;
  IF v_col IS NULL OR v_dir IS NULL THEN
    RAISE EXCEPTION 'unsupported sort option' USING ERRCODE = '22023';
  END IF;
  RETURN QUERY EXECUTE format(
    'SELECT l.listing_id, l.title, l.price_cents
       FROM market.listings l
      WHERE l.status = ''active''
        AND ($1 IS NULL OR l.title ILIKE ''%%'' || $1 || ''%%'')
      ORDER BY %s %s, l.listing_id', v_col, v_dir)
    USING p_text;
END $$;
GRANT EXECUTE ON FUNCTION market.search_listings(text, text, text) TO Buyers, Sellers;

-- (stops an admin from blaming someone else for an action)
-- ---------------------------------------------------------------------
ALTER TABLE market.account_actions ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS adminRecordOwnActions ON market.account_actions;
CREATE POLICY adminRecordOwnActions ON market.account_actions
  FOR INSERT TO marketplace_Admin
  WITH CHECK (actor_id = market.app_uid()
              AND EXISTS (SELECT 1 FROM market.users u
                           WHERE u.user_id = market.app_uid()
                             AND u.account_type = 'admin'
                             AND u.status = 'active'));

DROP POLICY IF EXISTS adminReadActions ON market.account_actions;
CREATE POLICY adminReadActions ON market.account_actions
  FOR SELECT TO marketplace_Admin
  USING (true);

DROP POLICY IF EXISTS auditorReadActions ON market.account_actions;
CREATE POLICY auditorReadActions ON market.account_actions
  FOR SELECT TO marketplace_Auditor
  USING (true);

DROP POLICY IF EXISTS backupReadAll ON market.account_actions;
CREATE POLICY backupReadAll ON market.account_actions
  FOR SELECT TO marketplace_Backup
  USING (true);

-- ---------------------------------------------------------------------
-- Approved evidence: admins can only approve as themselves
-- ---------------------------------------------------------------------
ALTER TABLE audit.approved ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS adminApproveAsSelf ON audit.approved;
CREATE POLICY adminApproveAsSelf ON audit.approved
  FOR INSERT TO marketplace_Admin
  WITH CHECK (approved_by = market.app_uid());

DROP POLICY IF EXISTS adminReadApproved ON audit.approved;
CREATE POLICY adminReadApproved ON audit.approved
  FOR SELECT TO marketplace_Admin
  USING (true);

DROP POLICY IF EXISTS auditorReadApproved ON audit.approved;
CREATE POLICY auditorReadApproved ON audit.approved
  FOR SELECT TO marketplace_Auditor
  USING (true);

DROP POLICY IF EXISTS backupReadAll ON audit.approved;
CREATE POLICY backupReadAll ON audit.approved
  FOR SELECT TO marketplace_Backup
  USING (true);
  RESET ROLE;