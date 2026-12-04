-- =====================================================================
-- SCIA 340 Final Project: Secure Online Marketplace
-- 02_schema.sql : Roles, Ownership, and privs 
--
-- Run as the MIGRATION/OWNER role (never as the application role).
-- Roles, grants and RLS policies come in later files (02_roles.sql,
-- 03_rls.sql). This file is intentionally RLS-ready: every user-scoped
-- table carries the owner/participant column its policy will need.
-- All data is synthetic. Target: PostgreSQL 14+.
-- =====================================================================



 
DO $$
BEGIN 
   IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'marketplace_admin') THEN
	CREATE ROLE marketplace_Admin NOLOGIN;
   END IF;
END $$;
DO $$

BEGIN 
   IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'marketplace_owner') THEN
	CREATE ROLE marketplace_Owner NOLOGIN;
   END IF;
END $$;

DO $$
BEGIN 
   IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'marketplace_backup') THEN
	CREATE ROLE marketplace_Backup NOLOGIN;
   END IF;
END $$;

DO $$
BEGIN 
   IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'marketplace_auditor') THEN
	CREATE ROLE marketplace_Auditor NOLOGIN;
   END IF;
END $$;

DO $$
BEGIN 
   IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'buyers') THEN
	CREATE ROLE Buyers NOLOGIN;
   END IF;
END $$;

DO $$
BEGIN 
   IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'sellers') THEN
	CREATE ROLE Sellers NOLOGIN;
   END IF;
END $$;

DO $$
BEGIN 
   IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'supportstaff') THEN
	CREATE ROLE SupportStaff NOLOGIN;
   END IF;
END $$;

GRANT Marketplace_Owner TO CURRENT_USER;
-- schemas to alter the ownership of tables from "admin" to "marketplace_owner"
ALTER SCHEMA market OWNER TO Marketplace_Owner;
ALTER SCHEMA audit OWNER TO Marketplace_Owner;
-- table alterations
ALTER TABLE market.users           OWNER TO marketplace_Owner;
ALTER TABLE market.profiles        OWNER TO marketplace_Owner;
ALTER TABLE market.categories      OWNER TO marketplace_Owner;
ALTER TABLE market.listings        OWNER TO marketplace_Owner;
ALTER TABLE market.orders          OWNER TO marketplace_Owner;
ALTER TABLE market.order_items     OWNER TO marketplace_Owner;
ALTER TABLE market.payment_tokens  OWNER TO marketplace_Owner;
ALTER TABLE market.messages        OWNER TO marketplace_Owner;
ALTER TABLE market.reviews         OWNER TO marketplace_Owner;
ALTER TABLE market.support_cases   OWNER TO marketplace_Owner;
ALTER TABLE market.account_actions OWNER TO marketplace_Owner;
ALTER TABLE audit.audit_events     OWNER TO marketplace_Owner;
ALTER TABLE audit.approved OWNER TO marketplace_Owner;
-- trigger functions
ALTER FUNCTION market.touch_updated_at()            OWNER TO Marketplace_Owner;
ALTER FUNCTION market.listings_check_seller()       OWNER TO Marketplace_Owner;
ALTER FUNCTION market.order_items_guard()           OWNER TO Marketplace_Owner;
ALTER FUNCTION market.order_items_recompute_total() OWNER TO Marketplace_Owner;
ALTER FUNCTION market.orders_guard()                OWNER TO Marketplace_Owner;
ALTER FUNCTION market.reviews_guard()               OWNER TO Marketplace_Owner;
ALTER FUNCTION market.cases_check_assignee()        OWNER TO Marketplace_Owner;
ALTER FUNCTION market.account_actions_audit()       OWNER TO Marketplace_Owner;
ALTER FUNCTION audit.deny_modification()            OWNER TO Marketplace_Owner;

DO $$
BEGIN 
   IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'marketplace_applogin') THEN
	CREATE ROLE marketplace_AppLogin LOGIN;
   END IF;
END $$;
GRANT Buyers, Sellers TO marketplace_AppLogin;
DO $$
BEGIN 
   IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'marketplace_supportlogin') THEN
	CREATE ROLE marketplace_SupportLogin LOGIN;
   END IF;
END $$;
GRANT SupportStaff TO marketplace_SupportLogin;
DO $$
BEGIN 
   IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'marketplace_auditlogin') THEN
	CREATE ROLE marketplace_auditLogin LOGIN;
   END IF;
END $$;
GRANT marketplace_Auditor TO marketplace_AuditLogin;
DO $$
BEGIN 
   IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'marketplace_adminlogin') THEN
	CREATE ROLE marketplace_AdminLogin LOGIN;
   END IF;
END $$;
GRANT marketplace_Admin TO marketplace_AdminLogin;
DO $$
BEGIN 
   IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'marketplace_backuplogin') THEN
	CREATE ROLE marketplace_BackupLogin LOGIN;
   END IF;
END $$;
GRANT marketplace_Backup TO marketplace_BackupLogin;
DO $$
BEGIN 
   IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'marketplace_migrator') THEN
	CREATE ROLE marketplace_Migrator LOGIN NOINHERIT;
   END IF;
END $$;
GRANT marketplace_Owner TO marketplace_Migrator;
DO $$
BEGIN 
   IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'marketplace_breakglass') THEN
	CREATE ROLE marketplace_BreakGlass NOLOGIN NOINHERIT;
   END IF;
END $$;
GRANT marketplace_Owner TO marketplace_BreakGlass;
REVOKE ALL ON DATABASE marketplace FROM PUBLIC;
GRANT CONNECT ON DATABASE marketplace TO marketplace_Applogin; 
GRANT CONNECT ON DATABASE marketplace TO marketplace_SupportLogin;
GRANT CONNECT ON DATABASE marketplace TO marketplace_AuditLogin;
GRANT CONNECT ON DATABASE marketplace TO marketplace_AdminLogin;
GRANT CONNECT ON DATABASE marketplace TO marketplace_BackupLogin;
GRANT CONNECT ON DATABASE marketplace TO marketplace_Migrator;
GRANT USAGE ON SCHEMA market TO Buyers, Sellers, SupportStaff,
      marketplace_Admin, marketplace_Auditor, marketplace_Backup;
GRANT USAGE ON SCHEMA audit TO marketplace_Auditor, marketplace_Backup, marketplace_Admin;
GRANT SELECT ON ALL TABLES IN SCHEMA market, audit TO marketplace_Backup;
GRANT SELECT ON ALL SEQUENCES IN SCHEMA market, audit TO marketplace_Backup;

REVOKE EXECUTE ON ALL FUNCTIONS IN SCHEMA market, audit FROM PUBLIC;

ALTER DEFAULT PRIVILEGES FOR ROLE marketplace_Owner
  REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
ALTER DEFAULT PRIVILEGES FOR ROLE marketplace_Owner IN SCHEMA market, audit
  GRANT SELECT ON TABLES TO marketplace_Backup;
-- ---------------------------------------------------------------------
-- Buyers
-- ---------------------------------------------------------------------
GRANT SELECT ON market.categories, market.listings, market.payment_tokens TO Buyers;
GRANT SELECT, UPDATE (display_name, bio) ON market.profiles TO Buyers;
GRANT SELECT, INSERT (buyer_id) ON market.orders TO Buyers;
GRANT SELECT, INSERT (order_id, listing_id, quantity), DELETE ON market.order_items TO Buyers;
GRANT SELECT, INSERT (sender_id, recipient_id, listing_id, body) ON market.messages TO Buyers;
GRANT SELECT, INSERT (order_item_id, reviewer_id, rating, body), UPDATE (rating, body) ON market.reviews TO Buyers;
GRANT SELECT, INSERT (reporter_id, order_id, subject, description) ON market.support_cases TO Buyers;
-- ---------------------------------------------------------------------
-- Sellers
-- ---------------------------------------------------------------------
GRANT SELECT,
      INSERT (seller_id, category_id, title, description, price_cents, stock, status),
      UPDATE (category_id, title, description, price_cents, stock, status)
      ON market.listings TO Sellers;
GRANT SELECT, UPDATE (fulfillment_status) ON market.order_items TO Sellers;
GRANT SELECT, INSERT (sender_id, recipient_id, listing_id, body) ON market.messages TO Sellers;

-- ---------------------------------------------------------------------
-- Support Staff
-- ---------------------------------------------------------------------
GRANT SELECT, UPDATE (status, resolved_at) ON market.support_cases TO SupportStaff;
GRANT SELECT ON market.orders, market.order_items, market.profiles TO SupportStaff;

-- ---------------------------------------------------------------------
-- Auditor
-- ---------------------------------------------------------------------
GRANT SELECT ON audit.audit_events, audit.approved, market.account_actions TO marketplace_Auditor;

-- ---------------------------------------------------------------------
-- Admin
-- ---------------------------------------------------------------------
GRANT SELECT, INSERT, UPDATE ON market.categories TO marketplace_Admin;
GRANT SELECT (user_id, email, account_type, is_seller, status,
              failed_login_count, created_at, updated_at)
      ON market.users TO marketplace_Admin;
GRANT SELECT, INSERT (actor_id, target_user_id, action_type, reason)
      ON market.account_actions TO marketplace_Admin;
GRANT SELECT, UPDATE (assigned_to, status) ON market.support_cases TO marketplace_Admin;
GRANT SELECT, INSERT (event_id, approved_by) ON audit.approved TO marketplace_Admin;
GRANT SELECT ON audit.audit_events TO marketplace_Admin;
RESET ROLE; 