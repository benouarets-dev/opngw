-- PostgreSQL mirror of sqlite/0084_app_login_surface.sql (ADR-0150).
-- App sign-ins on the platform surface (ADR-0078): like browser sessions (ADR-0017), an app
-- session is valid only on the surface whose console approved it.
ALTER TABLE app_logins ADD COLUMN surface TEXT COLLATE "C" NOT NULL DEFAULT 'tenant';
