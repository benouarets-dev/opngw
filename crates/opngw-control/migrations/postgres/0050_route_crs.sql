-- PostgreSQL mirror of sqlite/0050_route_crs.sql (ADR-0150).
ALTER TABLE routes ADD COLUMN crs TEXT COLLATE "C";
