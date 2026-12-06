-- PostgreSQL mirror of sqlite/0056_waiting_room.sql (ADR-0150).
-- Route waiting room configuration for traffic peaks (M12).
ALTER TABLE routes ADD COLUMN waiting_room TEXT COLLATE "C";
