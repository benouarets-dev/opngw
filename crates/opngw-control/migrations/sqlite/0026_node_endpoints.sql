-- Edge listener address a gateway reports (edges forward to it, PLAN §6.1).
ALTER TABLE nodes ADD COLUMN edge_endpoint TEXT;
