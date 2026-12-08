-- The isolate host on its runner that a container (an isolate) runs in, as the runner reports it
-- (ADR-0086 addendum 2026-12-08): the gateways limit the requests in flight to all isolates of one
-- host together. NULL for containers and from agents before it.
ALTER TABLE runner_containers ADD COLUMN isolate_host TEXT;
