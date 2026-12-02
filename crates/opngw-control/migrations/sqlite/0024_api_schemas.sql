-- OpenAPI request validation (M5): document and mode per API (JSON of ApiSchema), part of the draft.
ALTER TABLE apis ADD COLUMN schema TEXT;
