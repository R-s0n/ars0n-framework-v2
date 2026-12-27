-- 0035_ai_keys_as_text.sql: an encrypted value is not JSON, so no AI provider key could be saved.

ALTER TABLE ai_api_keys
  ALTER COLUMN key_values TYPE TEXT
  USING CASE WHEN jsonb_typeof(to_jsonb(key_values)) = 'string'
             THEN to_jsonb(key_values) #>> '{}'
             ELSE key_values::text END;
