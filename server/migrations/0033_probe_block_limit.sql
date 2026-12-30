-- The limit of deliberate blocks was lower than what the firewall tests need, and it switched off the load
-- tests. Saved settings hold the old numbers, so the ones nobody chose are replaced by the new ones.
UPDATE waf_probe_configs
SET config = jsonb_set(config, '{global,trip_budget}', CASE config->>'preset' WHEN 'thorough' THEN '80'::jsonb ELSE '40'::jsonb END)
WHERE (config->>'preset' = 'standard' AND config->'global'->>'trip_budget' = '4')
   OR (config->>'preset' = 'thorough' AND config->'global'->>'trip_budget' = '12');
