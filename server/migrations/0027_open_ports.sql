-- 0027_open_ports.sql

-- The ports an address answered on. Before, an address was only "alive", and nothing said which port
-- showed that when no web server came out of it.
ALTER TABLE discovered_live_ips ADD COLUMN IF NOT EXISTS open_ports INTEGER[] NOT NULL DEFAULT '{}';
