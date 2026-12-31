-- Store certificate-search organization history and Investigate's confirmed reference domain
-- so ownership and priority can be computed purely from saved scan facts.
ALTER TABLE ctl_company_scans ADD COLUMN IF NOT EXISTS certificates JSONB;
ALTER TABLE investigate_scans ADD COLUMN IF NOT EXISTS confirmed JSONB;
