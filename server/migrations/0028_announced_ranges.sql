-- 0028_announced_ranges.sql

-- Where a range came from: empty for Amass itself, 'ripestat' for a range that RIPEstat listed for a
-- network Amass found. metabigor_network_ranges has this column already.
ALTER TABLE intel_network_ranges ADD COLUMN IF NOT EXISTS scan_type TEXT NOT NULL DEFAULT '';
