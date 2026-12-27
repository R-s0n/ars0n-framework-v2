-- 0002_fk_integrity_cleanup.sql
-- Sweeps orphaned child rows and enforces ON DELETE CASCADE foreign keys on the 8 child tables
-- that previously lacked parent FKs. Because dbBundle.go discovers exportable/importable child
-- tables via the PostgreSQL FK graph, adding these FKs also restores all 8 tables to v2 .rs0n
-- database bundle exports and imports automatically.

-- 1. Amass child tables -> amass_scans(scan_id)
DELETE FROM dns_records c
WHERE NOT EXISTS (SELECT 1 FROM amass_scans p WHERE p.scan_id = c.scan_id);

DO $$
BEGIN
	IF NOT EXISTS (
		SELECT 1 FROM pg_constraint
		WHERE conname = 'fk_dns_records_scan_id'
		  AND conrelid = 'dns_records'::regclass
	) THEN
		ALTER TABLE dns_records
			ADD CONSTRAINT fk_dns_records_scan_id
			FOREIGN KEY (scan_id) REFERENCES amass_scans(scan_id) ON DELETE CASCADE;
	END IF;
END $$;

DELETE FROM ips c
WHERE NOT EXISTS (SELECT 1 FROM amass_scans p WHERE p.scan_id = c.scan_id);

DO $$
BEGIN
	IF NOT EXISTS (
		SELECT 1 FROM pg_constraint
		WHERE conname = 'fk_ips_scan_id'
		  AND conrelid = 'ips'::regclass
	) THEN
		ALTER TABLE ips
			ADD CONSTRAINT fk_ips_scan_id
			FOREIGN KEY (scan_id) REFERENCES amass_scans(scan_id) ON DELETE CASCADE;
	END IF;
END $$;

DELETE FROM subdomains c
WHERE NOT EXISTS (SELECT 1 FROM amass_scans p WHERE p.scan_id = c.scan_id);

DO $$
BEGIN
	IF NOT EXISTS (
		SELECT 1 FROM pg_constraint
		WHERE conname = 'fk_subdomains_scan_id'
		  AND conrelid = 'subdomains'::regclass
	) THEN
		ALTER TABLE subdomains
			ADD CONSTRAINT fk_subdomains_scan_id
			FOREIGN KEY (scan_id) REFERENCES amass_scans(scan_id) ON DELETE CASCADE;
	END IF;
END $$;

DELETE FROM asns c
WHERE NOT EXISTS (SELECT 1 FROM amass_scans p WHERE p.scan_id = c.scan_id);

DO $$
BEGIN
	IF NOT EXISTS (
		SELECT 1 FROM pg_constraint
		WHERE conname = 'fk_asns_scan_id'
		  AND conrelid = 'asns'::regclass
	) THEN
		ALTER TABLE asns
			ADD CONSTRAINT fk_asns_scan_id
			FOREIGN KEY (scan_id) REFERENCES amass_scans(scan_id) ON DELETE CASCADE;
	END IF;
END $$;

DELETE FROM subnets c
WHERE NOT EXISTS (SELECT 1 FROM amass_scans p WHERE p.scan_id = c.scan_id);

DO $$
BEGIN
	IF NOT EXISTS (
		SELECT 1 FROM pg_constraint
		WHERE conname = 'fk_subnets_scan_id'
		  AND conrelid = 'subnets'::regclass
	) THEN
		ALTER TABLE subnets
			ADD CONSTRAINT fk_subnets_scan_id
			FOREIGN KEY (scan_id) REFERENCES amass_scans(scan_id) ON DELETE CASCADE;
	END IF;
END $$;

-- 2. Metabigor child tables -> metabigor_company_scans(scan_id)
DELETE FROM metabigor_asn_data c
WHERE NOT EXISTS (SELECT 1 FROM metabigor_company_scans p WHERE p.scan_id = c.scan_id);

DO $$
BEGIN
	IF NOT EXISTS (
		SELECT 1 FROM pg_constraint
		WHERE conname = 'fk_metabigor_asn_data_scan_id'
		  AND conrelid = 'metabigor_asn_data'::regclass
	) THEN
		ALTER TABLE metabigor_asn_data
			ADD CONSTRAINT fk_metabigor_asn_data_scan_id
			FOREIGN KEY (scan_id) REFERENCES metabigor_company_scans(scan_id) ON DELETE CASCADE;
	END IF;
END $$;

DELETE FROM metabigor_ip_intelligence c
WHERE NOT EXISTS (SELECT 1 FROM metabigor_company_scans p WHERE p.scan_id = c.scan_id);

DO $$
BEGIN
	IF NOT EXISTS (
		SELECT 1 FROM pg_constraint
		WHERE conname = 'fk_metabigor_ip_intelligence_scan_id'
		  AND conrelid = 'metabigor_ip_intelligence'::regclass
	) THEN
		ALTER TABLE metabigor_ip_intelligence
			ADD CONSTRAINT fk_metabigor_ip_intelligence_scan_id
			FOREIGN KEY (scan_id) REFERENCES metabigor_company_scans(scan_id) ON DELETE CASCADE;
	END IF;
END $$;

-- 3. Endpoint validation queue -> endpoint_validation_scans(scan_id)
DELETE FROM endpoint_validation_queue c
WHERE NOT EXISTS (SELECT 1 FROM endpoint_validation_scans p WHERE p.scan_id = c.scan_id);

DO $$
BEGIN
	IF NOT EXISTS (
		SELECT 1 FROM pg_constraint
		WHERE conname = 'fk_endpoint_validation_queue_scan_id'
		  AND conrelid = 'endpoint_validation_queue'::regclass
	) THEN
		ALTER TABLE endpoint_validation_queue
			ADD CONSTRAINT fk_endpoint_validation_queue_scan_id
			FOREIGN KEY (scan_id) REFERENCES endpoint_validation_scans(scan_id) ON DELETE CASCADE;
	END IF;
END $$;
