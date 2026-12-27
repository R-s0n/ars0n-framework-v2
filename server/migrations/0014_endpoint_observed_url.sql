-- 0014_endpoint_observed_url.sql: the address an endpoint was really seen at. The url column is the
-- canonical form used to merge spellings of one endpoint: it drops a trailing slash and every parameter
-- that is not part of the identity, and a server can answer 404 to that form while the endpoint is live.
-- Requests go to this column. It is empty on a row until the next consolidation, and url is used then.

ALTER TABLE consolidated_url_endpoints ADD COLUMN IF NOT EXISTS observed_url TEXT;
