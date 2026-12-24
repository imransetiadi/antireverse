-- Slice 59: a scanner Campaign sends up to 800 requests (300 before), so its request log holds up to 840 rows (320
-- before) and a Finding may name any of them. Runs once, as the owner of the database, inside one transaction.

ALTER TABLE campaign_requests DROP CONSTRAINT campaign_requests_seq_check;
ALTER TABLE campaign_requests ADD CONSTRAINT campaign_requests_seq_check CHECK (seq BETWEEN 1 AND 840);
ALTER TABLE campaign_findings DROP CONSTRAINT campaign_findings_request_seq_check;
ALTER TABLE campaign_findings ADD CONSTRAINT campaign_findings_request_seq_check CHECK (request_seq BETWEEN 1 AND 840);
