-- 004: Search performance indexes (JSONB GIN, dataset/agent composite) and Agent fleet metadata

CREATE INDEX IF NOT EXISTS events_doc_gin ON events USING gin (doc jsonb_path_ops);
CREATE INDEX IF NOT EXISTS events_dataset_ts ON events (dataset, ts DESC);
CREATE INDEX IF NOT EXISTS events_agent_ts ON events (agent_id, ts DESC);

ALTER TABLE agents ADD COLUMN IF NOT EXISTS ip_addresses text[] NOT NULL DEFAULT '{}';
ALTER TABLE agents ADD COLUMN IF NOT EXISTS agent_version text;
