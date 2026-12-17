CREATE TABLE run (
  id         bigserial PRIMARY KEY,
  started_at timestamptz NOT NULL DEFAULT now(),
  finished_at timestamptz,
  stats      jsonb NOT NULL DEFAULT '{}'
);
CREATE TABLE asset (
  host       text NOT NULL,
  ip         inet NOT NULL,
  port       int  NOT NULL CHECK (port BETWEEN 1 AND 65535),
  service    text,
  version    text,
  first_seen timestamptz NOT NULL DEFAULT now(),
  last_seen  timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (host, port)
);
CREATE TABLE finding (
  fingerprint text PRIMARY KEY,
  host        text NOT NULL,
  port        int  NOT NULL,
  path        text NOT NULL,
  issue_key   text NOT NULL,
  title       text NOT NULL,
  severity    text NOT NULL CHECK (severity IN ('info','low','medium','high','critical')),
  cvss        real NOT NULL,
  cves        text[] NOT NULL DEFAULT '{}',
  cwe         int,
  sources     text[] NOT NULL,
  evidence    text NOT NULL DEFAULT '',
  remediation text NOT NULL DEFAULT '',
  epss        real,
  kev         boolean NOT NULL DEFAULT false,
  priority    text CHECK (priority IN ('P1','P2','P3','P4')),
  score       real,
  status      text NOT NULL DEFAULT 'open' CHECK (status IN ('open','fixed')),
  first_seen  timestamptz NOT NULL DEFAULT now(),
  last_seen   timestamptz NOT NULL DEFAULT now(),
  last_run    bigint NOT NULL REFERENCES run(id),
  reopened    int NOT NULL DEFAULT 0
);
-- Report and dashboard queries: open findings by priority.
CREATE INDEX finding_open_priority ON finding (priority, score DESC) WHERE status = 'open';
