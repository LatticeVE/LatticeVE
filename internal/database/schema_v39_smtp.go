package database

const smtpSettingsSchemaV39 = `
CREATE TABLE IF NOT EXISTS latticeve.smtp_settings (
	singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
	enabled boolean NOT NULL DEFAULT false,
	host text NOT NULL DEFAULT '',
	port integer NOT NULL DEFAULT 587 CHECK (port >= 1 AND port <= 65535),
	tls_mode text NOT NULL DEFAULT 'starttls' CHECK (tls_mode IN ('starttls', 'tls', 'none')),
	username text NOT NULL DEFAULT '',
	password_enc bytea,
	from_address text NOT NULL DEFAULT '',
	from_name text NOT NULL DEFAULT 'LatticeVE',
	notify_invites boolean NOT NULL DEFAULT true,
	notify_alerts boolean NOT NULL DEFAULT true,
	alert_recipients text[] NOT NULL DEFAULT '{}',
	min_alert_severity text NOT NULL DEFAULT 'warning' CHECK (min_alert_severity IN ('info', 'warning', 'critical')),
	updated_at timestamptz NOT NULL DEFAULT clock_timestamp()
);`
