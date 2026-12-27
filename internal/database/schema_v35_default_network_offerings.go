package database

// defaultNetworkOfferingsSchemaV35 seeds default global network offerings so
// fresh installations can create routed and L2 project networks immediately.
const defaultNetworkOfferingsSchemaV35 = `
INSERT INTO latticeve.network_offerings (
	id, name, topology, ipv4_enabled, ipv6_enabled, dhcp4_enabled, dhcp6_enabled, ra_enabled, state
) VALUES
	('b1000000-0000-4000-8000-000000000001', 'default-routed', 'routed', true, false, true, false, false, 'enabled'),
	('b1000000-0000-4000-8000-000000000002', 'default-l2', 'l2', true, false, false, false, false, 'enabled')
ON CONFLICT DO NOTHING;
`
