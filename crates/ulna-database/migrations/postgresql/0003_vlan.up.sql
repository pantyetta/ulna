-- Fails rather than keep authentications waiting behind this one.
SET LOCAL lock_timeout = '2s';
-- NULL leaves the choice to the switch or access point.
ALTER TABLE ulna_users ADD COLUMN vlan integer CHECK (vlan BETWEEN 1 AND 4094);
ALTER TABLE ulna_devices ADD COLUMN vlan integer CHECK (vlan BETWEEN 1 AND 4094);
