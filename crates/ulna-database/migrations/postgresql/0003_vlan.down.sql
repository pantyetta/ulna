SET LOCAL lock_timeout = '2s';
ALTER TABLE ulna_users DROP COLUMN vlan;
ALTER TABLE ulna_devices DROP COLUMN vlan;
