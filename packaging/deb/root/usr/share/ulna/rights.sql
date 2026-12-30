GRANT SELECT ON ulna_users, ulna_devices, ulna_clients, ulna_radsec_clients, ulna_clients_version TO ulna;
GRANT SELECT, INSERT, UPDATE, DELETE ON ulna_sessions TO ulna;
GRANT SELECT, INSERT, UPDATE, DELETE ON ulna_users, ulna_devices, ulna_clients, ulna_radsec_clients TO "ulna-api";
GRANT SELECT, UPDATE ON ulna_clients_version TO "ulna-api";
GRANT SELECT, DELETE ON ulna_sessions TO "ulna-api";
