-- The name of a role is the name of the system user who may use it: PostgreSQL
-- asks the system who is there, so there are no passwords.
SELECT format('CREATE ROLE %I LOGIN', name)
FROM unnest(ARRAY['ulna', 'ulna-api', 'ulna-admin']) name
WHERE name NOT IN (SELECT rolname FROM pg_roles) \gexec
SELECT 'CREATE DATABASE radius'
WHERE NOT EXISTS (SELECT FROM pg_database WHERE datname = 'radius') \gexec
SELECT 'CREATE DATABASE "ulna-admin" OWNER "ulna-admin"'
WHERE NOT EXISTS (SELECT FROM pg_database WHERE datname = 'ulna-admin') \gexec
REVOKE CONNECT ON DATABASE radius, "ulna-admin" FROM PUBLIC;
GRANT CONNECT ON DATABASE radius TO ulna, "ulna-api";
