\set ON_ERROR_STOP on
\pset tuples_only on
\pset format unaligned

\if :{?approved_role}
\else
  \echo 'approved_role is required'
  SELECT 1 / 0;
\endif
\set approved_role_literal :'approved_role'

BEGIN TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY;
SET LOCAL search_path = pg_catalog;
SET LOCAL statement_timeout = '30s';

WITH expected AS (
    SELECT :approved_role_literal::name AS role_name
), role_state AS (
    SELECT r.*
    FROM pg_roles r
    JOIN expected e ON e.role_name = r.rolname
), target AS (
    SELECT c.oid
    FROM pg_class c
    JOIN pg_namespace n ON n.oid = c.relnamespace
    WHERE n.nspname = 'supabase_migrations'
      AND c.relname = 'schema_migrations'
      AND c.relkind IN ('r', 'p')
), checks AS (
    SELECT
      EXISTS (SELECT 1 FROM role_state) AS role_exists,
      (SELECT rolsuper IS FALSE AND rolbypassrls IS FALSE
              AND rolcreatedb IS FALSE AND rolcreaterole IS FALSE
              AND rolreplication IS FALSE AND rolinherit IS FALSE
              AND rolcanlogin IS TRUE
       FROM role_state) AS role_flags,
      (session_user = (SELECT role_name::text FROM expected)
       AND current_user = (SELECT role_name::text FROM expected)) AS identity_matches,
      NOT EXISTS (
        SELECT 1 FROM pg_auth_members m, role_state r
        WHERE m.member = r.oid
      ) AS no_role_memberships,
      EXISTS (SELECT 1 FROM target) AS target_exists,
      EXISTS (
        SELECT 1
        FROM target t
        JOIN pg_attribute a ON a.attrelid = t.oid
        WHERE a.attname = 'version' AND a.attnum > 0
          AND NOT a.attisdropped AND a.attnotnull
      ) AS version_is_not_null,
      (SELECT has_schema_privilege(role_name, 'supabase_migrations', 'USAGE')
       FROM expected) AS target_schema_usage,
      NOT EXISTS (
        SELECT 1 FROM target t, expected e
        WHERE has_table_privilege(e.role_name, t.oid, 'SELECT')
           OR has_table_privilege(e.role_name, t.oid, 'INSERT')
           OR has_table_privilege(e.role_name, t.oid, 'UPDATE')
           OR has_table_privilege(e.role_name, t.oid, 'DELETE')
           OR has_table_privilege(e.role_name, t.oid, 'TRUNCATE')
           OR has_table_privilege(e.role_name, t.oid, 'REFERENCES')
           OR has_table_privilege(e.role_name, t.oid, 'TRIGGER')
           OR has_table_privilege(e.role_name, t.oid, 'MAINTAIN')
      ) AS no_table_level_privileges,
      (SELECT has_column_privilege(role_name, t.oid, 'version', 'SELECT')
              AND has_column_privilege(role_name, t.oid, 'name', 'SELECT')
              AND NOT has_column_privilege(role_name, t.oid, 'version', 'SELECT WITH GRANT OPTION')
              AND NOT has_column_privilege(role_name, t.oid, 'name', 'SELECT WITH GRANT OPTION')
       FROM target t, expected) AS approved_column_reads,
      NOT EXISTS (
        SELECT 1
        FROM target t
        JOIN pg_attribute a ON a.attrelid = t.oid
        CROSS JOIN expected e
        WHERE a.attnum > 0 AND NOT a.attisdropped
          AND a.attname NOT IN ('version', 'name')
          AND has_column_privilege(e.role_name, t.oid, a.attnum, 'SELECT')
      ) AS no_other_column_reads,
      NOT EXISTS (
        SELECT 1 FROM target t, expected e
        WHERE has_any_column_privilege(e.role_name, t.oid, 'INSERT')
           OR has_any_column_privilege(e.role_name, t.oid, 'UPDATE')
           OR has_any_column_privilege(e.role_name, t.oid, 'REFERENCES')
      ) AS no_column_writes,
      NOT EXISTS (
        SELECT 1
        FROM pg_class c
        JOIN pg_namespace n ON n.oid = c.relnamespace
        CROSS JOIN expected e
        WHERE c.relkind IN ('r', 'p', 'v', 'm', 'f')
          AND n.nspname NOT IN ('pg_catalog', 'information_schema', 'pg_toast')
          AND NOT (n.nspname = 'supabase_migrations'
                   AND c.relname = 'schema_migrations')
          AND (has_table_privilege(e.role_name, c.oid, 'SELECT')
            OR has_table_privilege(e.role_name, c.oid, 'INSERT')
            OR has_table_privilege(e.role_name, c.oid, 'UPDATE')
            OR has_table_privilege(e.role_name, c.oid, 'DELETE')
            OR has_table_privilege(e.role_name, c.oid, 'TRUNCATE')
            OR has_table_privilege(e.role_name, c.oid, 'REFERENCES')
            OR has_table_privilege(e.role_name, c.oid, 'TRIGGER')
            OR has_table_privilege(e.role_name, c.oid, 'MAINTAIN'))
      ) AS no_other_relation_access,
      NOT EXISTS (
        SELECT 1
        FROM pg_class c
        JOIN pg_namespace n ON n.oid = c.relnamespace
        JOIN pg_attribute a ON a.attrelid = c.oid
        CROSS JOIN expected e
        WHERE c.relkind IN ('r', 'p', 'v', 'm', 'f')
          AND n.nspname NOT IN ('pg_catalog', 'information_schema', 'pg_toast')
          AND NOT (n.nspname = 'supabase_migrations'
                   AND c.relname = 'schema_migrations')
          AND a.attnum > 0
          AND NOT a.attisdropped
          AND (has_column_privilege(e.role_name, c.oid, a.attnum, 'SELECT')
            OR has_column_privilege(e.role_name, c.oid, a.attnum, 'INSERT')
            OR has_column_privilege(e.role_name, c.oid, a.attnum, 'UPDATE')
            OR has_column_privilege(e.role_name, c.oid, a.attnum, 'REFERENCES'))
      ) AS no_other_relation_column_privileges,
      NOT EXISTS (
        SELECT 1
        FROM pg_namespace n, expected e
        WHERE n.nspname NOT IN ('pg_catalog', 'information_schema', 'pg_toast',
                                'supabase_migrations')
          AND has_schema_privilege(e.role_name, n.oid, 'CREATE')
      ) AS no_other_schema_create,
      NOT EXISTS (
        SELECT 1
        FROM pg_class c
        JOIN pg_namespace n ON n.oid = c.relnamespace
        CROSS JOIN expected e
        WHERE c.relkind = 'S'
          AND n.nspname NOT IN ('pg_catalog', 'information_schema', 'pg_toast')
          AND (has_sequence_privilege(e.role_name, c.oid, 'USAGE')
            OR has_sequence_privilege(e.role_name, c.oid, 'SELECT')
            OR has_sequence_privilege(e.role_name, c.oid, 'UPDATE'))
      ) AS no_other_sequence_privileges,
      NOT EXISTS (
        SELECT 1
        FROM pg_largeobject_metadata m
        CROSS JOIN expected e
        CROSS JOIN role_state r
        CROSS JOIN LATERAL aclexplode(
          COALESCE(m.lomacl, acldefault('L', m.lomowner))
        ) a
        WHERE a.grantee IN (0, r.oid)
          AND a.privilege_type IN ('SELECT', 'UPDATE')
      ) AS no_large_object_privileges,
      (SELECT NOT has_schema_privilege(role_name, 'supabase_migrations', 'CREATE')
       FROM expected) AS no_target_schema_create,
      NOT EXISTS (
        SELECT 1
        FROM pg_proc p
        JOIN pg_namespace n ON n.oid = p.pronamespace
        CROSS JOIN expected e
        WHERE n.nspname NOT IN ('pg_catalog', 'information_schema', 'pg_toast')
          AND p.prosecdef
          AND has_function_privilege(e.role_name, p.oid, 'EXECUTE')
      ) AS no_application_security_definer_calls
)
SELECT checks.*,
       role_exists AND role_flags AND identity_matches AND no_role_memberships
       AND target_exists AND version_is_not_null AND target_schema_usage
       AND no_table_level_privileges
       AND approved_column_reads AND no_other_column_reads AND no_column_writes
       AND no_other_relation_access AND no_other_relation_column_privileges AND no_other_schema_create
       AND no_other_sequence_privileges AND no_large_object_privileges
       AND no_target_schema_create
       AND no_application_security_definer_calls AS access_approved
FROM checks
\gset

\echo metadata_role_guard checks role_exists=:role_exists role_flags=:role_flags identity=:identity_matches memberships=:no_role_memberships target=:target_exists version_not_null=:version_is_not_null schema_usage=:target_schema_usage table_privileges=:no_table_level_privileges approved_columns=:approved_column_reads other_columns=:no_other_column_reads writes=:no_column_writes other_relations=:no_other_relation_access other_column_privileges=:no_other_relation_column_privileges schema_create=:no_other_schema_create sequence_privileges=:no_other_sequence_privileges large_objects=:no_large_object_privileges target_schema_create=:no_target_schema_create security_definer_functions=:no_application_security_definer_calls
SELECT CASE WHEN :'access_approved'::boolean THEN 1 ELSE 1 / 0 END AS access_approved;
\echo 'metadata_role_guard=PASS'

SELECT json_build_object(
         'migration_count', count(version),
         'migrations', COALESCE(
           json_agg(
             json_build_object('version', version, 'name', name)
             ORDER BY version, name
           ),
           '[]'::json
         )
       )::text
FROM supabase_migrations.schema_migrations;

COMMIT;
