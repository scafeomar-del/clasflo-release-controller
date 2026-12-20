"""Exercise metadata-login role boundaries against isolated synthetic PostgreSQL."""

import os
import subprocess
import uuid
from pathlib import Path


ROOT = Path(__file__).resolve().parent
GUARD = (ROOT / "schema_reader_metadata_access_guard.sql").read_text()
CONTAINER = os.environ.get("PREFLIGHT_TEST_CONTAINER", "")
DB = "metadata_guard_" + uuid.uuid4().hex[:10]
ROLE = "metadata_reader_" + uuid.uuid4().hex[:10]
GROUP = "metadata_escalation_" + uuid.uuid4().hex[:10]
SUPER = "metadata_superuser_" + uuid.uuid4().hex[:10]
SOCKET = os.environ.get("CLASFLO_TEST_PGHOST", "")
PORT = os.environ.get("CLASFLO_TEST_PGPORT", "5432")


def psql(role, database, sql, *, expected_success=True, approved_role=None):
    command = ["psql", "-X", "-U", role, "-d", database, "-v", "ON_ERROR_STOP=1"]
    if approved_role is not None:
        command.extend(["-v", f"approved_role={approved_role}"])
    if SOCKET:
        command.extend(["-h", SOCKET, "-p", PORT])
    elif CONTAINER:
        command = ["docker", "exec", "-i", CONTAINER, *command]
    else:
        raise RuntimeError("Isolated synthetic PostgreSQL test target is not configured")
    result = subprocess.run(command, input=sql, text=True, capture_output=True, timeout=60)
    output = result.stdout + result.stderr
    if (result.returncode == 0) != expected_success:
        raise RuntimeError("Synthetic access regression had an unexpected outcome: " + output)
    return output


def admin(sql, database="postgres", *, expected_success=True):
    return psql("postgres", database, sql, expected_success=expected_success)


def guard(*, expected_role=ROLE, expected_success=True, login=ROLE):
    return psql(login, DB, GUARD, expected_success=expected_success,
                approved_role=expected_role)


def main():
    created = []
    try:
        admin(f"CREATE ROLE {ROLE} LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOINHERIT;")
        created.append(ROLE)
        admin(f"CREATE ROLE {GROUP} NOLOGIN NOSUPERUSER NOBYPASSRLS;")
        created.append(GROUP)
        admin(f"CREATE ROLE {SUPER} LOGIN SUPERUSER;")
        created.append(SUPER)
        admin(f"CREATE DATABASE {DB};")
        admin("REVOKE CREATE ON SCHEMA public FROM PUBLIC;", DB)
        admin("CREATE SCHEMA supabase_migrations;", DB)
        admin("CREATE TABLE supabase_migrations.schema_migrations(version text NOT NULL, name text, statements text);", DB)
        admin("CREATE TABLE public.synthetic_student_data(secret text);", DB)
        admin("INSERT INTO supabase_migrations.schema_migrations VALUES ('fixture-v1','synthetic-only','do-not-return');", DB)
        admin("INSERT INTO public.synthetic_student_data VALUES ('synthetic-student-sentinel');", DB)
        admin(f"GRANT USAGE ON SCHEMA supabase_migrations TO {ROLE};", DB)
        admin(f"GRANT SELECT(version,name) ON supabase_migrations.schema_migrations TO {ROLE};", DB)

        output = guard()
        if "metadata_role_guard=PASS" not in output:
            raise RuntimeError("Approved synthetic role did not pass the metadata guard")
        if "do-not-return" in output or "synthetic-student-sentinel" in output:
            raise RuntimeError("Guard output exposed a forbidden synthetic column")
        if "fixture-v1" not in output or "synthetic-only" not in output:
            raise RuntimeError("Guard output omitted the permitted metadata columns")
        print("PASS metadata-only role sees only version/name")

        guard(expected_role="postgres", expected_success=False)
        print("PASS wrong authenticated login is rejected")

        admin(f"GRANT SELECT ON public.synthetic_student_data TO {ROLE};", DB)
        guard(expected_success=False)
        admin(f"REVOKE SELECT ON public.synthetic_student_data FROM {ROLE};", DB)
        print("PASS student/application relation privilege is rejected")

        for privilege in ("SELECT", "INSERT", "UPDATE", "REFERENCES"):
            admin(f"GRANT {privilege}(secret) ON public.synthetic_student_data TO {ROLE};", DB)
            guard(expected_success=False)
            admin(f"REVOKE {privilege}(secret) ON public.synthetic_student_data FROM {ROLE};", DB)
            print(f"PASS non-ledger column-level {privilege} privilege is rejected")

        admin(f"GRANT SELECT(statements) ON supabase_migrations.schema_migrations TO {ROLE};", DB)
        guard(expected_success=False)
        admin(f"REVOKE SELECT(statements) ON supabase_migrations.schema_migrations FROM {ROLE};", DB)
        print("PASS unapproved migration SQL column privilege is rejected")

        admin(f"GRANT SELECT(version) ON supabase_migrations.schema_migrations TO {ROLE} WITH GRANT OPTION;", DB)
        guard(expected_success=False)
        admin(f"REVOKE GRANT OPTION FOR SELECT(version) ON supabase_migrations.schema_migrations FROM {ROLE};", DB)
        print("PASS grantable metadata privilege is rejected")

        admin(f"GRANT CREATE ON SCHEMA supabase_migrations TO {ROLE};", DB)
        guard(expected_success=False)
        admin(f"REVOKE CREATE ON SCHEMA supabase_migrations FROM {ROLE};", DB)
        print("PASS schema-creation privilege is rejected")

        admin("CREATE SEQUENCE public.synthetic_sequence;", DB)
        admin(f"GRANT USAGE ON SEQUENCE public.synthetic_sequence TO {ROLE};", DB)
        guard(expected_success=False)
        admin(f"REVOKE USAGE ON SEQUENCE public.synthetic_sequence FROM {ROLE};", DB)
        print("PASS sequence privilege is rejected")

        admin(f"GRANT {GROUP} TO {ROLE};")
        guard(expected_success=False)
        admin(f"REVOKE {GROUP} FROM {ROLE};")
        print("PASS role membership/elevation path is rejected")

        guard(expected_role=SUPER, expected_success=False, login=SUPER)
        print("PASS superuser login is rejected")

        missing = psql(ROLE, DB, GUARD, expected_success=False)
        if "approved_role is required" not in missing:
            raise RuntimeError("Missing role binding did not fail closed")
        print("PASS missing approved role binding is rejected")
        print("ALL FOURTEEN SYNTHETIC ACCESS REGRESSION CASES PASSED")
    finally:
        admin(f"DROP DATABASE IF EXISTS {DB};", expected_success=True)
        for role in reversed(created):
            admin(f"DROP ROLE IF EXISTS {role};", expected_success=True)


if __name__ == "__main__":
    main()
