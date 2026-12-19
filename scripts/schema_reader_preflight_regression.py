"""Synthetic PostgreSQL catalog regression tests. Never use production."""

import subprocess
import json
import uuid
import os
from pathlib import Path

container = os.environ.get(
    "PREFLIGHT_TEST_CONTAINER", "clasflo-acl-rehearsal"
)
db = "preflight_" + uuid.uuid4().hex[:12]

info = json.loads(subprocess.check_output(
    ["docker", "inspect", container]
))[0]

if not (
    info["State"]["Running"]
    and info["HostConfig"]["NetworkMode"] == "none"
    and not info["HostConfig"]["PortBindings"]
    and not info["Mounts"]
):
    raise RuntimeError("Isolated disposable container required")

preflight = (
    Path(__file__).resolve().parent
    / "sql/schema_reader_recovery_preflight.sql"
).read_text()


def sql(text, database=db, expect=True, message=None):
    result = subprocess.run(
        ["docker", "exec", "-i", container,
         "psql", "-X", "-U", "postgres", "-d", database,
         "-v", "ON_ERROR_STOP=1"],
        input=text, text=True, capture_output=True,
        timeout=60
    )
    output = result.stdout + result.stderr
    if (result.returncode == 0) != expect:
        raise RuntimeError(output)
    if message and message not in output:
        raise RuntimeError(output)
    return output


functions = [
    "preserve_google_form_paper_answer_overrides",
    "validate_durable_assignment_block_media",
    "validate_durable_live_poll_media"
]

bindings = [
    ("google_form_scores",
     "preserve_paper_transcriptions_on_google_sync",
     functions[0]),
    ("assignment_blocks",
     "validate_durable_assignment_block_media_on_blocks",
     functions[1]),
    ("live_polls",
     "validate_durable_live_poll_media_on_live_polls",
     functions[2]),
    ("live_poll_session_questions",
     "validate_durable_live_poll_media_on_session_questions",
     functions[2])
]


trigger_events = {
    "google_form_scores": "UPDATE OF raw_response",
    "assignment_blocks": "INSERT OR UPDATE OF content",
    "live_polls": "INSERT OR UPDATE OF media_type, media_url, media_path",
    "live_poll_session_questions":
        "INSERT OR UPDATE OF media_type, media_url, media_path",
}


reference_dir = (
    Path(__file__).resolve().parent
    / "sql/schema_reader_reference_functions"
)

def restore_function(name):
    sql((reference_dir / f"{name}.sql").read_text())

created_roles = []
database_created = False

try:
    sql(f'CREATE DATABASE "{db}";', "postgres")
    database_created = True

    for role in ["anon", "authenticated", "service_role"]:
        existing = sql(
            f"SELECT 1 FROM pg_roles WHERE rolname='{role}';",
            "postgres"
        )
        if "(0 rows)" in existing:
            sql(f"CREATE ROLE {role} NOLOGIN;", "postgres")
            created_roles.append(role)

    sql("CREATE TABLE public.google_form_paper_answer_overrides(id int);")

    for function in functions:
        restore_function(function)
        sql(f"""
        GRANT EXECUTE ON FUNCTION public.{function}()
        TO PUBLIC, postgres, anon, authenticated, service_role;
        """)

    for table, trigger, function in bindings:
        sql(f"""
        CREATE TABLE public.{table}(
            id int,
            raw_response jsonb,
            content jsonb,
            media_type text,
            media_url text,
            media_path text
        );
        CREATE TRIGGER {trigger}
        BEFORE {trigger_events[table]} ON public.{table}
        FOR EACH ROW EXECUTE FUNCTION public.{function}();
        """)

    sql(preflight)
    print("PASS 1: Valid catalog")

    sql(f"REVOKE EXECUTE ON FUNCTION public.{functions[0]}() FROM PUBLIC;")
    sql(preflight, expect=False, message="Unexpected function ACL")
    sql(f"GRANT EXECUTE ON FUNCTION public.{functions[0]}() TO PUBLIC;")
    print("PASS 2: Missing PUBLIC grant")

    sql(f"REVOKE EXECUTE ON FUNCTION public.{functions[1]}() FROM anon;")
    sql(preflight, expect=False, message="Unexpected function ACL")
    sql(f"GRANT EXECUTE ON FUNCTION public.{functions[1]}() TO anon;")
    print("PASS 3: Missing application grant")

    sql(f"ALTER FUNCTION public.{functions[2]}() SECURITY DEFINER;")
    sql(preflight, expect=False, message="Unexpected function properties")
    sql(f"ALTER FUNCTION public.{functions[2]}() SECURITY INVOKER;")
    print("PASS 4: Security-definer drift")

    table, trigger, function = bindings[0]
    sql(f"DROP TRIGGER {trigger} ON public.{table};")
    sql(preflight, expect=False, message="Unexpected trigger bindings")
    sql(f"""
    CREATE TRIGGER {trigger}
    BEFORE {trigger_events[table]} ON public.{table}
    FOR EACH ROW EXECUTE FUNCTION public.{function}();
    """)
    print("PASS 5: Missing trigger")

    sql("DROP TABLE public.google_form_paper_answer_overrides;")
    sql(preflight, expect=False,
        message="Historical paper-answer table missing")
    sql("CREATE TABLE public.google_form_paper_answer_overrides(id int);")
    print("PASS 6: Missing historical table")

    sql(preflight)

    sql(f"ALTER TABLE public.{table} DISABLE TRIGGER {trigger};")
    sql(preflight, expect=False,
        message="Unexpected trigger definition")
    sql(f"ALTER TABLE public.{table} ENABLE TRIGGER {trigger};")
    print("PASS 7: Disabled trigger rejected")

    sql(f"DROP TRIGGER {trigger} ON public.{table};")
    sql(f'''
    CREATE TRIGGER {trigger}
    BEFORE INSERT ON public.{table}
    FOR EACH ROW EXECUTE FUNCTION public.{function}();
    ''')
    sql(preflight, expect=False,
        message="Unexpected trigger definition")
    sql(f"DROP TRIGGER {trigger} ON public.{table};")
    sql(f'''
    CREATE TRIGGER {trigger}
    BEFORE {trigger_events[table]} ON public.{table}
    FOR EACH ROW EXECUTE FUNCTION public.{function}();
    ''')
    print("PASS 8: Incorrect trigger event rejected")

    sql(f"DROP TRIGGER {trigger} ON public.{table};")
    sql(f'''
    CREATE TRIGGER {trigger}
    BEFORE UPDATE OF content ON public.{table}
    FOR EACH ROW EXECUTE FUNCTION public.{function}();
    ''')
    sql(preflight, expect=False,
        message="Unexpected trigger definition")
    sql(f"DROP TRIGGER {trigger} ON public.{table};")
    sql(f'''
    CREATE TRIGGER {trigger}
    BEFORE {trigger_events[table]} ON public.{table}
    FOR EACH ROW EXECUTE FUNCTION public.{function}();
    ''')
    print("PASS 9: Incorrect update column rejected")

    sql(preflight)

    for name in functions:
        config = (
            "pg_catalog, public"
            if name == functions[0]
            else "public"
        )

        sql(f'''
        CREATE OR REPLACE FUNCTION public.{name}()
        RETURNS trigger LANGUAGE plpgsql
        SET search_path = {config}
        AS $$ BEGIN RETURN NEW; END; $$;
        ''')

        sql(preflight, expect=False,
            message="Unexpected function body")

        restore_function(name)
        sql(preflight)

    print("PASS 10: Modified function bodies rejected")

    for name in functions:
        sql(f'''
        ALTER FUNCTION public.{name}()
        SET search_path = pg_catalog;
        ''')

        sql(preflight, expect=False,
            message="Unexpected function configuration")

        restore_function(name)
        sql(preflight)

    print("PASS 11: Incorrect function search paths rejected")

    sql(preflight)

    transaction = (
        Path(__file__).resolve().parent
        / "sql/schema_reader_isolated_transaction.sql"
    ).read_text()

    sql(preflight)
    sql(transaction)
    sql(preflight)

    print("PASS 12: Transaction correction and rollback verified")
    print("ALL TWELVE REGRESSION SCENARIOS PASSED")




finally:
    if database_created:
        sql(f'DROP DATABASE "{db}";', "postgres")
    for role in reversed(created_roles):
        sql(f"DROP ROLE {role};", "postgres")
    print("Temporary database and newly created roles removed")
