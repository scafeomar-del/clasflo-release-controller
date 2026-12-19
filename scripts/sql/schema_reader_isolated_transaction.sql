
\set ON_ERROR_STOP on
BEGIN TRANSACTION ISOLATION LEVEL SERIALIZABLE;

SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '30s';

LOCK TABLE
    public.google_form_scores,
    public.google_form_paper_answer_overrides,
    public.assignment_blocks,
    public.live_polls,
    public.live_poll_session_questions
IN ACCESS EXCLUSIVE MODE;

\set ON_ERROR_STOP on



SET LOCAL search_path = pg_catalog;
SET LOCAL statement_timeout = '30s';

DO $preflight$
DECLARE
    function_name text;
    function_oid oid;
    function_record record;
    actual_bindings text[];
    expected_bindings text[];
    actual_grants text[];
    expected_grants text[] := ARRAY[
        'PUBLIC:false',
        'anon:false',
        'authenticated:false',
        'postgres:false',
        'service_role:false'
    ];
BEGIN
    IF current_setting('transaction_read_only') <> 'off' THEN
        RAISE EXCEPTION 'Writable isolated rehearsal required';
    END IF;

    FOREACH function_name IN ARRAY ARRAY[
        'preserve_google_form_paper_answer_overrides',
        'validate_durable_assignment_block_media',
        'validate_durable_live_poll_media'
    ]
    LOOP
        function_oid := to_regprocedure(
            format('public.%I()', function_name)
        );

        IF function_oid IS NULL THEN
            RAISE EXCEPTION 'Missing function: %', function_name;
        END IF;

        SELECT p.* INTO STRICT function_record
        FROM pg_proc p
        WHERE p.oid = function_oid;

        IF function_record.prorettype <> 'trigger'::regtype
           OR function_record.prosecdef
           OR pg_get_userbyid(function_record.proowner) <> 'postgres'
           OR function_record.proacl IS NULL
        THEN
            RAISE EXCEPTION 'Unexpected function properties: %',
                function_name;
        END IF;

        SELECT array_agg(
            (CASE WHEN a.grantee = 0 THEN 'PUBLIC'
                  ELSE pg_get_userbyid(a.grantee)
             END) || ':' || a.is_grantable::text
            ORDER BY
            (CASE WHEN a.grantee = 0 THEN 'PUBLIC'
                  ELSE pg_get_userbyid(a.grantee)
             END) COLLATE "C"
        )
        INTO actual_grants
        FROM aclexplode(function_record.proacl) a
        WHERE a.privilege_type = 'EXECUTE';

        IF actual_grants IS DISTINCT FROM expected_grants THEN
            RAISE EXCEPTION 'Unexpected function ACL: %',
                function_name;
        END IF;


        IF EXISTS (
            SELECT 1
            FROM aclexplode(function_record.proacl) a
            WHERE pg_get_userbyid(a.grantor) <> 'postgres'
        ) THEN
            RAISE EXCEPTION 'Unexpected ACL grantor: %',
                function_name;
        END IF;

        CASE function_name
            WHEN 'preserve_google_form_paper_answer_overrides'
            THEN expected_bindings := ARRAY[
                'public.google_form_scores.preserve_paper_transcriptions_on_google_sync'
            ];
            WHEN 'validate_durable_assignment_block_media'
            THEN expected_bindings := ARRAY[
                'public.assignment_blocks.validate_durable_assignment_block_media_on_blocks'
            ];
            WHEN 'validate_durable_live_poll_media'
            THEN expected_bindings := ARRAY[
                'public.live_poll_session_questions.validate_durable_live_poll_media_on_session_questions',
                'public.live_polls.validate_durable_live_poll_media_on_live_polls'
            ];
        END CASE;

        SELECT array_agg(
            n.nspname || '.' || c.relname || '.' || t.tgname
            ORDER BY
            (n.nspname || '.' || c.relname || '.' || t.tgname)
            COLLATE "C"
        )
        INTO actual_bindings
        FROM pg_trigger t
        JOIN pg_class c ON c.oid = t.tgrelid
        JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE t.tgfoid = function_oid
          AND NOT t.tgisinternal;

        IF actual_bindings IS DISTINCT FROM expected_bindings THEN
            RAISE EXCEPTION 'Unexpected trigger bindings: %',
                function_name;
        END IF;


        IF EXISTS (
            SELECT 1
            FROM pg_trigger t
            WHERE t.tgfoid = function_oid
              AND NOT t.tgisinternal
              AND (
                  t.tgenabled <> 'O'
                  OR t.tgqual IS NOT NULL
                  OR t.tgnargs <> 0
                  OR t.tgconstraint <> 0
                  OR t.tgdeferrable
                  OR t.tginitdeferred
                  OR t.tgoldtable IS NOT NULL
                  OR t.tgnewtable IS NOT NULL
                  OR t.tgtype <> CASE
                      WHEN function_name =
                          'preserve_google_form_paper_answer_overrides'
                      THEN 19
                      ELSE 23
                  END
                  OR ARRAY(
                      SELECT a.attname::text
                      FROM unnest(t.tgattr::smallint[]) AS x(attnum)
                      JOIN pg_attribute a
                        ON a.attrelid = t.tgrelid
                       AND a.attnum = x.attnum
                      ORDER BY a.attname COLLATE "C"
                  ) IS DISTINCT FROM CASE function_name
                      WHEN 'preserve_google_form_paper_answer_overrides'
                      THEN ARRAY['raw_response']
                      WHEN 'validate_durable_assignment_block_media'
                      THEN ARRAY['content']
                      ELSE ARRAY['media_path', 'media_type', 'media_url']
                  END
              )
        ) THEN
            RAISE EXCEPTION 'Unexpected trigger definition: %',
                function_name;
        END IF;


        IF encode(
            sha256(convert_to(function_record.prosrc, 'UTF8')),
            'hex'
        ) IS DISTINCT FROM (CASE function_name
                WHEN 'preserve_google_form_paper_answer_overrides'
                THEN 'ba290eb0c13860d2c12c86a4123e66977fce4a6c95363ebd4ac3995a195438a4'
                WHEN 'validate_durable_assignment_block_media'
                THEN 'd1e9d361d1fcf44e615b403500cc2dafa8b1d8addb16b6e81648466e18e9fa83'
                WHEN 'validate_durable_live_poll_media'
                THEN '9b2bb193582091ca4016b833431f2417ff8ca15b3454d9dcd02e45429ac6867c'
        END) THEN
            RAISE EXCEPTION 'Unexpected function body: %',
                function_name;
        END IF;

        IF function_record.prolang IS DISTINCT FROM (
            SELECT oid FROM pg_language
            WHERE lanname = 'plpgsql'
        ) THEN
            RAISE EXCEPTION 'Unexpected function language: %',
                function_name;
        END IF;

        IF function_record.proconfig IS DISTINCT FROM
            (CASE function_name
                WHEN 'preserve_google_form_paper_answer_overrides'
                THEN ARRAY['search_path=pg_catalog, public']
                ELSE ARRAY['search_path=public']
            END)
        THEN
            RAISE EXCEPTION 'Unexpected function configuration: %',
                function_name;
        END IF;

        RAISE NOTICE 'Catalog checks passed: %', function_name;
    END LOOP;

    IF to_regclass(
        'public.google_form_paper_answer_overrides'
    ) IS NULL THEN
        RAISE EXCEPTION 'Historical paper-answer table missing';
    END IF;
END;
$preflight$;


-- Restrict inherited PUBLIC execution privileges.
-- Preserve explicit application-role grants.
-- Production preflight must require all three functions.

DO $$
DECLARE
  has_function boolean;
  has_table boolean;
  has_trigger boolean;
BEGIN
  has_function := to_regprocedure(
    'public.preserve_google_form_paper_answer_overrides()'
  ) IS NOT NULL;

  has_table := to_regclass(
    'public.google_form_paper_answer_overrides'
  ) IS NOT NULL;

  SELECT EXISTS (
    SELECT 1
    FROM pg_catalog.pg_trigger t
    JOIN pg_catalog.pg_class c ON c.oid = t.tgrelid
    JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
    WHERE n.nspname = 'public'
      AND c.relname = 'google_form_scores'
      AND t.tgname = 'preserve_paper_transcriptions_on_google_sync'
      AND NOT t.tgisinternal
      AND t.tgfoid = to_regprocedure(
        'public.preserve_google_form_paper_answer_overrides()'
      )
  ) INTO has_trigger;

  IF has_function AND has_table AND has_trigger THEN
    REVOKE EXECUTE ON FUNCTION
      public.preserve_google_form_paper_answer_overrides()
    FROM PUBLIC;

  ELSIF has_function OR has_table OR has_trigger OR EXISTS (
    SELECT 1
    FROM pg_catalog.pg_trigger t
    JOIN pg_catalog.pg_class c ON c.oid = t.tgrelid
    JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
    WHERE n.nspname = 'public'
      AND c.relname = 'google_form_scores'
      AND t.tgname = 'preserve_paper_transcriptions_on_google_sync'
  ) THEN
    RAISE EXCEPTION
      'Incomplete historical paper-answer schema';
  END IF;
END;
$$;

REVOKE EXECUTE ON FUNCTION
  public.validate_durable_assignment_block_media()
FROM PUBLIC;

REVOKE EXECUTE ON FUNCTION
  public.validate_durable_live_poll_media()
FROM PUBLIC;

\set ON_ERROR_STOP on



SET LOCAL search_path = pg_catalog;
SET LOCAL statement_timeout = '30s';

DO $preflight$
DECLARE
    function_name text;
    function_oid oid;
    function_record record;
    actual_bindings text[];
    expected_bindings text[];
    actual_grants text[];
    expected_grants text[] := ARRAY[
        'anon:false',
        'authenticated:false',
        'postgres:false',
        'service_role:false'
    ];
BEGIN
    IF current_setting('transaction_read_only') <> 'off' THEN
        RAISE EXCEPTION 'Writable isolated rehearsal required';
    END IF;

    FOREACH function_name IN ARRAY ARRAY[
        'preserve_google_form_paper_answer_overrides',
        'validate_durable_assignment_block_media',
        'validate_durable_live_poll_media'
    ]
    LOOP
        function_oid := to_regprocedure(
            format('public.%I()', function_name)
        );

        IF function_oid IS NULL THEN
            RAISE EXCEPTION 'Missing function: %', function_name;
        END IF;

        SELECT p.* INTO STRICT function_record
        FROM pg_proc p
        WHERE p.oid = function_oid;

        IF function_record.prorettype <> 'trigger'::regtype
           OR function_record.prosecdef
           OR pg_get_userbyid(function_record.proowner) <> 'postgres'
           OR function_record.proacl IS NULL
        THEN
            RAISE EXCEPTION 'Unexpected function properties: %',
                function_name;
        END IF;

        SELECT array_agg(
            (CASE WHEN a.grantee = 0 THEN 'PUBLIC'
                  ELSE pg_get_userbyid(a.grantee)
             END) || ':' || a.is_grantable::text
            ORDER BY
            (CASE WHEN a.grantee = 0 THEN 'PUBLIC'
                  ELSE pg_get_userbyid(a.grantee)
             END) COLLATE "C"
        )
        INTO actual_grants
        FROM aclexplode(function_record.proacl) a
        WHERE a.privilege_type = 'EXECUTE';

        IF actual_grants IS DISTINCT FROM expected_grants THEN
            RAISE EXCEPTION 'Unexpected function ACL: %',
                function_name;
        END IF;


        IF EXISTS (
            SELECT 1
            FROM aclexplode(function_record.proacl) a
            WHERE pg_get_userbyid(a.grantor) <> 'postgres'
        ) THEN
            RAISE EXCEPTION 'Unexpected ACL grantor: %',
                function_name;
        END IF;

        CASE function_name
            WHEN 'preserve_google_form_paper_answer_overrides'
            THEN expected_bindings := ARRAY[
                'public.google_form_scores.preserve_paper_transcriptions_on_google_sync'
            ];
            WHEN 'validate_durable_assignment_block_media'
            THEN expected_bindings := ARRAY[
                'public.assignment_blocks.validate_durable_assignment_block_media_on_blocks'
            ];
            WHEN 'validate_durable_live_poll_media'
            THEN expected_bindings := ARRAY[
                'public.live_poll_session_questions.validate_durable_live_poll_media_on_session_questions',
                'public.live_polls.validate_durable_live_poll_media_on_live_polls'
            ];
        END CASE;

        SELECT array_agg(
            n.nspname || '.' || c.relname || '.' || t.tgname
            ORDER BY
            (n.nspname || '.' || c.relname || '.' || t.tgname)
            COLLATE "C"
        )
        INTO actual_bindings
        FROM pg_trigger t
        JOIN pg_class c ON c.oid = t.tgrelid
        JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE t.tgfoid = function_oid
          AND NOT t.tgisinternal;

        IF actual_bindings IS DISTINCT FROM expected_bindings THEN
            RAISE EXCEPTION 'Unexpected trigger bindings: %',
                function_name;
        END IF;


        IF EXISTS (
            SELECT 1
            FROM pg_trigger t
            WHERE t.tgfoid = function_oid
              AND NOT t.tgisinternal
              AND (
                  t.tgenabled <> 'O'
                  OR t.tgqual IS NOT NULL
                  OR t.tgnargs <> 0
                  OR t.tgconstraint <> 0
                  OR t.tgdeferrable
                  OR t.tginitdeferred
                  OR t.tgoldtable IS NOT NULL
                  OR t.tgnewtable IS NOT NULL
                  OR t.tgtype <> CASE
                      WHEN function_name =
                          'preserve_google_form_paper_answer_overrides'
                      THEN 19
                      ELSE 23
                  END
                  OR ARRAY(
                      SELECT a.attname::text
                      FROM unnest(t.tgattr::smallint[]) AS x(attnum)
                      JOIN pg_attribute a
                        ON a.attrelid = t.tgrelid
                       AND a.attnum = x.attnum
                      ORDER BY a.attname COLLATE "C"
                  ) IS DISTINCT FROM CASE function_name
                      WHEN 'preserve_google_form_paper_answer_overrides'
                      THEN ARRAY['raw_response']
                      WHEN 'validate_durable_assignment_block_media'
                      THEN ARRAY['content']
                      ELSE ARRAY['media_path', 'media_type', 'media_url']
                  END
              )
        ) THEN
            RAISE EXCEPTION 'Unexpected trigger definition: %',
                function_name;
        END IF;


        IF encode(
            sha256(convert_to(function_record.prosrc, 'UTF8')),
            'hex'
        ) IS DISTINCT FROM (CASE function_name
                WHEN 'preserve_google_form_paper_answer_overrides'
                THEN 'ba290eb0c13860d2c12c86a4123e66977fce4a6c95363ebd4ac3995a195438a4'
                WHEN 'validate_durable_assignment_block_media'
                THEN 'd1e9d361d1fcf44e615b403500cc2dafa8b1d8addb16b6e81648466e18e9fa83'
                WHEN 'validate_durable_live_poll_media'
                THEN '9b2bb193582091ca4016b833431f2417ff8ca15b3454d9dcd02e45429ac6867c'
        END) THEN
            RAISE EXCEPTION 'Unexpected function body: %',
                function_name;
        END IF;

        IF function_record.prolang IS DISTINCT FROM (
            SELECT oid FROM pg_language
            WHERE lanname = 'plpgsql'
        ) THEN
            RAISE EXCEPTION 'Unexpected function language: %',
                function_name;
        END IF;

        IF function_record.proconfig IS DISTINCT FROM
            (CASE function_name
                WHEN 'preserve_google_form_paper_answer_overrides'
                THEN ARRAY['search_path=pg_catalog, public']
                ELSE ARRAY['search_path=public']
            END)
        THEN
            RAISE EXCEPTION 'Unexpected function configuration: %',
                function_name;
        END IF;

        RAISE NOTICE 'Catalog checks passed: %', function_name;
    END LOOP;

    IF to_regclass(
        'public.google_form_paper_answer_overrides'
    ) IS NULL THEN
        RAISE EXCEPTION 'Historical paper-answer table missing';
    END IF;
END;
$preflight$;



ROLLBACK;
