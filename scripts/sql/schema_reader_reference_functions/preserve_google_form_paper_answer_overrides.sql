CREATE OR REPLACE FUNCTION "public"."preserve_google_form_paper_answer_overrides"() RETURNS "trigger"
    LANGUAGE "plpgsql"
    SET "search_path" TO 'pg_catalog', 'public'
    AS $$
DECLARE
  answer_override RECORD;
  imported_answer text;
BEGIN
  IF NEW.raw_response IS NULL OR NEW.raw_response->'answers' IS NULL THEN
    RETURN NEW;
  END IF;
  FOR answer_override IN
    SELECT question_id, original_placeholder, answer_text, source_kind, created_at
    FROM public.google_form_paper_answer_overrides
    WHERE google_form_score_id=NEW.id
      AND assignment_id=NEW.assignment_id
      AND student_id=NEW.student_id
      AND response_id=NEW.response_id
  LOOP
    imported_answer := NEW.raw_response#>>array['answers',answer_override.question_id,'textAnswers','answers','0','value'];
    IF imported_answer IS NOT NULL AND
       (imported_answer=answer_override.original_placeholder OR imported_answer=answer_override.answer_text)
    THEN
      NEW.raw_response := jsonb_set(
        NEW.raw_response,
        array['answers',answer_override.question_id,'textAnswers','answers','0','value'],
        to_jsonb(answer_override.answer_text),
        false
      );
      NEW.raw_response := jsonb_set(
        NEW.raw_response,
        '{__clasfloPaperTranscriptions}',
        coalesce(NEW.raw_response->'__clasfloPaperTranscriptions','{}'::jsonb) ||
          jsonb_build_object(answer_override.question_id,
            jsonb_build_object('source', answer_override.source_kind, 'originalPlaceholder', answer_override.original_placeholder, 'recordedAt',answer_override.created_at)),
        true
      );
    END IF;
  END LOOP;
  RETURN NEW;
END;
$$;
