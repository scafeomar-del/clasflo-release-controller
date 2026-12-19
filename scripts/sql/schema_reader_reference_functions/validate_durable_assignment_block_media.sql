create or replace function public.validate_durable_assignment_block_media()
returns trigger
language plpgsql
set search_path = public
as $$
declare
  serialized text;
begin
  serialized := coalesce(new.content::text, '');

  if serialized ~* '"[^"]*(image|media|url|src|background)[^"]*"\s*:\s*"blob:'
     or serialized ~* '"[^"]*(image|media|url|src|background)[^"]*"\s*:\s*"uploaded/'
     or serialized ~* '"[^"]*(image|media|url|src|background)[^"]*"\s*:\s*"[^"]*path=uploaded(%2f|/)'
     or serialized ~* '"[^"]*(image|media|url|src|background)[^"]*"\s*:\s*"[^"]*/storage/v1/object/sign/(assignment-media|live-poll-media)/' then
    raise exception 'Assignment media must be stored permanently before the block is saved.'
      using errcode = '23514';
  end if;

  return new;
end;
$$;
