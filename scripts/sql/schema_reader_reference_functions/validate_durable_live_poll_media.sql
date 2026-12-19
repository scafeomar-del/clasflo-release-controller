create or replace function public.validate_durable_live_poll_media()
returns trigger
language plpgsql
set search_path = public
as $$
begin
  if new.media_type in ('image', 'video') then
    if new.media_path is null or btrim(new.media_path) = '' then
      if new.media_type = 'image'
         and coalesce(new.media_url, '') like 'data:image/%' then
        return new;
      end if;

      raise exception 'Live poll media must be stored permanently before it is saved.'
        using errcode = '23514';
    end if;

    if new.media_path not like 'live-polls/%'
       or new.media_path like '%..%'
       or new.media_path like E'%\\%' then
      raise exception 'Live poll media path is temporary or invalid.'
        using errcode = '23514';
    end if;
  end if;

  return new;
end;
$$;
