CREATE OR REPLACE FUNCTION public.evu_login (
  p text
)
  RETURNS text
  LANGUAGE plpgsql
  SECURITY DEFINER
  SET search_path TO 'public', 'extensions'
  AS $function$
declare h text; tok text;
begin
  if (select count(*) from evu_login_attempts where at > now() - interval '15 minutes' and not ok) >= 5 then
    raise exception 'locked';
  end if;
  perform pg_sleep(0.6);
  select pass_hash into h from evu_admin where id = 1;
  if h is null or crypt(coalesce(p,''), h) <> h then
    -- не raise exception: ошибка откатила бы запись о неудачной попытке и блокировка не сработала бы
    insert into evu_login_attempts(ok) values (false);
    return null;
  end if;
  delete from evu_login_attempts where at < now() - interval '1 day';
  delete from evu_sessions where expires_at < now();
  tok := encode(gen_random_bytes(32), 'hex');
  insert into evu_sessions(token, expires_at) values (tok, now() + interval '8 hours');
  insert into evu_login_attempts(ok) values (true);
  return tok;
end $function$;

GRANT EXECUTE ON FUNCTION "public"."evu_login"(text) TO "service_role";

REVOKE ALL ON FUNCTION "public"."evu_login"(text) FROM "postgres";

GRANT EXECUTE ON FUNCTION "public"."evu_login"(text) TO "postgres";

REVOKE ALL ON FUNCTION "public"."evu_login"(text) FROM PUBLIC, "anon", "authenticated";
