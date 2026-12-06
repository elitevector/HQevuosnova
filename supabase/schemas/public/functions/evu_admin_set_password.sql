CREATE OR REPLACE FUNCTION public.evu_admin_set_password (
  p text
)
  RETURNS void
  LANGUAGE plpgsql
  SECURITY DEFINER
  SET search_path TO 'public', 'extensions'
  AS $function$
begin
  if length(p) < 12 then raise exception 'password too short (min 12)'; end if;
  if p like 'ВСТАВЬ%' then raise exception 'впиши свой пароль, а не подсказку'; end if;
  insert into evu_admin(id, pass_hash) values (1, crypt(p, gen_salt('bf', 12)))
  on conflict (id) do update set pass_hash = excluded.pass_hash;
  delete from evu_sessions;
end $function$;

GRANT EXECUTE ON FUNCTION "public"."evu_admin_set_password"(text) TO "service_role";

REVOKE ALL ON FUNCTION "public"."evu_admin_set_password"(text) FROM "postgres";

GRANT EXECUTE ON FUNCTION "public"."evu_admin_set_password"(text) TO "postgres";

REVOKE ALL ON FUNCTION "public"."evu_admin_set_password"(text) FROM PUBLIC, "anon", "authenticated";
