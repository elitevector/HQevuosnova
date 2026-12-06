CREATE OR REPLACE FUNCTION public.evu_admin_save_card (
  t text,
  c jsonb
)
  RETURNS uuid
  LANGUAGE plpgsql
  SECURITY DEFINER
  SET search_path TO 'public', 'extensions'
  AS $function$
declare rid uuid;
begin
  perform evu_assert(t);
  if coalesce(c->>'site','') = '' or coalesce(c->>'section','') = '' then raise exception 'bad_request'; end if;
  if length(coalesce(c->>'title','')) > 200 or length(coalesce(c->>'body','')) > 5000
     or length(coalesce(c->>'tag','')) > 60 then raise exception 'too_long'; end if;
  if coalesce(c->>'image_url','') <> '' and (c->>'image_url') !~ '^https://' then raise exception 'bad_image_url'; end if;
  if coalesce(c->>'id','') = '' then
    insert into evu_cards(site, section, title, body, tag, image_url, sort, visible)
    values (c->>'site', c->>'section', coalesce(c->>'title',''), coalesce(c->>'body',''),
            coalesce(c->>'tag',''), coalesce(c->>'image_url',''),
            coalesce((c->>'sort')::int, 0), coalesce((c->>'visible')::boolean, true))
    returning id into rid;
  else
    update evu_cards set title = coalesce(c->>'title',''), body = coalesce(c->>'body',''),
      tag = coalesce(c->>'tag',''), image_url = coalesce(c->>'image_url',''),
      sort = coalesce((c->>'sort')::int, 0), visible = coalesce((c->>'visible')::boolean, true)
    where id = (c->>'id')::uuid returning id into rid;
  end if;
  return rid;
end $function$;

GRANT EXECUTE ON FUNCTION "public"."evu_admin_save_card"(text, jsonb) TO PUBLIC, "anon", "authenticated";

GRANT EXECUTE ON FUNCTION "public"."evu_admin_save_card"(text, jsonb) TO "service_role";

REVOKE ALL ON FUNCTION "public"."evu_admin_save_card"(text, jsonb) FROM "postgres";

GRANT EXECUTE ON FUNCTION "public"."evu_admin_save_card"(text, jsonb) TO "postgres";
