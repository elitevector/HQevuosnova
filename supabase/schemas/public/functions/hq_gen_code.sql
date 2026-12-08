CREATE OR REPLACE FUNCTION public.hq_gen_code()
  RETURNS text
  LANGUAGE plpgsql
  SECURITY DEFINER
  SET search_path TO 'public', 'extensions'
  AS $function$
declare alpha text := 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789'; b bytea; s text := ''; i int; c text;
begin
  loop
    b := gen_random_bytes(12); s := '';
    for i in 0..11 loop s := s || substr(alpha, (get_byte(b, i) % 32) + 1, 1); end loop;
    c := 'EVU-' || substr(s,1,4) || '-' || substr(s,5,4) || '-' || substr(s,9,4);
    exit when not exists (select 1 from hq_codes where code_hash = encode(extensions.digest(replace(c, '-', ''), 'sha256'), 'hex'));
  end loop;
  return c;
end $function$;

GRANT EXECUTE ON FUNCTION "public"."hq_gen_code"() TO "service_role";

REVOKE ALL ON FUNCTION "public"."hq_gen_code"() FROM "postgres";

GRANT EXECUTE ON FUNCTION "public"."hq_gen_code"() TO "postgres";

REVOKE ALL ON FUNCTION "public"."hq_gen_code"() FROM PUBLIC, "anon", "authenticated";
