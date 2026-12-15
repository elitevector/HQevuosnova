# Declarative schema snapshot — not a deployment source

These SQL files are retained for source review and comparison. Do **not** execute them one-by-one in the Supabase SQL Editor and do not enable `declarative_schema_path` / run a schema push from this folder until it has been reconciled with the live wrapper/implementation layout.

The current Supabase Production API uses public `hq_*` RPC wrappers that:
1. check `auth.uid()`;
2. call `hq_guard` for per-user rate limits and input validation;
3. invoke private-by-ACL internal `hq_*_impl` functions;
4. return safe errors.

Several files in `public/functions/` are implementation snapshots containing the full RPC body and a guard call. Applying those files directly over Production would replace the existing wrappers rather than update the internal implementation. The reviewed migrations in `supabase/migrations/` intentionally update the `*_impl` functions and keep the public wrappers intact.

Use reviewed migrations as the deployment path. The four migrations currently prepared for the new branch were tested only inside `BEGIN … ROLLBACK`; none has been applied to Production.
