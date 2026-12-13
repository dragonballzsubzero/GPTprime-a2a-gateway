-- SAC Mainframe 1.4.0 | additive diagnostic runtime. Apply in a single transaction.
-- No modification to the authority registry, providers, worker, queues or cron.
create schema sac_mainframe_v140;
revoke all on schema sac_mainframe_v140 from public, anon, authenticated, service_role;

create table sac_mainframe_v140.head (
  singleton boolean primary key check (singleton),
  height bigint not null check (height >= 0),
  digest text not null check (digest ~ '^[0-9a-f]{64}$')
);
insert into sac_mainframe_v140.head values(true,0,repeat('0',64));
create table sac_mainframe_v140.receipts (
  seq bigint primary key check (seq > 0),
  request_id uuid unique not null,
  actor text not null check (actor ~ '^[0-9a-f]{64}$'),
  operation text not null check (operation in ('preflight','coverage','commissioning')),
  recorded_at timestamptz not null,
  previous text not null check (previous ~ '^[0-9a-f]{64}$'),
  body text not null check (octet_length(body)<=131072),
  digest text unique not null check (digest ~ '^[0-9a-f]{64}$')
);
create index actor_clock on sac_mainframe_v140.receipts(actor,recorded_at desc);
alter table sac_mainframe_v140.receipts enable row level security;
alter table sac_mainframe_v140.head enable row level security;
create policy private_only on sac_mainframe_v140.receipts as restrictive for all to public using (false) with check (false);
create policy private_only on sac_mainframe_v140.head as restrictive for all to public using (false) with check (false);
revoke all on all tables in schema sac_mainframe_v140 from public, anon, authenticated, service_role;

create function sac_mainframe_v140.freeze() returns trigger
language plpgsql set search_path='' as $fn$
begin raise exception 'IMMUTABLE_RECEIPT' using errcode='55000'; end;
$fn$;
create trigger freeze_receipt before update or delete or truncate
on sac_mainframe_v140.receipts for each statement execute function sac_mainframe_v140.freeze();

create function sac_mainframe_v140.sha(s text) returns text
language sql immutable strict parallel safe set search_path='' as $fn$
 select encode(pg_catalog.sha256(convert_to(s,'UTF8')),'hex')
$fn$;

-- The exact UTF-8 body travels with the receipt. Consumers never reserialize JSON to verify.
create function sac_mainframe_v140.verify_ledger() returns jsonb
language plpgsql stable set search_path='' as $fn$
declare
 r sac_mainframe_v140.receipts; h sac_mainframe_v140.head;
 tip text:=repeat('0',64); n bigint:=0; b jsonb;
begin
 select * into strict h from sac_mainframe_v140.head where singleton;
 for r in select * from sac_mainframe_v140.receipts order by seq loop
  n:=n+1;
  b:=r.body::jsonb;
  if r.seq<>n or r.previous<>tip or sac_mainframe_v140.sha(r.body)<>r.digest
     or b->>'schema' is distinct from 'sac.diagnostic.v1'
     or b->>'seq' is distinct from n::text
     or b->>'previous' is distinct from tip
     or b->>'request_id' is distinct from r.request_id::text
     or b->>'actor' is distinct from r.actor
     or b->>'operation' is distinct from r.operation
     or (b->>'recorded_at')::timestamptz is distinct from r.recorded_at
     or jsonb_typeof(b->'result') is distinct from 'object' then
   return jsonb_build_object('valid',false,'first_bad_seq',n);
  end if;
  tip:=r.digest;
 end loop;
 return jsonb_build_object('valid',h.height=n and h.digest=tip,'height',n,'digest',tip);
end;
$fn$;

-- All checks report source facts, including unknowns. No result constitutes permission.
create function sac_mainframe_v140.preflight() returns jsonb
language plpgsql stable set search_path='' set timezone='UTC' as $fn$
declare
 s jsonb:=sac_commissioning_v1.readiness_snapshot_v2();
 sample timestamptz; m jsonb; v7 boolean; v8 boolean; worker boolean;
 n_founders int; n_mfa int; ok_keys int; nk int; qualified int; registered int; held int;
 reasons text[]:='{}'; q_state text; age_s integer;
begin
 select sampled_at,metrics into sample,m from public.sac_mainframe_telemetry_v1 order by sampled_at desc limit 1;
 age_s:=floor(extract(epoch from statement_timestamp()-sample));
 v7:=(s->>'hosted_queue_paused')::boolean;
 select paused into v8 from gptprime_v8.control where singleton;
 select enabled into worker from gptprime_v14.control where singleton;
 select count(*),count(*) filter(where exists(
     select from auth.mfa_factors f where f.user_id=a.user_id and f.status='verified'))
   into n_founders,n_mfa from public.sac_console_admins_v1 a where a.enabled and a.role='founder';
 select count(*) into ok_keys from sac_broker_v03.owner_keys where enabled;
 select count(*) into nk from sac_broker_v03.node_keys where enabled;
 select count(*) into qualified from public.sac_provider_qualifications
 where valid_until>statement_timestamp() and checked_at<=statement_timestamp() and qualification_status='qualified';
 select count(*) into registered from public.oa_agent_nodes;
 select count(*) into held from jsonb_array_elements(s->'target_status') t where (t->>'identity_quarantined')::boolean;
 q_state:=case when v7 is null or v8 is null then 'UNKNOWN' when v7<>v8 then 'DISAGREE'
   when v8 then 'PAUSED' else 'UNPAUSED' end;
 if n_founders=0 or n_mfa=0 then reasons:=array_append(reasons,'FOUNDER_MFA'); end if;
 if (s->>'dual_oidc_policy_active')::boolean is not true then reasons:=array_append(reasons,'DUAL_OIDC'); end if;
 if coalesce((s->>'fresh_owner_sessions')::int,0)<1 then reasons:=array_append(reasons,'OWNER_SESSION'); end if;
 if ok_keys<1 then reasons:=array_append(reasons,'OWNER_KEY'); end if;
 if nk<3 or registered<3 or coalesce((s->>'founder_enrolled_prime_nodes')::int,0)<3 or held>0
    then reasons:=array_append(reasons,'NODE_ENROLLMENT'); end if;
 if qualified<3 or coalesce((select count(distinct t->>'node_id') from jsonb_array_elements(s->'target_status') t
    where (t->>'provider_qualified')::boolean and (t->>'mesh_admitted')::boolean
    and (t->>'identity_quarantined')::boolean is false),0)<3 then reasons:=array_append(reasons,'PROVIDER_PROOF'); end if;
 if age_s is null or age_s not between 0 and 180 then reasons:=array_append(reasons,'TELEMETRY_AGE'); end if;
 if q_state<>'UNPAUSED' then reasons:=array_append(reasons,'QUEUE_'||q_state); end if;
 if v8 is distinct from (m#>>'{runtime,queue_paused}')::boolean then reasons:=array_append(reasons,'QUEUE_SAMPLE_DRIFT'); end if;
 if worker is not true or coalesce(m#>>'{runtime,runner_latest_tick_state}','') not in ('COMPLETED','SUCCEEDED')
    then reasons:=array_append(reasons,'WORKER_UNCONFIRMED'); end if;
 if (s->>'active_dispatch_eligible')::boolean is not true or (s->>'mesh_dispatch_enabled')::boolean is not true
    or (s->>'mesh_external_connectors_enabled')::boolean is not true then reasons:=array_append(reasons,'MESH_LOCK'); end if;
 return jsonb_build_object(
 'observed_at',statement_timestamp(),'sampled_at',sample,'age_seconds',age_s,'max_age_seconds',180,
 'assessment',case when cardinality(reasons)>0 then 'BLOCKED' else 'INDEPENDENT_REVIEW' end,
 'reasons',reasons,'grants_dispatch',false,
 'queue',jsonb_build_object('state',q_state,'v7_paused',v7,'v8_paused',v8,'worker_enabled',worker,
 'latest_tick',m#>>'{runtime,runner_latest_tick_state}','sample_paused',m#>'{runtime,queue_paused}'),
 'founders',n_founders,'verified_founders',n_mfa,'enabled_owner_keys',ok_keys,'enabled_node_keys',nk,
 'registered_nodes',registered,'unexpired_qualifications',qualified,'quarantined',held,
 'targets',s->'target_status','fresh_owner_sessions',s->'fresh_owner_sessions','owner_policy',s->'owner_policy_state',
 'dispatch_enabled',s->'mesh_dispatch_enabled','external_connectors',s->'mesh_external_connectors_enabled',
 'embedding_pending',m#>'{workloads,embedding_pending}','failed_runs_15min',m#>'{scheduler,failed_runs_15min}',
 'resources',jsonb_build_object('database_bytes',m#>'{resources,database_bytes}','connections',m#>'{resources,db_connections}',
 'cpu_percent',m#>'{resources,cpu_percent}','gpu_percent',m#>'{resources,gpu_percent}','memory_percent',m#>'{resources,host_memory_percent}'));
end;
$fn$;

-- Exactly 43,200 closed UTC minutes. Exclude the partial current minute.
-- Each minute counts once. Leading/trailing gaps include the window edges.
create function sac_mainframe_v140.coverage() returns jsonb
language sql stable set search_path='' set timezone='UTC' as $fn$
 with bounds as (
 select date_trunc('minute',statement_timestamp()) as hi,
 date_trunc('minute',statement_timestamp())-interval '30 days' as lo
 ), minutes as materialized (
 select date_trunc('minute',t.sampled_at) as m,count(*) as samples,
 bool_or(t.metrics#>>'{runtime,runner_latest_tick_state}'='BLOCKED') as blocked
 from public.sac_mainframe_telemetry_v1 t cross join bounds b
 where sampled_at>=b.lo and sampled_at<b.hi group by 1
 ), edges as (
 select m from minutes union all select lo-interval '1 min' from bounds union all select hi from bounds
 ), gaps as (
 select m-interval '1 minute'-lag(m) over (order by m) as gap from edges
 ), buckets as (
 select (extract(epoch from (hi-interval '1 min'-m))::bigint/86400)::int as day_n,
 count(*) as observed,count(*) filter(where blocked) as blocked
 from minutes cross join bounds group by 1
 )
 select jsonb_build_object('from',lo,'until_exclusive',hi,'expected_minutes',43200,
 'observed_minutes',(select count(*) from minutes),'sample_count',(select coalesce(sum(samples),0) from minutes),
 'first_minute',(select min(m) from minutes),'last_minute',(select max(m) from minutes),
 'max_missing_minutes',(select extract(epoch from max(gap))::int/60 from gaps),
 'last_day_minutes',(select count(*) from minutes where m>=hi-interval '24 h'),
 'days',(select jsonb_agg(jsonb_build_object('start_at',hi-(d+1)*interval '1 day',
 'observed',coalesce(observed,0),'blocked',coalesce(blocked,0)) order by d desc)
 from generate_series(0,29) d left join buckets on d=day_n)) from bounds
$fn$;

create function sac_mainframe_v140.commissioning() returns jsonb
language sql stable set search_path='' as $fn$
 select jsonb_build_object('steps',coalesce(jsonb_agg(jsonb_build_object(
  'key',step_key,'phase',phase,'scope',scope,'state',execution_state,
  'requires',prerequisites,'action',planned_action,'authority',authorization_requirement
 ) order by phase,step_key),'[]'::jsonb),'grants_dispatch',false)
 from sac_commissioning_v1.execution_plan
$fn$;

-- A diagnostic is a bounded transaction. On failure even the head update rolls back.
-- Replays return the original bytes, and reuse with a different operation or actor is forbidden.
create function sac_mainframe_v140.run_check(op text, rid uuid, principal text) returns jsonb
language plpgsql set search_path='' set timezone='UTC' as $fn$
declare
 h sac_mainframe_v140.head; r sac_mainframe_v140.receipts; doc text; result jsonb;
 ts timestamptz; a text:=sac_mainframe_v140.sha('sac.mainframe.1.4/'||principal);
begin
 if op is null or op not in ('preflight','coverage','commissioning') or rid is null or
    principal is null or btrim(principal)='' then raise exception 'INVALID_DIAGNOSTIC' using errcode='22023'; end if;
 select * into strict h from sac_mainframe_v140.head where singleton for update;
 select * into r from sac_mainframe_v140.receipts where request_id=rid;
 if found then
  if r.operation<>op or r.actor<>a then raise exception 'REQUEST_CONFLICT' using errcode='22023'; end if;
  return jsonb_build_object('replayed',true,'body',r.body,'digest',r.digest);
 end if;
 ts:=clock_timestamp();
 if (select count(*) from sac_mainframe_v140.receipts where actor=a and recorded_at>ts-interval '1 minute')>=12
    then raise exception 'DIAGNOSTIC_RATE_LIMIT' using errcode='54000'; end if;
 if (h.height>0 and not exists(select from sac_mainframe_v140.receipts where seq=h.height and digest=h.digest
      and sac_mainframe_v140.sha(body)=h.digest))
    or exists(select from sac_mainframe_v140.receipts where seq>h.height)
    then raise exception 'HEAD_INVALID' using errcode='55000'; end if;
 case op
  when 'preflight' then result:=sac_mainframe_v140.preflight();
  when 'coverage' then result:=sac_mainframe_v140.coverage();
  when 'commissioning' then result:=sac_mainframe_v140.commissioning();
 end case;
 doc:=jsonb_build_object('schema','sac.diagnostic.v1','seq',h.height+1,'previous',h.digest,'recorded_at',ts,
  'request_id',rid,'operation',op,'actor',a,'result',result)::text;
 insert into sac_mainframe_v140.receipts values(h.height+1,rid,a,op,ts,h.digest,doc,sac_mainframe_v140.sha(doc))
 returning * into r;
 update sac_mainframe_v140.head set height=r.seq,digest=r.digest where singleton;
 return jsonb_build_object('replayed',false,'body',r.body,'digest',r.digest);
end;
$fn$;

create function sac_mainframe_v140.status() returns jsonb
language sql stable set search_path='' set timezone='UTC' as $fn$
 select jsonb_build_object('version','1.4.0','snapshot',sac_mainframe_v140.preflight(),
 'coverage',sac_mainframe_v140.coverage(),'plan',sac_mainframe_v140.commissioning(),
 'head',(select jsonb_build_object('height',height,'digest',digest) from sac_mainframe_v140.head where singleton),
 'recent',(select coalesce(jsonb_agg(jsonb_build_object('seq',seq,'operation',operation,'at',recorded_at,
 'digest',digest,'request_id',request_id) order by seq desc),'[]') from
 (select * from sac_mainframe_v140.receipts order by seq desc limit 10) t))
$fn$;

-- The sole authenticated entry point is in a non-PostgREST schema.
-- Claims must also match a current server-side session, factor and founder grant.
create function sac_mainframe_v140.founder_operation(p_operation text,p_request uuid) returns jsonb
language plpgsql security definer set search_path='' set timezone='UTC' as $fn$
declare u uuid:=auth.uid(); claims jsonb:=auth.jwt(); rec jsonb;
begin
 if u is null or claims->>'role' is distinct from 'authenticated'
    or claims->>'aal' is distinct from 'aal2'
    or not exists (
       select from auth.sessions s join public.sac_console_admins_v1 a on a.user_id=s.user_id
       where s.id::text=claims->>'session_id' and s.user_id=u and s.aal='aal2'
       and (s.not_after is null or s.not_after>clock_timestamp())
       and a.enabled and a.role='founder'
       and exists(select from auth.mfa_factors f where f.user_id=u and f.status='verified')
    ) then raise exception 'FOUNDER_MFA_REQUIRED' using errcode='42501'; end if;
 if p_operation='status' and p_request is null then return sac_mainframe_v140.status(); end if;
 if p_operation='verify' and p_request is null then return sac_mainframe_v140.verify_ledger(); end if;
 if p_operation='receipt' and p_request is not null then
    select jsonb_build_object('body',body,'digest',digest) into rec
    from sac_mainframe_v140.receipts where request_id=p_request;
    if rec is null then raise exception 'RECEIPT_NOT_FOUND' using errcode='22023'; end if;
    return rec;
 end if;
 return sac_mainframe_v140.run_check(p_operation,p_request,'founder/'||u::text);
end;
$fn$;

revoke all on all functions in schema sac_mainframe_v140 from public,anon,authenticated,service_role;
grant usage on schema sac_mainframe_v140 to authenticated;
grant execute on function sac_mainframe_v140.founder_operation(text,uuid) to authenticated;

create function public.sac_mainframe_operations_v140(p_operation text default 'status',p_request uuid default null)
returns jsonb language sql security invoker set search_path='' as $fn$
 select sac_mainframe_v140.founder_operation(p_operation,p_request)
$fn$;
revoke all on function public.sac_mainframe_operations_v140(text,uuid) from public,anon,authenticated,service_role;
grant execute on function public.sac_mainframe_operations_v140(text,uuid) to authenticated;
notify pgrst, 'reload schema';
