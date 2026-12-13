-- Keep scheduler-history scans and storage enumeration out of the interactive request.
create or replace function sac_mainframe_v140.observe() returns jsonb
language sql stable set search_path='' set timezone='UTC' as $fn$
 select jsonb_build_object('observed_at',statement_timestamp(),'worker_tick',
   (select state from gptprime_v14.operations where action='tick' order by sequence desc limit 1),
   'worker_tick_at',c.last_tick_at,'worker_fresh',c.last_tick_at between statement_timestamp()-interval '3 minutes' and statement_timestamp(),
   'queue_paused',(select paused from gptprime_v8.control where singleton),'worker_enabled',c.enabled,
   'db_connections',(select count(*) from pg_stat_activity where datname=current_database()),
   'embedding_pending',(select count(*) from gptprime_v19.memory_embedding_refresh_jobs where status='PENDING'))
 from (values(true)) base(x) left join gptprime_v14.control c on c.singleton
$fn$;
revoke all on function sac_mainframe_v140.observe() from public,anon,authenticated,service_role;
create or replace function sac_mainframe_v140.preflight() returns jsonb
language plpgsql stable set search_path='' set timezone='UTC' as $fn$
declare
 live jsonb:=sac_mainframe_v140.observe(); s jsonb:=sac_commissioning_v1.readiness_snapshot_v2();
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
 if age_s is null or age_s not between 0 and 180 or coalesce((m#>>'{scheduler,failed_runs_15min}')::int,1)>0 then reasons:=array_append(reasons,'SCHEDULER'); end if;
 if worker is not true or (live->>'worker_fresh')::boolean is not true or coalesce(live->>'worker_tick','') not in ('COMPLETED','SUCCEEDED')
    then reasons:=array_append(reasons,'WORKER_UNCONFIRMED'); end if;
 if (s->>'active_dispatch_eligible')::boolean is not true or (s->>'mesh_dispatch_enabled')::boolean is not true
    or (s->>'mesh_external_connectors_enabled')::boolean is not true then reasons:=array_append(reasons,'MESH_LOCK'); end if;
 return jsonb_build_object(
 'observed_at',statement_timestamp(),'sampled_at',sample,'source','direct_database','direct',live,'age_seconds',age_s,'max_age_seconds',180,
 'assessment',case when cardinality(reasons)>0 then 'BLOCKED' else 'INDEPENDENT_REVIEW' end,
 'reasons',reasons,'grants_dispatch',false,
 'queue',jsonb_build_object('state',q_state,'v7_paused',v7,'v8_paused',v8,'worker_enabled',worker,
 'latest_tick',live->>'worker_tick','sample_paused',m#>'{runtime,queue_paused}'),
 'founders',n_founders,'verified_founders',n_mfa,'enabled_owner_keys',ok_keys,'enabled_node_keys',nk,
 'registered_nodes',registered,'unexpired_qualifications',qualified,'quarantined',held,
 'targets',s->'target_status','fresh_owner_sessions',s->'fresh_owner_sessions','owner_policy',s->'owner_policy_state',
 'dispatch_enabled',s->'mesh_dispatch_enabled','external_connectors',s->'mesh_external_connectors_enabled',
 'embedding_pending',live->'embedding_pending','failed_runs_15min',case when age_s between 0 and 180 then m#>'{scheduler,failed_runs_15min}' end,
 'scheduler_scope','telemetry_sample',
 'resources',jsonb_build_object('database_bytes',case when age_s between 0 and 180 then m#>'{resources,database_bytes}' end,'connections',live->'db_connections',
 'cpu_percent',m#>'{resources,cpu_percent}','gpu_percent',m#>'{resources,gpu_percent}','memory_percent',m#>'{resources,host_memory_percent}'));
end;
$fn$;


-- Exactly 43,200 closed UTC minutes. Exclude the partial current minute.
-- Each minute counts once. Leading/trailing gaps include the window edges.
create or replace function sac_mainframe_v140.coverage() returns jsonb
language sql stable set search_path='' set timezone='UTC' as $fn$
 with bounds as (
 select date_trunc('minute',statement_timestamp()) as hi,
 date_trunc('minute',statement_timestamp())-interval '30 days' as lo
 ), minutes as materialized (
 select date_trunc('minute',t.sampled_at) as m,count(*) as samples
 from public.sac_mainframe_telemetry_v1 t cross join bounds b
 where sampled_at>=b.lo and sampled_at<b.hi group by 1
 ), edges as (
 select m from minutes union all select lo-interval '1 min' from bounds union all select hi from bounds
 ), gaps as (
 select m-interval '1 minute'-lag(m) over (order by m) as gap from edges
 ), buckets as (
 select (extract(epoch from (hi-interval '1 min'-m))::bigint/86400)::int as day_n,
 count(*) as observed
 from minutes cross join bounds group by 1
 )
 select jsonb_build_object('from',lo,'until_exclusive',hi,'expected_minutes',43200,
 'observed_minutes',(select count(*) from minutes),'sample_count',(select coalesce(sum(samples),0) from minutes),
 'first_minute',(select min(m) from minutes),'last_minute',(select max(m) from minutes),
 'max_missing_minutes',(select extract(epoch from max(gap))::int/60 from gaps),
 'last_day_minutes',(select count(*) from minutes where m>=hi-interval '24 h'),
 'days',(select jsonb_agg(jsonb_build_object('start_at',hi-(d+1)*interval '1 day',
 'observed',coalesce(observed,0),'blocked',null) order by d desc)
 from generate_series(0,29) d left join buckets on d=day_n)) from bounds
$fn$;

