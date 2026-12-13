-- Independent live read. No writes to existing telemetry, cron, work or identity tables.
create function sac_mainframe_v140.observe() returns jsonb
language sql stable set search_path='' set timezone='UTC' as $fn$
 with tail as materialized (
   select start_time,status from cron.job_run_details order by runid desc limit 512
 ), recent as (
   select count(*) filter(where start_time>=statement_timestamp()-interval '15 minutes'
            and status not in ('succeeded','running')) as failures,
     count(*)<512 or coalesce(min(start_time)<=statement_timestamp()-interval '15 minutes',false) as spanned,
     min(start_time) oldest from tail
 )
 select jsonb_build_object('observed_at',statement_timestamp(),'worker_tick',
   (select state from gptprime_v14.operations where action='tick' order by sequence desc limit 1),
   'worker_tick_at',c.last_tick_at,'worker_fresh',c.last_tick_at between statement_timestamp()-interval '3 minutes' and statement_timestamp(),
   'queue_paused',(select paused from gptprime_v8.control where singleton),'worker_enabled',c.enabled,
   'db_connections',(select count(*) from pg_stat_activity where datname=current_database()),
   'database_bytes',pg_database_size(current_database()),
   'embedding_pending',(select count(*) from gptprime_v19.memory_embedding_refresh_jobs where status='PENDING'),
   'recent_failures',r.failures,'window_spanned',r.spanned,'tail_since',r.oldest,
   'raw_sample_at',(select max(sampled_at) from public.sac_mainframe_telemetry_v1))
 from recent r left join gptprime_v14.control c on c.singleton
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
 if (live->>'window_spanned')::boolean is not true or (live->>'recent_failures')::int>0 then reasons:=array_append(reasons,'SCHEDULER'); end if;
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
 'embedding_pending',live->'embedding_pending','failed_runs_15min',live->'recent_failures',
 'scheduler_scope','latest_512_run_ids','window_spanned',live->'window_spanned',
 'resources',jsonb_build_object('database_bytes',live->'database_bytes','connections',live->'db_connections',
 'cpu_percent',m#>'{resources,cpu_percent}','gpu_percent',m#>'{resources,gpu_percent}','memory_percent',m#>'{resources,host_memory_percent}'));
end;
$fn$;
