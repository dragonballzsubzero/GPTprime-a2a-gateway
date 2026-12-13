-- Run by a migration administrator inside BEGIN / ROLLBACK only.
-- Never issues a gateway request, impersonates a user, or changes the original queues.
do $tests$
declare
 v uuid:=gen_random_uuid(); p text:='rollback/'||gen_random_uuid()::text; x jsonb; y jsonb; h bigint; cov jsonb;
begin
 if has_function_privilege('anon','public.sac_mainframe_operations_v140(text,uuid)','execute') or
    has_function_privilege('service_role','public.sac_mainframe_operations_v140(text,uuid)','execute') or
    not has_function_privilege('authenticated','public.sac_mainframe_operations_v140(text,uuid)','execute')
    then raise exception 'unexpected api grants'; end if;
 if exists(select 1 from pg_proc where pronamespace='sac_mainframe_v140'::regnamespace
           and (has_function_privilege('anon',oid,'execute') or has_function_privilege('service_role',oid,'execute')
             or (proname<>'founder_operation' and has_function_privilege('authenticated',oid,'execute'))))
    then raise exception 'unexpected private grants'; end if;
 if exists(select 1 from pg_class where relnamespace='sac_mainframe_v140'::regnamespace and relkind='r'
   and (not relrowsecurity or has_table_privilege('authenticated',oid,'select,update,insert,delete,truncate')
     or has_table_privilege('anon',oid,'select,update,insert,delete,truncate')
     or has_table_privilege('service_role',oid,'select,update,insert,delete,truncate')))
    then raise exception 'table exposure'; end if;
 begin
   perform public.sac_mainframe_operations_v140('status',null);
   raise exception 'no-session request accepted';
 exception when insufficient_privilege then
   if sqlerrm<>'FOUNDER_MFA_REQUIRED' then raise; end if;
 end;
 select height into strict h from sac_mainframe_v140.head;
 x:=sac_mainframe_v140.run_check('preflight',v,p);
 if (x->>'replayed')::bool is not false or (x->>'body')::jsonb#>>'{result,grants_dispatch}' is distinct from 'false'
   then raise exception 'bad new receipt'; end if;
 y:=sac_mainframe_v140.run_check('preflight',v,p);
 if (y->>'replayed')::bool is not true or x->>'body'<>y->>'body' or x->>'digest'<>y->>'digest'
   then raise exception 'unstable replay'; end if;
 begin perform sac_mainframe_v140.run_check('coverage',v,p);raise exception 'cross-op accepted';
 exception when invalid_parameter_value then if sqlerrm<>'REQUEST_CONFLICT' then raise; end if; end;
 begin perform sac_mainframe_v140.run_check('preflight',v,p||'x');raise exception 'cross-actor accepted';
 exception when invalid_parameter_value then if sqlerrm<>'REQUEST_CONFLICT' then raise; end if; end;
 begin perform sac_mainframe_v140.run_check('dispatch',gen_random_uuid(),p);raise exception 'invalid command accepted';
 exception when invalid_parameter_value then if sqlerrm<>'INVALID_DIAGNOSTIC' then raise; end if; end;
 begin perform sac_mainframe_v140.run_check('coverage',null,p);raise exception 'missing ID accepted';
 exception when invalid_parameter_value then if sqlerrm<>'INVALID_DIAGNOSTIC' then raise; end if; end;
 cov:=(sac_mainframe_v140.run_check('coverage',gen_random_uuid(),p)->>'body')::jsonb->'result';
 if jsonb_array_length(cov->'days')<>30 or (cov->>'observed_minutes')::int not between 0 and 43200
   or (cov->>'observed_minutes')::int<>(select sum((d->>'observed')::int) from jsonb_array_elements(cov->'days') d)
   or (cov->>'last_day_minutes')::int<>(cov#>>'{days,29,observed}')::int
   then raise exception 'coverage inconsistency'; end if;
 perform sac_mainframe_v140.run_check('commissioning',gen_random_uuid(),p);
 begin
  perform sac_mainframe_v140.run_check('commissioning',gen_random_uuid(),p);
  raise exception 'forced rollback' using errcode='P0101';
 exception when sqlstate 'P0101' then null; end;
 if (select height from sac_mainframe_v140.head)<>h+3 then raise exception 'non-atomic append'; end if;
 begin update sac_mainframe_v140.receipts set body='{}' where request_id=v;raise exception 'edit allowed';
 exception when sqlstate '55000' then if sqlerrm<>'IMMUTABLE_RECEIPT' then raise; end if; end;
 begin delete from sac_mainframe_v140.receipts where request_id=v;raise exception 'delete allowed';
 exception when sqlstate '55000' then if sqlerrm<>'IMMUTABLE_RECEIPT' then raise; end if; end;
 begin
  update sac_mainframe_v140.head set digest=repeat('1',64);
  if (sac_mainframe_v140.verify_ledger()->>'valid')::bool is not false then raise exception 'bad head missed'; end if;
  perform sac_mainframe_v140.run_check('preflight',gen_random_uuid(),p); raise exception 'bad chain extended';
 exception when sqlstate '55000' then if sqlerrm<>'HEAD_INVALID' then raise; end if; end;
 for i in 4..12 loop perform sac_mainframe_v140.run_check('commissioning',gen_random_uuid(),p); end loop;
 begin perform sac_mainframe_v140.run_check('preflight',gen_random_uuid(),p);raise exception 'rate limit absent';
 exception when sqlstate '54000' then if sqlerrm<>'DIAGNOSTIC_RATE_LIMIT' then raise; end if; end;
 if (sac_mainframe_v140.run_check('preflight',v,p)->>'replayed')::bool is not true then raise exception 'rate limited replay'; end if;
 if (select height from sac_mainframe_v140.head)<>h+12 or (sac_mainframe_v140.verify_ledger()->>'valid')::bool is not true
   then raise exception 'ledger verification failed'; end if;
end
$tests$;
select 'PASS' as selftest, sac_mainframe_v140.verify_ledger() as within_transaction;
