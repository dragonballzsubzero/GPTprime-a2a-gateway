-- Compact, private UTC-minute history. Original telemetry, retention and cron stay unchanged.
-- No payloads or account IDs. A 31-day ring consumes at most 44,640 rows.
create table sac_mainframe_v140.minute_counts(
  slot integer primary key check (slot between 0 and 44639),
  at_minute timestamptz unique not null,
  samples integer not null check (samples>0),
  check (slot=(floor(extract(epoch from at_minute)/60)::bigint % 44640)::int)
);
alter table sac_mainframe_v140.minute_counts enable row level security;
create policy private_only on sac_mainframe_v140.minute_counts as restrictive for all to public using(false) with check(false);
revoke all on sac_mainframe_v140.minute_counts from public,anon,authenticated,service_role;

-- Read a small overlap for late samples. A long absence can lose minutes through raw retention.
create function sac_mainframe_v140.minute_delta() returns table(m timestamptz, samples int)
language sql stable set search_path='' set timezone='UTC' as $fn$
 select date_trunc('minute',sampled_at),count(*)::int
 from public.sac_mainframe_telemetry_v1
 where sampled_at>=greatest(date_trunc('minute',statement_timestamp())-interval '30 days',
      (select max(at_minute)-interval '2 minutes' from sac_mainframe_v140.minute_counts))
   and sampled_at<date_trunc('minute',statement_timestamp())
 group by 1
$fn$;

create function sac_mainframe_v140.cache_minutes() returns void
language sql set search_path='' set timezone='UTC' as $fn$
 insert into sac_mainframe_v140.minute_counts as a
 select (floor(extract(epoch from m)/60)::bigint % 44640)::int,m,samples from sac_mainframe_v140.minute_delta()
 on conflict(slot) do update set at_minute=excluded.at_minute,samples=excluded.samples
 where a.at_minute<excluded.at_minute or (a.at_minute=excluded.at_minute and a.samples<excluded.samples)
$fn$;
create function sac_mainframe_v140.checkpoint_minutes() returns trigger
language plpgsql set search_path='' as $fn$
begin perform sac_mainframe_v140.cache_minutes(); return new; end;
$fn$;
revoke all on function sac_mainframe_v140.minute_delta(),sac_mainframe_v140.cache_minutes(),sac_mainframe_v140.checkpoint_minutes()
 from public,anon,authenticated,service_role;
select sac_mainframe_v140.cache_minutes();
create trigger archive_observed_minutes after insert on sac_mainframe_v140.receipts
 for each row when (new.operation='coverage') execute function sac_mainframe_v140.checkpoint_minutes();

-- Exactly 43,200 closed UTC minutes. Exclude the partial current minute.
-- Each minute counts once. Leading/trailing gaps include the window edges.
create or replace function sac_mainframe_v140.coverage() returns jsonb
language sql stable set search_path='' set timezone='UTC' as $fn$
 with bounds as (
 select date_trunc('minute',statement_timestamp()) as hi,
 date_trunc('minute',statement_timestamp())-interval '30 days' as lo
 ), minutes as materialized (
 select m,max(samples) as samples from (
   select a.at_minute as m,a.samples from sac_mainframe_v140.minute_counts a cross join bounds b
     where a.at_minute>=b.lo and a.at_minute<b.hi
   union all
   select m,samples from sac_mainframe_v140.minute_delta()
 ) merged group by m
 ), edges as (
 select m from minutes union all select lo-interval '1 min' from bounds union all select hi from bounds
 ), gaps as (
 select m-interval '1 minute'-lag(m) over (order by m) as gap from edges
 ), buckets as (
 select (extract(epoch from (hi-interval '1 min'-m))::bigint/86400)::int as day_n,
 count(*) as observed
 from minutes cross join bounds group by 1
 )
 select jsonb_build_object('source','retained_minutes_and_raw_tail','from',lo,'until_exclusive',hi,'expected_minutes',43200,
 'observed_minutes',(select count(*) from minutes),'sample_count',(select coalesce(sum(samples),0) from minutes),
 'first_minute',(select min(m) from minutes),'last_minute',(select max(m) from minutes),
 'max_missing_minutes',(select extract(epoch from max(gap))::int/60 from gaps),
 'last_day_minutes',(select count(*) from minutes where m>=hi-interval '24 h'),
 'days',(select jsonb_agg(jsonb_build_object('start_at',hi-(d+1)*interval '1 day',
 'observed',coalesce(observed,0),'blocked',null) order by d desc)
 from generate_series(0,29) d left join buckets on d=day_n)) from bounds
$fn$;

