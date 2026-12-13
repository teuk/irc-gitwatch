#!/usr/bin/env perl
use strict;
use warnings;
use utf8;

use Digest::SHA qw(hmac_sha256_hex sha256_hex);
use Encode qw(encode decode FB_CROAK);
use HTTP::Tiny;
use IO::Select;
use IO::Handle ();
use IO::Socket::INET;
use IO::Socket::SSL qw(SSL_VERIFY_PEER);
use JSON::PP qw(decode_json encode_json);
use MIME::Base64 qw(encode_base64);
use Fcntl qw(O_WRONLY O_CREAT O_EXCL);
use Time::HiRes qw(time sleep alarm);
use Time::Local qw(timegm);

binmode STDOUT, ':encoding(UTF-8)' or die "STDOUT UTF-8: $!";
binmode STDERR, ':encoding(UTF-8)' or die "STDERR UTF-8: $!";
$SIG{PIPE}='IGNORE'; # A proxy/client disconnect must never kill the daemon.

use constant VERSION          => '0.38.1-rc2';
use constant APP_NAME         => 'IRC GitWatch';
use constant API_VERSION      => '2026-03-10';
use constant MAX_IRC_BYTES    => 370;
use constant MAX_PENDING      => 200;
use constant MAX_EVENT_IDS    => 800;
use constant MAX_DELIVERIES   => 1500;
use constant MAX_FINGERPRINTS => 1500;
use constant MAX_RSS_IDS      => 1000;
use constant MAX_TRAFFIC_DAYS => 400;
use constant MAX_ACCOUNT_DAYS => 400;
use constant MAX_CI_RUNS      => 500;
use constant MAX_CI_DAYS      => 30;

# ── Configuration ─────────────────────────────────────────────────────────────
sub env_text { my ($k,$d)=@_; my $v=exists $ENV{$k}?$ENV{$k}:$d; $v//=q{}; $v=~s/^\s+|\s+$//g; $v }
sub env_int  { my ($k,$d,$min,$max)=@_; my $v=env_text($k,$d); $v=$d unless $v=~/^\d+$/; $v=int($v); $v=$min if defined($min)&&$v<$min; $v=$max if defined($max)&&$v>$max; $v }
sub env_bool { my ($k,$d)=@_; lc(env_text($k,$d?'1':'0')) =~ /^(?:0|no|false|off)$/ ? 0 : 1 }

my %CFG=(
 repo              => env_text('GITHUB_REPO','teuk/irc-gitwatch'),
 repos_extra       => env_text('GITHUB_REPOS',''),
 token             => env_text('GITHUB_TOKEN',''),
 state_file        => env_text('GITHUB_STATE_FILE','/var/lib/irc-gitwatch/state.json'),
 state_backup      => env_bool('STATE_BACKUP_ENABLED',1),
 poll_enabled      => env_bool('GITHUB_POLL_ENABLED',1),
 reconcile         => env_int('GITHUB_RECONCILE_SECONDS',300,60,86400),
 events_max_pages  => env_int('GITHUB_EVENTS_MAX_PAGES',3,1,5),
 commit_enrich     => env_bool('GITHUB_COMMIT_ENRICHMENT_ENABLED',1),
 commit_enrich_max => env_int('GITHUB_COMMIT_ENRICHMENT_MAX_PER_SCAN',3,1,20),
 http_proxy        => env_text('GITHUB_HTTP_PROXY',''),

 hook_secret       => env_text('GITHUB_WEBHOOK_SECRET',''),
 hook_bind         => env_text('GITHUB_WEBHOOK_BIND','127.0.0.1'),
 hook_port         => env_int('GITHUB_WEBHOOK_PORT',9510,1,65535),
 hook_path         => env_text('GITHUB_WEBHOOK_PATH','/githubhook'),
 hook_root_alias   => env_bool('GITHUB_WEBHOOK_ROOT_ALIAS',1),
 hook_max          => env_int('GITHUB_WEBHOOK_MAX_BODY',2_000_000,1024,25_000_000),

 epiknet_enabled   => env_bool('EPIKNET_ENABLED',0),
 irc_host          => env_text('IRC_HOST','irc.epiknet.org'),
 irc_port          => env_int('IRC_PORT',6697,1,65535),
 irc_channel       => env_text('IRC_CHANNEL','#irc-gitwatch'),
 irc_nick          => env_text('IRC_NICK','gitwatch'),
 irc_user          => env_text('IRC_USER',env_text('IRC_NICK','gitwatch')),
 irc_realname      => env_text('IRC_REALNAME','IRC GitWatch'),
 irc_colors        => env_bool('IRC_COLORS',1),
 startup_announce  => env_bool('IRC_STARTUP_ANNOUNCE',1),
 send_interval     => env_int('IRC_SEND_INTERVAL_MS',800,250,5000)/1000,
 delivery_settle   => env_int('IRC_DELIVERY_SETTLE_MS',1200,250,5000)/1000,
 delivery_retry    => env_int('IRC_DELIVERY_RETRY_SECONDS',60,5,3600),
 required_targets  => env_text('IRC_REQUIRED_TARGETS',''),
 repo_routes       => env_text('IRC_REPO_ROUTES',''),
 icon_mode         => lc(env_text('IRC_ICON_MODE','compat')),

 rss_enabled       => env_bool('RSS_ENABLED',0),
 rss_url           => env_text('RSS_URL',''),
 rss_interval      => env_int('RSS_POLL_SECONDS',120,60,86400),
 rss_max_items     => env_int('RSS_MAX_ITEMS',50,1,200),

 actions_enabled   => env_bool('GITHUB_ACTIONS_ENABLED',1),
 actions_idle      => env_int('GITHUB_ACTIONS_IDLE_SECONDS',120,60,3600),
 actions_fast      => env_int('GITHUB_ACTIONS_FAST_SECONDS',30,15,600),
 actions_fast_win  => env_int('GITHUB_ACTIONS_FAST_WINDOW_SECONDS',900,120,3600),
 actions_per_page  => env_int('GITHUB_ACTIONS_PER_PAGE',20,5,100),
 actions_max_pages => env_int('GITHUB_ACTIONS_MAX_PAGES',3,1,5),
 actions_fail_only => env_bool('GITHUB_ACTIONS_FAILURES_ONLY',1),
 actions_show_jobs => env_bool('GITHUB_ACTIONS_SHOW_JOBS',0),
 actions_recovery  => env_bool('GITHUB_ACTIONS_RECOVERY',1),
 actions_enrich    => env_bool('GITHUB_ACTIONS_ENRICH_FAILURES',1),
 actions_job_max   => env_int('GITHUB_ACTIONS_FAILED_JOBS_MAX',3,1,10),
 actions_slow      => env_int('GITHUB_ACTIONS_SLOW_SECONDS',0,0,86400),
 actions_running_max=>env_int('GITHUB_ACTIONS_RUNNING_MAX',5,1,10),
 actions_expect    => env_int('GITHUB_ACTIONS_EXPECT_AFTER_PUSH_SECONDS',0,0,86400),
 actions_expect_max=>env_int('GITHUB_ACTIONS_EXPECT_MAX',20,1,100),
 actions_expect_branches=>env_text('GITHUB_ACTIONS_EXPECT_BRANCHES',''),
 actions_health_branches=>env_text('GITHUB_ACTIONS_HEALTH_BRANCHES',''),
 actions_flaky_window=>env_int('GITHUB_ACTIONS_FLAKY_WINDOW_SECONDS',0,0,86400),
 actions_flaky_transitions=>env_int('GITHUB_ACTIONS_FLAKY_TRANSITIONS',3,2,10),

 traffic_enabled   => env_bool('GITHUB_TRAFFIC_ENABLED',1),
 traffic_interval  => env_int('GITHUB_TRAFFIC_SECONDS',3600,300,86400),
 traffic_top       => env_int('GITHUB_TRAFFIC_TOP',5,1,10),

 account           => env_text('GITHUB_ACCOUNT',''),
 account_enabled   => env_bool('GITHUB_ACCOUNT_ENABLED',1),
 account_interval  => env_int('GITHUB_ACCOUNT_SECONDS',900,300,86400),
 account_max_pages => env_int('GITHUB_ACCOUNT_MAX_PAGES',3,1,10),
 account_top       => env_int('GITHUB_ACCOUNT_TOP',6,3,20),
 account_stale_days=> env_int('GITHUB_ACCOUNT_STALE_DAYS',180,30,3650),
 account_changes_max=>env_int('GITHUB_ACCOUNT_CHANGES_MAX',100,20,500),

 history_max       => env_int('ACTIVITY_HISTORY_MAX',20,5,100),
 history_show      => env_int('ACTIVITY_HISTORY_SHOW',5,1,10),
 broadcast_audit_max=>env_int('BROADCAST_AUDIT_MAX',30,5,100),
 metrics_enabled   => env_bool('METRICS_ENABLED',1),
 dashboard_poll     => env_int('DASHBOARD_POLL_SECONDS',3,1,60),
 dashboard_hidden   => env_int('DASHBOARD_HIDDEN_POLL_SECONDS',20,5,300),
 dashboard_timeout  => env_int('DASHBOARD_FETCH_TIMEOUT_SECONDS',4,1,20),
 dashboard_public_url=>env_text('DASHBOARD_PUBLIC_URL',''),

 ci_editors        => env_text('IRC_CI_EDITORS',''),
 cmd_cooldown      => env_int('IRC_COMMAND_COOLDOWN_MS',750,0,10000)/1000,
 reconnect_stable  => env_int('IRC_RECONNECT_STABLE_SECONDS',0,0,3600),
 reconnect_max     => env_int('IRC_RECONNECT_MAX_SECONDS',300,30,3600),
 irc_idle_ping     => env_int('IRC_IDLE_PING_SECONDS',300,0,3600),
 irc_pong_timeout  => env_int('IRC_PONG_TIMEOUT_SECONDS',60,10,300),
 enrich_reserve    => env_int('GITHUB_ENRICHMENT_RESERVE',0,0,100000),
 rate_safety       => env_int('GITHUB_RATE_SAFETY_SECONDS',2,0,60),
 secondary_max     => env_int('GITHUB_SECONDARY_BACKOFF_MAX_SECONDS',900,60,3600),
 http_read_timeout => env_int('HTTP_READ_TIMEOUT_SECONDS',5,1,10),
 health_queue_age => env_int('HEALTH_QUEUE_AGE_SECONDS',0,0,31536000),
 health_queue_warn => env_int('HEALTH_QUEUE_WARN',150,1,MAX_PENDING),
 ops_alerts        => env_bool('OPS_ALERTS_ENABLED',0),
 ops_debounce      => env_int('OPS_ALERTS_DEBOUNCE_SECONDS',60,10,3600),

 libera_enabled    => env_bool('LIBERA_ENABLED',0),
 libera_host       => env_text('LIBERA_HOST','irc.libera.chat'),
 libera_port       => env_int('LIBERA_PORT',6697,1,65535),
 libera_channel    => env_text('LIBERA_CHANNEL',env_text('IRC_CHANNEL','#irc-gitwatch')),
 libera_nick       => env_text('LIBERA_NICK',env_text('IRC_NICK','gitwatch')),
 libera_user       => env_text('LIBERA_USER',env_text('IRC_USER',env_text('IRC_NICK','gitwatch'))),
 libera_realname   => env_text('LIBERA_REALNAME','IRC GitWatch'),
 libera_sasl_account=> env_text('LIBERA_SASL_ACCOUNT',''),
 libera_sasl_password=>env_text('LIBERA_SASL_PASSWORD',''),
 libera_require_sasl=> env_bool('LIBERA_REQUIRE_SASL',1),

 undernet_enabled  => env_bool('UNDERNET_ENABLED',0),
 undernet_host     => env_text('UNDERNET_HOST','irc.undernet.org'),
 undernet_port     => env_int('UNDERNET_PORT',6667,1,65535),
 undernet_tls      => env_bool('UNDERNET_TLS',0),
 undernet_nick     => env_text('UNDERNET_NICK',env_text('IRC_NICK','gitwatch')),
 undernet_user     => env_text('UNDERNET_USER',env_text('IRC_USER',env_text('IRC_NICK','gitwatch'))),
 undernet_realname => env_text('UNDERNET_REALNAME','IRC GitWatch'),
 undernet_teuk     => env_text('UNDERNET_CHANNEL_PRIMARY',env_text('UNDERNET_CHANNEL_TEUK','#irc-gitwatch')),
 undernet_teuk_key => env_text('UNDERNET_CHANNEL_PRIMARY_KEY',env_text('UNDERNET_CHANNEL_TEUK_KEY','')),
 undernet_miaw     => env_text('UNDERNET_CHANNEL_SECONDARY',env_text('UNDERNET_CHANNEL_MIAW','#irc-gitwatch-ops')),
 undernet_join_retry=> env_int('UNDERNET_JOIN_RETRY_SECONDS',60,15,3600),
 undernet_connect_timeout=>env_int('UNDERNET_CONNECT_TIMEOUT_SECONDS',5,2,30),
 undernet_register_timeout=>env_int('UNDERNET_REGISTER_TIMEOUT_SECONDS',12,5,60),
);
$CFG{hook_path}='/'.$CFG{hook_path} unless $CFG{hook_path}=~m{^/};
my @REPOS;
{
 my%seen;
 my@names=($CFG{repo},split/,/,$CFG{repos_extra});
 for my$name(@names){$name=clean_config_text($name);next if$name eq''||$seen{lc$name}++;push@REPOS,{
  name=>$name,
  api_url=>"https://api.github.com/repos/$name/events?per_page=100",
  actions_url=>"https://api.github.com/repos/$name/actions/runs?per_page=$CFG{actions_per_page}",
  traffic_base=>"https://api.github.com/repos/$name/traffic",
 }}
}
my($repo_owner)=split m{/},$CFG{repo},2;
$CFG{account}=lc($CFG{account} ne''?$CFG{account}:($repo_owner||''));
$CFG{api_url}="https://api.github.com/repos/$CFG{repo}/events?per_page=100";
$CFG{actions_url}="https://api.github.com/repos/$CFG{repo}/actions/runs?per_page=$CFG{actions_per_page}";
$CFG{traffic_base}="https://api.github.com/repos/$CFG{repo}/traffic";
$CFG{account_url}="https://api.github.com/users/$CFG{account}/repos?type=owner&sort=updated&direction=desc&per_page=100";

sub clean_config_text { my($s)=@_;$s//=q{};$s=~s/^\s+|\s+$//g;$s }
sub repo_key { lc(clean_config_text($_[0]//'')) }
sub configured_repos { @REPOS }
sub configured_repo_names { map{$_->{name}}@REPOS }
sub repo_spec {
 my($name)=@_;my$wanted=repo_key($name);for my$r(@REPOS){return$r if repo_key($r->{name})eq$wanted}undef;
}
sub repo_spec_query {
 my($name)=@_;$name=clean_config_text($name);return$REPOS[0]if$name eq'';my$exact=repo_spec($name);return$exact if$exact;
 my@short=grep{my(undef,$n)=split m{/},$_->{name},2;defined$n&&lc($n)eq lc($name)}@REPOS;@short==1?$short[0]:undef;
}

sub config_errors {
 my @e;
 push @e,'GITHUB_REPO must look like owner/repository' unless $CFG{repo}=~m{^[^/\s]+/[^/\s]+$};
 for my$r(@REPOS){push@e,"GITHUB_REPOS contains invalid repository '$r->{name}'" unless$r->{name}=~m{^[^/\s]+/[^/\s]+$}}
 push @e,'GITHUB_ACCOUNT must be a valid GitHub username' if $CFG{account_enabled}&&$CFG{account}!~/^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?$/;
 push @e,'IRC_CHANNEL must start with #' if $CFG{epiknet_enabled}&&$CFG{irc_channel}!~/^#/;
 push @e,'IRC_NICK must not contain whitespace' if $CFG{epiknet_enabled}&&$CFG{irc_nick}=~/\s/;
 push @e,'GITHUB_STATE_FILE must be absolute' unless $CFG{state_file}=~m{^/};
 push @e,'GITHUB_WEBHOOK_PATH must start with /' unless $CFG{hook_path}=~m{^/};
 push @e,'DASHBOARD_PUBLIC_URL must be http:// or https://' if $CFG{dashboard_public_url} ne''&&$CFG{dashboard_public_url}!~m{^https?://}i;
 push @e,'GITHUB_HTTP_PROXY must be http:// or https://' if $CFG{http_proxy} ne'' && $CFG{http_proxy}!~m{^https?://}i;
 push @e,'RSS_URL must be http:// or https://' if $CFG{rss_enabled} && $CFG{rss_url}!~m{^https?://}i;
 push @e,'IRC_ICON_MODE must be compat, emoji or ascii' unless $CFG{icon_mode}=~/^(?:compat|emoji|ascii)$/;
 push @e,'LIBERA_CHANNEL must start with #' if $CFG{libera_enabled} && $CFG{libera_channel}!~/^#/;
 push @e,'LIBERA_NICK must not contain whitespace' if $CFG{libera_enabled} && $CFG{libera_nick}=~/\s/;
 push @e,'LIBERA_SASL_ACCOUNT and LIBERA_SASL_PASSWORD must be set together' if $CFG{libera_enabled} && (($CFG{libera_sasl_account}eq'') != ($CFG{libera_sasl_password}eq''));
 push @e,'UNDERNET_CHANNEL_PRIMARY must start with #' if $CFG{undernet_enabled} && $CFG{undernet_teuk}!~/^#/;
 push @e,'UNDERNET_CHANNEL_SECONDARY must be empty or start with #' if $CFG{undernet_enabled} && $CFG{undernet_miaw}ne''&&$CFG{undernet_miaw}!~/^#/;
 push @e,'UNDERNET channels must be different' if $CFG{undernet_enabled} && $CFG{undernet_miaw}ne''&&lc($CFG{undernet_teuk}) eq lc($CFG{undernet_miaw});
 push @e,'UNDERNET_NICK must not contain whitespace' if $CFG{undernet_enabled} && $CFG{undernet_nick}=~/\s/;
 push @e,'UNDERNET_CHANNEL_PRIMARY_KEY must not contain whitespace' if $CFG{undernet_enabled} && $CFG{undernet_teuk_key}=~/\s/;
 for my$id(missing_required_targets()){
  push@e,"IRC_REQUIRED_TARGETS requires missing target $id" unless target_by_id($id);
 }
 push @e,repo_route_errors();
 @e;
}
sub config_check { my @e=config_errors(); logmsg('ERROR',$_) for @e; logmsg('INFO','Configuration check: OK') unless @e; @e?1:0 }

# ── Process state ─────────────────────────────────────────────────────────────
my %STATS=map {($_=>0)} qw(hook_received hook_valid hook_sent hook_dupe hook_invalid hook_suppressed hook_bad_signature hook_bad_content_type hook_missing_headers hook_bad_json hook_wrong_repo hook_read_rejected hook_disabled_requests http_requests http_bad_requests http_chunked_requests http_expect_continue hook_root_alias_hits dashboard_api_requests dashboard_api_errors poll_runs poll_pages poll_gap poll_new poll_sent poll_not_modified poll_errors push_enrich_requests push_enriched push_enrich_errors push_enrich_skipped actions_polls actions_pages actions_gap actions_new actions_sent actions_not_modified actions_errors actions_failures actions_success actions_recoveries actions_enriched actions_enrich_skipped actions_slow_alerts actions_missing_alerts actions_expect_cleared actions_flaky_alerts traffic_cycles traffic_requests traffic_errors traffic_forbidden account_polls account_pages account_not_modified account_errors account_repos_seen account_changes_detected broadcast_enqueued broadcast_completed broadcast_delivery_attempts broadcast_delivery_failures irc_delivery_rejected queue_dropped queue_partial_dropped rate_limit_hits dedupe_poll dedupe_actions dedupe_ci_stale commit_cache_hits reserve_skips scan_aborts irc_epiknet_sent irc_libera_sent irc_undernet_sent irc_undernet_teuk_sent irc_undernet_miaw_sent irc_epiknet_reconnects irc_libera_reconnects irc_undernet_reconnects irc_heartbeat_pings irc_heartbeat_timeouts irc_join_retries irc_join_rejects http_listener_starts command_throttled state_backups state_recoveries state_save_errors ops_degraded_alerts ops_recovery_alerts rss_polls rss_new rss_sent rss_not_modified rss_unchanged rss_errors);
my %STATE=(etag=>'',event_seen=>{},deliveries=>{},fingerprints=>{},pending=>[],history=>[],broadcast_seq=>0,broadcast_history=>[],delivery_stats=>{},last_hook_ok=>0,last_hook_event=>'',last_hook_reject_reason=>'',last_hook_reject_at=>0,last_event_text=>'',last_event_source=>'',last_event_at=>0,actions_seen=>{},actions_etag=>'',last_actions_ok=>0,last_action_name=>'',last_action_conclusion=>'',last_action_url=>'',last_action_at=>0,ci_default_branch=>'',ci_bad_state=>{},ci_running=>{},ci_slow_seen=>{},ci_expected=>{},ci_sha_seen=>{},ci_flap_state=>{},ci_enrich_pending=>[],ci_run_history=>[],traffic_clones=>{},traffic_views=>{},traffic_referrers=>[],traffic_paths=>[],traffic_history=>{},last_traffic_ok=>0,repo_state=>{},account_etag=>'',account_repos=>[],account_history=>{},account_changes=>[],last_account_ok=>0,rss_seen=>{},rss_etag=>'',rss_modified=>'',last_rss_ok=>0,last_rss_title=>'',last_rss_link=>'',rss_id_version=>0,rss_text_version=>0,rss_digest=>'',stats_version=>0,ops_health_key=>'',ops_health_since=>0,ops_health_alerted=>0,ops_degraded_announced=>0);
my %RUN=(
 started=>time, stopping=>0,
 listener=>undef,http_listener_error=>'',http_listener_started=>0,next_http_retry=>0,http_last_at=>0,http_last_method=>'',http_last_path=>'',http_last_status=>0,
 token=>$CFG{token}, auth_state=>$CFG{token} ne''?'unchecked':'anonymous', auth_login=>'', auth_events=>'unchecked', auth_actions=>'unchecked', auth_error=>'',
 rate_limit=>'?',rate_remaining=>'?',rate_reset=>'?',rate_block_until=>0,rate_block_reason=>'',rate_secondary_streak=>0,last_api_ok=>0,last_api_error=>'',poll_min=>60,next_poll=>time+3,events_scan=>undef,
 actions_next=>time+10,actions_fast_until=>0,actions_error=>'',actions_auth_mode=>'unchecked',actions_error_streak=>0,actions_scan=>undef,cmd_last=>{},delivery_receipts=>{},
 traffic_next=>time+20,traffic_stage=>0,traffic_cycle=>{},traffic_error=>'',traffic_permission=>'waiting',traffic_render_error=>'',
 account_next=>time+35,account_error=>'',account_scan=>undef,
 rss_next=>time+5,rss_error=>'',rss_failures=>0,rss_dirty=>0,maintenance_cursor=>0,state_loaded_from=>'none',state_last_saved=>0,state_last_error=>'',
 repo_runtime=>{},repo_cursor=>0,
);

# Repository-local state is swapped into the historical top-level slots while
# one repository is serviced. This keeps the mature single-repository code
# small, gives every repository independent cursors/CI/traffic, and leaves a
# v0.31-compatible primary view at the top level of the state document.
my@REPO_STATE_KEYS=qw(etag event_seen actions_seen actions_etag last_actions_ok last_action_name last_action_conclusion last_action_url last_action_at ci_default_branch ci_bad_state ci_running ci_slow_seen ci_expected ci_sha_seen ci_flap_state ci_enrich_pending ci_run_history traffic_clones traffic_views traffic_referrers traffic_paths traffic_history last_traffic_ok);
my@REPO_RUN_KEYS=qw(last_api_ok last_api_error poll_min next_poll events_scan actions_next actions_fast_until actions_error actions_auth_mode actions_error_streak actions_scan traffic_next traffic_stage traffic_cycle traffic_error traffic_permission traffic_render_error events_fresh actions_fresh auth_events auth_actions);
my$ACTIVE_REPO_KEY=repo_key($CFG{repo});

sub blank_repo_state {
 +{etag=>'',event_seen=>{},actions_seen=>{},actions_etag=>'',last_actions_ok=>0,last_action_name=>'',last_action_conclusion=>'',last_action_url=>'',last_action_at=>0,ci_default_branch=>'',ci_bad_state=>{},ci_running=>{},ci_slow_seen=>{},ci_expected=>{},ci_sha_seen=>{},ci_flap_state=>{},ci_enrich_pending=>[],ci_run_history=>[],traffic_clones=>{},traffic_views=>{},traffic_referrers=>[],traffic_paths=>[],traffic_history=>{},last_traffic_ok=>0};
}
sub blank_repo_runtime {
 my($offset)=@_;$offset=int($offset||0);+{last_api_ok=>0,last_api_error=>'',poll_min=>60,next_poll=>time+3+$offset,events_scan=>undef,actions_next=>time+10+$offset,actions_fast_until=>0,actions_error=>'',actions_auth_mode=>'unchecked',actions_error_streak=>0,actions_scan=>undef,traffic_next=>time+20+$offset,traffic_stage=>0,traffic_cycle=>{},traffic_error=>'',traffic_permission=>'waiting',traffic_render_error=>'',events_fresh=>1,actions_fresh=>1,auth_events=>'unchecked',auth_actions=>'unchecked'};
}
sub repo_state_from {
 my($src)=@_;my$x=blank_repo_state();return$x unless ref($src)eq'HASH';
 for my$k(@REPO_STATE_KEYS){next unless exists$src->{$k};my$want=ref($x->{$k});my$got=ref($src->{$k});next if$want ne$got;$x->{$k}=$src->{$k}}
 $x;
}
sub sync_active_repo_context {
 return unless$ACTIVE_REPO_KEY ne''&&ref($STATE{repo_state})eq'HASH'&&ref($RUN{repo_runtime})eq'HASH';
 my$s=$STATE{repo_state}{$ACTIVE_REPO_KEY}||=blank_repo_state();my$r=$RUN{repo_runtime}{$ACTIVE_REPO_KEY}||=blank_repo_runtime();
 $s->{$_}=$STATE{$_} for@REPO_STATE_KEYS;$r->{$_}=$RUN{$_} for@REPO_RUN_KEYS;
}
sub load_repo_context {
 my($spec)=@_;my$key=repo_key($spec->{name});my$s=$STATE{repo_state}{$key}||=blank_repo_state();my$r=$RUN{repo_runtime}{$key}||=blank_repo_runtime();
 $STATE{$_}=$s->{$_} for@REPO_STATE_KEYS;$RUN{$_}=$r->{$_} for@REPO_RUN_KEYS;
 $ACTIVE_REPO_KEY=$key;
 @CFG{qw(repo api_url actions_url traffic_base)}=@$spec{qw(name api_url actions_url traffic_base)};
}
sub initialize_repo_contexts {
 my($saved)=@_;$STATE{repo_state}={}unless ref($STATE{repo_state})eq'HASH';$RUN{repo_runtime}={};
 my$primary=repo_key($REPOS[0]{name});my$nested=ref($saved)eq'HASH'&&ref($saved->{repo_state})eq'HASH'?$saved->{repo_state}:{};
 my%persisted=map{(repo_key($_)=>$nested->{$_})}keys%$nested;
 for my$i(0..$#REPOS){my$r=$REPOS[$i];my$key=repo_key($r->{name});my$src=$persisted{$key};$src={map{($_=>$STATE{$_})}@REPO_STATE_KEYS}if$key eq$primary&&!$src;$STATE{repo_state}{$key}=repo_state_from($src);my$rr=blank_repo_runtime($i*2);$rr->{events_fresh}=keys(%{$STATE{repo_state}{$key}{event_seen}})?0:1;$rr->{actions_fresh}=keys(%{$STATE{repo_state}{$key}{actions_seen}})?0:1;$RUN{repo_runtime}{$key}=$rr}
 $ACTIVE_REPO_KEY='';load_repo_context($REPOS[0]);
}
sub with_repo_context {
 my($spec,$code)=@_;my$previous=repo_spec($CFG{repo})||$REPOS[0];sync_active_repo_context();load_repo_context($spec);
 my($result,$ok,$err);$ok=eval{$result=$code->();1};$err=$@;sync_active_repo_context();load_repo_context($previous);die$err unless$ok;$result;
}
sub repository_status_rows {
 sync_active_repo_context();my@rows;
 for my$r(@REPOS){push@rows,with_repo_context($r,sub{+{name=>$CFG{repo},primary=>repo_key($CFG{repo})eq repo_key($REPOS[0]{name})?1:0,events=>api_state(),actions=>actions_state(),traffic=>traffic_state(),last_events_ok=>int($RUN{last_api_ok}||0),last_actions_ok=>int($STATE{last_actions_ok}||0),last_traffic_ok=>int($STATE{last_traffic_ok}||0),events_error=>clean($RUN{last_api_error}||''),actions_error=>clean($RUN{actions_error}||''),traffic_error=>clean($RUN{traffic_error}||''),ci_failures=>current_ci_failure_count(),ci_health_failures=>current_ci_health_failure_count(),ci_branch_failures=>current_ci_branch_failure_count(),ci_running=>current_ci_running_count(),ci_expected=>current_ci_expected_count()}})}
 @rows;
}
sub repository_state_rollup {
 my($rows,$field)=@_;my@v=map{clean($_->{$field}||'waiting')}@{$rows||[]};return'off'if@v&&scalar(grep{$_ eq'off'}@v)==@v;
 return'error'if grep{$_ eq'error'}@v;return'limited'if grep{$_ eq'limited'||$_ eq'needs_token'}@v;return'waiting'if grep{$_ eq'waiting'}@v;'online';
}
initialize_repo_contexts();


my @NETS=(
 {
  id=>'epiknet',label=>'EpiKnet',enabled=>$CFG{epiknet_enabled},tls=>1,
  host=>$CFG{irc_host},port=>$CFG{irc_port},channel=>$CFG{irc_channel},
  channels=>[{name=>$CFG{irc_channel},key=>'',label=>'primary',joined=>0,next_join=>0,join_error=>'',startup_sent=>0,startup_pending_until=>0,startup_plain=>0,plain_only=>0,send_error=>'',send_retry_at=>0}],
  nick=>$CFG{irc_nick},user=>$CFG{irc_user},realname=>$CFG{irc_realname},
  sasl_account=>'',sasl_password=>'',require_sasl=>0,sasl_state=>'off',
  socket=>undef,buf=>'',up=>0,next_reconnect=>0,next_send=>0,startup_sent=>0,reconnect_delay=>10,last_rx=>0,last_join=>0,last_ping=>0,pong_deadline=>0,ping_token=>'',send_cursor=>0,
 },
 {
  id=>'libera',label=>'Libera',enabled=>$CFG{libera_enabled},tls=>1,
  host=>$CFG{libera_host},port=>$CFG{libera_port},channel=>$CFG{libera_channel},
  channels=>[{name=>$CFG{libera_channel},key=>'',label=>'primary',joined=>0,next_join=>0,join_error=>'',startup_sent=>0,startup_pending_until=>0,startup_plain=>0,plain_only=>0,send_error=>'',send_retry_at=>0}],
  nick=>$CFG{libera_nick},user=>$CFG{libera_user},realname=>$CFG{libera_realname},
  sasl_account=>$CFG{libera_sasl_account},sasl_password=>$CFG{libera_sasl_password},require_sasl=>$CFG{libera_require_sasl},
  sasl_state=>'off',socket=>undef,buf=>'',up=>0,next_reconnect=>0,next_send=>0,startup_sent=>0,reconnect_delay=>10,last_rx=>0,last_join=>0,last_ping=>0,pong_deadline=>0,ping_token=>'',send_cursor=>0,
 },
 {
  id=>'undernet',label=>'Undernet',enabled=>$CFG{undernet_enabled},tls=>$CFG{undernet_tls},fast_registration=>1,
  host=>$CFG{undernet_host},port=>$CFG{undernet_port},channel=>$CFG{undernet_teuk},
  channels=>[
   {name=>$CFG{undernet_teuk},key=>$CFG{undernet_teuk_key},label=>'primary',joined=>0,next_join=>0,join_error=>'',startup_sent=>0,startup_pending_until=>0,startup_plain=>0,plain_only=>0,send_error=>'',send_retry_at=>0},
   ($CFG{undernet_miaw}ne''?({name=>$CFG{undernet_miaw},key=>'',label=>'secondary',joined=>0,next_join=>0,join_error=>'',startup_sent=>0,startup_pending_until=>0,startup_plain=>0,plain_only=>0,send_error=>'',send_retry_at=>0}):()),
  ],
  nick=>$CFG{undernet_nick},user=>$CFG{undernet_user},realname=>$CFG{undernet_realname},
  sasl_account=>'',sasl_password=>'',require_sasl=>0,sasl_state=>'off',
  socket=>undef,buf=>'',up=>0,next_reconnect=>0,next_send=>0,startup_sent=>0,reconnect_delay=>10,last_rx=>0,last_join=>0,last_ping=>0,pong_deadline=>0,ping_token=>'',send_cursor=>0,
 },
);
my %NET=map{($_->{id}=>$_)}@NETS;
sub enabled_nets { grep{$_->{enabled}}@NETS }
sub online_nets  { grep{$_->{enabled}&&$_->{up}&&$_->{socket}}@NETS }
sub net_channels {
 my($net)=@_;return()unless$net;
 return @{$net->{channels}} if ref($net->{channels})eq'ARRAY'&&@{$net->{channels}};
 ({name=>$net->{channel},key=>'',label=>$net->{channel}});
}
sub delivery_target_id {
 my($net,$channel)=@_;my@c=net_channels($net);
 # Undernet is channel-addressable even when only its primary channel is
 # configured. Keeping the channel-qualified ID preserves its delivery audit
 # and pending-state identity when an optional secondary target is removed.
 return$net->{id} if@c<=1&&$net->{id}ne'undernet';
 $net->{id}.':'.lc(clean($channel||''));
}
sub target_metric_key {
 my($net,$channel)=@_;my@c=net_channels($net);return$net->{id} if@c<=1&&$net->{id}ne'undernet';
 my$k=lc(clean($channel||''));$k=~s/^[#&]+//;$k=~s/[^a-z0-9]+/_/g;$k=~s/^_+|_+$//g;
 $net->{id}.'_'.$k;
}
sub enabled_targets {
 my@out;for my$net(enabled_nets()){for my$ch(net_channels($net)){push@out,{net=>$net,channel=>$ch->{name},key=>$ch->{key}||'',id=>delivery_target_id($net,$ch->{name}),metric=>target_metric_key($net,$ch->{name})}}}
 @out;
}
sub target_by_id {
 my($id)=@_;$id=clean($id||'');for my$t(enabled_targets()){return$t if$t->{id}eq$id}undef;
}
sub current_target_ids { map{$_->{id}}enabled_targets() }
sub required_target_ids {
 my%seen;grep{length&&!$seen{$_}++}map{lc clean($_)}split/,/,$CFG{required_targets}||'';
}
sub missing_required_targets { grep{!target_by_id($_)}required_target_ids() }

# Routing selects delivery destinations, never acquisition/dashboard scopes.
# Keys are network:#channel even where historical delivery IDs omit channel.
my(%REPO_ROUTES,@REPO_ROUTE_ERRORS);
configure_repo_routes();
sub repo_route_key { lc($_[0]{id}).':'.lc(clean_config_text($_[1])) }
sub configure_repo_routes {
 %REPO_ROUTES=();@REPO_ROUTE_ERRORS=();return unless length $CFG{repo_routes};
 if(length(encode('UTF-8',$CFG{repo_routes}))>32768){push@REPO_ROUTE_ERRORS,'IRC_REPO_ROUTES exceeds 32768 bytes';return}
 my$doc=eval{decode_json(encode('UTF-8',$CFG{repo_routes}))};
 if(ref($doc)ne'HASH'){push@REPO_ROUTE_ERRORS,'IRC_REPO_ROUTES must be a JSON object';return}
 if(keys(%$doc)>100){push@REPO_ROUTE_ERRORS,'IRC_REPO_ROUTES has more than 100 destinations';return}
 my%available=map{(repo_route_key($_->{net},$_->{channel})=>1)}enabled_targets();
 for my$raw(sort keys%$doc){
  my$key=lc(clean_config_text($raw));
  if($key ne'*'&&!$available{$key}){push@REPO_ROUTE_ERRORS,"IRC_REPO_ROUTES destination '$key' is not enabled/configured";next}
  if(exists$REPO_ROUTES{$key}){push@REPO_ROUTE_ERRORS,"IRC_REPO_ROUTES duplicates destination '$key'";next}
  my$value=$doc->{$raw};
  if(!ref($value)&&defined($value)&&lc(clean_config_text($value))=~/\A(?:all|none)\z/){$REPO_ROUTES{$key}=lc(clean_config_text($value));next}
  if(ref($value)ne'ARRAY'||@$value>100){push@REPO_ROUTE_ERRORS,"IRC_REPO_ROUTES '$key' requires all, none or an array of watched repositories";next}
  my(@names,%seen);my$bad=0;
  for my$name(@$value){
   if(!defined($name)||ref($name)){$bad=1;last}
   $name=clean_config_text($name);
   if(!length($name)||$name=~/[\x00-\x20\x7f]/){$bad=1;last}
   my$spec=repo_spec_query($name);if(!$spec){$bad=1;last}
   push@names,$spec->{name}unless$seen{repo_key($spec->{name})}++;
  }
  if($bad){push@REPO_ROUTE_ERRORS,"IRC_REPO_ROUTES '$key' contains an unknown, ambiguous or invalid repository";next}
  $REPO_ROUTES{$key}=\@names;
 }
}
sub repo_route_errors { @REPO_ROUTE_ERRORS }
sub target_repo_route {
 my($target)=@_;my$key=repo_route_key($target->{net},$target->{channel});
 my$explicit=exists$REPO_ROUTES{$key};my$value=$explicit?$REPO_ROUTES{$key}:exists$REPO_ROUTES{'*'}?$REPO_ROUTES{'*'}:'all';
 my$mode=ref($value)eq'ARRAY'?(@$value?'selected':'none'):$value;
 my@repos=$mode eq'all'?configured_repo_names():$mode eq'selected'?@$value:();
 +{mode=>$mode,repos=>\@repos,key=>$key,explicit=>$explicit?1:0};
}
sub repo_route_rows {
 [map{my$t=$_;my$p=target_repo_route($t);+{target_id=>$t->{id},network=>$t->{net}{id},channel=>$t->{channel},%$p}}enabled_targets()];
}
sub repository_source { ($_[0]||'')=~/\A(?:hook|poll|actions|legacy)\z/ }
sub pending_item_repo {
 my($item)=@_;return repo_key($item->{repo})if defined($item->{repo})&&!ref($item->{repo})&&length($item->{repo});
 return''unless repository_source($item->{source});
 my$text=plain_irc($item->{text}||'');
 # Older multi-repository formatted events had a leading repository label.
 return repo_key($1)if$text=~/\A\[([^\]\s]+\/[^\]\s]+)\]\s/;
 # Ambiguous old text is eligible only on all-repository routes.
 '';
}
sub target_accepts_item {
 my($target,$item)=@_;return 1 unless repository_source($item->{source})||length($item->{repo}||'');
 my$policy=target_repo_route($target);my$repo=pending_item_repo($item);
 return$policy->{mode}eq'all'?1:0 if$repo eq'';
 return 0 unless repo_spec($repo); # Removed global scopes are not replayed.
 return scalar grep{repo_key($_)eq$repo}@{$policy->{repos}};
}
sub delivery_receipt {
 my($target_id)=@_;return undef unless ref($RUN{delivery_receipts})eq'HASH';$RUN{delivery_receipts}{$target_id};
}
sub cancel_target_receipt {
 my($net,$channel)=@_;return 0 unless$net;my$id=delivery_target_id($net,$channel);
 return delete($RUN{delivery_receipts}{$id})?1:0;
}
sub cancel_net_receipts {
 my($net)=@_;return 0 unless$net;my$n=0;
 for my$id(keys%{$RUN{delivery_receipts}}){my$r=$RUN{delivery_receipts}{$id};next unless ref($r)eq'HASH'&&($r->{network}||'')eq$net->{id};delete$RUN{delivery_receipts}{$id};$n++}
 $n;
}
sub ensure_item_targets {
 my($item)=@_;return[]unless$item&&ref($item)eq'HASH';
 if(ref($item->{targets})ne'ARRAY'||(!@{$item->{targets}}&&!$item->{routing_version})){
  $item->{targets}=[current_target_ids()];
  $item->{routing_version}=1 if@{$item->{targets}};
 }
 my%enabled=map{($_->{id}=>$_)}enabled_targets();
 my%seen;my@active=grep{$enabled{$_}&&!$seen{$_}++&&target_accepts_item($enabled{$_},$item)}map{clean($_)}@{$item->{targets}};
 $item->{routing_version}=1 if@{$item->{targets}}; # Never re-add retired obligations.
 $item->{targets}=\@active;\@active;
}
sub item_target_ids {
 my($item)=@_;my$a=ensure_item_targets($item);@$a;
}
sub broadcast_event_id {
 my($src,$text,$now)=@_;$STATE{broadcast_seq}=int($STATE{broadcast_seq}||0)+1;
 'b'.$STATE{broadcast_seq}.'-'.int(($now||time)*1000).'-'.substr(sha256_hex(encode('UTF-8',join("\x1f",$src||'',plain_irc($text||''),$STATE{broadcast_seq}))),0,8);
}
sub record_broadcast_enqueue {
 my($item)=@_;return 0 unless$item&&ref($item)eq'HASH';
 my%targets=map{($_=>int($item->{delivered}{$_}||0))}item_target_ids($item);
 push@{$STATE{broadcast_history}},{
  id=>$item->{id}||'',source=>clean($item->{source}||'unknown'),repo=>pending_item_repo($item),created=>int($item->{created}||time),
  text=>short(plain_irc($item->{text}||''),220),targets=>\%targets,status=>'pending',
 };
 splice@{$STATE{broadcast_history}},0,@{$STATE{broadcast_history}}-$CFG{broadcast_audit_max}
  if@{$STATE{broadcast_history}}>$CFG{broadcast_audit_max};
 1;
}
sub broadcast_history_entry {
 my($id)=@_;return unless$id;for my$h(reverse@{$STATE{broadcast_history}}){return$h if ref($h)eq'HASH'&&($h->{id}||'')eq$id}undef;
}
sub note_broadcast_delivery {
 my($item,$target_id,$at)=@_;return 0 unless$item&&$target_id;$at=int($at||time);
 my$d=$STATE{delivery_stats}{$target_id};$d={}unless ref($d)eq'HASH';
 $d->{sent}=int($d->{sent}||0)+1;$d->{last_at}=$at;$d->{last_event_id}=$item->{id}||'';
 $STATE{delivery_stats}{$target_id}=$d;
 my$h=broadcast_history_entry($item->{id});
 if($h){$h->{targets}={}unless ref($h->{targets})eq'HASH';$h->{targets}{$target_id}=$at}
 1;
}
sub note_broadcast_complete {
 my($item)=@_;return 0 unless$item;
 my$h=broadcast_history_entry($item->{id});if($h){$h->{status}='complete';$h->{completed_at}=int(time)}
 $STATS{broadcast_completed}++;1;
}
sub reconcile_loaded_pending_targets {
 my@current=current_target_ids();return 0 unless@current;
 my@keep;my$completed=0;
 for my$item(@{$STATE{pending}}){
  if(all_networks_delivered($item)){
   my$h=broadcast_history_entry($item->{id});
   note_broadcast_complete($item) unless$h&&($h->{status}||'')eq'complete';
   $completed++;next;
  }
  push@keep,$item;
 }
 $STATE{pending}=\@keep if$completed;$completed;
}
sub note_broadcast_dropped {
 my($item)=@_;return 0 unless$item;
 my$h=broadcast_history_entry($item->{id});if($h){$h->{status}='dropped';$h->{completed_at}=int(time)}
 1;
}
sub broadcast_target_snapshot {
 my$q=shift || queue_snapshot();my@rows;
 for my$t(enabled_targets()){
  my$c=channel_config($t->{net},$t->{channel});my$d=$STATE{delivery_stats}{$t->{id}}; $d={}unless ref($d)eq'HASH';
  push@rows,{
   id=>$t->{id},network=>$t->{net}{id},label=>$t->{net}{label},channel=>$t->{channel},repo_route=>target_repo_route($t),
   online=>$t->{net}{up}?1:0,joined=>$c&&$c->{joined}?1:0,
   awaiting=>delivery_receipt($t->{id})?1:0,
   delivery_error=>$c?clean($c->{send_error}||''):'',retry_at=>$c?int($c->{send_retry_at}||0):0,
   plain_only=>$c&&$c->{plain_only}?1:0,
   sent=>int($d->{sent}||0),last_at=>int($d->{last_at}||0),
   %{$q->{by_target}{$t->{id}}},
  };
 }
 @rows;
}
sub broadcast_payload {
 my@targets=broadcast_target_snapshot(shift);my@recent=reverse@{$STATE{broadcast_history}};
 splice@recent,5 if@recent>5;
 +{
  configured_targets=>scalar(@targets),pending_events=>scalar(@{$STATE{pending}}),
  enqueued=>$STATS{broadcast_enqueued},completed=>$STATS{broadcast_completed},
  delivery_attempts=>$STATS{broadcast_delivery_attempts},delivery_failures=>$STATS{broadcast_delivery_failures},
  targets=>\@targets,recent=>[map{{%$_,targets=>ref($_->{targets})eq'HASH'?{%{$_->{targets}}}:{}}}@recent],
 };
}
sub all_networks_delivered {
 my($item)=@_;my@ids=ref($item->{targets}) eq 'ARRAY' ? @{$item->{targets}} : item_target_ids($item);return 1 unless@ids;
 for my$id(@ids){return 0 unless$item->{delivered}{$id}}
 1;
}
sub irc_summary {
 join(', ',map{my@c=net_channels($_);$_->{label}.'='.($_->{up}?'online':'offline').'['.join(',',map{$_->{name}}@c).']'}enabled_nets());
}
sub channel_config {
 my($net,$name)=@_;return unless$net;
 my$wanted=lc(clean($name||''));for my$c(net_channels($net)){return$c if lc(clean($c->{name}||''))eq$wanted}
 undef;
}
sub join_command {
 my($net,$ch)=@_;my$c=ref($ch)eq'HASH'?$ch:channel_config($net,$ch);return q{}unless$c;
 my$line='JOIN '.$c->{name};$line.=' '.$c->{key} if defined($c->{key})&&$c->{key}ne'';$line;
}
sub channel_joined {
 my($net,$name)=@_;my$c=channel_config($net,$name);$c&&$c->{joined}?1:0;
}
sub mark_channel_joined {
 my($net,$name)=@_;my$c=channel_config($net,$name);return 0 unless$c;
 my$changed=!$c->{joined};$c->{joined}=1;$c->{next_join}=0;$c->{join_error}='';$changed;
}
sub mark_channel_down {
 my($net,$name,$why)=@_;my$c=channel_config($net,$name);return 0 unless$c;
 $STATS{broadcast_delivery_failures}++ if cancel_target_receipt($net,$name);
 $c->{joined}=0;$c->{join_error}=clean($why||'not joined');
 $c->{next_join}=time+($net->{id}eq'undernet'?$CFG{undernet_join_retry}:10);
 $c->{startup_sent}=0;$c->{startup_pending_until}=0;1;
}
sub joined_channels {
 my($net)=@_;grep{$_->{joined}}net_channels($net);
}
sub rejoin_channels_once {
 my$now=time;
 for my$net(online_nets()){
  for my$ch(net_channels($net)){
   next if$ch->{joined};next if$ch->{next_join}&&$now<$ch->{next_join};
   my$j=join_command($net,$ch);next if$j eq'';
   if(irc_raw($net,$j)){
    $ch->{next_join}=$now+($net->{id}eq'undernet'?$CFG{undernet_join_retry}:10);
    $STATS{irc_join_retries}++;return 1;
   }
   return 1;
  }
 }
 0;
}

my %HTTP_OPT=(agent=>'irc-gitwatch/'.VERSION,timeout=>15,verify_SSL=>1);
if($CFG{http_proxy}=~m{^https?://}i){$HTTP_OPT{proxy}=$CFG{http_proxy}}
else{@HTTP_OPT{qw(proxy http_proxy https_proxy)}=(undef,undef,undef);$HTTP_OPT{no_proxy}=[]}
my $HTTP=HTTP::Tiny->new(%HTTP_OPT);
my $COMMIT_HTTP=HTTP::Tiny->new(%HTTP_OPT,timeout=>5,max_size=>262_144);

# ── Logging / IRC style ───────────────────────────────────────────────────────
sub logmsg { my($lvl,$s)=@_; $s//=q{}; $s=~s/[\r\n]+/ /g; print STDERR '['.uc($lvl||'INFO')."] $s\n" }
my($B,$C,$R)=("\x02","\x03","\x0f");
sub paint { my($n,$s)=@_; $CFG{irc_colors}?$C.sprintf('%02d',$n).$s.$R:$s }
sub bold  { my($s)=@_; $CFG{irc_colors}?$B.$s.$B:$s }

my%ICON=(
 compat=>{
  github=>'★',push=>'↑',issue=>'!',comment=>'>',pr=>'+',review=>'✓',release=>'★',
  create=>'+',delete=>'×',fork=>'↗',star=>'★',discussion=>'@',workflow=>'⚙',ci=>'!',
  check=>'✓',status=>'●',deploy=>'↑',repo=>'◆',wiki=>'W',pin=>'•',protect=>'§',
  label=>'#',milestone=>'◇',member=>'@',pages=>'☁',merge=>'⇄',generic=>'•',
  forum=>'◆',health=>'✓',auth=>'@',latest=>'>',rate=>'%',stats=>'≡',webhook=>'⌁',
  events=>'≡',link=>'→',refresh=>'↻',queue=>'=',time=>'~',api=>'A',shield=>'✓',
 },
 emoji=>{
  github=>'🪄',push=>'🪄',issue=>'🧩',comment=>'💬',pr=>'🧙',review=>'🔍',release=>'🏆',
  create=>'🌱',delete=>'🔥',fork=>'🦉',star=>'⭐',discussion=>'🗣',workflow=>'⚙',ci=>'✗',
  check=>'🧪',status=>'🚦',deploy=>'🚀',repo=>'🏰',wiki=>'📚',pin=>'📌',protect=>'🛡',
  label=>'🏷',milestone=>'🎯',member=>'👤',pages=>'🌐',merge=>'🔀',generic=>'🔔',
  forum=>'📰',health=>'✓',auth=>'🔐',latest=>'🔮',rate=>'⏳',stats=>'📊',webhook=>'🔗',
  events=>'🧭',link=>'🔗',refresh=>'🔄',queue=>'📨',time=>'⏱',api=>'🌐',shield=>'✓',
 },
 ascii=>{
  github=>'*',push=>'>',issue=>'!',comment=>'>',pr=>'+',review=>'+',release=>'*',
  create=>'+',delete=>'-',fork=>'>',star=>'*',discussion=>'@',workflow=>'#',ci=>'!',
  check=>'+',status=>'*',deploy=>'>',repo=>'#',wiki=>'W',pin=>'*',protect=>'!',
  label=>'#',milestone=>'*',member=>'@',pages=>'@',merge=>'>',generic=>'*',
  forum=>'F',health=>'+',auth=>'A',latest=>'>',rate=>'%',stats=>'#',webhook=>'W',
  events=>'E',link=>'>',refresh=>'R',queue=>'Q',time=>'T',api=>'A',shield=>'+',
 },
);
sub icon { my($k)=@_;$ICON{$CFG{icon_mode}}{$k}//$ICON{compat}{$k}//'*' }
sub tag  { paint(11,bold('GitHub')) }
sub sep  { paint(14,' · ') }

sub clean {
 my($s)=@_;$s//=q{};
 # Strip IRC control bytes plus invisible bidi/formatting controls that can make
 # repository/feed titles misleading in a public channel.
 $s=~s/[\x00-\x1f\x7f]+/ /g;
 $s=~s/[\x{200B}-\x{200F}\x{202A}-\x{202E}\x{2060}-\x{2069}\x{FEFF}]//g;
 $s=~s/\s+/ /g;$s=~s/^\s+|\s+$//g;$s
}
sub mojibake_score {
 my($s)=@_;$s//=q{};
 my$n=0;$n++ while$s=~/(?:Ã|Â|â|ð|ï¿½)/g;$n;
}
sub repair_mojibake {
 my($s)=@_;return q{} unless defined$s;return$s unless mojibake_score($s);
 my$best=$s;my$best_score=mojibake_score($s);
 # Old state files may contain UTF-8 bytes decoded either as Windows-1252
 # (printable smart punctuation) or byte-for-byte Latin-1 (C1 controls).
 for my$encoding('Windows-1252','ISO-8859-1'){
  my$copy=$s;my$bytes=eval{encode($encoding,$copy,FB_CROAK)};next if$@;
  my$candidate=eval{decode('UTF-8',$bytes,FB_CROAK)};next if$@;
  my$score=mojibake_score($candidate);if($score<$best_score){$best=$candidate;$best_score=$score}
 }
 $best;
}
sub plain_irc {
 my($s)=@_;$s=repair_mojibake($s//q{});
 $s=~s/\x03(?:\d{1,2}(?:,\d{1,2})?)?//g;
 $s=~s/[\x02\x0f\x16\x1d\x1f]//g;
 clean($s);
}
sub repair_activity_text {
 my($s,$source)=@_;$s=plain_irc($s//q{});
 # Some pre-v0.27 activity rows were already saved after their UTF-8
 # continuation bytes had been discarded. Repair only those recognizable,
 # lossy legacy display forms; leave every other string untouched.
 if($s=~s/^â[^\p{L}\p{N}\s}]*(?=\s+GitHub:)/↑/){$s=~s/(^|\s)â[^\p{L}\p{N}\s}]*(?=\s+https?:\/\/)/$1—/g}
 elsif($s=~s/^â[^\p{L}\p{N}\s}]*(?=\s+Forum:)/◆/){$s=~s/(^|\s)â[^\p{L}\p{N}\s}]*(?=\s|$)/$1—/g}
 $s;
}
sub irc_content {
 my($s)=@_;$s=clean(repair_mojibake($s//q{}));
 if($CFG{icon_mode} eq'compat'){
  # Keep normal Unicode text (e.g. French accents), but remove modern emoji /
  # ZWJ presentation sequences that are frequently unsupported by IRC clients.
  $s=~s/[\x{10000}-\x{10FFFF}]//g;
  $s=~s/[\x{FE0E}\x{FE0F}\x{200D}]//g;
  $s=~s/\s+/ /g;$s=~s/^\s+|\s+$//g;
 }
 $s;
}
sub irc_short { my($s,$n)=@_;$s=irc_content($s);length($s)>$n?substr($s,0,$n-1).'…':$s }
sub short { my($s,$n)=@_; $s=clean($s); length($s)>$n?substr($s,0,$n-1).'…':$s }
sub byte_limit { my($s,$n)=@_; chop($s) while length(encode('UTF-8',$s))>$n; $s }
sub byte_limit_preserving_url {
 my($s,$n)=@_;$s//=q{};return$s if length(encode('UTF-8',$s))<=$n;
 if($s=~/(\s+—\s+)(https?:\/\/[^\s\x00-\x1f]+)\z/i){
  my$matched=$1.$2;my$suffix=' — '.$2;my$prefix=substr($s,0,length($s)-length($matched));my$ellipsis='…';
  my$budget=$n-length(encode('UTF-8',$suffix))-length(encode('UTF-8',$ellipsis));
  if($budget>0){$prefix=byte_limit($prefix,$budget);$prefix=~s/\s+\z//;return$prefix.$ellipsis.$suffix}
 }
 byte_limit($s,$n);
}
sub commit_subject {
 my($s)=@_;$s=repair_mojibake($s//q{});$s=~s/\r\n?/\n/g;
 for my$line(split/\n/,$s){$line=clean($line);return$line if$line ne''}
 q{};
}
sub forum_display_title {
 my($s)=@_;$s=irc_content($s//q{});$s=~s/\A(?:\*\*|__)\s*//;$s=~s/\s*(?:\*\*|__)\z//;$s;
}
sub github_push_url {
 my($repo,$sha,$compare,$count)=@_;$repo=clean($repo);$sha=clean($sha);$compare=clean($compare//q{});
 if(int($count||0)>1&&$compare=~m{\Ahttps://github[.]com/\Q$repo\E/compare/[^\s\x00-\x1f]+\z}){return$compare}
 $sha ne''?"https://github.com/$repo/commit/$sha":"https://github.com/$repo";
}
sub maxn { $_[0]>$_[1]?$_[0]:$_[1] }
sub age {
 my($t)=@_; return'never' unless$t; my$s=int(time-$t);
 return"${s}s ago" if$s<60; return int($s/60).'m ago' if$s<3600; return int($s/3600).'h ago' if$s<86400; int($s/86400).'d ago';
}
sub uptime {
 my$s=int(time-$RUN{started}); my$d=int($s/86400);$s%=86400;my$h=int($s/3600);$s%=3600;my$m=int($s/60);$s%=60;
 ($d?"${d}d ":'').($h?"${h}h ":'').($m?"${m}m ":'')."${s}s";
}
sub iso8601_epoch {
 my($s)=@_;$s=clean($s//q{});
 return 0 unless$s=~/^(\d{4})-(\d\d)-(\d\d)T(\d\d):(\d\d):(\d\d)(?:\.\d+)?Z$/;
 my($y,$mo,$d,$h,$mi,$se)=($1,$2,$3,$4,$5,$6);
 my$t=eval{timegm($se,$mi,$h,$d,$mo-1,$y)};
 defined($t)&&!$@?$t:0;
}
sub duration_text {
 my($s)=@_;$s=int($s||0);$s=0 if$s<0;
 return"${s}s"if$s<60;return int($s/60).'m'if$s<3600;
 return int($s/3600).'h '.int(($s%3600)/60).'m'if$s<86400;
 int($s/86400).'d '.int(($s%86400)/3600).'h';
}
sub utc_date { my($t)=@_;my@g=gmtime($t||time);sprintf('%04d-%02d-%02d',$g[5]+1900,$g[4]+1,$g[3]) }

sub api_state { !$CFG{poll_enabled}?'off':!github_rest_allowed()?'limited':$RUN{last_api_error}?'error':$RUN{last_api_ok}?'online':'waiting' }
sub rss_state { !$CFG{rss_enabled}?'off':$RUN{rss_error}?'error':$STATE{last_rss_ok}?'online':'waiting' }
sub webhook_state { $CFG{hook_secret}eq''?'off':$STATE{last_hook_ok}?'live':'listening' }
sub state_color_num { $_[0] eq'online'||$_[0] eq'live'?3:$_[0] eq'error'?4:$_[0] eq'off'?14:8 }

sub account_normalize_repo {
 my($r)=@_;return unless$r&&ref($r)eq'HASH';
 my$full=clean($r->{full_name}//'');my$name=clean($r->{name}//'');
 my$owner=clean(ref($r->{owner})eq'HASH'?($r->{owner}{login}//''):($r->{owner_login}//''));$owner=$1 if$owner eq''&&$full=~m{^([^/]+)/};
 return if lc($owner)ne lc($CFG{account})||$r->{private}||$name eq''||lc($full)ne lc($CFG{account}.'/'.$name);
 my$license=ref($r->{license})eq'HASH'?clean($r->{license}{spdx_id}//''):clean($r->{license}//'');
 $license=''if$license eq'NOASSERTION';
 my@topics=ref($r->{topics})eq'ARRAY'?map{short($_,50)}grep{defined&&!ref($_)&&length clean($_)}@{$r->{topics}}:();
 splice@topics,20 if@topics>20;
 +{id=>int($r->{id}||0),name=>$name,full_name=>$full,
  html_url=>"https://github.com/$full",description=>short($r->{description}//'',300),
  homepage=>(clean($r->{homepage}//'')=~m{^https?://}i?clean($r->{homepage}):''),language=>short($r->{language}//'',60),default_branch=>short($r->{default_branch}//'',100),
  archived=>$r->{archived}?1:0,disabled=>$r->{disabled}?1:0,fork=>$r->{fork}?1:0,
  stars=>int($r->{stargazers_count}//$r->{stars}//0),forks=>int($r->{forks_count}//$r->{forks}//0),
  open_issues=>int($r->{open_issues_count}//$r->{open_issues}//0),size=>int($r->{size}||0),
  created_at=>clean($r->{created_at}//''),updated_at=>clean($r->{updated_at}//''),pushed_at=>clean($r->{pushed_at}//''),
  license=>$license,topics=>\@topics};
}

# ── Persistent state ─────────────────────────────────────────────────────────
sub cap_hash {
 my($h,$max)=@_; return if keys(%$h)<=$max;
 my@k=sort{($h->{$b}||0)<=>($h->{$a}||0)}keys%$h; my%keep=map{($_=>1)}@k[0..$max-1]; delete$h->{$_} for grep{!$keep{$_}}keys%$h;
}
sub normalize_ci_history_entry {
 my($x)=@_;return unless ref($x)eq'HASH';
 my$id=int($x->{id}||0);my$attempt=int($x->{attempt}||1);$attempt=1 if$attempt<1;my$at=int($x->{at}||$x->{completed_at}||0);
 my$conclusion=lc(clean($x->{conclusion}||''));return unless$id>0&&$at>0&&$conclusion ne'';
 my$workflow_id=int($x->{workflow_id}||0);my$name=short($x->{name}||'GitHub Actions',120);my$branch=short($x->{branch}||'repository',120);
 my$scope=($workflow_id>0?'id:'.$workflow_id:'name:'.lc($name))."\x1f".lc($branch);my$duration=int($x->{duration}||0);$duration=0 if$duration<0;
 +{key=>join(':',$id,$attempt,$conclusion),id=>$id,attempt=>$attempt,workflow_id=>$workflow_id,scope=>$scope,
   github_at=>int($x->{github_at}||0),name=>$name,branch=>$branch,conclusion=>$conclusion,at=>$at,started_at=>int($x->{started_at}||0),
   duration=>$duration,sha=>short($x->{sha}||'',64),url=>clean($x->{url}||'')};
}
sub prune_state {
 my$n=time;
 delete$STATE{event_seen}{$_} for grep{!$STATE{event_seen}{$_}||$STATE{event_seen}{$_}<$n-30*86400}keys%{$STATE{event_seen}};
 delete$STATE{deliveries}{$_} for grep{!$STATE{deliveries}{$_}||$STATE{deliveries}{$_}<$n-7*86400}keys%{$STATE{deliveries}};
 delete$STATE{fingerprints}{$_} for grep{!$STATE{fingerprints}{$_}||$STATE{fingerprints}{$_}<$n-2*86400}keys%{$STATE{fingerprints}};
 delete$STATE{rss_seen}{$_} for grep{!$STATE{rss_seen}{$_}||$STATE{rss_seen}{$_}<$n-90*86400}keys%{$STATE{rss_seen}};
 delete$STATE{actions_seen}{$_} for grep{!$STATE{actions_seen}{$_}||$STATE{actions_seen}{$_}<$n-30*86400}keys%{$STATE{actions_seen}};
 for my$k(keys%{$STATE{ci_bad_state}}){
  my$v=$STATE{ci_bad_state}{$k};delete$STATE{ci_bad_state}{$k} if ref($v)ne'HASH'||!$v->{at}||$v->{at}<$n-30*86400;
 }
 for my$k(keys%{$STATE{ci_running}}){
  my$v=$STATE{ci_running}{$k};delete$STATE{ci_running}{$k} if ref($v)ne'HASH'||!$v->{last_seen}||$v->{last_seen}<$n-7*86400;
 }
 for my$sha(keys%{$STATE{ci_expected}}){
  my$v=$STATE{ci_expected}{$sha};delete$STATE{ci_expected}{$sha} if ref($v)ne'HASH'||!$v->{at}||$v->{at}<$n-7*86400;
 }
 delete$STATE{ci_sha_seen}{$_} for grep{!$STATE{ci_sha_seen}{$_}||$STATE{ci_sha_seen}{$_}<$n-7*86400}keys%{$STATE{ci_sha_seen}};
 delete$STATE{ci_slow_seen}{$_} for grep{!$STATE{ci_slow_seen}{$_}||$STATE{ci_slow_seen}{$_}<$n-7*86400}keys%{$STATE{ci_slow_seen}};
 for my$k(keys%{$STATE{ci_flap_state}}){
  my$v=$STATE{ci_flap_state}{$k};delete$STATE{ci_flap_state}{$k} if ref($v)ne'HASH'||!$v->{last_at}||$v->{last_at}<$n-7*86400;
 }
 my%ci_seen;my@ci=sort{($a->{at}||0)<=>($b->{at}||0)}grep{defined&&!$ci_seen{$_->{key}}++}
  map{normalize_ci_history_entry($_)}@{$STATE{ci_run_history}};
 @ci=grep{$_->{at}>=$n-MAX_CI_DAYS*86400}@ci;
 splice@ci,0,@ci-MAX_CI_RUNS if@ci>MAX_CI_RUNS;$STATE{ci_run_history}=\@ci;
 for my$d(keys%{$STATE{traffic_history}}){
  my$v=$STATE{traffic_history}{$d};delete$STATE{traffic_history}{$d} unless$d=~/^\d{4}-\d\d-\d\d$/&&ref($v)eq'HASH';
 }
 my@traffic_days=sort keys%{$STATE{traffic_history}};
 if(@traffic_days>MAX_TRAFFIC_DAYS){delete$STATE{traffic_history}{$_} for@traffic_days[0..@traffic_days-MAX_TRAFFIC_DAYS-1]}
 for my$d(keys%{$STATE{account_history}}){my$v=$STATE{account_history}{$d};delete$STATE{account_history}{$d}unless$d=~/^\d{4}-\d\d-\d\d$/&&ref($v)eq'HASH'}
 my@account_days=sort keys%{$STATE{account_history}};
 if(@account_days>MAX_ACCOUNT_DAYS){delete$STATE{account_history}{$_}for@account_days[0..@account_days-MAX_ACCOUNT_DAYS-1]}
 splice@{$STATE{account_changes}},0,@{$STATE{account_changes}}-$CFG{account_changes_max}if@{$STATE{account_changes}}>$CFG{account_changes_max};
 splice @{$STATE{history}},0,@{$STATE{history}}-$CFG{history_max} if@{$STATE{history}}>$CFG{history_max};
 splice @{$STATE{broadcast_history}},0,@{$STATE{broadcast_history}}-$CFG{broadcast_audit_max} if@{$STATE{broadcast_history}}>$CFG{broadcast_audit_max};
 cap_hash($STATE{event_seen},MAX_EVENT_IDS); cap_hash($STATE{deliveries},MAX_DELIVERIES); cap_hash($STATE{fingerprints},MAX_FINGERPRINTS); cap_hash($STATE{rss_seen},MAX_RSS_IDS); cap_hash($STATE{actions_seen},MAX_EVENT_IDS);
 if(@{$STATE{pending}}>MAX_PENDING){splice @{$STATE{pending}},0,@{$STATE{pending}}-MAX_PENDING}
 splice @{$STATE{ci_enrich_pending}},20 if @{$STATE{ci_enrich_pending}}>20;
}
sub state_backup_path { $CFG{state_file}.'.bak' }
sub read_state_document {
 my($path)=@_;return(undef,undef,'missing') unless defined$path&&-f$path;
 open my$fh,'<:raw',$path or return(undef,undef,'open: '.clean($!));local$/;my$raw=<$fh>;close$fh;
 my$d=eval{decode_json($raw)};return(undef,$raw,'invalid JSON') unless$d&&ref($d)eq'HASH';
 ($d,$raw,'');
}
sub write_raw_atomic_0600 {
 my($path,$raw)=@_;my$tmp="$path.tmp.$$\.".int(time*1000);
 sysopen(my$fh,$tmp,O_WRONLY|O_CREAT|O_EXCL,0600)or return(0,'create: '.clean($!));binmode$fh,':raw';
 my$ok=eval{print{$fh}$raw or die"write: $!";$fh->flush or die"flush: $!";eval{$fh->sync};close$fh or die"close: $!";1};
 if(!$ok){my$e=clean($@||$!);close$fh;unlink$tmp;return(0,$e)}
 rename$tmp,$path or do{my$e=clean($!);unlink$tmp;return(0,"rename: $e")};(1,'');
}
sub backup_current_state {
 return 1 unless$CFG{state_backup};return 1 unless-f$CFG{state_file};
 my($d,$raw,$err)=read_state_document($CFG{state_file});
 if(!$d){logmsg('WARN',"State backup skipped: primary $err");return 0}
 my($ok,$why)=write_raw_atomic_0600(state_backup_path(),$raw);
 if($ok){$STATS{state_backups}++;return 1}
 logmsg('WARN',"Cannot update state backup: $why");0;
}
sub state_status {
 my($p,undef,$pe)=read_state_document($CFG{state_file});my($b,undef,$be)=read_state_document(state_backup_path());
 +{primary=>$p?'ok':$pe,backup=>$b?'ok':$be,loaded_from=>$RUN{state_loaded_from}||'none',last_saved=>$RUN{state_last_saved}||0,last_error=>$RUN{state_last_error}||'',primary_version=>$p?int($p->{state_version}||0):0,backup_version=>$b?int($b->{state_version}||0):0};
}
sub state_check_cli {
 my$s=state_status();my$primary=$s->{primary}eq'ok';my$backup=$s->{backup}eq'ok';
 print APP_NAME.' '.VERSION." state check\n";
 print 'primary='.$s->{primary}.($s->{primary_version}?" v$s->{primary_version}":'')."\n";
 print 'backup='.$s->{backup}.($s->{backup_version}?" v$s->{backup_version}":'')."\n";
 return 0 if$primary;return 2 if$backup;1;
}
sub load_state {
 my($d,undef,$err)=read_state_document($CFG{state_file});my$source='primary';my$recovered=0;
 if(!$d&&$CFG{state_backup}){my($bd,undef,$berr)=read_state_document(state_backup_path());if($bd){$d=$bd;$source='backup';$recovered=1;logmsg('WARN',"Primary state $err; recovered from backup")}elsif($err ne'missing'||$berr ne'missing'){logmsg('WARN',"State unavailable: primary $err; backup $berr")}}
 return unless$d&&ref($d)eq'HASH';
 $RUN{state_loaded_from}=$source;$RUN{state_last_saved}=int($d->{saved_at}||0);
 $STATE{etag}=$d->{etag}//'';
 my$ev=$d->{event_seen}//$d->{seen_event}//$d->{seen};
 if(ref($ev)eq'HASH'){$STATE{event_seen}={%$ev}} elsif(ref($ev)eq'ARRAY'){my$n=time;$STATE{event_seen}={map{($_=>$n)}grep{defined&&length}@$ev}}
 for my$pair([deliveries=>qw(deliveries seen_delivery)],[fingerprints=>qw(fingerprints fingerprint)]){
  my($dst,@src)=@$pair; for my$k(@src){if(ref($d->{$k})eq'HASH'){$STATE{$dst}={%{$d->{$k}}};last}}
 }
 for my$field(qw(ci_cancelled_off ci_off)){
  $STATE{$field}={};
  next unless ref($d->{$field})eq'HASH';
  for my$t(enabled_targets()){
   my$k=repo_route_key($t->{net},$t->{channel});
   $STATE{$field}{$k}=1 if ($d->{$field}{$k}//'') eq '1';
  }
 }
 $STATE{broadcast_seq}=int($d->{broadcast_seq}||0);
 if(ref($d->{pending})eq'ARRAY'){
  my@q;for my$i(@{$d->{pending}}){
   my$item;
   if(!ref($i)){$item={text=>repair_mojibake($i),source=>'legacy',created=>int(time),delivered=>{},counted=>0}}
   elsif(ref($i)eq'HASH'&&defined$i->{text}){
    $item={text=>repair_mojibake($i->{text}),source=>$i->{source}||'legacy',created=>int($i->{created}||time),
     delivered=>ref($i->{delivered})eq'HASH'?{%{$i->{delivered}}}:{},counted=>$i->{counted}?1:0,
     id=>clean($i->{id}||''),repo=>!ref($i->{repo})?clean($i->{repo}||''):'',routing_version=>$i->{routing_version}?1:0,
     targets=>ref($i->{targets})eq'ARRAY'?[map{clean($_)}@{$i->{targets}}]:[]};
   }
   next unless$item;$item->{id}=broadcast_event_id($item->{source},$item->{text},$item->{created}) if($item->{id}//'')eq'';
   ensure_item_targets($item);push@q,$item;
  }
  splice@q,MAX_PENDING if@q>MAX_PENDING;$STATE{pending}=\@q;
 }
 if(ref($d->{broadcast_history})eq'ARRAY'){
  my@b;for my$h(@{$d->{broadcast_history}}){next unless ref($h)eq'HASH'&&defined$h->{id};
   push@b,{id=>clean($h->{id}),source=>clean($h->{source}||'unknown'),created=>int($h->{created}||0),completed_at=>int($h->{completed_at}||0),
    text=>short(plain_irc($h->{text}||''),220),repo=>!ref($h->{repo})?clean($h->{repo}||''):'',status=>clean($h->{status}||'pending'),targets=>ref($h->{targets})eq'HASH'?{%{$h->{targets}}}:{}};
  } splice@b,0,@b-$CFG{broadcast_audit_max} if@b>$CFG{broadcast_audit_max};$STATE{broadcast_history}=\@b;
 }
 $STATE{delivery_stats}={%{$d->{delivery_stats}}} if ref($d->{delivery_stats})eq'HASH';
 if(!@{$STATE{broadcast_history}}&&@{$STATE{pending}}){record_broadcast_enqueue($_) for@{$STATE{pending}}}
 if(ref($d->{history})eq'ARRAY'){
  my@h;
  for my$i(@{$d->{history}}){
   next unless ref($i)eq'HASH'&&defined$i->{text};
   push@h,{text=>plain_irc(repair_mojibake($i->{text})),source=>clean($i->{source}||'legacy'),at=>int($i->{at}||0)};
  }
  splice@h,0,@h-$CFG{history_max} if@h>$CFG{history_max};$STATE{history}=\@h;
 }
 if(ref($d->{stats})eq'HASH'){$STATS{$_}=int($d->{stats}{$_}||0) for keys%STATS}
 $STATE{last_hook_ok}=int($d->{last_hook_ok}||0);$STATE{last_hook_event}=clean($d->{last_hook_event}//'');$STATE{last_hook_reject_reason}=clean($d->{last_hook_reject_reason}//'');$STATE{last_hook_reject_at}=int($d->{last_hook_reject_at}||0);
 $STATE{last_event_text}=repair_mojibake($d->{last_event_text}//'');$STATE{last_event_source}=clean($d->{last_event_source}//'');
 $STATE{last_event_at}=int($d->{last_event_at}||0);
 $STATE{actions_seen}={%{$d->{actions_seen}}} if ref($d->{actions_seen})eq'HASH';
 $STATE{actions_etag}=$d->{actions_etag}//'';$STATE{last_actions_ok}=int($d->{last_actions_ok}||0);
 $STATE{last_action_name}=clean($d->{last_action_name}//'');$STATE{last_action_conclusion}=clean($d->{last_action_conclusion}//'');
 $STATE{last_action_url}=clean($d->{last_action_url}//'');$STATE{last_action_at}=int($d->{last_action_at}||0);
 $STATE{ci_default_branch}=short($d->{ci_default_branch}//'',120);
 $STATE{ci_bad_state}={%{$d->{ci_bad_state}}} if ref($d->{ci_bad_state})eq'HASH';
 $STATE{ci_running}={%{$d->{ci_running}}} if ref($d->{ci_running})eq'HASH';
 $STATE{ci_slow_seen}={%{$d->{ci_slow_seen}}} if ref($d->{ci_slow_seen})eq'HASH';
 $STATE{ci_expected}={%{$d->{ci_expected}}} if ref($d->{ci_expected})eq'HASH';
 $STATE{ci_sha_seen}={%{$d->{ci_sha_seen}}} if ref($d->{ci_sha_seen})eq'HASH';
 $STATE{ci_flap_state}={%{$d->{ci_flap_state}}} if ref($d->{ci_flap_state})eq'HASH';
 if(ref($d->{ci_run_history})eq'ARRAY'){
  my%seen;my@runs=sort{($a->{at}||0)<=>($b->{at}||0)}grep{defined&&!$seen{$_->{key}}++}
   map{normalize_ci_history_entry($_)}@{$d->{ci_run_history}};
  splice@runs,0,@runs-MAX_CI_RUNS if@runs>MAX_CI_RUNS;$STATE{ci_run_history}=\@runs;
 }
 $STATE{traffic_clones}={%{$d->{traffic_clones}}} if ref($d->{traffic_clones})eq'HASH';
 $STATE{traffic_views}={%{$d->{traffic_views}}} if ref($d->{traffic_views})eq'HASH';
 $STATE{traffic_referrers}=[map{{%$_}}@{$d->{traffic_referrers}}] if ref($d->{traffic_referrers})eq'ARRAY';
 $STATE{traffic_paths}=[map{{%$_}}@{$d->{traffic_paths}}] if ref($d->{traffic_paths})eq'ARRAY';
 if(ref($d->{traffic_history})eq'HASH'){
  my%h;for my$date(keys%{$d->{traffic_history}}){my$v=$d->{traffic_history}{$date};next unless$date=~/^\d{4}-\d\d-\d\d$/&&ref($v)eq'HASH';$h{$date}={date=>$date,map{($_=>int($v->{$_}||0))}qw(clones clone_uniques views view_uniques)}}$STATE{traffic_history}=\%h;
 }elsif(ref($d->{traffic_history})eq'ARRAY'){
  my%h;for my$v(@{$d->{traffic_history}}){next unless ref($v)eq'HASH';my$date=clean($v->{date}||'');next unless$date=~/^\d{4}-\d\d-\d\d$/;$h{$date}={date=>$date,map{($_=>int($v->{$_}||0))}qw(clones clone_uniques views view_uniques)}}$STATE{traffic_history}=\%h;
 }
 $STATE{last_traffic_ok}=int($d->{last_traffic_ok}||0);
 traffic_merge_history();
 $STATE{account_etag}=clean($d->{account_etag}//'');
 if(ref($d->{account_repos})eq'ARRAY'){
  my@repos=grep{defined}map{account_normalize_repo($_)}@{$d->{account_repos}};$STATE{account_repos}=\@repos;
 }
 if(ref($d->{account_history})eq'HASH'){
  my%h;for my$date(keys%{$d->{account_history}}){my$v=$d->{account_history}{$date};next unless$date=~/^\d{4}-\d\d-\d\d$/&&ref($v)eq'HASH';$h{$date}={date=>$date,map{($_=>int($v->{$_}||0))}qw(repositories maintained active_30d archived stale stars forks open_issues)}}$STATE{account_history}=\%h;
 }
 if(ref($d->{account_changes})eq'ARRAY'){
  my@c;for my$x(@{$d->{account_changes}}){next unless ref($x)eq'HASH';my$repo=clean($x->{repo}||'');my$kind=clean($x->{kind}||'');next unless$repo=~m{^\Q$CFG{account}\E/[^/]+$}i&&$kind=~/^(?:added|removed|archived|unarchived|pushed|stars|forks|open_issues)$/;push@c,{at=>int($x->{at}||0),repo=>$repo,kind=>$kind,from=>short($x->{from}//'',120),to=>short($x->{to}//'',120)}}
  splice@c,0,@c-$CFG{account_changes_max}if@c>$CFG{account_changes_max};$STATE{account_changes}=\@c;
 }
 $STATE{last_account_ok}=int($d->{last_account_ok}||0);
 if(ref($d->{ci_enrich_pending})eq'ARRAY'){
  my@q=grep{ref($_)eq'HASH'&&ref($_->{event})eq'HASH'}@{$d->{ci_enrich_pending}};
  splice@q,20 if@q>20;$STATE{ci_enrich_pending}=\@q;
 }
 $STATE{rss_seen}={%{$d->{rss_seen}}} if ref($d->{rss_seen})eq'HASH';
 $STATE{rss_etag}=$d->{rss_etag}//'';$STATE{rss_modified}=$d->{rss_modified}//'';
 $STATE{last_rss_ok}=int($d->{last_rss_ok}||0);$STATE{last_rss_title}=clean(repair_mojibake($d->{last_rss_title}//''));$STATE{last_rss_link}=clean($d->{last_rss_link}//'');
 $STATE{rss_id_version}=int($d->{rss_id_version}||0);$STATE{rss_text_version}=int($d->{rss_text_version}||0);
 $STATE{rss_digest}=clean($d->{rss_digest}//'');$STATE{stats_version}=int($d->{stats_version}||0);
 $STATE{ops_health_key}=clean($d->{ops_health_key}//'');$STATE{ops_health_since}=int($d->{ops_health_since}||0);$STATE{ops_health_alerted}=$d->{ops_health_alerted}?1:0;$STATE{ops_degraded_announced}=$d->{ops_degraded_announced}?1:0;
 $STATS{state_recoveries}++ if$recovered;

 # poll_new did not exist in early persistent stats. Every old poll_sent was
 # necessarily a newly announced fallback event, so this is a conservative
 # migration that makes historical counters coherent without resetting them.
 if($STATE{stats_version}<3){
  $STATS{poll_new}=$STATS{poll_sent} if$STATS{poll_new}<$STATS{poll_sent};
  $STATE{stats_version}=3;
 }
 # Target sets are configuration, not historical obligations. When an
 # optional channel is retired, ensure_item_targets() removes that inactive
 # target from each loaded queue record. Complete records whose remaining
 # active targets were already acknowledged so a 4-to-3 migration cannot
 # strand an otherwise finished broadcast forever.
 initialize_repo_contexts($d);
 reconcile_loaded_pending_targets();
}
sub save_state {
 prune_state();sync_active_repo_context();my$saved=int(time);
 my%disk=%STATE;my$primary=$STATE{repo_state}{repo_key($REPOS[0]{name})};
 $disk{$_}=$primary->{$_}for grep{exists$primary->{$_}}@REPO_STATE_KEYS;
 my$tmp="$CFG{state_file}.tmp.$$\.".int(time*1000);
 sysopen(my$fh,$tmp,O_WRONLY|O_CREAT|O_EXCL,0600) or do{$STATS{state_save_errors}++;$RUN{state_last_error}=clean($!);logmsg('WARN',"Cannot create state temp: $!");return 0};
 binmode $fh,':raw';
 my$ok=eval{
  print{$fh}encode_json({state_version=>11,version=>VERSION,saved_at=>$saved,%disk,stats=>\%STATS}) or die"write: $!";
  $fh->flush or die"flush: $!";my$sync_ok=eval{$fh->sync};logmsg('WARN',"State fsync unavailable: ".clean($@||$!)) if !$sync_ok;
  close$fh or die"close: $!";1
 };
 if(!$ok){my$e=clean($@||$!);close$fh;unlink$tmp;$STATS{state_save_errors}++;$RUN{state_last_error}=$e;logmsg('WARN',"Cannot write state: $e");return 0}
 backup_current_state() if$CFG{state_backup};
 if(!rename$tmp,$CFG{state_file}){my$e=clean($!);unlink$tmp;$STATS{state_save_errors}++;$RUN{state_last_error}=$e;logmsg('WARN',"Cannot replace state: $e");return 0}
 $RUN{state_last_saved}=$saved;$RUN{state_loaded_from}='primary';$RUN{state_last_error}='';1;
}

# ── Event privacy / identity ─────────────────────────────────────────────────
my%PRIVATE_EVENT=map{($_=>1)}qw(code_scanning_alert dependabot_alert repository_vulnerability_alert secret_scanning_alert secret_scanning_alert_location secret_scanning_scan security_advisory security_and_analysis);
my%SUPPORTED_HOOK_EVENT=map{($_=>1)}qw(ping push issues issue_comment pull_request pull_request_review pull_request_review_comment pull_request_review_thread release create delete fork star discussion discussion_comment workflow_run workflow_job check_run check_suite status deployment deployment_status repository commit_comment branch_protection_rule label milestone member page_build public merge_group);
sub public_event { !$PRIVATE_EVENT{$_[0]} }
sub supported_hook_event { $SUPPORTED_HOOK_EVENT{$_[0]}?1:0 }
sub fingerprint {
 my($e)=@_;my$k=$e->{kind}//'generic';my$r=$e->{repo}//$CFG{repo};my@p;
 # Use the configured spelling for both sources, retaining existing hashes
 # for events that already had that spelling. Branch names stay case-sensitive.
 my $spec=repo_spec($r);$r=$spec->{name} if $spec;
 @p=($k,$r,$e->{ref},$e->{sha}) if$k eq'push';
 if($k=~/^(?:issue_comment|review_comment|discussion_comment|commit_comment)$/){
  @p=($k,$r,$e->{id});
  my $action=$e->{action}||'created';
  push @p,$action if $action ne 'created';
  push @p,$e->{revision} if $action eq 'edited';
 }
 @p=($k,$r,$e->{action},$e->{actor}) if!@p&&$k eq'star';
 @p=($k,$r,$e->{action},$e->{number},$e->{id}) if!@p&&$k=~/^(?:issue|pr|discussion)$/;
 @p=($k,$r,$e->{id},$e->{attempt}) if!@p&&$k eq'ci_slow';
 @p=($k,$r,$e->{sha},$e->{ref}) if!@p&&$k eq'ci_missing';
 @p=($k,$r,$e->{scope},$e->{alert_at}) if!@p&&$k eq'ci_flaky';
 @p=($k,$r,$e->{action},$e->{id},$e->{attempt},$e->{conclusion}) if!@p&&$k=~/^(?:review|ci|workflow|workflow_job|check_run|check_suite|deployment|deployment_status)$/;
 @p=($k,$r,$e->{action},$e->{ref}) if!@p&&$k=~/^(?:create|delete|branch_protection)$/;
 @p=($k,$r,$e->{id},$e->{action}) if!@p&&defined($e->{id})&&$e->{id} ne'';
 @p=($k,$r,$e->{action},$e->{actor},$e->{number},$e->{ref},$e->{sha}) unless@p;
 my $input=join("\x1f",map{clean($_//'')}@p);
 # Preserve existing byte-range keys. Wide branch names require UTF-8.
 utf8::downgrade($input,1) or $input=encode('UTF-8',$input);
 sha256_hex($input);
}

# ── Event normalization ──────────────────────────────────────────────────────
sub object_event {
 my($kind,$action,$repo,$actor,$o,%x)=@_;
 +{kind=>$kind,action=>$action,repo=>$repo,actor=>$actor,
   number=>defined$x{number}?$o->{$x{number}}:undef,
   title=>defined$x{title}?$o->{$x{title}}:undef,
   id=>defined$x{id}?($o->{$x{id}}//$o->{id}):$o->{id},
   url=>defined$x{url}?$o->{$x{url}}:undef};
}
sub comment_revision {
 my ($c)=@_;
 # An edit timestamp can be shared by multiple changes in the same second.
 # Only the digest enters the fingerprint, never the body.
 sha256_hex(encode('UTF-8',join("\x1f",$c->{updated_at}//'', $c->{body}//'')));
}
sub normalize_hook {
 my($name,$p)=@_;my$a=$p->{sender}{login}//'someone';my$r=$p->{repository}{full_name}//$CFG{repo};my$act=$p->{action}//'';
 return{kind=>'ping',repo=>$r,actor=>$a,title=>$p->{zen}//'pong'}if$name eq'ping';
 if($name eq'push'){(my$ref=$p->{ref}//'')=~s{^refs/heads/}{};my@c=@{$p->{commits}||[]};my$h=$p->{head_commit}||{};my$sha=$p->{after}||$h->{id}||'';my$n=defined$p->{size}?int$p->{size}:scalar@c;my$title=commit_subject($h->{message}||(@c?$c[-1]{message}:''));return{kind=>'push',repo=>$r,actor=>$p->{pusher}{name}||$a,ref=>$ref,sha=>$sha,count=>$n,forced=>$p->{forced}?1:0,title=>$title,url=>github_push_url($r,$sha,$p->{compare},$n)}}
 if($name eq'issues'){my$o=$p->{issue}||{};my$e=object_event('issue',$act,$r,$a,$o,number=>'number',title=>'title',id=>'updated_at',url=>'html_url');$e->{id}//=$o->{id};return$e}
 if($name eq'issue_comment'){my$o=$p->{issue}||{};my$c=$p->{comment}||{};return{kind=>'issue_comment',revision=>comment_revision($c),action=>$act,repo=>$r,actor=>$a,number=>$o->{number},title=>$o->{title},id=>$c->{id},url=>$c->{html_url}||$o->{html_url}}}
 if($name eq'pull_request'){my$o=$p->{pull_request}||{};my$x=$act;$x='merged'if$x eq'closed'&&$o->{merged};return{kind=>'pr',action=>$x,repo=>$r,actor=>$a,number=>$o->{number}||$p->{number},title=>$o->{title},id=>$o->{updated_at}||$o->{id},url=>$o->{html_url}}}
 if($name=~/^pull_request_review(?:_comment|_thread)?$/){my$pr=$p->{pull_request}||{};my$o=$name eq'pull_request_review'?($p->{review}||{}):$name eq'pull_request_review_comment'?($p->{comment}||{}):($p->{thread}||{});my$k=$name eq'pull_request_review'?'review':$name eq'pull_request_review_comment'?'review_comment':'review_thread';return{kind=>$k,revision=>comment_revision($o),action=>$name eq'pull_request_review'?($o->{state}||$act):$act,repo=>$r,actor=>$a,number=>$pr->{number},title=>$pr->{title},id=>$o->{id}||$pr->{updated_at},url=>$o->{html_url}||$pr->{html_url}}}
 if($name eq'release'){my$o=$p->{release}||{};return{kind=>'release',action=>$act,repo=>$r,actor=>$a,title=>$o->{name}||$o->{tag_name},ref=>$o->{tag_name},id=>$o->{id},url=>$o->{html_url}}}
 if($name eq'create'||$name eq'delete'){return{kind=>$name,action=>$p->{ref_type}||'ref',repo=>$r,actor=>$a,ref=>$p->{ref}||'',url=>"https://github.com/$r"}}
 if($name eq'fork'){my$o=$p->{forkee}||{};return{kind=>'fork',repo=>$r,actor=>$a,id=>$o->{full_name}||$o->{id},title=>$o->{full_name},url=>$o->{html_url}}}
 if($name eq'star'){return{kind=>'star',action=>$act,repo=>$r,actor=>$a,id=>$a,url=>"https://github.com/$r/stargazers"}}
 if($name eq'discussion'){my$o=$p->{discussion}||{};return{kind=>'discussion',action=>$act,repo=>$r,actor=>$a,number=>$o->{number},title=>$o->{title},id=>$o->{updated_at}||$o->{id},url=>$o->{html_url}}}
 if($name eq'discussion_comment'){my$d=$p->{discussion}||{};my$c=$p->{comment}||{};return{kind=>'discussion_comment',revision=>comment_revision($c),action=>$act,repo=>$r,actor=>$a,number=>$d->{number},title=>$d->{title},id=>$c->{id},url=>$c->{html_url}||$d->{html_url}}}
 if($name=~/^workflow_(?:run|job)$/){my$o=$p->{$name}||{};return{kind=>$name eq'workflow_run'?'ci':'workflow_job',action=>$act,repo=>$r,actor=>$a,title=>$o->{name},workflow_id=>$o->{workflow_id}||$p->{workflow}{id},detail=>$o->{display_title}||'',ref=>$o->{head_branch},default_branch=>$p->{repository}{default_branch}||'',sha=>$o->{head_sha}||'',id=>$o->{id},attempt=>int($o->{run_attempt}||1),status=>$o->{status}||$act,started_at=>iso8601_epoch($o->{run_started_at}||$o->{created_at}||''),completed_at=>iso8601_epoch($o->{updated_at}||''),conclusion=>$o->{conclusion},event=>$o->{event}||'',url=>$o->{html_url}}}
 if($name=~/^check_(?:run|suite)$/){my$o=$p->{$name}||{};return{kind=>$name,action=>$act,repo=>$r,actor=>$a,title=>$name eq'check_run'?$o->{name}:'check suite',ref=>$o->{head_branch}||$o->{check_suite}{head_branch},id=>$o->{id},conclusion=>$o->{conclusion},url=>$o->{html_url}||"https://github.com/$r/actions"}}
 if($name eq'status'){return{kind=>'commit_status',action=>$p->{state}||$act,repo=>$r,actor=>$a,title=>$p->{context}||'commit status',sha=>$p->{sha},id=>join(':',$p->{sha}//'',$p->{context}//'',$p->{state}//''),url=>$p->{target_url}||"https://github.com/$r/commits"}}
 if($name eq'deployment'){my$o=$p->{deployment}||{};return{kind=>'deployment',action=>$act||'created',repo=>$r,actor=>$a,title=>$o->{environment}||'deployment',ref=>$o->{ref},id=>$o->{id},url=>"https://github.com/$r/deployments"}}
 if($name eq'deployment_status'){my$o=$p->{deployment_status}||{};my$d=$p->{deployment}||{};return{kind=>'deployment_status',action=>$o->{state}||$act,repo=>$r,actor=>$a,title=>$o->{environment}||$d->{environment}||'deployment',ref=>$d->{ref},id=>$o->{id},conclusion=>$o->{state},url=>$o->{environment_url}||$o->{target_url}||"https://github.com/$r/deployments"}}
 if($name eq'repository'){my$o=$p->{repository}||{};return{kind=>'repository',action=>$act,repo=>$r,actor=>$a,id=>$o->{updated_at}||$o->{id},title=>$o->{description},url=>$o->{html_url}}}
 if($name eq'commit_comment'){my$o=$p->{comment}||{};return{kind=>'commit_comment',revision=>comment_revision($o),action=>$act,repo=>$r,actor=>$a,id=>$o->{id},url=>$o->{html_url}}}
 if($name eq'branch_protection_rule'){my$o=$p->{rule}||{};return{kind=>'branch_protection',action=>$act,repo=>$r,actor=>$a,ref=>$o->{name}||$o->{pattern}||'rule',id=>$o->{id},url=>"https://github.com/$r/settings/branches"}}
 if($name eq'label'){my$o=$p->{label}||{};return{kind=>'label',action=>$act,repo=>$r,actor=>$a,title=>$o->{name},id=>$o->{id},url=>"https://github.com/$r/labels"}}
 if($name eq'milestone'){my$o=$p->{milestone}||{};return{kind=>'milestone',action=>$act,repo=>$r,actor=>$a,number=>$o->{number},title=>$o->{title},id=>$o->{id},url=>$o->{html_url}||"https://github.com/$r/milestones"}}
 if($name eq'member'){my$o=$p->{member}||{};return{kind=>'member',action=>$act,repo=>$r,actor=>$a,title=>$o->{login},id=>$o->{id},url=>"https://github.com/$r"}}
 if($name eq'page_build'){my$o=$p->{build}||{};return{kind=>'pages',action=>$o->{status}||$act,repo=>$r,actor=>$a,title=>'GitHub Pages',id=>$o->{id},url=>"https://github.com/$r/deployments"}}
 if($name eq'public'){return{kind=>'public',action=>'public',repo=>$r,actor=>$a,id=>$p->{repository}{id},url=>$p->{repository}{html_url}||"https://github.com/$r"}}
 if($name eq'merge_group'){my$o=$p->{merge_group}||{};return{kind=>'merge_group',action=>$act,repo=>$r,actor=>$a,ref=>$o->{head_ref},sha=>$o->{head_sha},id=>$o->{head_sha},url=>"https://github.com/$r/pulls"}}
 {kind=>'generic',action=>$act,repo=>$r,actor=>$a,id=>$name,title=>$name,url=>"https://github.com/$r"};
}
sub normalize_poll {
 my($e)=@_;my$t=$e->{type}//'';my$p=$e->{payload}||{};my$r=$e->{repo}{name}||$CFG{repo};my$a=$e->{actor}{login}||'someone';
 if($t eq'PushEvent'){(my$ref=$p->{ref}//'')=~s{^refs/heads/}{};my@c=@{$p->{commits}||[]};my$n=defined$p->{distinct_size}?int$p->{distinct_size}:defined$p->{size}?int$p->{size}:scalar@c;my$sha=$p->{head}||(@c?$c[-1]{sha}:'');return{kind=>'push',repo=>$r,actor=>$a,ref=>$ref,sha=>$sha,count=>$n,title=>commit_subject(@c?$c[-1]{message}:''),url=>github_push_url($r,$sha,q{},$n)}}
 if($t eq'IssuesEvent'){my$o=$p->{issue}||{};return{kind=>'issue',action=>$p->{action}||'',repo=>$r,actor=>$a,number=>$o->{number},title=>$o->{title},id=>$o->{updated_at}||$o->{id},url=>$o->{html_url}}}
 if($t eq'IssueCommentEvent'){my$o=$p->{issue}||{};my$c=$p->{comment}||{};return{kind=>'issue_comment',revision=>comment_revision($c),action=>$p->{action}||'',repo=>$r,actor=>$a,number=>$o->{number},title=>$o->{title},id=>$c->{id},url=>$c->{html_url}||$o->{html_url}}}
 if($t eq'PullRequestEvent'){my$o=$p->{pull_request}||{};my$x=$p->{action}||'';$x='merged'if$x eq'closed'&&$o->{merged};return{kind=>'pr',action=>$x,repo=>$r,actor=>$a,number=>$o->{number}||$p->{number},title=>$o->{title},id=>$o->{updated_at}||$o->{id},url=>$o->{html_url}}}
 if($t eq'PullRequestReviewEvent'){my$pr=$p->{pull_request}||{};my$o=$p->{review}||{};return{kind=>'review',action=>$o->{state}||$p->{action}||'',repo=>$r,actor=>$a,number=>$pr->{number},title=>$pr->{title},id=>$o->{id},url=>$o->{html_url}||$pr->{html_url}}}
 if($t eq'ReleaseEvent'){my$o=$p->{release}||{};return{kind=>'release',action=>$p->{action}||'',repo=>$r,actor=>$a,ref=>$o->{tag_name},title=>$o->{name}||$o->{tag_name},id=>$o->{id},url=>$o->{html_url}}}
 if($t eq'CreateEvent'||$t eq'DeleteEvent'){return{kind=>$t eq'CreateEvent'?'create':'delete',action=>$p->{ref_type}||'ref',repo=>$r,actor=>$a,ref=>$p->{ref}||'',url=>"https://github.com/$r"}}
 if($t eq'ForkEvent'){my$o=$p->{forkee}||{};return{kind=>'fork',repo=>$r,actor=>$a,id=>$o->{full_name}||$o->{id},title=>$o->{full_name},url=>$o->{html_url}}}
 return{kind=>'star',action=>'created',repo=>$r,actor=>$a,id=>$a,url=>"https://github.com/$r/stargazers"}if$t eq'WatchEvent';
 return{kind=>'wiki',repo=>$r,actor=>$a,id=>$e->{id},url=>"https://github.com/$r/wiki"}if$t eq'GollumEvent';
 if($t eq'CommitCommentEvent'){my$o=$p->{comment}||{};return{kind=>'commit_comment',revision=>comment_revision($o),action=>$p->{action}||'created',repo=>$r,actor=>$a,id=>$o->{id},url=>$o->{html_url}}}
 {kind=>'generic',repo=>$r,actor=>$a,id=>$e->{id},title=>$t,url=>"https://github.com/$r"};
}

# ── Event display ────────────────────────────────────────────────────────────
sub state_color { my($s)=@_; $s eq'success'?paint(3,$s):$s=~/^(?:failure|error)$/?paint(4,$s):paint(14,$s||'updated') }
sub numbered { my($icon,$e,$noun,$color)=@_;my$a=paint(7,bold(irc_content($e->{actor}||'someone')));my$t=irc_short($e->{title},105);$icon.' '.tag().": $a ".paint($color,irc_content($e->{action})||'updated')." $noun ".paint(10,'#'.($e->{number}//'?')).($t?" — $t":'')." — ".clean($e->{url}||"https://github.com/$CFG{repo}") }
sub format_event_body {
 my($e)=@_;my$k=$e->{kind}||'generic';my$a=paint(7,bold(irc_content($e->{actor}||'someone')));my$u=clean($e->{url}||"https://github.com/$CFG{repo}");my$t=irc_short($e->{title},105);my$x=irc_content($e->{action});
 my $verb=$x eq 'edited'?'edited a comment':$x eq 'deleted'?'deleted a comment':'commented';
 if($k eq'push'){my$n=int($e->{count}||0);my$ref=paint(10,irc_content($e->{ref}||'repository'));my$force=$e->{forced}?' '.paint(4,'[force]'):'';my$sha=$e->{sha}?paint(14,substr(clean($e->{sha}),0,7)):'';if($n){return icon('push').' '.tag().": $a ".paint(3,'pushed')." $n commit".($n==1?'':'s')." to $ref".($sha?" @ $sha":'')."$force".($t?" — $t":'')." — $u"}return icon('push').' '.tag().": $a ".paint(3,'updated')." $ref".($sha?" @ $sha":'')."$force".($t?" — $t":'')." — $u"}
 return numbered(icon('issue'),$e,'issue',3)if$k eq'issue'; if($k eq'issue_comment'){my$e2={%$e,action=>$verb};return numbered(icon('comment'),$e2,'on issue',3)} return numbered(icon('pr'),$e,'PR',6)if$k eq'pr';
 if($k eq'review_comment'){my$e2={%$e,action=>$verb};return numbered(icon('comment'),$e2,'on PR',6)}
 return numbered(icon('review'),$e,$k eq'review_thread'?'review thread on PR':'PR',6)if$k=~/^(?:review|review_thread)$/;
 return icon('release').' '.tag().": $a ".paint(3,$x||'published').' release '.paint(10,irc_content($e->{ref}||$t||'?'))." — $u"if$k eq'release';
 if($k eq'create'||$k eq'delete'){return icon($k eq'create'?'create':'delete').' '.tag().": $a ".paint($k eq'create'?3:4,$k eq'create'?'created':'deleted').' '.clean($x||'ref').' '.paint(10,irc_content($e->{ref}||'?'))." — $u"}
 return icon('fork').' '.tag().": $a ".paint(3,'forked').' the repository'.($t?' as '.paint(10,$t):'')." — $u"if$k eq'fork';
 return icon('star').' '.tag().": $a ".($x eq'deleted'?paint(14,'unstarred'):paint(8,'starred')).' '.paint(10,$e->{repo}||$CFG{repo})." — $u"if$k eq'star';
 return numbered(icon('discussion'),$e,$k eq'discussion_comment'?'discussion comment':'discussion',6)if$k=~/^discussion(?:_comment)?$/;
 if($k eq'ci_flaky'){my$ref=$e->{ref}?paint(10,irc_content($e->{ref})):'repository';my$n=int($e->{transitions}||0);my$win=duration_text(int($e->{window}||0));return icon('ci').' '.paint(8,bold('CI FLAKY')).': '.paint(10,$t||'GitHub Actions').' — '.paint(8,$n.' state changes').' in '.$win.' on '.$ref." — $u"}
 if($k eq'ci_slow'){my$ref=$e->{ref}?paint(10,irc_content($e->{ref})):'repository';my$dur=duration_text(time-int($e->{started_at}||time));my$sha=$e->{sha}?paint(14,substr(clean($e->{sha}),0,7)):'';return icon('ci').' '.paint(8,bold('CI SLOW')).': '.paint(10,$t||'GitHub Actions').' — running '.paint(8,$dur).' on '.$ref.($sha?" @ $sha":'')." — $u"}
 if($k eq'ci_missing'){my$ref=$e->{ref}?paint(10,irc_content($e->{ref})):'repository';my$dur=duration_text(time-int($e->{started_at}||time));my$sha=$e->{sha}?paint(14,substr(clean($e->{sha}),0,7)):'';return icon('ci').' '.paint(4,bold('CI MISSING')).': no workflow seen after '.paint(4,$dur).' on '.$ref.($sha?" @ $sha":'')." — $u"}
 if($k eq'ci'){my$c=lc(clean($e->{conclusion})||'unknown');my$bad=ci_bad($c);my$recovery=$e->{recovery}?1:0;my$state=$recovery?paint(3,'RECOVERED'):paint($bad?4:3,uc($c));my$ref=$e->{ref}?paint(10,irc_content($e->{ref})):'repository';my$sha=$e->{sha}?paint(14,substr(clean($e->{sha}),0,7)):'';my$d=irc_short($e->{detail}||'',85);my$jobs=$e->{failed_jobs}?' — jobs: '.paint(4,irc_short($e->{failed_jobs},80)):'';my$attempt=int($e->{attempt}||1)>1?' — attempt '.paint(8,int($e->{attempt})) :'';my$dur='';if($e->{started_at}&&$e->{completed_at}&&$e->{completed_at}>=$e->{started_at}){$dur=' — '.paint(14,duration_text($e->{completed_at}-$e->{started_at}))}return icon('ci').' '.paint($bad?4:3,bold('CI')).': '.paint(10,$t||'GitHub Actions').' — '.$state.' on '.$ref.($sha?" @ $sha":'').$attempt.$dur.($d&&$d ne$t?" — $d":'').$jobs." — $u"}
 if($k=~/^(?:workflow|workflow_job)$/){return icon('workflow').' '.tag().': workflow '.paint(10,$t||'?').' — '.state_color(clean($e->{conclusion})||$x).($e->{ref}?' on '.paint(10,irc_content($e->{ref})):'')." — $u"}
 if($k=~/^check_(?:run|suite)$/){return icon('check').' '.tag().': '.paint(10,$t||'check').' — '.state_color(clean($e->{conclusion})||$x).($e->{ref}?' on '.paint(10,irc_content($e->{ref})):'')." — $u"}
 if($k eq'commit_status'){return icon('status').' '.tag().': '.paint(10,$t||'commit status').' — '.state_color($x).($e->{sha}?' @ '.paint(10,substr(clean($e->{sha}),0,7)):'')." — $u"}
 if($k=~/^deployment(?:_status)?$/){return icon('deploy').' '.tag().': '.paint(10,$t||'deployment').' — '.state_color($x||($k eq'deployment'?'created':'updated')).($e->{ref}?' on '.paint(10,irc_content($e->{ref})):'')." — $u"}
 return icon('repo').' '.tag().": $a ".paint(6,$x||'updated')." repository settings — $u"if$k eq'repository';
 return icon('wiki').' '.tag().": $a ".paint(6,'updated')." the wiki — $u"if$k eq'wiki';
 return icon('pin').' '.tag().": $a ".paint(6,$verb)." on a commit — $u"if$k eq'commit_comment';
 return icon('protect').' '.tag().": $a ".paint(6,$x||'updated').' branch protection '.paint(10,clean($e->{ref}||'rule'))." — $u"if$k eq'branch_protection';
 return icon('label').' '.tag().": $a ".paint(6,$x||'updated').' label '.paint(10,$t||'?')." — $u"if$k eq'label';
 return icon('milestone').' '.tag().": $a ".paint(6,$x||'updated').' milestone '.paint(10,$t||'?')." — $u"if$k eq'milestone';
 return icon('member').' '.tag().": $a ".paint(6,$x||'updated').' collaborator '.paint(10,$t||'?')." — $u"if$k eq'member';
 return icon('pages').' '.tag().': GitHub Pages — '.state_color($x)." — $u"if$k eq'pages';
 return icon('repo').' '.tag().": $a made ".paint(10,$e->{repo}||$CFG{repo})." public — $u"if$k eq'public';
 return icon('merge').' '.tag().": $a ".paint(6,$x||'updated').' merge group'.($e->{ref}?' '.paint(10,irc_content($e->{ref})):'')." — $u"if$k eq'merge_group';
 icon('generic').' '.tag().": $a triggered ".paint(10,irc_content($t||$k)).($x?" ($x)":'')." — $u";
}
sub format_event {
 my($e)=@_;my$text=format_event_body($e);return$text unless@REPOS>1;
 my$repo=clean($e->{repo}||$CFG{repo});paint(6,'['.$repo.']').' '.$text;
}

# ── GitHub REST ──────────────────────────────────────────────────────────────
sub api_headers { my($token,$etag)=@_;my%h=(Accept=>'application/vnd.github+json','X-GitHub-Api-Version'=>API_VERSION);$h{Authorization}="Bearer $token"if defined$token&&$token ne'';$h{'If-None-Match'}=$STATE{etag}if$etag&&$STATE{etag}ne'';\%h }
sub update_rate {
 my($r)=@_;return unless ref($r) eq 'HASH';
 my $h=$r->{headers}||{};
 for my $field(qw(limit remaining reset)){
  my $value=$h->{"x-ratelimit-$field"};
  $RUN{"rate_$field"}=int($value) if defined($value) && $value=~/\A[0-9]{1,12}\z/;
 }
}
sub enrichment_allowed {
 return 0 unless github_rest_allowed();
 my $reserve=$CFG{enrich_reserve};
 return 1 unless $reserve && $RUN{rate_remaining}=~/^\d+$/ && $RUN{rate_remaining}<=$reserve
   && $RUN{rate_reset}=~/^\d+$/ && $RUN{rate_reset}>time;
 $STATS{reserve_skips}++;
 return 0;
}
sub rate_limit_message {
 my($r)=@_;return q{} unless$r&&ref$r eq'HASH';
 my$body=$r->{content}//q{};my$d=eval{decode_json($body)};
 return clean($d->{message}//q{}) if$d&&ref$d eq'HASH';
 clean(substr($body,0,500));
}
sub note_github_success {
 my($r)=@_;return unless$r&&ref$r eq'HASH';
 my$s=int($r->{status}||0);
 $RUN{rate_secondary_streak}=0 if($s>=200&&$s<300)||$s==304;
}
sub note_rate_limit {
 my($r,$where,$quiet)=@_;return 0 unless$r&&ref$r eq'HASH';update_rate($r);
 my$now=time;my$until=0;my$why='';
 my $headers=$r->{headers}||{};
 my $retry=$headers->{'retry-after'};
 my $reset=$headers->{'x-ratelimit-reset'};
 if(defined($retry) && $retry=~/\A[0-9]{1,10}\z/ && $retry>0){
  $until=$now+$retry+$CFG{rate_safety};$why="Retry-After $retry seconds";
 }
 # Only combine fields from this response. Never resume before either deadline.
 if(($headers->{'x-ratelimit-remaining'}//'') eq '0' && defined($reset)
    && $reset=~/\A[0-9]{1,12}\z/ && $reset>$now && $reset+$CFG{rate_safety}>$until){
  $until=$reset+$CFG{rate_safety};$why='primary rate reset';
 }
 unless($until){
  my$status=int($r->{status}||0);my$msg=lc(rate_limit_message($r));
  if($status==429||($status==403&&$msg=~/(?:secondary rate limit|rate limit|abuse)/)){
   my$n=++$RUN{rate_secondary_streak};$n=5 if$n>5;
   my$delay=60*(2**($n-1));$delay=$CFG{secondary_max} if$delay>$CFG{secondary_max};
   $until=$now+$delay+$CFG{rate_safety};$why="secondary rate limit backoff ${delay}s";
  }
 }
 return 0 unless$until>$now;
 $STATS{rate_limit_hits}++;
 if($until>$RUN{rate_block_until}){
  $RUN{rate_block_until}=$until;$RUN{rate_block_reason}=clean(($where||'GitHub').": $why");
  logmsg('WARN',"GitHub REST paused for ".int($until-$now)."s — $RUN{rate_block_reason}") unless$quiet;
 }
 maxn(1,int($RUN{rate_block_until}-$now));
}
sub github_rest_allowed {
 my$until=$RUN{rate_block_until}||0;
 if($until&&time>=$until){$RUN{rate_block_until}=0;$RUN{rate_block_reason}='';return 1}
 time>=$until;
}
sub commit_subject_from_response {
 my($r)=@_;return q{} unless$r&&ref($r)eq'HASH'&&int($r->{status}||0)==200;
 my$d=eval{decode_json($r->{content}//q{})};return q{} unless$d&&ref($d)eq'HASH'&&ref($d->{commit})eq'HASH';
 commit_subject($d->{commit}{message}//q{});
}
# Cache only successful subjects for immutable, fully qualified commit IDs.
my (%commit_titles,@commit_order);
sub enrich_poll_push {
 my($e,$provided_response,$budget)=@_;return 0 unless$e&&ref($e)eq'HASH'&&($e->{kind}||q{})eq'push'&&commit_subject($e->{title}//q{}) eq q{};
 if(!$CFG{commit_enrich}){$STATS{push_enrich_skipped}++;return 0}
 my$repo=clean($e->{repo}//q{});my$sha=clean($e->{sha}//q{});
 if(!repo_spec($repo)||$sha!~m{\A[0-9a-f]{7,64}\z}i){$STATS{push_enrich_skipped}++;return 0}
 my $key=length($sha)==40 || length($sha)==64 ? lc("$repo:$sha") : '';
 if($key && exists $commit_titles{$key}){
  $e->{title}=$commit_titles{$key};$STATS{commit_cache_hits}++;$STATS{push_enriched}++;return 1;
 }
 if(($budget && $$budget<=0) || !enrichment_allowed()){$STATS{push_enrich_skipped}++;return 0}
 $$budget-- if $budget;
 $STATS{push_enrich_requests}++;
 my$r=defined($provided_response)?$provided_response:eval{$COMMIT_HTTP->get("https://api.github.com/repos/$repo/commits/$sha",{headers=>api_headers($RUN{token},0)})};
 if(!$r||ref($r)ne'HASH'){$STATS{push_enrich_errors}++;return 0}
 note_rate_limit($r,"commit enrichment for $repo",1);note_github_success($r);
 my$title=commit_subject_from_response($r);
 if($title eq q{}){$STATS{push_enrich_errors}++;return 0}
 if($key){
  delete $commit_titles{shift @commit_order} if @commit_order>=256;
  push @commit_order,$key;$commit_titles{$key}=$title;
 }
 $e->{title}=$title;$STATS{push_enriched}++;1;
}
sub github_limit_text { github_rest_allowed()?'ready':'paused '.rate_resume_text() }
sub auth_short { return 'AUTH PAUSED' if $RUN{auth_state} eq 'limited';$RUN{auth_state}eq'verified'&&$RUN{auth_events}eq'ok'?'TOKEN OK':$RUN{auth_state}eq'rejected'?'TOKEN BAD':$RUN{auth_state}eq'anonymous'?'ANONYMOUS':$RUN{auth_state}eq'verified'?'TOKEN LIMITED':'AUTH ERROR' }
sub auth_check {
 return 0 unless github_rest_allowed();
 $RUN{auth_retry}=0;
 $RUN{auth_error}='';$RUN{auth_login}='';$RUN{auth_events}='unchecked';$RUN{auth_actions}='unchecked';
 if($CFG{token}eq''){
  $RUN{auth_state}='anonymous';$RUN{token}='';$RUN{auth_events}='public';$RUN{auth_actions}='public';
  logmsg('INFO','GitHub auth: ANONYMOUS — token not configured; public fallbacks available');return 1
 }
 my$r=eval{$HTTP->get('https://api.github.com/user',{headers=>api_headers($CFG{token},0)})};
 if(!$r||ref$r ne'HASH'){
  $RUN{auth_state}='error';$RUN{auth_error}=$@||'request failed';$RUN{token}='';$RUN{auth_actions}='public';
  logmsg('WARN','GitHub auth check failed; anonymous fallback enabled');return 0
 }
 my $limited=note_rate_limit($r,'Authentication');
 if($limited && $r->{status}!=200){
  $RUN{auth_state}='limited';$RUN{auth_error}='GitHub REST paused';
  $RUN{auth_retry}=1;return 0;
 }
 if($r->{status}!=200){
  $RUN{auth_state}=$r->{status}==401?'rejected':'error';$RUN{auth_error}="HTTP $r->{status} $r->{reason}";
  $RUN{token}='';$RUN{auth_actions}='public';
  logmsg('WARN',"GitHub token rejected/check failed — $RUN{auth_error}; anonymous fallback enabled");return 0
 }
 my$u=eval{decode_json($r->{content})};
 $RUN{auth_login}=$u&&ref$u eq'HASH'?clean($u->{login}//''):'authenticated-user';
 $RUN{auth_login}||='authenticated-user';$RUN{auth_state}='verified';

 $RUN{token}=$CFG{token};my($events_bad,$actions_bad)=(0,0);
 for my$repo(@REPOS){
  with_repo_context($repo,sub{
   if(!github_rest_allowed()){
    $RUN{auth_events}='deferred';$events_bad++;
    if($CFG{actions_enabled}){$RUN{auth_actions}='deferred';$actions_bad++}
    return 1;
   }
   my$e=eval{$HTTP->get("https://api.github.com/repos/$CFG{repo}/events?per_page=1",{headers=>api_headers($CFG{token},0)})};
   note_rate_limit($e,'Events probe');
   if(!$e||ref($e)ne'HASH'||$e->{status}!=200){$RUN{auth_events}=$e&&ref($e)eq'HASH'?"HTTP $e->{status} $e->{reason}":'error';$events_bad++;logmsg('WARN',"GitHub events probe failed for $CFG{repo}: $RUN{auth_events}")}
   else{$RUN{auth_events}='ok'}
   if($CFG{actions_enabled}){
    if(!github_rest_allowed()){$RUN{auth_actions}='deferred';$actions_bad++;return 1}
    my$a=eval{$HTTP->get("https://api.github.com/repos/$CFG{repo}/actions/runs?per_page=1",{headers=>api_headers($CFG{token},0)})};
    my $paused=note_rate_limit($a,'Actions probe');
    if($paused && $a->{status}!=200){$RUN{auth_actions}='deferred';$actions_bad++;return 1}
    if($a&&ref($a)eq'HASH'&&$a->{status}==200){$RUN{auth_actions}='ok';$RUN{actions_auth_mode}='authenticated'}
    else{$RUN{auth_actions}=$a&&ref($a)eq'HASH'?"HTTP $a->{status} $a->{reason}":'error';$RUN{actions_auth_mode}='anonymous-fallback';$actions_bad++;logmsg('WARN',"GitHub Actions probe for $CFG{repo} is $RUN{auth_actions}; public fallback enabled")}
   }else{$RUN{auth_actions}='off'}
   1;
  });
 }
 $RUN{auth_events}=$events_bad?'partial':'ok';$RUN{auth_actions}=!$CFG{actions_enabled}?'off':$actions_bad?'partial':'ok';
 logmsg('INFO',"GitHub auth: TOKEN VERIFIED — login=$RUN{auth_login} — repos=".join(',',configured_repo_names())." — events=$RUN{auth_events} — actions=$RUN{auth_actions} — rate=$RUN{rate_remaining}/$RUN{rate_limit}");
 $events_bad?0:1;
}

sub next_link {
 my($r)=@_;return q{} unless$r&&ref$r eq'HASH';
 my$l=$r->{headers}{link}//q{};
 return$1 if$l=~/<([^>]+)>\s*;\s*rel="next"/i;
 q{};
}
sub fetch_events_page {
 my($url,$conditional)=@_;return unless github_rest_allowed();
 $STATS{poll_runs}++ if$conditional;$STATS{poll_pages}++;
 my$r=eval{$HTTP->get($url,{headers=>api_headers($RUN{token},$conditional?1:0)})};
 if(!$r||ref$r ne'HASH'){$RUN{last_api_error}=$@||'request failed';$STATS{poll_errors}++;return}
 my$limited=note_rate_limit($r,'Events');note_github_success($r) unless$limited;
 if($conditional){
  my$min=int($r->{headers}{'x-poll-interval'}||60);$RUN{poll_min}=$min<60?60:$min;
 }
 if($conditional && $r->{status}==304){$RUN{last_api_error}='';$RUN{last_api_ok}=time;$STATS{poll_not_modified}++;return{items=>[],next=>'',not_modified=>1}}
 if(!$r->{success}){$RUN{last_api_error}="HTTP $r->{status} $r->{reason}";$STATS{poll_errors}++;return}
 my$ev=eval{decode_json($r->{content})};if(!$ev||ref$ev ne'ARRAY'){$RUN{last_api_error}='invalid JSON';$STATS{poll_errors}++;return}

 $RUN{last_api_error}='';$RUN{last_api_ok}=time;
 {items=>$ev,next=>next_link($r),not_modified=>0,etag=>($r->{headers}{etag}//'')};
}
# Commit first-page validators only with the processed batch. A state
# save between HTTP requests must never acknowledge an unfinished scan.
sub process_events_batch {
 my($fresh,$ev,$etag)=@_;my%once;my$enrichment_budget=$CFG{commit_enrich_max};
 my@uniq=grep{!defined($_->{id})||!$once{$_->{id}}++}@$ev;$ev=\@uniq;
 if($$fresh){
  $STATE{event_seen}{$_->{id}}=time for grep{defined$_->{id}}@$ev;$$fresh=0;$STATE{etag}=$etag if defined $etag;save_state();return 1;
 }
 my@new=grep{defined$_->{id}&&!$STATE{event_seen}{$_->{id}}}@$ev;$STATS{poll_new}+=scalar@new;
 for my$raw(reverse@new){
  my$n=normalize_poll($raw);my$f=fingerprint($n);
  if($STATE{fingerprints}{$f}){$STATS{dedupe_poll}++;next}
  kick_actions() if ($n->{kind}||'') eq 'push';
  if(($n->{kind}||'') eq 'push'){
   enrich_poll_push($n,undef,\$enrichment_budget) unless length commit_subject($n->{title}//'');
   expect_ci_for_push($n);
  }
  $STATE{fingerprints}{$f}=time;
  enqueue_event($n,'poll',1,$n->{repo}||$CFG{repo});
  $STATE{event_seen}{$raw->{id}}=time;
 }
 $STATE{event_seen}{$_->{id}}=time for grep{defined$_->{id}}@$ev;
 $STATE{etag}=$etag if defined $etag;
 save_state();1;
}
sub reconcile {
 my($fresh)=@_;return 0 unless$CFG{poll_enabled}&&time>=$RUN{next_poll}&&github_rest_allowed()&&!$RUN{events_scan};
 my$res=fetch_events_page($CFG{api_url},1);$RUN{next_poll}=time+maxn($CFG{reconcile},$RUN{poll_min});return 1 unless$res;
 return 1 if$res->{not_modified};
 my$ev=$res->{items};
 return process_events_batch($fresh,$ev,$res->{etag}) if$$fresh;
 my$known=grep{defined$_->{id}&&$STATE{event_seen}{$_->{id}}}@$ev;
 if(!$known&&@$ev>=100&&$res->{next}&&$CFG{events_max_pages}>1){
  $RUN{events_scan}={etag=>$res->{etag},items=>[@$ev],next=>$res->{next},pages=>1};return 1;
 }
 process_events_batch($fresh,$ev,$res->{etag});
}
sub continue_events_scan {
 my($fresh)=@_;my$s=$RUN{events_scan};return 0 unless$s&&github_rest_allowed();
 my$res=fetch_events_page($s->{next},0);
 if(!$res){$STATS{scan_aborts}++;$RUN{events_scan}=undef;return 1}
 push@{$s->{items}},@{$res->{items}};$s->{pages}++;
 my$known=grep{defined$_->{id}&&$STATE{event_seen}{$_->{id}}}@{$res->{items}};
 my$done=$known||!$res->{next}||$s->{pages}>=$CFG{events_max_pages};
 if(!$done){$s->{next}=$res->{next};return 1}
 if(!$known&&$res->{next}&&$s->{pages}>=$CFG{events_max_pages}){
  $STATS{poll_gap}++;logmsg('WARN',"Events catch-up reached page limit $CFG{events_max_pages}; oldest activity may require a larger window");
 }
 my@all=@{$s->{items}};$RUN{events_scan}=undef;process_events_batch($fresh,\@all,$s->{etag});1;
}


# ── GitHub Actions CI ────────────────────────────────────────────────────────
sub actions_state { !$CFG{actions_enabled}?'off':!github_rest_allowed()?'limited':$RUN{actions_error}?'error':$STATE{last_actions_ok}?'online':'waiting' }
sub ci_bad {
 my($c)=@_;$c=lc(clean($c));
 $c=~/^(?:failure|cancelled|timed_out|action_required|startup_failure|stale)$/ ? 1 : 0;
}
sub ci_branch_list {
 my($raw)=@_;my(%seen,@branches);
 for my$b(split/,/,clean($raw||'')){my$x=short($b,120);next if$x eq''||$seen{lc($x)}++;push@branches,$x}
 @branches;
}
sub note_ci_default_branch {
 my($branch)=@_;$branch=short($branch||'',120);return 0 if$branch eq'';
 return 0 if lc($STATE{ci_default_branch}||'')eq lc($branch);
 $STATE{ci_default_branch}=$branch;1;
}
sub learn_ci_default_branch {
 my($runs)=@_;return 0 unless ref($runs)eq'ARRAY';
 for my$r(@$runs){next unless ref($r)eq'HASH';my$repo=ref($r->{repository})eq'HASH'?$r->{repository}:{};my$full=clean($repo->{full_name}||'');next if$full ne''&&lc($full)ne lc($CFG{repo});my$branch=short($repo->{default_branch}||'',120);return note_ci_default_branch($branch)if$branch ne''}
 0;
}
sub ci_health_scope {
 my@configured=ci_branch_list($CFG{actions_health_branches});
 return{mode=>'configured',source=>'GITHUB_ACTIONS_HEALTH_BRANCHES',branches=>\@configured}if@configured;
 my$learned=short($STATE{ci_default_branch}||'',120);
 if($learned eq''&&ref($STATE{account_repos})eq'ARRAY'){
  for my$r(@{$STATE{account_repos}}){next unless ref($r)eq'HASH'&&lc(clean($r->{full_name}||''))eq lc($CFG{repo});$learned=short($r->{default_branch}||'',120);last if$learned ne''}
 }
 return{mode=>'default_branch',source=>'github',branches=>[$learned]}if$learned ne'';
 {mode=>'compatibility',source=>'unknown',branches=>[]};
}
sub ci_incident_is_health {
 my($incident,$scope)=@_;$scope||=ci_health_scope();my@branches=@{$scope->{branches}||[]};return 1 unless@branches;
 my$branch=lc(clean(ref($incident)eq'HASH'?($incident->{branch}||''):''));return 1 if$branch eq''||$branch eq'repository';
 scalar grep{lc($_)eq$branch}@branches;
}
sub action_key {
 my($r)=@_;join(':',int($r->{id}||0),int($r->{run_attempt}||1),clean($r->{conclusion}||''));
}
sub ci_scope_key {
 my($e)=@_;my$branch=lc(clean($e->{ref}||'repository'));
 return 'id:'.int($e->{workflow_id})."\x1f".$branch if int($e->{workflow_id}||0)>0;
 'name:'.lc(clean($e->{title}||'workflow'))."\x1f".$branch;
}
sub ci_legacy_scope_key {
 my($e)=@_;lc(clean($e->{title}||'workflow'))."\x1f".lc(clean($e->{ref}||'repository'));
}
sub ci_track_state {
 my($e)=@_;return 0 unless($e->{kind}||'')eq'ci';
 note_ci_default_branch($e->{default_branch});
 my$key=ci_scope_key($e);my$legacy=ci_legacy_scope_key($e);my$c=lc(clean($e->{conclusion}||''));
 if($key ne$legacy&&$STATE{ci_bad_state}{$legacy}&&!$STATE{ci_bad_state}{$key}){
  $STATE{ci_bad_state}{$key}=delete$STATE{ci_bad_state}{$legacy};
 }
 if(ci_bad($c)){
  $STATE{ci_bad_state}{$key}={
   run_id=>int($e->{id}||0),at=>int(time),conclusion=>$c,
   name=>clean($e->{title}||'workflow'),branch=>clean($e->{ref}||'repository'),url=>clean($e->{url}||''),attempt=>int($e->{attempt}||1),
   duration=>($e->{started_at}&&$e->{completed_at}&&$e->{completed_at}>=$e->{started_at})?int($e->{completed_at}-$e->{started_at}):0,
  };
  delete$STATE{ci_bad_state}{$legacy} if$key ne$legacy;
  return 0;
 }
 if($c eq'success'&&($STATE{ci_bad_state}{$key}||$STATE{ci_bad_state}{$legacy})){
  delete$STATE{ci_bad_state}{$key};delete$STATE{ci_bad_state}{$legacy} if$key ne$legacy;
  $e->{recovery}=1;
  return 1;
 }
 0;
}
sub current_ci_failures {
 my@f;
 for my$k(keys%{$STATE{ci_bad_state}}){
  my$v=$STATE{ci_bad_state}{$k};next unless ref($v)eq'HASH';
  my($name,$branch)=($v->{name}//'', $v->{branch}//'');
  if($name eq''){
   if($k=~/^name:([^\x1f]+)\x1f(.*)$/){($name,$branch)=($1,$2)}
   elsif($k=~/^id:(\d+)\x1f(.*)$/){($name,$branch)=("workflow $1",$2)}
  }
  push@f,{name=>clean($name||'workflow'),branch=>clean($branch||'repository'),
          conclusion=>clean($v->{conclusion}||'failure'),at=>int($v->{at}||0),
          url=>clean($v->{url}||''),run_id=>int($v->{run_id}||0),attempt=>int($v->{attempt}||1),duration=>int($v->{duration}||0)};
 }
 sort{($b->{at}||0)<=>($a->{at}||0)}@f;
}
sub current_ci_failure_count { my@f=current_ci_failures();scalar@f }
sub current_ci_health_failures { my$scope=ci_health_scope();grep{ci_incident_is_health($_,$scope)}current_ci_failures() }
sub current_ci_branch_failures { my$scope=ci_health_scope();grep{!ci_incident_is_health($_,$scope)}current_ci_failures() }
sub current_ci_health_failure_count { my@f=current_ci_health_failures();scalar@f }
sub current_ci_branch_failure_count { my@f=current_ci_branch_failures();scalar@f }

sub track_ci_flap {
 my($e,$allow_alert)=@_;return 0 unless$CFG{actions_flaky_window}>0&&$e&&($e->{kind}||'')eq'ci'&&($e->{action}||'completed')eq'completed';
 my$c=lc(clean($e->{conclusion}||''));return 0 unless$c ne'';
 my$key=ci_scope_key($e);my$now=int(time);my$v=$STATE{ci_flap_state}{$key};
 $v={} unless ref($v)eq'HASH';
 my$prev=lc(clean($v->{last_conclusion}||''));
 my@t=ref($v->{transitions})eq'ARRAY'?map{int($_||0)}@{$v->{transitions}}:();
 @t=grep{$_&&$_>=$now-$CFG{actions_flaky_window}}@t;
 push@t,$now if$prev ne''&&$prev ne$c;
 $v->{last_conclusion}=$c;$v->{last_at}=$now;$v->{transitions}=\@t;
 $v->{name}=clean($e->{title}||$v->{name}||'workflow');$v->{branch}=clean($e->{ref}||$v->{branch}||'repository');$v->{url}=clean($e->{url}||$v->{url}||'');
 $STATE{ci_flap_state}{$key}=$v;
 return 0 unless$allow_alert&&@t>=$CFG{actions_flaky_transitions};
 my$last_alert=int($v->{alerted_at}||0);
 return 0 if$last_alert&&$last_alert>=$now-$CFG{actions_flaky_window};
 $v->{alerted_at}=$now;$STATS{actions_flaky_alerts}++;
 my$notice={kind=>'ci_flaky',repo=>$CFG{repo},title=>$v->{name},ref=>$v->{branch},url=>$v->{url}||"https://github.com/$CFG{repo}/actions",scope=>$key,alert_at=>$now,transitions=>scalar(@t),window=>$CFG{actions_flaky_window}};
 my$f=fingerprint($notice);
 if(!$STATE{fingerprints}{$f}){$STATE{fingerprints}{$f}=time;enqueue_event($notice,'actions',1,$notice->{repo}||$CFG{repo})}
 1;
}
sub current_ci_flaky {
 return() unless$CFG{actions_flaky_window}>0;my$now=int(time);my@x;
 for my$k(keys%{$STATE{ci_flap_state}}){
  my$v=$STATE{ci_flap_state}{$k};next unless ref($v)eq'HASH';
  my@t=ref($v->{transitions})eq'ARRAY'?grep{$_&&$_>=$now-$CFG{actions_flaky_window}}@{$v->{transitions}}:();
  next unless@t>=$CFG{actions_flaky_transitions};
  push@x,{name=>clean($v->{name}||'workflow'),branch=>clean($v->{branch}||'repository'),url=>clean($v->{url}||''),transitions=>scalar(@t),last_at=>int($v->{last_at}||0)};
 }
 sort{($b->{last_at}||0)<=>($a->{last_at}||0)}@x;
}
sub current_ci_flaky_count { my@x=current_ci_flaky();scalar@x }

sub actions_request {
 my($url)=@_;return unless github_rest_allowed();
 my$token=$RUN{actions_auth_mode}eq'anonymous-fallback'?'':$RUN{token};
 my$r=eval{$HTTP->get($url,{headers=>api_headers($token,0)})};
 if($r&&ref($r)eq'HASH'){
  my$limited=note_rate_limit($r,'Actions');note_github_success($r) unless$limited;
  if($token ne''&&($r->{status}==401||$r->{status}==403)&&!$limited){
   $RUN{actions_auth_mode}='anonymous-fallback';
   logmsg('WARN',"GitHub Actions authenticated access rejected ($r->{status}); next request will use public access");
  }
 }
 $r;
}
sub enrich_failed_jobs {
 my($e)=@_;return 0 unless$CFG{actions_enrich}&&ci_bad($e->{conclusion})&&int($e->{id}||0)>0;
 my$url="https://api.github.com/repos/$CFG{repo}/actions/runs/".int($e->{id})."/jobs?filter=latest&per_page=100";
 my$r=actions_request($url);return 0 unless$r&&ref($r)eq'HASH'&&$r->{success};
 my$d=eval{decode_json($r->{content})};return 0 unless$d&&ref($d)eq'HASH'&&ref($d->{jobs})eq'ARRAY';
 my@bad=grep{ci_bad($_->{conclusion})}@{$d->{jobs}};
 my@names=map{irc_content($_->{name}||'job')}@bad;
 splice@names,$CFG{actions_job_max} if@names>$CFG{actions_job_max};
 if(@names){$e->{failed_jobs}=join(', ',@names);$STATS{actions_enriched}++;return 1}
 0;
}
sub queue_ci_announcement {
 my($e)=@_;my$f=fingerprint($e);return 0 if$STATE{fingerprints}{$f};
 $STATE{fingerprints}{$f}=time;
 if($CFG{actions_enrich}&&ci_bad($e->{conclusion})){
  if(@{$STATE{ci_enrich_pending}}>=20){
   $STATS{actions_enrich_skipped}++;enqueue_event($e,'actions',1,$e->{repo}||$CFG{repo});save_state();return 1;
  }
  push@{$STATE{ci_enrich_pending}},{event=>$e,created=>int(time)};
  save_state();return 1;
 }
 enqueue_event($e,'actions',1,$e->{repo}||$CFG{repo});1;
}
sub flush_ci_enrichment_pending {
 return 0 unless@{$STATE{ci_enrich_pending}};
 my$item=shift@{$STATE{ci_enrich_pending}};my$e=$item->{event};
 $STATS{actions_enrich_skipped}++;enqueue_event($e,'actions',1,$e->{repo}||$CFG{repo});save_state();1;
}
sub process_ci_enrichment {
 return 0 unless@{$STATE{ci_enrich_pending}};
 return flush_ci_enrichment_pending() unless enrichment_allowed();
 my$item=shift@{$STATE{ci_enrich_pending}};my$e=$item->{event};
 enrich_failed_jobs($e);enqueue_event($e,'actions',1,$e->{repo}||$CFG{repo});save_state();1;
}
sub normalize_action_run {
 my($r)=@_;my$sha=clean($r->{head_sha}||'');my$status=clean($r->{status}||'completed');
 my$repository=ref($r->{repository})eq'HASH'?$r->{repository}:{};
 +{
  kind=>'ci',action=>$status,repo=>$CFG{repo},
  actor=>$r->{actor}{login}||$r->{triggering_actor}{login}||'github-actions',
  title=>$r->{name}||$r->{display_title}||'GitHub Actions',
  workflow_id=>$r->{workflow_id}||0,
  detail=>$r->{display_title}||'',ref=>$r->{head_branch}||'',default_branch=>$repository->{default_branch}||'',
  sha=>$sha,id=>$r->{id},attempt=>int($r->{run_attempt}||1),
  status=>$status,started_at=>iso8601_epoch($r->{run_started_at}||$r->{created_at}||''),
  completed_at=>iso8601_epoch($r->{updated_at}||''),conclusion=>$r->{conclusion}||'',event=>$r->{event}||'',
  url=>$r->{html_url}||"https://github.com/$CFG{repo}/actions",
 };
}
sub record_ci_run_history {
 my($runs)=@_;return 0 unless ref($runs)eq'ARRAY';my%seen=map{($_->{key}=>1)}grep{ref($_)eq'HASH'}@{$STATE{ci_run_history}};my$added=0;
 for my$r(@$runs){next unless ref($r)eq'HASH'&&clean($r->{status}||'')eq'completed';my$e=normalize_action_run($r);next unless int($e->{id}||0)>0&&clean($e->{conclusion}||'')ne'';
  my$at=int($e->{completed_at}||time);my$duration=$e->{started_at}&&$at>=$e->{started_at}?int($at-$e->{started_at}):0;
  my$x=normalize_ci_history_entry({github_at=>$e->{completed_at},id=>$e->{id},attempt=>$e->{attempt},workflow_id=>$e->{workflow_id},scope=>ci_scope_key($e),name=>$e->{title},branch=>$e->{ref},conclusion=>$e->{conclusion},at=>$at,started_at=>$e->{started_at},duration=>$duration,sha=>$e->{sha},url=>$e->{url}});
  next unless$x&&!$seen{$x->{key}}++;push@{$STATE{ci_run_history}},$x;$added++;
 }
 if($added){my$now=time;@{$STATE{ci_run_history}}=sort{($a->{at}||0)<=>($b->{at}||0)}grep{($_->{at}||0)>=$now-MAX_CI_DAYS*86400}@{$STATE{ci_run_history}};splice@{$STATE{ci_run_history}},0,@{$STATE{ci_run_history}}-MAX_CI_RUNS if@{$STATE{ci_run_history}}>MAX_CI_RUNS}
 $added;
}
sub ci_percentile {
 my($values,$percent)=@_;my@v=sort{$a<=>$b}grep{defined&&$_>=0}@{$values||[]};return 0 unless@v;
 my$i=int($percent*@v+.999999)-1;$i=0 if$i<0;$i=$#v if$i>$#v;int($v[$i]);
}
sub ci_reliability_summary {
 my($now)=@_;$now=int($now||time);my$cut=$now-MAX_CI_DAYS*86400;
 my@runs=sort{($a->{at}||0)<=>($b->{at}||0)}grep{ref($_)eq'HASH'&&($_->{at}||0)>=$cut}@{$STATE{ci_run_history}};
 my($success,$failed,$neutral)=(0,0,0);my(@durations,@resolved);my%open;
 for my$r(@runs){my$c=lc(clean($r->{conclusion}||''));if($c eq'success'){$success++}elsif(ci_bad($c)){$failed++}else{$neutral++}
  push@durations,int($r->{duration})if int($r->{duration}||0)>0;
  my$scope=$r->{scope}||'unknown';
  if(ci_bad($c)){
   $open{$scope}||={scope=>$scope,name=>$r->{name},branch=>$r->{branch},opened_at=>int($r->{at}),failures=>0,first_url=>$r->{url}};
   $open{$scope}{failures}++;$open{$scope}{last_failure_at}=int($r->{at});$open{$scope}{last_url}=$r->{url};next;
  }
  if($c eq'success'&&$open{$scope}){my$x=delete$open{$scope};$x->{resolved_at}=int($r->{at});$x->{duration}=$x->{resolved_at}-$x->{opened_at};$x->{recovery_url}=$r->{url};push@resolved,$x if$x->{duration}>=0}
 }
 my$decisive=$success+$failed;my$rate=$decisive?int($success*1000/$decisive+.5)/10:0;
 my@mttr=map{int($_->{duration}||0)}@resolved;my$mttr_total=0;$mttr_total+=$_ for@mttr;my$mttr=@mttr?int($mttr_total/@mttr+.5):0;my$longest=@mttr?(sort{$b<=>$a}@mttr)[0]:0;
 my$green=0;for my$r(reverse@runs){my$c=lc(clean($r->{conclusion}||''));next unless$c eq'success'||ci_bad($c);last if ci_bad($c);$green++}
 my$scope=ci_health_scope();my@active=map{+{%$_,impact=>ci_incident_is_health($_,$scope)?'health':'branch'}}current_ci_failures();
 my@health=grep{$_->{impact}eq'health'}@active;my@branch=grep{$_->{impact}eq'branch'}@active;
 my$state=!$CFG{actions_enabled}?'off':!$decisive?'waiting':@health?'degraded':$rate>=95?'stable':'watch';
 my$first=@runs?int($runs[0]{at}||0):0;my$last=@runs?$runs[-1]:{};my@recent=reverse@runs;splice@recent,10 if@recent>10;@resolved=reverse sort{($a->{resolved_at}||0)<=>($b->{resolved_at}||0)}@resolved;splice@resolved,10 if@resolved>10;
 +{state=>$state,window_days=>MAX_CI_DAYS,coverage_days=>$first?int(($now-$first)/86400)+1:0,runs=>scalar@runs,decisive_runs=>$decisive,success=>$success,failed=>$failed,neutral=>$neutral,pass_rate=>$rate,
   active_incidents=>scalar@active,health_incidents=>scalar@health,branch_incidents=>scalar@branch,resolved_incidents=>scalar@mttr,mttr_seconds=>$mttr,longest_recovery_seconds=>$longest,p50_duration_seconds=>ci_percentile(\@durations,.50),p95_duration_seconds=>ci_percentile(\@durations,.95),green_streak=>$green,
   health_scope=>{mode=>$scope->{mode},source=>$scope->{source},branches=>[map{$_}@{$scope->{branches}||[]}]},
   latest=>{%$last},active=>[map{{%$_}}@active],health_active=>[map{{%$_}}@health],branch_active=>[map{{%$_}}@branch],recent=>[map{{%$_}}@recent],resolved=>[map{{%$_}}@resolved]};
}
sub ci_reliability_payload { my$s=ci_reliability_summary();+{%$s,repo=>$CFG{repo},retained_runs=>scalar(@{$STATE{ci_run_history}}),retention=>{days=>MAX_CI_DAYS,max_runs=>MAX_CI_RUNS}} }
# A webhook does not advance the polling cursor. Instead use the per-repo
# history and completed poll keys to reject regressions across both sources.
sub ci_observations {
 my (%done,%latest);
 for my $row (@{$STATE{ci_run_history}}){
  my $scope=$row->{scope};
  $latest{$scope}=maxn($latest{$scope}||0,$row->{github_at}||0);
  my $id=$row->{id};
  $done{$id}=maxn($done{$id}||0,$row->{attempt}||1);
 }
 for my $key(keys %{$STATE{actions_seen}}){
  next unless $key=~/\A(\d+):(\d+):.+\z/;
  my ($id,$attempt)=($1,$2);
  $done{$id}=maxn($done{$id}||0,$attempt);
 }
 return {finished=>\%done,latest=>\%latest};
}
sub ci_historical {
 my($e,$obs)=@_;
 # Compare only timestamps supplied by GitHub, never local receipt times.
 return 0 unless ($e->{action}||'') eq 'completed' && $e->{completed_at};
 return ($obs->{latest}{ci_scope_key($e)}||0)>$e->{completed_at};
}
sub ci_obsolete {
 my($e,$done)=@_;my $id=$e->{id}||0;
 return 0 unless $id;
 my $attempt=$e->{attempt}||1;
 my $active=$STATE{ci_running}{$id};
 return 1 if ($done->{finished}{$id}||0)>=$attempt;
 return 0 unless $active;
 return 1 if ($active->{attempt}||1)>$attempt;
 return 1 if ($active->{attempt}||1)==$attempt && ($active->{status}||'') eq 'in_progress'
   && ($e->{status}||'')=~/^(?:requested|queued|pending|waiting)$/;
 return 0;
}
sub update_running_ci_event {
 my($e,$allow_slow)=@_;return 0 unless$e&&($e->{kind}||'')eq'ci'&&int($e->{id}||0)>0;
 note_ci_sha_seen($e->{sha});my$cleared=clear_ci_expectation($e->{sha});
 my$id=int($e->{id});my$status=lc(clean($e->{status}||$e->{action}||''));
 if($status eq'completed'||clean($e->{conclusion}||'')ne''){
  my$had=delete$STATE{ci_running}{$id};delete$STATE{ci_slow_seen}{$id};return$had?1:0;
 }
 return 0 unless$status=~/^(?:queued|requested|waiting|pending|in_progress)$/;
 my$now=int(time);my$old=$STATE{ci_running}{$id};
 if($old && ($old->{attempt}||1)<($e->{attempt}||1)){
  delete $STATE{ci_slow_seen}{$id};$old=undef;
 }
 my$started=int($e->{started_at}||0);$started=int($old->{started_at}||0)if!$started&&ref($old)eq'HASH';$started=$now unless$started;
 my$new={
  id=>$id,workflow_id=>int($e->{workflow_id}||0),name=>clean($e->{title}||'GitHub Actions'),
  branch=>clean($e->{ref}||'repository'),status=>$status,started_at=>$started,last_seen=>$now,
  url=>clean($e->{url}||''),sha=>clean($e->{sha}||''),attempt=>int($e->{attempt}||1),
 };
 my$changed=!ref($old)||join("\x1f",map{$old->{$_}//''}qw(workflow_id name branch status started_at url sha attempt)) ne join("\x1f",map{$new->{$_}//''}qw(workflow_id name branch status started_at url sha attempt));
 $STATE{ci_running}{$id}=$new;
 my$slow=0;
 if($allow_slow&&$CFG{actions_slow}>0&&$status eq'in_progress'&&$now-$started>=$CFG{actions_slow}&&!$STATE{ci_slow_seen}{$id}){
  $STATE{ci_slow_seen}{$id}=$now;$STATS{actions_slow_alerts}++;$slow=1;
  my$notice={kind=>'ci_slow',repo=>$CFG{repo},id=>$id,attempt=>int($e->{attempt}||1),title=>$e->{title},
   ref=>$e->{ref},sha=>$e->{sha},started_at=>$started,url=>$e->{url},actor=>$e->{actor}||'github-actions'};
  my$f=fingerprint($notice);
  if(!$STATE{fingerprints}{$f}){$STATE{fingerprints}{$f}=time;enqueue_event($notice,'actions',1,$notice->{repo}||$CFG{repo})}
 }
 $changed||$slow||$cleared?1:0;
}
sub refresh_running_ci {
 my($runs,$allow_slow)=@_;return 0 unless$runs&&ref($runs)eq'ARRAY';my$changed=0;
 for my$r(@$runs){my$e=normalize_action_run($r);$changed+=update_running_ci_event($e,$allow_slow)}
 $changed;
}
sub current_ci_running {
 my@r;
 for my$id(keys%{$STATE{ci_running}}){my$v=$STATE{ci_running}{$id};next unless ref($v)eq'HASH';push@r,{%$v}}
 sort{($a->{started_at}||0)<=>($b->{started_at}||0)}@r;
}
sub current_ci_running_count { my@r=current_ci_running();scalar@r }

sub ci_expect_branch_allowed { my($b)=@_;my$f=clean($CFG{actions_expect_branches}||'');return 1 if$f eq'';my$want=lc(clean($b||''));for my$x(split/,/,$f){return 1 if lc(clean($x))eq$want}0 }
sub expect_ci_for_push {
 my($e)=@_;return 0 unless$CFG{actions_enabled}&&$CFG{actions_expect}>0&&$e&&($e->{kind}||'')eq'push';
 return 0 unless ci_expect_branch_allowed($e->{ref});
 my$sha=lc(clean($e->{sha}||''));return 0 unless$sha=~/^[0-9a-f]{7,64}$/;return 0 if$STATE{ci_sha_seen}{$sha};
 $STATE{ci_expected}{$sha}={sha=>$sha,branch=>clean($e->{ref}||'repository'),at=>int(time),actor=>clean($e->{actor}||''),url=>clean($e->{url}||''),alerted=>0};
 if(keys(%{$STATE{ci_expected}})>$CFG{actions_expect_max}){
  my@k=sort{($STATE{ci_expected}{$a}{at}||0)<=>($STATE{ci_expected}{$b}{at}||0)}keys%{$STATE{ci_expected}};
  while(keys(%{$STATE{ci_expected}})>$CFG{actions_expect_max}){my$k=shift@k;last unless defined$k;delete$STATE{ci_expected}{$k}}
 }
 1;
}
sub note_ci_sha_seen { my($sha)=@_;$sha=lc(clean($sha||''));return 0 unless$sha=~/^[0-9a-f]{7,64}$/;$STATE{ci_sha_seen}{$sha}=time;1 }
sub clear_ci_expectation {
 my($sha)=@_;$sha=lc(clean($sha||''));return 0 unless$sha ne''&&$STATE{ci_expected}{$sha};
 delete$STATE{ci_expected}{$sha};$STATS{actions_expect_cleared}++;1;
}
sub current_ci_expected {
 my@x;for my$sha(keys%{$STATE{ci_expected}}){my$v=$STATE{ci_expected}{$sha};next unless ref($v)eq'HASH';push@x,{%$v,sha=>$sha}}
 sort{($a->{at}||0)<=>($b->{at}||0)}@x;
}
sub current_ci_expected_count { my@x=current_ci_expected();scalar@x }
sub check_missing_ci {
 return 0 unless$CFG{actions_enabled}&&$CFG{actions_expect}>0;
 my$now=int(time);my$changed=0;
 for my$x(current_ci_expected()){
  next if$x->{alerted};next unless$x->{at}&&$now-$x->{at}>=$CFG{actions_expect};
  my$sha=lc(clean($x->{sha}||''));next unless$STATE{ci_expected}{$sha};
  $STATE{ci_expected}{$sha}{alerted}=$now;$STATS{actions_missing_alerts}++;
  my$notice={kind=>'ci_missing',repo=>$CFG{repo},sha=>$sha,ref=>$x->{branch},actor=>$x->{actor}||'push',started_at=>$x->{at},url=>$x->{url}||"https://github.com/$CFG{repo}/commit/$sha"};
  my$f=fingerprint($notice);if(!$STATE{fingerprints}{$f}){$STATE{fingerprints}{$f}=time;enqueue_event($notice,'actions',1,$notice->{repo}||$CFG{repo})}
  $changed=1;
 }
 save_state() if$changed;$changed;
}

sub ci_should_announce {
 my($e)=@_;return 0 unless($e->{action}||'')eq'completed';
 return 1 if$CFG{actions_recovery}&&$e->{recovery};
 return 1 unless$CFG{actions_fail_only};
 ci_bad($e->{conclusion});
}
sub webhook_event_should_announce {
 my($e)=@_;my$k=$e->{kind}||'';
 return ci_should_announce($e) if$k eq'ci';
 return 0 if$k eq'workflow_job'&&!$CFG{actions_show_jobs};
 if($k=~/^(?:workflow_job|check_run|check_suite)$/){
  return 1 unless$CFG{actions_fail_only};
  return ci_bad($e->{conclusion});
 }
 if($k eq'commit_status'){
  return 1 unless$CFG{actions_fail_only};
  return ci_bad($e->{action});
 }
 1;
}
sub kick_actions {
 return unless$CFG{actions_enabled};
 my$now=time;$RUN{actions_fast_until}=$now+$CFG{actions_fast_win}
  if$RUN{actions_fast_until}<$now+$CFG{actions_fast_win};
 my$soon=$now+10;$RUN{actions_next}=$soon if$RUN{actions_next}>$soon;
}
sub actions_delay {
 my$fast=$CFG{actions_fast};my$idle=$CFG{actions_idle};
 if($RUN{actions_auth_mode}=~/anonymous/||$RUN{token}eq''){$fast=60 if$fast<60;$idle=300 if$idle<300}
 my$d=time<$RUN{actions_fast_until}?$fast:$idle;
 if($RUN{actions_error_streak}){
  my$n=$RUN{actions_error_streak};$n=4 if$n>4;$d*=2**$n;$d=900 if$d>900;
 }
 $d;
}
sub fetch_actions_page {
 my($url,$conditional)=@_;return unless$CFG{actions_enabled}&&github_rest_allowed();
 $STATS{actions_polls}++ if$conditional;$STATS{actions_pages}++;
 my$actions_token=$RUN{actions_auth_mode}eq'anonymous-fallback'?'':$RUN{token};
 my%h=%{api_headers($actions_token,0)};
 $h{'If-None-Match'}=$STATE{actions_etag}if$conditional&&$STATE{actions_etag}ne'';
 my$r=eval{$HTTP->get($url,{headers=>\%h})};
 if($r&&ref($r)eq'HASH'){
  my$limited=note_rate_limit($r,'Actions');note_github_success($r) unless$limited;
  if($actions_token ne''&&($r->{status}==401||$r->{status}==403)&&!$limited){
   $RUN{actions_auth_mode}='anonymous-fallback';
   logmsg('WARN',"GitHub Actions authenticated access rejected ($r->{status}); next poll will use public access");
  }elsif(!$limited){$RUN{actions_auth_mode}=$RUN{token}ne''?'authenticated':'anonymous'}
 }
 if(!$r||ref$r ne'HASH'){$RUN{actions_error}=clean($@||'request failed');$RUN{actions_error_streak}++;$STATS{actions_errors}++;return}
 if($conditional && $r->{status}==304){$RUN{actions_error}='';$RUN{actions_error_streak}=0;$STATE{last_actions_ok}=time;$STATS{actions_not_modified}++;return{runs=>[],next=>'',not_modified=>1}}
 if(!$r->{success}){$RUN{actions_error}="HTTP $r->{status} $r->{reason}";$RUN{actions_error_streak}++;$STATS{actions_errors}++;return}
 my$d=eval{decode_json($r->{content})};
 if(!$d||ref$d ne'HASH'||ref($d->{workflow_runs})ne'ARRAY'){$RUN{actions_error}='invalid JSON';$RUN{actions_error_streak}++;$STATS{actions_errors}++;return}

 $STATE{last_actions_ok}=time;$RUN{actions_error}='';$RUN{actions_error_streak}=0;
 my$runs=$d->{workflow_runs};
 if($conditional&&grep{clean($_->{status}//'') ne'completed'}@$runs){
  my$until=time+300;$RUN{actions_fast_until}=$until if$RUN{actions_fast_until}<$until;
 }
 {runs=>$runs,next=>next_link($r),not_modified=>0,etag=>($r->{headers}{etag}//'')};
}
sub note_last_ci {
 my($e)=@_;
 $STATE{last_action_name}=clean($e->{title}||'GitHub Actions');
 $STATE{last_action_conclusion}=clean($e->{conclusion}||'');
 $STATE{last_action_url}=clean($e->{url}||'');
 $STATE{last_action_at}=time;
}
sub process_actions_batch {
 my($fresh,$runs,$etag)=@_;my%once;
 my@uniq=grep{my$k=action_key($_);!$once{$k}++}@$runs;$runs=\@uniq;
 my$default_branch_changed=learn_ci_default_branch($runs);
 my $done=ci_observations();
 my %completed_here;
 for my $r (@$runs){
  next unless ($r->{status}||'') eq 'completed' && defined $r->{id};
  my $id=$r->{id};
  $completed_here{$id}=maxn($completed_here{$id}||0,$r->{run_attempt}||1);
 }
 my ($running_changed,$latest)=(0,undef);
 for my $r (@$runs){
  my $e=normalize_action_run($r);
  next if ci_obsolete($e,$done);
  next if $e->{status} ne 'completed' && ($completed_here{$e->{id}||0}||0)>=$e->{attempt};
  $running_changed+=update_running_ci_event($e,!$$fresh);
  $latest||=$e if $e->{status} eq 'completed' && !ci_historical($e,$done);
 }
 my@completed=grep{clean($_->{status}//'')eq'completed'&&defined$_->{id}}@$runs;
 my$history_added=record_ci_run_history(\@completed);
 note_last_ci($latest) if $latest;

 if($$fresh){
  $STATE{actions_seen}{action_key($_)}=time for@completed;
  # Keep incidents already opened by live hooks while the baseline loads.
  for my$r(reverse@completed){
   my$e=normalize_action_run($r);
   next if ci_obsolete($e,$done) || ci_historical($e,$done) || $STATE{fingerprints}{fingerprint($e)};
   ci_track_state($e);track_ci_flap($e,0);
  }
  $$fresh=0;$STATE{actions_etag}=$etag if defined $etag;save_state();
  logmsg('INFO','GitHub Actions baseline established — '.scalar(@completed).' completed run(s), no replay');
  return 1;
 }

 my@new=grep{!$STATE{actions_seen}{action_key($_)}}@completed;
 for my$r(reverse@new){
  my$key=action_key($r);$STATE{actions_seen}{$key}=time;$STATS{actions_new}++;
  my$e=normalize_action_run($r);
  if(ci_bad($e->{conclusion})){$STATS{actions_failures}++}else{$STATS{actions_success}++}
  if(ci_obsolete($e,$done) || ci_historical($e,$done) || $STATE{fingerprints}{fingerprint($e)}){
   $STATS{dedupe_actions}++;next;
  }
  my$recovered=ci_track_state($e);track_ci_flap($e,1);
  $STATS{actions_recoveries}++ if$recovered;
  next unless ci_should_announce($e);
  queue_ci_announcement($e);
 }
 my $tag_changed=defined($etag) && $STATE{actions_etag} ne $etag;
 $STATE{actions_etag}=$etag if $tag_changed;
 save_state() if$tag_changed||@new||$running_changed||$history_added||$default_branch_changed;1;
}
sub reconcile_actions {
 my($fresh)=@_;return 0 unless$CFG{actions_enabled}&&time>=$RUN{actions_next}&&github_rest_allowed()&&!$RUN{actions_scan};
 my$res=fetch_actions_page($CFG{actions_url},1);$RUN{actions_next}=time+actions_delay();return 1 unless$res;
 return 1 if$res->{not_modified};
 my$runs=$res->{runs};
 return process_actions_batch($fresh,$runs,$res->{etag}) if$$fresh;
 my@completed=grep{clean($_->{status}//'')eq'completed'&&defined$_->{id}}@$runs;
 my$known=grep{$STATE{actions_seen}{action_key($_)}}@completed;
 if(!$known&&@$runs>=$CFG{actions_per_page}&&$res->{next}&&$CFG{actions_max_pages}>1){
  $RUN{actions_scan}={etag=>$res->{etag},runs=>[@$runs],next=>$res->{next},pages=>1};return 1;
 }
 process_actions_batch($fresh,$runs,$res->{etag});
}
sub continue_actions_scan {
 my($fresh)=@_;my$s=$RUN{actions_scan};return 0 unless$s&&github_rest_allowed();
 my$res=fetch_actions_page($s->{next},0);
 if(!$res){$STATS{scan_aborts}++;$RUN{actions_scan}=undef;return 1}
 push@{$s->{runs}},@{$res->{runs}};$s->{pages}++;
 my@completed=grep{clean($_->{status}//'')eq'completed'&&defined$_->{id}}@{$res->{runs}};
 my$known=grep{$STATE{actions_seen}{action_key($_)}}@completed;
 my$done=$known||!$res->{next}||$s->{pages}>=$CFG{actions_max_pages};
 if(!$done){$s->{next}=$res->{next};return 1}
 if(!$known&&$res->{next}&&$s->{pages}>=$CFG{actions_max_pages}){
  $STATS{actions_gap}++;logmsg('WARN',"Actions catch-up reached page limit $CFG{actions_max_pages}; oldest runs may require a larger window");
 }
 my@all=@{$s->{runs}};$RUN{actions_scan}=undef;process_actions_batch($fresh,\@all,$s->{etag});1;
}


# ── Public GitHub account portfolio ──────────────────────────────────────────
# This inventory deliberately uses GitHub's public owner endpoint and retains
# only a small allow-list of repository metadata. It never scans organizations,
# collaborators or private repositories, and it never creates IRC broadcasts.
sub account_state {
 return'off'unless$CFG{account_enabled};return'limited'unless github_rest_allowed();
 return'error'if$RUN{account_error}ne'';return'online'if$STATE{last_account_ok};'waiting';
}
sub account_headers {
 my($conditional)=@_;my$h=api_headers($RUN{token},0);
 $h->{'If-None-Match'}=$STATE{account_etag}if$conditional&&$STATE{account_etag}ne'';$h;
}
sub account_fetch_page {
 my($url,$conditional)=@_;return unless$CFG{account_enabled}&&github_rest_allowed();
 if($url!~m{^https://api\.github\.com/users/\Q$CFG{account}\E/repos\?}i){$RUN{account_error}='refused out-of-scope account URL';$STATS{account_errors}++;return}
 $STATS{account_polls}++if$conditional;$STATS{account_pages}++;
 my$r=eval{$HTTP->get($url,{headers=>account_headers($conditional)})};
 if(!$r||ref($r)ne'HASH'){$RUN{account_error}=clean($@||'request failed');$STATS{account_errors}++;return}
 my$limited=note_rate_limit($r,'Account');note_github_success($r)unless$limited;
 if($conditional && $r->{status}==304){$RUN{account_error}='';$STATE{last_account_ok}=time;$STATS{account_not_modified}++;return{repos=>[],next=>'',not_modified=>1,etag=>$STATE{account_etag}}}
 if(!$r->{success}){$RUN{account_error}="HTTP $r->{status} $r->{reason}";$STATS{account_errors}++;return}
 my$d=eval{decode_json($r->{content})};
 if(ref($d)ne'ARRAY'){$RUN{account_error}='invalid repository inventory JSON';$STATS{account_errors}++;return}
 my@repos=grep{defined}map{account_normalize_repo($_)}@$d;
 $RUN{account_error}='';+{repos=>\@repos,next=>next_link($r),not_modified=>0,etag=>($r->{headers}{etag}//'')};
}
sub account_summary {
 my@repos=ref($STATE{account_repos})eq'ARRAY'?@{$STATE{account_repos}}:();my$now=time;
 my($maintained,$active,$archived,$disabled,$forked,$stale,$stars,$forks,$issues,$missing_desc,$missing_license,$missing_topics)=(0)x12;
 my(%languages,@stale_repos);
 for my$r(@repos){next unless ref($r)eq'HASH';
  $stars+=int($r->{stars}||0);$forks+=int($r->{forks}||0);$issues+=int($r->{open_issues}||0);
  $archived++if$r->{archived};$disabled++if$r->{disabled};$forked++if$r->{fork};
  my$live=!$r->{archived}&&!$r->{disabled};$maintained++if$live;
  my$pt=iso8601_epoch($r->{pushed_at});$active++if$live&&$pt&&$pt>=$now-30*86400;
  if($live&&(!$pt||$pt<$now-$CFG{account_stale_days}*86400)){$stale++;push@stale_repos,$r}
  if($live&&!$r->{fork}){$missing_desc++if clean($r->{description}//'')eq'';$missing_license++if clean($r->{license}//'')eq'';$missing_topics++if ref($r->{topics})ne'ARRAY'||!@{$r->{topics}}}
  $languages{clean($r->{language})}++if clean($r->{language}//'')ne'';
 }
 my@starred=sort{int($b->{stars}||0)<=>int($a->{stars}||0)||lc($a->{name})cmp lc($b->{name})}@repos;
 my@recent=sort{iso8601_epoch($b->{pushed_at})<=>iso8601_epoch($a->{pushed_at})||lc($a->{name})cmp lc($b->{name})}@repos;
 @stale_repos=sort{iso8601_epoch($a->{pushed_at})<=>iso8601_epoch($b->{pushed_at})||lc($a->{name})cmp lc($b->{name})}@stale_repos;
 splice@starred,$CFG{account_top}if@starred>$CFG{account_top};splice@recent,$CFG{account_top}if@recent>$CFG{account_top};splice@stale_repos,$CFG{account_top}if@stale_repos>$CFG{account_top};
 my@langs=map{{name=>$_,repositories=>$languages{$_}}}sort{$languages{$b}<=>$languages{$a}||lc($a)cmp lc($b)}keys%languages;
 my$date=utc_date($now);my@days=grep{$_ lt$date}sort keys%{$STATE{account_history}};my$prev=@days?$STATE{account_history}{$days[-1]}:{};
 my%cur=(repositories=>scalar@repos,maintained=>$maintained,active_30d=>$active,archived=>$archived,stale=>$stale,stars=>$stars,forks=>$forks,open_issues=>$issues);
 my%trend=map{$_=>{current=>$cur{$_},previous=>int($prev->{$_}||0),delta=>$cur{$_}-int($prev->{$_}||0),previous_date=>(@days?$days[-1]:'')}}keys%cur;
 +{state=>account_state(),account=>$CFG{account},last_ok=>int($STATE{last_account_ok}||0),error=>$RUN{account_error}||'',stale_days=>$CFG{account_stale_days},
  %cur,disabled=>$disabled,forked=>$forked,missing_description=>$missing_desc,missing_license=>$missing_license,missing_topics=>$missing_topics,
  most_starred=>[map{{%$_}}@starred],recently_pushed=>[map{{%$_}}@recent],stale_repositories=>[map{{%$_}}@stale_repos],languages=>\@langs,trend=>\%trend};
}
sub account_record_history {
 my$s=account_summary();my$date=utc_date(time);
 $STATE{account_history}{$date}={date=>$date,map{($_=>int($s->{$_}||0))}qw(repositories maintained active_30d archived stale stars forks open_issues)};
}
sub account_history_rows { [map{{%{$STATE{account_history}{$_}}}}sort keys%{$STATE{account_history}}] }
sub account_history_summary { my$r=account_history_rows();+{days=>scalar@$r,from=>@$r?$r->[0]{date}:'',to=>@$r?$r->[-1]{date}:'',retention_days=>MAX_ACCOUNT_DAYS} }
sub account_change_text {
 my($c)=@_;my$name=clean($c->{repo}||'');$name=~s{^\Q$CFG{account}\E/}{}i;my$k=$c->{kind}||'';
 return"$name added"if$k eq'added';return"$name removed or no longer public"if$k eq'removed';return"$name archived"if$k eq'archived';return"$name unarchived"if$k eq'unarchived';
 return"$name pushed · ".substr(clean($c->{to}||''),0,10)if$k eq'pushed';
 "$name $k · ".clean($c->{from}//0).' → '.clean($c->{to}//0);
}
sub account_change_rows {
 my@c=reverse@{$STATE{account_changes}};splice@c,$CFG{account_top}if@c>$CFG{account_top};
 [map{{%$_,text=>account_change_text($_)}}@c];
}
sub account_record_changes {
 my($new)=@_;return 0 unless ref($new)eq'ARRAY'&&@{$STATE{account_repos}};
 my%old=map{lc($_->{full_name})=>$_}@{$STATE{account_repos}};my%new=map{lc($_->{full_name})=>$_}@$new;my@c;my$at=int(time);
 for my$k(sort keys%new){my$n=$new{$k};my$o=$old{$k};if(!$o){push@c,{at=>$at,repo=>$n->{full_name},kind=>'added',from=>'',to=>$n->{pushed_at}||''};next}
  if(($o->{archived}?1:0)!=($n->{archived}?1:0)){push@c,{at=>$at,repo=>$n->{full_name},kind=>$n->{archived}?'archived':'unarchived',from=>$o->{archived}?1:0,to=>$n->{archived}?1:0}}
  push@c,{at=>$at,repo=>$n->{full_name},kind=>'pushed',from=>$o->{pushed_at}||'',to=>$n->{pushed_at}||''}if clean($o->{pushed_at}//'')ne clean($n->{pushed_at}//'');
  for my$f(qw(stars forks open_issues)){my($a,$b)=(int($o->{$f}||0),int($n->{$f}||0));push@c,{at=>$at,repo=>$n->{full_name},kind=>$f,from=>$a,to=>$b}if$a!=$b}
 }
 for my$k(sort keys%old){next if$new{$k};push@c,{at=>$at,repo=>$old{$k}{full_name},kind=>'removed',from=>$old{$k}{pushed_at}||'',to=>''}}
 push@{$STATE{account_changes}},@c;splice@{$STATE{account_changes}},0,@{$STATE{account_changes}}-$CFG{account_changes_max}if@{$STATE{account_changes}}>$CFG{account_changes_max};scalar@c;
}
sub account_status_payload { my$s=account_summary();+{%$s,scope=>'public owner repositories only',history_summary=>account_history_summary(),changes=>account_change_rows()} }
sub account_payload { my$s=account_status_payload();+{%$s,repos=>[map{{%$_}}@{$STATE{account_repos}}],history=>account_history_rows()} }
sub finish_account_scan {
 my($scan)=@_;my%seen;my@repos=grep{!$seen{lc($_->{full_name})}++}@{$scan->{repos}||[]};
 @repos=sort{lc($a->{name})cmp lc($b->{name})}@repos;$STATS{account_changes_detected}+=account_record_changes(\@repos);$STATE{account_repos}=\@repos;
 $STATE{account_etag}=$scan->{etag}//'';$STATE{last_account_ok}=time;
 $STATS{account_repos_seen}+=scalar@repos;$RUN{account_error}='';account_record_history();save_state();
}
sub continue_account_scan {
 my$s=$RUN{account_scan};return 0 unless$s&&github_rest_allowed();my$res=account_fetch_page($s->{next},0);
 if(!$res){$RUN{account_scan}=undef;$RUN{account_next}=time+$CFG{account_interval};return 1}
 push@{$s->{repos}},@{$res->{repos}};$s->{pages}++;
 if($res->{next}&&$s->{pages}<$CFG{account_max_pages}){$s->{next}=$res->{next};return 1}
 if($res->{next}&&$s->{pages}>=$CFG{account_max_pages}){$RUN{account_error}="inventory truncated at $CFG{account_max_pages} pages";$STATS{account_errors}++;$RUN{account_scan}=undef;$RUN{account_next}=time+$CFG{account_interval};return 1}
 $RUN{account_scan}=undef;finish_account_scan($s);$RUN{account_next}=time+$CFG{account_interval};1;
}
sub reconcile_account {
 return 0 unless$CFG{account_enabled}&&time>=$RUN{account_next}&&github_rest_allowed();
 my$res=account_fetch_page($CFG{account_url},1);$RUN{account_next}=time+$CFG{account_interval};return 1 unless$res;
 if($res->{not_modified}){account_record_history();save_state();return 1}
 my$s={repos=>[@{$res->{repos}}],next=>$res->{next},pages=>1,etag=>$res->{etag}};
 if($s->{next}&&$CFG{account_max_pages}>1){$RUN{account_scan}=$s;$RUN{account_next}=time+.2;return 1}
 if($s->{next}){$RUN{account_error}='inventory truncated at one page';$STATS{account_errors}++;return 1}
 finish_account_scan($s);1;
}
sub account_check_cli {
 return 3 unless$CFG{account_enabled};auth_check();my($url,@repos,$pages)=($CFG{account_url});
 while($url&&$pages<$CFG{account_max_pages}){my$r=account_fetch_page($url,0);if(!$r){print "GitHub account: ERROR — $RUN{account_error}\n";return 2}push@repos,@{$r->{repos}};$url=$r->{next};$pages++}
 if($url){print "GitHub account: ERROR — inventory exceeds $CFG{account_max_pages} pages\n";return 2}
 local$STATE{account_repos}=\@repos;local$STATE{last_account_ok}=time;my$s=account_summary();
 print "GitHub account: OK — public owner=$CFG{account} — repos=$s->{repositories} — maintained=$s->{maintained} — active30d=$s->{active_30d} — stars=$s->{stars} — forks=$s->{forks} — stale=$s->{stale}\n";0;
}



# ── GitHub repository traffic ───────────────────────────────────────────────
sub traffic_state {
 return'off'unless$CFG{traffic_enabled};
 return'needs_token'if$CFG{token}eq'';
 return'limited'unless github_rest_allowed();
 return'error'if$RUN{traffic_error}ne'';
 return'online'if$STATE{last_traffic_ok};
 'waiting';
}
sub traffic_endpoint {
 my($kind)=@_;my%p=(clones=>'clones',views=>'views',referrers=>'popular/referrers',paths=>'popular/paths');
 return q{}unless$p{$kind};$CFG{traffic_base}.'/'.$p{$kind};
}
sub traffic_fetch_stage {
 my($kind)=@_;return unless$CFG{traffic_enabled};return unless github_rest_allowed();
 if($CFG{token}eq''){$RUN{traffic_error}='GitHub token required';$RUN{traffic_permission}='needs_token';return}
 my$url=traffic_endpoint($kind);return unless$url;
 $STATS{traffic_requests}++;
 my$r=eval{$HTTP->get($url,{headers=>api_headers($CFG{token},0)})};
 if(!$r||ref$r ne'HASH'){$RUN{traffic_error}=clean($@||'request failed');$STATS{traffic_errors}++;return}
 my$limited=note_rate_limit($r,'Traffic');note_github_success($r) unless$limited;
 if($limited && !$r->{success}){$RUN{traffic_error}='GitHub REST paused';return}
 if($r->{status}==403){$RUN{traffic_error}='HTTP 403 traffic permission denied';$RUN{traffic_permission}='forbidden';$STATS{traffic_forbidden}++;return}
 if(!$r->{success}){$RUN{traffic_error}="HTTP $r->{status} $r->{reason}";$STATS{traffic_errors}++;return}
 my$d=eval{decode_json($r->{content})};
 if($kind eq'clones'){
  return do{$RUN{traffic_error}='invalid clones response';$STATS{traffic_errors}++;undef} unless$d&&ref$d eq'HASH'&&ref($d->{clones})eq'ARRAY';
 }elsif($kind eq'views'){
  return do{$RUN{traffic_error}='invalid views response';$STATS{traffic_errors}++;undef} unless$d&&ref$d eq'HASH'&&ref($d->{views})eq'ARRAY';
 }else{
  return do{$RUN{traffic_error}="invalid $kind response";$STATS{traffic_errors}++;undef} unless ref($d)eq'ARRAY';
 }
 $RUN{traffic_permission}='ok';$RUN{traffic_error}='';$d;
}
sub reconcile_traffic {
 return 0 unless$CFG{traffic_enabled}&&time>=$RUN{traffic_next};
 if($CFG{token}eq''){$RUN{traffic_error}='GitHub token required';$RUN{traffic_permission}='needs_token';$RUN{traffic_next}=time+$CFG{traffic_interval};return 1}
 return 0 unless github_rest_allowed();
 my@stages=qw(clones views referrers paths);my$stage=int($RUN{traffic_stage}||0);$stage=0 if$stage<0||$stage>@stages-1;
 my$kind=$stages[$stage];my$d=traffic_fetch_stage($kind);
 if(!defined$d){
  $RUN{traffic_stage}=0;$RUN{traffic_cycle}={};$RUN{traffic_next}=time+$CFG{traffic_interval};return 1;
 }
 $RUN{traffic_cycle}{$kind}=$d;
 if($stage<@stages-1){$RUN{traffic_stage}=$stage+1;$RUN{traffic_next}=time+.2;return 1}
 my$c=$RUN{traffic_cycle};
 $STATE{traffic_clones}={%{$c->{clones}}};
 $STATE{traffic_views}={%{$c->{views}}};
 $STATE{traffic_referrers}=[map{{%$_}}@{$c->{referrers}}];
 $STATE{traffic_paths}=[map{{%$_}}@{$c->{paths}}];
 traffic_merge_history();
 $STATE{last_traffic_ok}=time;$STATS{traffic_cycles}++;
 $RUN{traffic_stage}=0;$RUN{traffic_cycle}={};$RUN{traffic_next}=time+$CFG{traffic_interval};$RUN{traffic_error}='';save_state();1;
}
sub traffic_best_day {
 my($series,$field)=@_;return{}unless$series&&ref($series)eq'ARRAY'&&@$series;
 my$best={};for my$e(@$series){next unless ref($e)eq'HASH';$best=$e if!%$best||int($e->{$field}||0)>int($best->{$field}||0)}
 return {%$best};
}
sub traffic_summary_data {
 my$c=$STATE{traffic_clones};my$v=$STATE{traffic_views};
 my@cl=ref($c->{clones})eq'ARRAY'?@{$c->{clones}}:();my@vw=ref($v->{views})eq'ARRAY'?@{$v->{views}}:();
 my$cd=@cl||1;my$vd=@vw||1;my$bc=traffic_best_day(\@cl,'count');my$bv=traffic_best_day(\@vw,'count');
 my$daily_cu=0;my$daily_vu=0;$daily_cu+=int($_->{uniques}||0)for@cl;$daily_vu+=int($_->{uniques}||0)for@vw;
 my$lc=@cl?{%{$cl[-1]}}:{};my$lv=@vw?{%{$vw[-1]}}:{};
 +{
  state=>traffic_state(),last_ok=>int($STATE{last_traffic_ok}||0),
  clones=>int($c->{count}||0),clone_uniques=>int($c->{uniques}||0),
  views=>int($v->{count}||0),view_uniques=>int($v->{uniques}||0),
  clone_days=>scalar@cl,view_days=>scalar@vw,
  avg_clones=>scalar(@cl)?int($c->{count}||0)/scalar(@cl):0,
  avg_clone_uniques=>scalar(@cl)?$daily_cu/scalar(@cl):0,
  avg_views=>scalar(@vw)?int($v->{count}||0)/scalar(@vw):0,
  avg_view_uniques=>scalar(@vw)?$daily_vu/scalar(@vw):0,
  clone_unique_rate=>int($c->{count}||0)>0?100*int($c->{uniques}||0)/int($c->{count}):0,
  view_unique_rate=>int($v->{count}||0)>0?100*int($v->{uniques}||0)/int($v->{count}):0,
  best_clone=>$bc,best_view=>$bv,last_clone=>$lc,last_view=>$lv,
 };
}
sub traffic_api_daily_rows {
 my%r;my$c=$STATE{traffic_clones};my$v=$STATE{traffic_views};
 for my$e(ref($c->{clones})eq'ARRAY'?@{$c->{clones}}:()){my$d=clean($e->{timestamp}||'');$d=substr($d,0,10);$r{$d}{date}=$d;$r{$d}{clones}=int($e->{count}||0);$r{$d}{clone_uniques}=int($e->{uniques}||0)}
 for my$e(ref($v->{views})eq'ARRAY'?@{$v->{views}}:()){my$d=clean($e->{timestamp}||'');$d=substr($d,0,10);$r{$d}{date}=$d;$r{$d}{views}=int($e->{count}||0);$r{$d}{view_uniques}=int($e->{uniques}||0)}
 map{$r{$_}}grep{/^\d{4}-\d\d-\d\d$/}sort keys%r;
}
sub traffic_merge_history {
 my@rows=traffic_api_daily_rows();
 for my$r(@rows){my$d=clean($r->{date}||'');next unless$d=~/^\d{4}-\d\d-\d\d$/;$STATE{traffic_history}{$d}={date=>$d,map{($_=>int($r->{$_}||0))}qw(clones clone_uniques views view_uniques)}}
 my@days=sort keys%{$STATE{traffic_history}};if(@days>MAX_TRAFFIC_DAYS){delete$STATE{traffic_history}{$_}for@days[0..@days-MAX_TRAFFIC_DAYS-1]}
 scalar@rows;
}
sub traffic_daily_rows {
 my%r;
 for my$d(keys%{$STATE{traffic_history}}){my$v=$STATE{traffic_history}{$d};next unless$d=~/^\d{4}-\d\d-\d\d$/&&ref($v)eq'HASH';$r{$d}={date=>$d,map{($_=>int($v->{$_}||0))}qw(clones clone_uniques views view_uniques)}}
 for my$v(traffic_api_daily_rows()){my$d=$v->{date};$r{$d}={%$v}}
 map{$r{$_}}sort keys%r;
}
sub traffic_history_summary {
 my@r=traffic_daily_rows();+{days=>scalar@r,from=>@r?clean($r[0]{date}||''):'',to=>@r?clean($r[-1]{date}||''):'',retention_days=>MAX_TRAFFIC_DAYS,exact_unique_window_days=>14};
}
sub traffic_latest_snapshot {
 my@r=traffic_api_daily_rows();@r=traffic_daily_rows()unless@r;my$last=@r?$r[-1]:{};my$prev=@r>1?$r[-2]:{};
 my@utc=gmtime(time);my$today=sprintf('%04d-%02d-%02d',$utc[5]+1900,$utc[4]+1,$utc[3]);
 +{date=>clean($last->{date}||''),partial=>($last->{date}||'')eq$today?1:0,refreshed_at=>int($STATE{last_traffic_ok}||0),
  clones=>int($last->{clones}||0),clone_uniques=>int($last->{clone_uniques}||0),views=>int($last->{views}||0),view_uniques=>int($last->{view_uniques}||0),
  clone_delta=>int($last->{clones}||0)-int($prev->{clones}||0),clone_unique_delta=>int($last->{clone_uniques}||0)-int($prev->{clone_uniques}||0),
  view_delta=>int($last->{views}||0)-int($prev->{views}||0),view_unique_delta=>int($last->{view_uniques}||0)-int($prev->{view_uniques}||0)};
}
sub traffic_last_closed_snapshot {
 my($at)=@_;$at=time unless defined$at;
 my$today=utc_date($at);my$target=utc_date($at-86400);
 my@r=grep{my$d=clean($_->{date}||'');$d=~/^\d{4}-\d\d-\d\d$/&&$d lt$today}traffic_daily_rows();
 my$last=@r?$r[-1]:{};my$prev=@r>1?$r[-2]:{};my$date=clean($last->{date}||'');
 my$day_epoch=$date?iso8601_epoch($date.'T00:00:00Z'):0;
 my@g=gmtime($at);my$today_epoch=timegm(0,0,0,$g[3],$g[4],$g[5]);
 my$lag=$day_epoch?int(($today_epoch-$day_epoch)/86400):0;$lag=1 if$date ne''&&$lag<1;
 +{
  available=>$date ne''?1:0,date=>$date,target_date=>$target,lag_days=>$lag,
  fallback=>$date ne''&&$date ne$target?1:0,complete=>$date ne''?1:0,
  refreshed_at=>int($STATE{last_traffic_ok}||0),
  clones=>int($last->{clones}||0),clone_uniques=>int($last->{clone_uniques}||0),
  views=>int($last->{views}||0),view_uniques=>int($last->{view_uniques}||0),
  previous_date=>clean($prev->{date}||''),
  clone_delta=>int($last->{clones}||0)-int($prev->{clones}||0),
  clone_unique_delta=>int($last->{clone_uniques}||0)-int($prev->{clone_uniques}||0),
  view_delta=>int($last->{views}||0)-int($prev->{views}||0),
  view_unique_delta=>int($last->{view_uniques}||0)-int($prev->{view_uniques}||0),
 };
}
sub traffic_top {
 my($kind)=@_;my$src=$kind eq'referrers'?$STATE{traffic_referrers}:$STATE{traffic_paths};return()unless ref($src)eq'ARRAY';
 my@x=map{{%$_}}@$src;@x=sort{int($b->{count}||0)<=>int($a->{count}||0)}@x;splice@x,$CFG{traffic_top} if@x>$CFG{traffic_top};@x;
}
sub traffic_recent_trend {
 my($field)=@_;my@r=traffic_daily_rows();return{current=>0,previous=>0,delta=>0,pct=>0,date=>''}unless@r;
 my$cur=int($r[-1]{$field}||0);my$prev=@r>1?int($r[-2]{$field}||0):0;my$delta=$cur-$prev;
 my$pct=$prev?100*$delta/$prev:($cur?100:0);
 +{current=>$cur,previous=>$prev,delta=>$delta,pct=>$pct,date=>clean($r[-1]{date}||'')};
}
sub traffic_trend_text {
 my($field)=@_;my$x=traffic_recent_trend($field);my$sign=$x->{delta}>0?'+':'';
 $x->{current}.' today · '.$sign.$x->{delta}.' vs previous'.($x->{previous}?' ('.traffic_num($x->{pct},1).'%)':'');
}
sub traffic_period_snapshot {
 my($days,$offset)=@_;$days=int($days||7);$offset=int($offset||0);$days=1 if$days<1;$days=MAX_TRAFFIC_DAYS if$days>MAX_TRAFFIC_DAYS;$offset=0 if$offset<0;
 my@all=traffic_daily_rows();my$end=@all-$offset;$end=0 if$end<0;$end=@all if$end>@all;my$start=$end-$days;$start=0 if$start<0;
 my@rows=$start<$end?@all[$start..$end-1]:();my%sum=map{($_=>0)}qw(clones clone_uniques views view_uniques);
 for my$r(@rows){$sum{$_}+=int($r->{$_}||0) for keys%sum}
 my$n=scalar@rows;
 +{
  days_requested=>$days,days_reported=>$n,from=>$n?clean($rows[0]{date}||''):'',to=>$n?clean($rows[-1]{date}||''):'',
  clones=>$sum{clones},views=>$sum{views},
  daily_clone_unique_observations=>$sum{clone_uniques},daily_view_unique_observations=>$sum{view_uniques},
  avg_clones=>$n?$sum{clones}/$n:0,avg_views=>$n?$sum{views}/$n:0,
  avg_daily_clone_uniques=>$n?$sum{clone_uniques}/$n:0,avg_daily_view_uniques=>$n?$sum{view_uniques}/$n:0,
  active_clone_days=>scalar(grep{int($_->{clones}||0)>0}@rows),active_view_days=>scalar(grep{int($_->{views}||0)>0}@rows),
 };
}
sub traffic_change {
 my($current,$previous)=@_;$current+=0;$previous+=0;my$delta=$current-$previous;
 +{current=>$current,previous=>$previous,delta=>$delta,pct=>$previous?100*$delta/$previous:($current?100:0)};
}
sub traffic_period_comparison {
 my($days)=@_;$days=int($days||7);my$c=traffic_period_snapshot($days,0);my$p=traffic_period_snapshot($days,$days);
 +{days=>$days,current=>$c,previous=>$p,changes=>{
  clones=>traffic_change($c->{clones},$p->{clones}),views=>traffic_change($c->{views},$p->{views}),
  avg_daily_clone_uniques=>traffic_change($c->{avg_daily_clone_uniques},$p->{avg_daily_clone_uniques}),
  avg_daily_view_uniques=>traffic_change($c->{avg_daily_view_uniques},$p->{avg_daily_view_uniques}),
 }};
}
sub traffic_peak_summary {
 my@r=traffic_api_daily_rows();if(!@r){@r=traffic_daily_rows();splice@r,0,@r-14 if@r>14}
 +{clones=>traffic_best_day(\@r,'clones'),clone_uniques=>traffic_best_day(\@r,'clone_uniques'),views=>traffic_best_day(\@r,'views'),view_uniques=>traffic_best_day(\@r,'view_uniques')};
}
sub traffic_audience_summary {
 my$t=traffic_summary_data();my@d=traffic_daily_rows();my$last=@d?$d[-1]:{};my$p=traffic_peak_summary();
 my$clones=int($t->{clones}||0);my$cu=int($t->{clone_uniques}||0);
 my$views=int($t->{views}||0);my$vu=int($t->{view_uniques}||0);
 +{
  clones=>$clones,clone_uniques=>$cu,views=>$views,view_uniques=>$vu,
  clones_per_unique=>$cu?$clones/$cu:0,views_per_unique=>$vu?$views/$vu:0,
  today_clones=>int($last->{clones}||0),today_clone_uniques=>int($last->{clone_uniques}||0),
  today_views=>int($last->{views}||0),today_view_uniques=>int($last->{view_uniques}||0),
  avg_clones=>$t->{avg_clones}||0,avg_views=>$t->{avg_views}||0,
  avg_daily_clone_uniques=>$t->{avg_clone_uniques}||0,avg_daily_view_uniques=>$t->{avg_view_uniques}||0,
  clone_unique_rate=>$t->{clone_unique_rate}||0,view_unique_rate=>$t->{view_unique_rate}||0,
  best_clone_unique=>$p->{clone_uniques},best_view_unique=>$p->{view_uniques},comparison_7d=>traffic_period_comparison(7),
  raw_ip_addresses_available=>0,unique_metric=>'github_aggregated_unique',last_ok=>$t->{last_ok}||0,
  clone_unique_trend=>traffic_recent_trend('clone_uniques'),
  view_unique_trend=>traffic_recent_trend('view_uniques'),
 };
}
sub traffic_payload {
 my$s=traffic_summary_data();my$a=traffic_audience_summary();
 +{%$s,repo=>$CFG{repo},error=>$RUN{traffic_error}||'',permission=>$RUN{traffic_permission}||'',daily=>[traffic_daily_rows()],latest=>traffic_latest_snapshot(),last_closed=>traffic_last_closed_snapshot(),history=>traffic_history_summary(),referrers=>[traffic_top('referrers')],paths=>[traffic_top('paths')],audience=>$a,
  semantics=>{unique_metric=>'GitHub aggregated unique cloners/visitors',raw_ip_addresses_available=>0,window_days=>14,timezone=>'UTC'}};
}
sub traffic_num { my($n,$digits)=@_;$digits//=1;my$p=10**$digits;int(($n||0)*$p+.5)/$p }
sub traffic_check_cli {
 return 3 unless$CFG{traffic_enabled};return 4 if$CFG{token}eq'';
 my%got;for my$k(qw(clones views referrers paths)){my$d=traffic_fetch_stage($k);if(!defined$d){print "GitHub Traffic $CFG{repo}: ERROR — $RUN{traffic_error}\n";return 2}$got{$k}=$d}
 my$c=$got{clones};my$v=$got{views};print "GitHub Traffic $CFG{repo}: OK — clones ".int($c->{count}||0)." / unique ".int($c->{uniques}||0)." — views ".int($v->{count}||0)." / unique ".int($v->{uniques}||0)." — referrers ".scalar(@{$got{referrers}})." — paths ".scalar(@{$got{paths}})."\n";0;
}

# ── Forum RSS ────────────────────────────────────────────────────────────────
sub decode_xml_bytes {
 my($bytes,$content_type)=@_;$bytes//=q{};return$bytes if utf8::is_utf8($bytes);
 $bytes=~s/^\xEF\xBB\xBF//;

 my$charset='';
 $charset=$1 if($content_type//q{})=~/charset\s*=\s*["']?([^;"'\s]+)/i;
 $charset=$1 if$charset eq''&&$bytes=~/^\s*<\?xml\b[^>]*\bencoding\s*=\s*["']([^"']+)["']/i;
 $charset='UTF-8' if$charset eq'';
 $charset='UTF-8' if$charset=~/^utf-?8$/i;

 for my$enc($charset,'UTF-8','Windows-1252'){
  next unless defined$enc&&$enc ne'';
  my$copy=$bytes;
  my$decoded=eval{decode($enc,$copy,FB_CROAK)};
  return$decoded if defined$decoded&&!$@;
 }
 undef;
}
sub xml_text {
 my($s)=@_;$s//=q{};
 # CDATA is literal text: protect it while stripping real markup.
 my@cdata;
 $s=~s{<!\[CDATA\[(.*?)\]\]>}{push@cdata,$1;"\x1d".($#cdata)."\x1e"}gse;
 $s=~s/<[^>]+>/ /g;
 $s=~s/&#x([0-9a-fA-F]+);/my$n=hex$1;$n<=0x10ffff?chr$n:''/ge;
 $s=~s/&#([0-9]+);/my$n=int$1;$n<=0x10ffff?chr$n:''/ge;
 my%ent=(amp=>'&',lt=>'<',gt=>'>',quot=>'"',apos=>"'");
 $s=~s/&(?:amp|lt|gt|quot|apos);/$ent{substr($&,1,-1)}/ge;
 $s=~s/\x1d(\d+)\x1e/$cdata[$1]/ge if@cdata;
 clean($s);
}
sub xml_tag {
 my($xml,$tag)=@_;my$q=quotemeta$tag;
 return xml_text($1) if$xml=~m{<$q(?:\s[^>]*)?>(.*?)</$q\s*>}is;
 q{};
}
sub rss_item_id {
 my($i)=@_;
 # Prefer immutable feed identifiers. A later title/category edit must not be
 # announced as a brand-new forum item.
 my$key=clean($i->{guid}//'');
 $key=clean($i->{link}//'') if$key eq'';
 $key=join("\x1f",clean($i->{title}//''),clean($i->{date}//'')) if$key eq'';
 sha256_hex($key);
}
sub parse_rss {
 my($xml)=@_;return[]unless defined$xml&&length$xml;
 my@out;

 while($xml=~m{<item\b[^>]*>(.*?)</item\s*>}gis){
  my$b=$1;
  my$i={
   title=>xml_tag($b,'title'),link=>xml_tag($b,'link'),guid=>xml_tag($b,'guid'),
   date=>xml_tag($b,'pubDate'),category=>xml_tag($b,'category'),
   author=>xml_tag($b,'dc:creator')||xml_tag($b,'author'),
  };
  next unless$i->{title}ne''||$i->{link}ne'';
  $i->{link}=''unless$i->{link}=~m{^https?://}i;
  $i->{id}=rss_item_id($i);push@out,$i;
  last if@out>=$CFG{rss_max_items};
 }

 # Small Atom fallback, useful if the forum feed implementation ever changes.
 if(!@out){
  while($xml=~m{<entry\b[^>]*>(.*?)</entry\s*>}gis){
   my$b=$1;my$link='';
   $link=xml_text($1)if$b=~m{<link\b[^>]*\bhref\s*=\s*["']([^"']+)["'][^>]*/?>}is;
   my$i={
    title=>xml_tag($b,'title'),link=>$link,guid=>xml_tag($b,'id'),
    date=>xml_tag($b,'updated')||xml_tag($b,'published'),
    category=>'',author=>xml_tag($b,'name'),
   };
   next unless$i->{title}ne''||$i->{link}ne'';
   $i->{link}=''unless$i->{link}=~m{^https?://}i;
   $i->{id}=rss_item_id($i);push@out,$i;
   last if@out>=$CFG{rss_max_items};
  }
 }
 \@out;
}
sub format_rss {
 my($i)=@_;my$title=irc_short(forum_display_title($i->{title}||'Forum update'),125);my$link=clean($i->{link}||$CFG{rss_url});
 my$who=irc_content($i->{author}||'');my$cat=irc_content($i->{category}||'');
 my$meta='';
 $meta.=' by '.paint(7,bold($who)) if$who ne'';
 $meta.=' in '.paint(13,$cat) if$cat ne'';
 icon('forum').' '.paint(11,bold('Forum')).': '.paint(10,$title).$meta.' — '.$link;
}
sub rss_backoff {
 my$n=$RUN{rss_failures};$n=4 if$n>4;
 my$d=$CFG{rss_interval}*(2**$n);$d=1800 if$d>1800;$d;
}
sub fetch_rss {
 return[]unless$CFG{rss_enabled};
 $STATS{rss_polls}++;

 my%h=(Accept=>'application/rss+xml, application/atom+xml, application/xml, text/xml;q=0.9, */*;q=0.1');
 my$baseline=$STATE{rss_id_version}==2&&$STATE{rss_text_version}==1&&keys(%{$STATE{rss_seen}});
 $h{'If-None-Match'}=$STATE{rss_etag} if$baseline&&$STATE{rss_etag}ne'';
 $h{'If-Modified-Since'}=$STATE{rss_modified} if$baseline&&$STATE{rss_modified}ne'';

 my$r=eval{$HTTP->get($CFG{rss_url},{headers=>\%h})};
 if(!$r||ref$r ne'HASH'){
  $RUN{rss_error}=clean($@||'request failed');$RUN{rss_failures}++;$STATS{rss_errors}++;return;
 }
 if($r->{status}==304){
  $RUN{rss_error}='';$RUN{rss_failures}=0;$STATE{last_rss_ok}=time;$STATS{rss_not_modified}++;return[];
 }
 if(!$r->{success}){
  $RUN{rss_error}="HTTP $r->{status} $r->{reason}";$RUN{rss_failures}++;$STATS{rss_errors}++;return;
 }

 my$raw=$r->{content}//'';
 if(length($raw)>5_000_000){
  $RUN{rss_error}='feed too large';$RUN{rss_failures}++;$STATS{rss_errors}++;return;
 }
 my$digest=sha256_hex($raw);
 if($STATE{rss_text_version}==1&&$STATE{rss_digest}ne''&&$digest eq$STATE{rss_digest}){
  $STATE{last_rss_ok}=time;$RUN{rss_error}='';$RUN{rss_failures}=0;
  $STATS{rss_unchanged}++;return[];
 }
 my$body=decode_xml_bytes($raw,$r->{headers}{'content-type'}//'');
 if(!defined$body){
  $RUN{rss_error}='feed charset decode failed';$RUN{rss_failures}++;$STATS{rss_errors}++;return;
 }
 my$items=parse_rss($body);
 if(!$items||ref$items ne'ARRAY'){
  $RUN{rss_error}='invalid feed';$RUN{rss_failures}++;$STATS{rss_errors}++;return;
 }

 $STATE{rss_etag}=$r->{headers}{etag}//$STATE{rss_etag};
 $STATE{rss_modified}=$r->{headers}{'last-modified'}//$STATE{rss_modified};
 $STATE{last_rss_ok}=time;$STATE{rss_text_version}=1;$STATE{rss_digest}=$digest;$RUN{rss_error}='';$RUN{rss_failures}=0;

 if(@$items){
  my$title=clean($items->[0]{title});my$link=clean($items->[0]{link});
  if($title ne$STATE{last_rss_title}||$link ne$STATE{last_rss_link}){
   $STATE{last_rss_title}=$title;$STATE{last_rss_link}=$link;$RUN{rss_dirty}=1;
  }
 }
 $items;
}

sub extract_last_url {
 my($s)=@_;$s=plain_irc($s//q{});
 my@u=$s=~m{(https?://[^\s]+)}g;return@u?$u[-1]:q{};
}
sub heal_legacy_latest_from_rss {
 my($items,$quiet)=@_;return 0 unless$items&&ref($items)eq'ARRAY'&&@$items;
 my$src=lc($STATE{last_event_source}||'');
 return 0 unless$src eq''||$src eq'legacy';
 my$old_url=extract_last_url($STATE{last_event_text});
 return 0 unless$old_url ne'';

 for my$i(@$items){
  next unless clean($i->{link}//'') eq$old_url;
  $STATE{last_event_text}=format_rss($i);
  $STATE{last_event_source}='rss';
  # We do not know the historical send timestamp reliably. Keep it unknown
  # instead of pretending the current poll time was the publication time.
  $STATE{last_event_at}=0;
  logmsg('INFO','Repaired legacy latest activity from RSS metadata') unless$quiet;
  return 1;
 }
 0;
}

sub reconcile_rss {
 my($fresh)=@_;return 0 unless$CFG{rss_enabled}&&time>=$RUN{rss_next};
 my$items=fetch_rss();
 $RUN{rss_next}=time+($RUN{rss_error}ne''?rss_backoff():$CFG{rss_interval});
 return 1 unless defined$items;

 my$healed=heal_legacy_latest_from_rss($items);

 if($$fresh){
  # v0.9 re-baselines once when migrating from the old RSS ID formula.
  $STATE{rss_seen}={};
  $STATE{rss_seen}{$_->{id}}=time for@$items;
  $STATE{rss_id_version}=2;$STATE{rss_text_version}=1;$RUN{rss_dirty}=0;
  $$fresh=0;save_state();
  logmsg('INFO','Forum RSS baseline established — '.scalar(@$items).' item(s), no replay');
  return 1;
 }

 my@new=grep{!$STATE{rss_seen}{$_->{id}}}@$items;
 for my$i(reverse@new){
  $STATE{rss_seen}{$i->{id}}=time;$STATS{rss_new}++;
  enqueue(format_rss($i),'rss',1);
 }
 $STATE{rss_seen}{$_->{id}}=time for@$items;
 my$dirty=$RUN{rss_dirty};$RUN{rss_dirty}=0;
 save_state() if@new||$dirty||$healed;1;
}

# ── IRC (multi-network, one lightweight event loop) ─────────────────────────
sub schedule_reconnect {
 my($net)=@_;return if$RUN{stopping};
 my$d=int($net->{reconnect_delay}||10);$d=10 if$d<10;$d=$CFG{reconnect_max} if$d>$CFG{reconnect_max};
 $net->{next_reconnect}=time+$d;
 $net->{reconnect_delay}=$d*2;$net->{reconnect_delay}=$CFG{reconnect_max} if$net->{reconnect_delay}>$CFG{reconnect_max};
}
sub reset_reconnect {
 my($net)=@_;$net->{reconnect_delay}=10;$net->{next_reconnect}=0;
}
sub connection_ready {
 my($net,$socket,$buf)=@_;
 my $now=time;
 my $counter='irc_'.$net->{id}.'_reconnects';
 $STATS{$counter}++ if $net->{last_join} && exists $STATS{$counter};
 @{$net}{qw(socket up buf next_send startup_sent last_join last_rx last_ping pong_deadline ping_token send_cursor connected_at next_reconnect)}
   =($socket,1,$buf,$now,0,$now,$now,0,0,'',0,$now,0);
 reset_reconnect($net) unless $CFG{reconnect_stable};
}
sub connection_snapshot {
 my $now=int(time);
 my %connections;
 for my $net(enabled_nets()){
  my $delay=int(($net->{next_reconnect}||0)-$now);
  $connections{$net->{id}}={
   connected_seconds=>$net->{up}?queue_age_seconds($net->{connected_at},$now):0,
   reconnect_in_seconds=>!$net->{up} && $delay>0?$delay:0,
   pong_pending=>$net->{pong_deadline}?1:0,
   last_pong_at=>int($net->{last_pong_at}||0),
   heartbeat_timeouts_total=>int($net->{heartbeat_timeouts}||0),
   unexpected_pongs_total=>int($net->{unexpected_pongs}||0),
   disconnects_total=>int($net->{disconnects}||0),
  };
 }
 return \%connections;
}
sub sasl_plain_lines {
 my($account,$password)=@_;my$payload=encode_base64("\0$account\0$password",'');
 my@out;while(length$payload){push@out,substr($payload,0,400,'')}
 push@out,'+' if@out&&length($out[-1])==400;
 @out;
}
sub heartbeat_once {
 return 0 unless$CFG{irc_idle_ping}>0;my$now=time;my$did=0;
 for my$net(online_nets()){
  if($net->{pong_deadline}&&$now>$net->{pong_deadline}){$net->{heartbeat_timeouts}++;$STATS{irc_heartbeat_timeouts}++;irc_disconnect($net,'heartbeat timeout');$did++;next}
  next if$net->{pong_deadline};
  my$last=$net->{last_rx}||$net->{last_join}||$now;next if$now-$last<$CFG{irc_idle_ping};
  my$token='ghw-'.$net->{id}.'-'.int($now).'-'.(++$net->{ping_sequence});
  if(irc_raw($net,"PING :$token")){$net->{last_ping}=$now;$net->{pong_deadline}=$now+$CFG{irc_pong_timeout};$net->{ping_token}=$token;$STATS{irc_heartbeat_pings}++;$did++}
 }
 $did;
}
sub irc_raw {
 my($net,$line)=@_;return 0 unless$net&&$net->{up}&&$net->{socket};
 $line=~s/[\r\n]+/ /g;my$wire=encode('UTF-8',"$line\r\n");
 my$ok=eval{print{$net->{socket}}$wire or die"write: $!";1};
 return 1 if$ok;logmsg('WARN',"[$net->{label}] IRC write failed");irc_disconnect($net,'write error');0;
}
sub irc_msg {
 my($net,$target,$text,$force_plain)=@_;return 0 unless$net;
 my$c=channel_config($net,$target);my$plain=defined($force_plain)?($force_plain?1:0):($c&&$c->{plain_only}?1:0);
 $text=plain_irc($text) if$plain;
 my$reserve=$CFG{irc_colors}&&!$plain?1:0;$text=byte_limit_preserving_url($text,MAX_IRC_BYTES-$reserve);
 $text.=$R if$CFG{irc_colors}&&!$plain&&$text!~/\Q$R\E\z/;
 irc_raw($net,'PRIVMSG '.$target.' :'.$text);
}
sub record_history {
 my($text,$src,$at)=@_;my$t=short(plain_irc($text//q{}),350);return 0 if$t eq'';
 push@{$STATE{history}},{text=>$t,source=>clean($src||'unknown'),at=>int($at||time)};
 splice @{$STATE{history}},0,@{$STATE{history}}-$CFG{history_max} if@{$STATE{history}}>$CFG{history_max};
 1;
}
sub recent_history {
 my($limit)=@_;$limit=int($limit||$CFG{history_show});$limit=1 if$limit<1;$limit=$CFG{history_show}if$limit>$CFG{history_show};
 my@h=reverse@{$STATE{history}};splice@h,$limit if@h>$limit;@h;
}
sub queue_age_seconds {
 my($created,$now)=@_;
 return 0 unless $created && $created<$now;
 int($now-$created);
}
sub queue_snapshot {
 my $now=int(time);
 my @targets=enabled_targets();
 my %target=map { $_->{id}=>$_ } @targets;
 my %out=(total=>scalar(@{$STATE{pending}}),oldest_at=>0,capacity=>MAX_PENDING,
          obligations=>0,partial_events=>0,age_warn_seconds=>$CFG{health_queue_age},
          by_target=>{},by_repo=>{});
 my %known=map { repo_key($_)=>1 } configured_repo_names();
 for my $key (keys %known,'_global','_unknown'){
  $out{by_repo}{$key}={events=>0,obligations=>0,oldest_at=>0};
 }
 for my $t (@targets){
  $out{by_target}{$t->{id}}={pending=>0,oldest_at=>0};
  for my $key ($t->{metric},$t->{net}{id}){
   $out{$key}=0;
   $out{$key.'_oldest_at'}=0;
  }
 }
 for my $item (@{$STATE{pending}}){
  my $created=int($item->{created}||0);
  my $repo=pending_item_repo($item);
  $repo=$known{$repo} ? $repo : repository_source($item->{source}) ? '_unknown' : '_global';
  my $bucket=$out{by_repo}{$repo};
  $bucket->{events}++;
  for my $row (\%out,$bucket){
   $row->{oldest_at}=$created if $created && (!$row->{oldest_at} || $created<$row->{oldest_at});
  }
  # Routes are frozen at admission and revalidated on load. Reads must
  # never change pending records or rebuild the registry per recipient.
  my %keys;
  my ($done,$left)=(0,0);
  for my $id (@{$item->{targets}||[]}){
   my $t=$target{$id} or next;
   if($item->{delivered}{$id}){ $done++; next }
   $left++;
   my $row=$out{by_target}{$id};
   $row->{pending}++;
   $row->{oldest_at}=$created if $created && (!$row->{oldest_at} || $created<$row->{oldest_at});
   $keys{$t->{net}{id}}=$keys{$t->{metric}}=1;
  }
  $out{partial_events}++ if $done && $left;
  $out{obligations}+=$left;
  $bucket->{obligations}+=$left;
  for my $key (keys %keys){
   $out{$key}++;
   my $old=$key.'_oldest_at';
   $out{$old}=$created if $created && (!$out{$old} || $created<$out{$old});
  }
 }
 for my $row (\%out,values %{$out{by_target}},values %{$out{by_repo}}){
  $row->{oldest_seconds}=queue_age_seconds($row->{oldest_at},$now);
  $row->{overdue}=($CFG{health_queue_age} && $row->{oldest_seconds}>=$CFG{health_queue_age})?1:0;
 }
 return \%out;
}
sub mark_source_sent {
 my($item)=@_;return if$item->{counted};$item->{counted}=1;
 my$s=$item->{source}||'';
 $STATS{hook_sent}++if$s eq'hook';$STATS{poll_sent}++if$s eq'poll';
 $STATS{actions_sent}++if$s eq'actions';$STATS{rss_sent}++if$s eq'rss';
}
sub drop_queue_for_space {
 return 0 unless@{$STATE{pending}}>=MAX_PENDING;
 # A live receipt must survive until rejection or confirmation. Among
 # eligible records keep the historical partial-first, then FIFO policy.
 my %busy=map { ($_->{item_id}||'')=>1 } values %{$RUN{delivery_receipts}};
 my $idx;
 for my $i (0..$#{$STATE{pending}}){
  my $item=$STATE{pending}[$i];
  next if $busy{$item->{id}||''};
  $idx //= $i;
  if(grep { $_ } values %{$item->{delivered}||{}}){
   $idx=$i;
   $STATS{queue_partial_dropped}++;
   last;
  }
 }
 return 0 unless defined $idx;
 my$gone=$STATE{pending}[$idx];note_broadcast_dropped($gone);
 splice@{$STATE{pending}},$idx,1;$STATS{queue_dropped}++;1;
}
sub enqueue_event {
 my($event,$src,$defer,$repo)=@_;
 my$ci=($event->{kind}//'')=~/\A(?:ci|ci_slow|ci_flaky|ci_missing|workflow_job|check_run|check_suite|commit_status)\z/;
 my$cancelled=$ci && lc($event->{conclusion}//$event->{action}//'')eq'cancelled';
 enqueue(format_event($event),$src,$defer,$repo,$ci,$cancelled);
}
sub enqueue {
 my($text,$src,$defer,$repo,$ci,$cancelled)=@_;my$now=time;$STATE{last_event_text}=$text;$STATE{last_event_source}=clean($src||'unknown');$STATE{last_event_at}=$now;
 $repo=$CFG{repo}if!defined($repo)&&($src||'')=~/\A(?:hook|poll|actions)\z/;
 record_history($text,$src,$now);
 my$item={id=>broadcast_event_id($src,$text,$now),text=>$text,source=>$src||'unknown',repo=>repo_key($repo||''),created=>int($now),targets=>[current_target_ids()],delivered=>{},counted=>0};
 # Filter once at admission. Already queued deliveries keep their original targets.
 if($ci){
  my$off=$STATE{ci_off}||{};
  my$muted=$STATE{ci_cancelled_off}||{};
  $item->{targets}=[map{$_->{id}}grep{
   my$key=repo_route_key($_->{net},$_->{channel});
   !$off->{$key} && !($cancelled && $muted->{$key})
  }enabled_targets()];
  $item->{routing_version}=1;
 }
 ensure_item_targets($item);
 if(!@{$item->{targets}}&&scalar(enabled_targets())){
  record_broadcast_enqueue($item);my$h=broadcast_history_entry($item->{id});$h->{status}='filtered';
  save_state()unless$defer;return 1;
 }
 if(@{$STATE{pending}}>=MAX_PENDING && !drop_queue_for_space()){
  record_broadcast_enqueue($item);
  note_broadcast_dropped($item);
  $STATS{queue_dropped}++;
  save_state() unless $defer;
  return 0;
 }
 push@{$STATE{pending}},$item;record_broadcast_enqueue($item);$STATS{broadcast_enqueued}++;
 save_state()unless$defer;1;
}
sub drain_queue {
 my@on=online_nets();return 0 unless@on&&@{$STATE{pending}};my$sent=0;
 for my$net(@on){
  next if time<$net->{next_send};
  my@channels=net_channels($net);next unless@channels;
  my$start=int($net->{send_cursor}||0)%scalar(@channels);
  for my$off(0..$#channels){
   my$idx=($start+$off)%scalar(@channels);my$ch=$channels[$idx];next unless$ch->{joined};next if$ch->{startup_pending_until};next if($ch->{send_retry_at}||0)>time;
   my$tid=delivery_target_id($net,$ch->{name});
   next if delivery_receipt($tid);
   my $item;
   for my $candidate (@{$STATE{pending}}){
    next if $candidate->{delivered}{$tid};
    next unless grep { $_ eq $tid } @{$candidate->{targets}||[]};
    $item=$candidate;
    last;
   }
   next unless$item;
   $STATS{broadcast_delivery_attempts}++;
   my$plain=$ch->{plain_only}?1:0;
   if(!irc_msg($net,$ch->{name},$item->{text},$plain)){$STATS{broadcast_delivery_failures}++;next}
   my$now=time;$RUN{delivery_receipts}{$tid}={item_id=>$item->{id},target_id=>$tid,network=>$net->{id},channel=>$ch->{name},plain=>$plain,sent_at=>$now,confirm_at=>$now+$CFG{delivery_settle}};
   $net->{next_send}=$now+$CFG{send_interval};$net->{send_cursor}=($idx+1)%scalar(@channels);$sent=1;
   last;
  }
 }
 $sent;
}
sub settle_irc_deliveries {
 my($at)=@_;$at//=time;my$changed=0;
 for my$tid(keys%{$RUN{delivery_receipts}}){
  my$r=$RUN{delivery_receipts}{$tid};next unless ref($r)eq'HASH';next if$at<($r->{confirm_at}||0);
  delete$RUN{delivery_receipts}{$tid};
  my($item)=grep{($_->{id}||'')eq($r->{item_id}||'')}@{$STATE{pending}};next unless$item;next if$item->{delivered}{$tid};
  my$target=target_by_id($tid);next unless$target;
  my$done=int($at);$item->{delivered}{$tid}=$done;note_broadcast_delivery($item,$tid,$done);mark_source_sent($item);
  my$c=channel_config($target->{net},$target->{channel});if($c){$c->{send_error}='';$c->{send_retry_at}=0}
  $STATS{'irc_'.$target->{net}{id}.'_sent'}++ if exists$STATS{'irc_'.$target->{net}{id}.'_sent'};
  my$mk=target_metric_key($target->{net},$target->{channel});$STATS{'irc_'.$mk.'_sent'}++ if $mk ne $target->{net}{id} && exists$STATS{'irc_'.$mk.'_sent'};
  $changed=1;
 }
 for my$net(enabled_nets()){
  for my$ch(net_channels($net)){
   next unless$ch->{startup_pending_until};next if$at<$ch->{startup_pending_until};
   $ch->{startup_pending_until}=0;$ch->{startup_sent}=1;$ch->{startup_plain}=0;$ch->{send_error}='';$ch->{send_retry_at}=0;$changed=1;
  }
  $net->{startup_sent}=scalar(grep{$_->{joined}&&!$_->{startup_sent}}net_channels($net))?0:1;
 }
 if($changed){
  my@keep;for my$item(@{$STATE{pending}}){if(all_networks_delivered($item)){note_broadcast_complete($item)}else{push@keep,$item}}
  $STATE{pending}=\@keep;save_state();
 }
 $changed;
}
sub reject_irc_delivery {
 my($net,$numeric,$channel,$reason)=@_;return 0 unless$net;my$c=channel_config($net,$channel);return 0 unless$c;
 my$tid=delivery_target_id($net,$c->{name});my$r=delete$RUN{delivery_receipts}{$tid};my$startup=$c->{startup_pending_until}?1:0;
 $STATS{broadcast_delivery_failures}++ if$r;$STATS{irc_delivery_rejected}++;
 if($numeric==442){
  # ERR_NOTONCHANNEL requires membership recovery, not a formatting retry.
  mark_channel_down($net,$channel,'IRC 442 not on channel');
  $c->{send_error}='IRC 442 not on channel';$c->{send_retry_at}=0;
  logmsg('WARN',"[$net->{label}] $channel not joined (442), scheduling JOIN");
  return 1;
 }
 my$was_plain=$r?($r->{plain}?1:0):$startup?($c->{startup_plain}?1:0):1;
 if($startup){$c->{startup_pending_until}=0;$c->{startup_sent}=0;$c->{startup_plain}=0;$net->{startup_sent}=0}
 my$why=clean($reason||'send rejected');
 if(($r||$startup)&&!$was_plain){
  # Several IRCds use ERR_CANNOTSENDTOCHAN for channels that reject colour
  # or other presentation controls. Retry the exact delivery once as plain
  # UTF-8 text before declaring the target unavailable. The learned mode is
  # channel-local, so presentation on every other IRC target is unchanged.
  $c->{plain_only}=1;$c->{send_error}='IRC '.$numeric.' '.$why.'; retrying as plain text';
  $c->{send_retry_at}=time+($CFG{delivery_settle}>1?$CFG{delivery_settle}:1);
  logmsg('WARN',"[$net->{label}] formatted delivery to $c->{name} rejected (numeric $numeric): $why — retrying once as plain text".($r?'; queued item retained':''));
  return 1;
 }
 $c->{send_error}='IRC '.$numeric.' '.$why;$c->{send_retry_at}=time+$CFG{delivery_retry};
 logmsg('WARN',"[$net->{label}] delivery to $c->{name} rejected (numeric $numeric): $why".($r?' — queued item retained':''));
 1;
}
sub irc_disconnect {
 my($net,$why)=@_;return unless$net;
 return unless $net->{up} || $net->{socket};
 $net->{disconnects}++;
 reset_reconnect($net) if $CFG{reconnect_stable} && $net->{connected_at}
   && time-$net->{connected_at}>=$CFG{reconnect_stable};
 my$uncertain=cancel_net_receipts($net);$STATS{broadcast_delivery_failures}+=$uncertain if$uncertain;
 logmsg('WARN',"[$net->{label}] IRC disconnected: $why")if$why;$net->{up}=0;
 for my$ch(net_channels($net)){$ch->{joined}=0;$ch->{startup_sent}=0;$ch->{startup_pending_until}=0;$ch->{join_error}=clean($why||'disconnected');$ch->{next_join}=0}
 eval{close$net->{socket}if$net->{socket}};$net->{socket}=undef;$net->{buf}='';$net->{pong_deadline}=0;$net->{ping_token}='';
 schedule_reconnect($net);
}
sub irc_open_socket {
 my($net)=@_;return unless$net;
 my$timeout=$net->{id}eq'undernet'?$CFG{undernet_connect_timeout}:15;
 if($net->{tls}){
  return IO::Socket::SSL->new(PeerHost=>$net->{host},PeerPort=>$net->{port},Proto=>'tcp',SSL_verify_mode=>SSL_VERIFY_PEER,SSL_hostname=>$net->{host},Timeout=>$timeout);
 }
 IO::Socket::INET->new(PeerHost=>$net->{host},PeerPort=>$net->{port},Proto=>'tcp',Timeout=>$timeout);
}
sub irc_connect {
 my($net)=@_;return 0 unless$net&&$net->{enabled};
 my$transport=$net->{tls}?'TLS':'TCP';
 logmsg('INFO',"[$net->{label}] IRC $transport connecting to $net->{host}:$net->{port} as $net->{nick}");
 my$s=irc_open_socket($net);
 return logmsg('WARN',"[$net->{label}] IRC $transport connection failed"),0 unless$s;

 $s->autoflush(1);
 my$want_sasl=$net->{sasl_account}ne''&&$net->{sasl_password}ne'';
 $net->{sasl_state}=$want_sasl?'pending':'off';
 print{$s}encode('UTF-8',"CAP LS 302\r\n") if$want_sasl;
 print{$s}encode('UTF-8',"NICK $net->{nick}\r\nUSER $net->{user} 0 * :$net->{realname}\r\n");

 my@channels=net_channels($net);my%wanted=map{lc($_->{name})=>$_}@channels;my%joined;
 my$deadline=time+($net->{id}eq'undernet'?$CFG{undernet_register_timeout}:40);my$buf='';my$sel=IO::Select->new($s);my$join_sent=0;
 while(time<$deadline){
  my@r=($net->{tls}&&(eval{$s->pending}||0)>0)?($s):$sel->can_read(1);next unless@r;
  my$c='';my$n=sysread($s,$c,8192);return close($s),0 unless defined$n&&$n>0;$buf.=$c;
  while($buf=~s/^(.*?\n)//s){
   my$l=$1;$l=~s/[\r\n]+$//;$l=~s/^@\S+\s+//;
   if($l=~/^(?::\S+\s+)?PING\s+:?(.+)$/){print{$s}encode('UTF-8',"PONG :$1\r\n");next}

   if($want_sasl&&$l=~/^(?::\S+\s+)?CAP\s+\S+\s+LS(?:\s+\*)?\s+:(.*)$/i){
    my$caps=$1;
    if($caps=~/(?:^|\s)sasl(?:[=\s]|$)/i){print{$s}encode('UTF-8',"CAP REQ :sasl\r\n")}
    elsif($l!~/\sLS\s+\*\s+:/){
     if($net->{require_sasl}){logmsg('WARN',"[$net->{label}] SASL not advertised");close$s;return 0}
     print{$s}encode('UTF-8',"CAP END\r\n");$net->{sasl_state}='unavailable';
    }
    next;
   }
   if($want_sasl&&$l=~/^(?::\S+\s+)?CAP\s+\S+\s+ACK\s+:.*\bsasl\b/i){print{$s}encode('UTF-8',"AUTHENTICATE PLAIN\r\n");next}
   if($want_sasl&&$l=~/^AUTHENTICATE\s+\+$/i){print{$s}encode('UTF-8',"AUTHENTICATE $_\r\n") for sasl_plain_lines($net->{sasl_account},$net->{sasl_password});next}
   if($want_sasl&&$l=~/^(?::\S+\s+)?903\s/){$net->{sasl_state}='ok';print{$s}encode('UTF-8',"CAP END\r\n");logmsg('INFO',"[$net->{label}] SASL authenticated as $net->{sasl_account}");next}
   if($want_sasl&&$l=~/^(?::\S+\s+)?(?:904|905|906|907)\s/){
    $net->{sasl_state}='failed';
    if($net->{require_sasl}){logmsg('WARN',"[$net->{label}] SASL authentication failed");close$s;return 0}
    print{$s}encode('UTF-8',"CAP END\r\n");next;
   }

   if($l=~/^(?::\S+\s+)?001\s/&&!$join_sent){
    if($want_sasl&&$net->{require_sasl}&&$net->{sasl_state}ne'ok'){logmsg('WARN',"[$net->{label}] registration completed without required SASL");close$s;return 0}
    for my$ch(@channels){
     my$j=join_command($net,$ch);print{$s}encode('UTF-8',"$j\r\n") if$j ne'';
     $ch->{joined}=0;$ch->{join_error}='';$ch->{startup_sent}=0;$ch->{startup_pending_until}=0;$ch->{send_error}='';$ch->{send_retry_at}=0;$ch->{next_join}=time+($net->{id}eq'undernet'?$CFG{undernet_join_retry}:10);
    }
    $join_sent=1;
    if($net->{fast_registration}){
     connection_ready($net,$s,$buf);
     logmsg('INFO',"[$net->{label}] IRC registered; joining ".join(',',map{$_->{name}}@channels)." asynchronously");return 1;
    }
    next;
   }

   if($join_sent&&$l=~/^:\Q$net->{nick}\E![^ ]+\s+JOIN\s+:?(\S+)$/i){
    my$ch=lc(clean($1));if($wanted{$ch}){$joined{$ch}=1;mark_channel_joined($net,$ch)}
   }
   if($join_sent&&$l=~/^(?::\S+\s+)?366\s+\Q$net->{nick}\E\s+(\S+)\s+/i){
    my$ch=lc(clean($1));if($wanted{$ch}){$joined{$ch}=1;mark_channel_joined($net,$ch)}
   }
   if($join_sent&&keys(%joined)==keys(%wanted)){
    connection_ready($net,$s,$buf);
    logmsg('INFO',"[$net->{label}] IRC joined ".join(',',map{$_->{name}}@channels));return 1;
   }

   if($join_sent&&$l=~/^(?::\S+\s+)?(?:403|405|471|473|474|475|477)\s+\Q$net->{nick}\E\s+(\S+)(?:\s|:)/i){
    my$ch=clean($1);if($wanted{lc($ch)}){logmsg('WARN',"[$net->{label}] JOIN rejected for $ch");close$s;return 0}
   }
   if($l=~/^(?::\S+\s+)?433\s/){logmsg('WARN',"[$net->{label}] nick $net->{nick} already in use");close$s;return 0}
   if($l=~/^(?::\S+\s+)?(?:432|464|465)\s/){logmsg('WARN',"[$net->{label}] registration rejected");close$s;return 0}
  }
  if(length($buf)>16384){logmsg('WARN',"[$net->{label}] registration buffer limit");close $s;return 0}
 }
 logmsg('WARN',"[$net->{label}] IRC registration/JOIN timeout");close$s;0;
}
sub read_irc {
 my($net)=@_;return unless$net&&$net->{up}&&$net->{socket};
 if($net->{buf}!~/\n/){
  my$c='';my$n=sysread($net->{socket},$c,8192);
  return irc_disconnect($net,'read error')unless defined$n;
  return irc_disconnect($net,'connection closed')if$n==0;$net->{last_rx}=time;$net->{buf}.=$c;
 }
 while($net->{buf}=~s/^(.*?\n)//s){
  my$l=$1;$l=~s/[\r\n]+$//;$l=~s/^@\S+\s+//;
  if($l=~/^(?::\S+\s+)?PING\s+:?(.+)$/){irc_raw($net,"PONG :$1");next}
  if($l=~/^(?::\S+\s+)?PONG(?:\s+\S+)?\s+:?(\S+)\s*$/i){
   if($net->{pong_deadline} && $1 eq $net->{ping_token}){
    $net->{pong_deadline}=0;$net->{ping_token}='';$net->{last_pong_at}=time;
   }else{ $net->{unexpected_pongs}++ }
   next;
  }
  if($l=~/^ERROR\s*:(.*)$/i){irc_disconnect($net,'server ERROR: '.clean($1));return}

  # Runtime channel membership is tracked independently. This is essential for
  # Undernet's primary and secondary channels share one TCP connection.
  if($l=~/^:\Q$net->{nick}\E![^ ]+\s+JOIN\s+:?(\S+)$/i){
   my$ch=clean($1);
   if(channel_config($net,$ch)){
    my$new=mark_channel_joined($net,$ch);$net->{last_join}=time;
    logmsg('INFO',"[$net->{label}] IRC joined $ch") if$new;startup_announce($net);next;
   }
  }
  if($l=~/^(?::\S+\s+)?366\s+\Q$net->{nick}\E\s+(\S+)\s+/i){
   my$ch=clean($1);
   if(channel_config($net,$ch)){
    my$new=mark_channel_joined($net,$ch);$net->{last_join}=time;
    logmsg('INFO',"[$net->{label}] IRC joined $ch") if$new;startup_announce($net);next;
   }
  }
  if($l=~/^(?::\S+\s+)?(403|405|471|473|474|475|477)\s+\Q$net->{nick}\E\s+(\S+)(?:\s|:)/i){
   my($num,$ch)=($1,clean($2));my$c=channel_config($net,$ch);
   if($c){
    $STATS{irc_join_rejects}++;mark_channel_down($net,$ch,"JOIN rejected $num");
    logmsg('WARN',"[$net->{label}] JOIN rejected for $ch (numeric $num); network connection kept alive");
    if(scalar(net_channels($net))<=1){irc_disconnect($net,"JOIN rejected for $ch");return}
    next;
   }
  }
  if($l=~/^(?::\S+\s+)?(404|442)\s+\Q$net->{nick}\E\s+(\S+)\s*:?(.*)$/i){
   my($num,$ch,$why)=($1,clean($2),clean($3));
   if(channel_config($net,$ch)){reject_irc_delivery($net,$num,$ch,$why);next}
  }
  if($l=~/^:([^!]+)![^ ]+\s+KICK\s+(\S+)\s+(\S+)\s*:?(.*)$/i&&lc($3)eq lc($net->{nick})&&channel_config($net,$2)){
   my($ch,$why)=(clean($2),clean($4));
   if(scalar(net_channels($net))>1){mark_channel_down($net,$ch,'kicked: '.$why);logmsg('WARN',"[$net->{label}] kicked from $ch; other channels stay online");next}
   irc_disconnect($net,'kicked from '.$ch.': '.$why);return
  }
  if($l=~/^:\Q$net->{nick}\E![^ ]+\s+PART\s+:?(\S+)(?:\s|$)/i&&channel_config($net,$1)){
   my$ch=clean($1);
   if(scalar(net_channels($net))>1){mark_channel_down($net,$ch,'parted');logmsg('WARN',"[$net->{label}] left $ch; scheduling channel rejoin");next}
   irc_disconnect($net,'left channel '.$ch);return
  }
  command($net,$1,$3,$4,$2)if$l=~/^:([^! ]+)!([^ ]+)\s+PRIVMSG\s+(\S+)\s+:(.*)$/;
 }
 irc_disconnect($net,'input buffer limit')if length($net->{buf})>16384;
}

# ── IRC commands ─────────────────────────────────────────────────────────────
sub reset_text { $RUN{rate_reset}=~/^\d+$/?scalar localtime($RUN{rate_reset}):'?' }
sub hook_status { "$CFG{hook_bind}:$CFG{hook_port}$CFG{hook_path}" }
sub command {
 my($net,$from,$to,$msg,$userhost)=@_;return unless$msg=~/^!github(?:\s+(\S+)(?:\s+(.+?))?)?\s*$/i;
 my$key=$net->{id}."\x1f".lc($from);my$now=time;
 if($CFG{cmd_cooldown}>0&&$RUN{cmd_last}{$key}&&$now-$RUN{cmd_last}{$key}<$CFG{cmd_cooldown}){$STATS{command_throttled}++;return}
 $RUN{cmd_last}{$key}=$now;
 if(keys(%{$RUN{cmd_last}})>500){delete$RUN{cmd_last}{$_} for grep{$RUN{cmd_last}{$_}<$now-3600}keys%{$RUN{cmd_last}}}
 my$cmd=lc($1//'help');my$arg=clean($2//'');my$r=lc($to)eq lc($net->{nick})?$from:$to;my$s=sep();

 if($cmd eq'status'){
  my@repo_status=repository_status_rows();my($as,$cs,$rs,$hs,$ts)=(repository_state_rollup(\@repo_status,'events'),repository_state_rollup(\@repo_status,'actions'),rss_state(),webhook_state(),repository_state_rollup(\@repo_status,'traffic'));
  my$q=@{$STATE{pending}}?paint(8,scalar(@{$STATE{pending}}).' queued'):paint(3,'queue clear');
  irc_msg($net,$r,icon('github').' '.tag().'Watch '.paint(10,'v'.VERSION).$s.paint(6,scalar(@REPOS).' repositories').$s.
   $NET{epiknet}{label}.' '.paint(!$NET{epiknet}{enabled}?14:$NET{epiknet}{up}?3:4,!$NET{epiknet}{enabled}?'DISABLED':$NET{epiknet}{up}?'ON':'OFF').$s.
   ($NET{libera}{enabled}?$NET{libera}{label}.' '.paint($NET{libera}{up}?3:4,$NET{libera}{up}?'ON':'OFF').$s:'').
   ($NET{undernet}{enabled}?$NET{undernet}{label}.' '.paint($NET{undernet}{up}?3:4,$NET{undernet}{up}?'ON':'OFF').$s:'').
   icon('api').' '.paint(state_color_num($as),'API '.uc($as)).$s.
   icon('ci').' '.paint(state_color_num($cs),'CI '.uc($cs)).$s.
   icon('stats').' '.paint(state_color_num($ts),'TRAFFIC '.uc($ts)).$s.
   icon('forum').' '.paint(state_color_num($rs),'RSS '.uc($rs)).$s.icon('queue').' '.$q);
  my$pa=account_summary();irc_msg($net,$r,icon('repo').' '.paint(11,bold($CFG{account}.' portfolio')).$s.paint(state_color_num($pa->{state}),uc($pa->{state})).$s.'public repos '.paint(10,$pa->{repositories}).$s.'active 30d '.paint(10,$pa->{active_30d}).$s.'stars '.paint(10,$pa->{stars}).$s.'updated '.paint(14,$pa->{last_ok}?age($pa->{last_ok}):'never'));
  return
 }
 if($cmd eq'health'){
  my($h,$a,$ci,$rss)=(webhook_state(),api_state(),actions_state(),rss_state());my$hr=health_report();my@bt=broadcast_target_snapshot();my$joined=scalar grep{$_->{joined}}@bt;
  irc_msg($net,$r,icon('health').' '.paint($hr->{status}eq'ok'?3:8,bold('Health '.uc($hr->{status}))).$s.
   'targets '.paint($joined==scalar(@bt)?3:8,$joined.'/'.scalar(@bt)).$s.
   'webhook '.paint(state_color_num($h),$h).$s.'API '.paint(state_color_num($a),$a).$s.
   'CI '.paint(state_color_num($ci),$ci).$s.'RSS '.paint(state_color_num($rss),$rss).$s.
   'queue '.paint(@{$STATE{pending}}?8:3,scalar@{$STATE{pending}}));
  if(@{$hr->{issues}}){my@i=@{$hr->{issues}};splice@i,4 if@i>4;irc_msg($net,$r,paint(8,bold('Issues')).$s.join($s,map{irc_short($_,70)}@i))}
  return
 }
 if($cmd eq'auth'){
  my$st=$RUN{auth_state}eq'verified'&&$RUN{auth_events}eq'ok'?paint(3,bold('TOKEN VERIFIED')):$RUN{auth_state}eq'rejected'?paint(4,bold('TOKEN REJECTED')):$RUN{auth_state}eq'anonymous'?paint(8,bold('ANONYMOUS')):paint(8,bold('TOKEN LIMITED'));
  my$user=$RUN{auth_login}ne''?paint(10,$RUN{auth_login}):paint(14,'n/a');
  my$access=$RUN{auth_events}eq'ok'?paint(3,'repo events OK'):$RUN{auth_events}eq'public'?paint(8,'public fallback'):paint(4,$RUN{auth_events}||'unchecked');
  my$aa=$RUN{actions_auth_mode}eq'authenticated'?paint(3,'CI authenticated'):$RUN{actions_auth_mode}eq'anonymous-fallback'?paint(8,'CI public fallback'):paint(14,'CI '.$RUN{actions_auth_mode});
  irc_msg($net,$r,icon('auth').' '.paint(11,bold('GitHub Auth')).$s.$st.$s.'user '.$user.$s.'access '.$access.$s.$aa.$s.'quota '.paint(10,"$RUN{rate_remaining}/$RUN{rate_limit}"));
  return
 }
 if($cmd eq'ci'&&length $arg){
  return unless channel_joined($net,$to);
  unless($arg=~/\A(?:(cancelled)(?:\s+(on|off))?|(on|off))\z/i){
   irc_msg($net,$to,'Usage: !github ci [on|off] or !github ci cancelled [on|off]');return;
  }
  my($sub,$mode)=($1,lc($2//$3//''));
  my$label=$sub?'CI cancelled':'CI';
  my$k=repo_route_key($net,$to);
  my$off=$STATE{$sub?'ci_cancelled_off':'ci_off'}||={};
  if(length $mode){
   my$id=lc($net->{id}.':'.$from.'!'.($userhost//''));
   unless(defined($userhost)&&$userhost=~/\A[^\s@]+\@[^\s@]+\z/&&
          grep{lc(clean_config_text($_))eq$id}split /,/,$CFG{ci_editors}){
    irc_msg($net,$to,$label.': permission denied (IRC_CI_EDITORS)');return;
   }
   my$was=$off->{$k}?1:0;
   if(($mode eq'off')!=$was){
    if($was){delete$off->{$k}}else{$off->{$k}=1}
    unless(save_state()){
     if($was){$off->{$k}=1}else{delete$off->{$k}}
     irc_msg($net,$to,$label.': save failed, setting unchanged');return;
    }
   }
  }
  irc_msg($net,$to,$label.' announcements: '.($off->{$k}?'OFF':'ON').' ('.$to.')'.($sub&&$STATE{ci_off}{$k}?' · CI OFF':''));return;
 }
 if($cmd eq'ci'){
  my$cs=actions_state();my$st=paint(state_color_num($cs),bold(uc($cs)));
  my$mode=$CFG{actions_fail_only}?'failures + recovery':'all completed runs';
  my$last=$STATE{last_actions_ok}?paint(3,age($STATE{last_actions_ok})):paint(14,'never');
  my$run=$STATE{last_action_name}?paint(10,irc_short($STATE{last_action_name},70)).' '.state_color($STATE{last_action_conclusion}):paint(14,'no completed run cached');
  my$red=current_ci_failure_count();my$health=current_ci_health_failure_count();my$branch=current_ci_branch_failure_count();my$running=current_ci_running_count();my$expected=current_ci_expected_count();my$flaky=current_ci_flaky_count();
  my$k=repo_route_key($net,$to);
  my$notice=channel_joined($net,$to)?'announcements: '.($STATE{ci_off}{$k}?'OFF':'ON').$s:'';
  irc_msg($net,$r,icon('ci').' '.paint(11,bold('GitHub Actions')).$s.$notice.$st.$s.$mode.$s.
   'health '.paint($health?4:3,$health).$s.'branch '.paint($branch?8:3,$branch).$s.'tracked '.paint($red?8:3,$red).$s.'running '.paint($running?8:3,$running).$s.($CFG{actions_expect}?'expected '.paint($expected?8:3,$expected).$s:'').($CFG{actions_flaky_window}?'flaky '.paint($flaky?8:3,$flaky).$s:'').
   'idle '.paint(6,$CFG{actions_idle}.'s').' / fast '.paint(6,$CFG{actions_fast}.'s').$s.
   'last API '.$last.$s.'latest '.$run.$s.'slow alert '.($CFG{actions_slow}?paint(8,duration_text($CFG{actions_slow})):paint(14,'off')).$s.
   'failed-job detail '.($CFG{actions_enrich}?paint(3,'on'):paint(14,'off')));
  return
 }
 if($cmd eq'reliability'||$cmd eq'slo'){
  my$x=ci_reliability_summary();my$state=$x->{state};my$color=$state eq'stable'?3:$state eq'degraded'?4:$state eq'watch'?8:14;
  my$scope=@{$x->{health_scope}{branches}||[]}?join(',',@{$x->{health_scope}{branches}}):'conservative fallback';
  if(!$x->{decisive_runs}){irc_msg($net,$r,icon('ci').' '.paint($color,bold('CI reliability '.uc($state))).$s.'waiting for completed decisive runs');return}
  irc_msg($net,$r,icon('ci').' '.paint(11,bold('CI reliability · '.$x->{window_days}.'d')).$s.paint($color,uc($state)).$s.
   'pass '.paint($x->{pass_rate}>=95?3:$x->{pass_rate}>=80?8:4,$x->{pass_rate}.'%').$s.
   paint(10,$x->{success}.' success / '.$x->{failed}.' failed').$s.'coverage '.paint(14,$x->{coverage_days}.'d · '.$x->{runs}.' runs retained').$s.'health scope '.paint(14,irc_short($scope,80)));
  irc_msg($net,$r,icon('time').' '.paint(11,bold('CI recovery')).$s.
   'health '.paint($x->{health_incidents}?4:3,$x->{health_incidents}).$s.'branch '.paint($x->{branch_incidents}?8:3,$x->{branch_incidents}).$s.'resolved '.paint(10,$x->{resolved_incidents}).$s.
   'MTTR '.paint(10,$x->{resolved_incidents}?duration_text($x->{mttr_seconds}):'n/a').$s.
   'p95 runtime '.paint(10,$x->{p95_duration_seconds}?duration_text($x->{p95_duration_seconds}):'n/a').$s.
   'green streak '.paint($x->{green_streak}?3:14,$x->{green_streak}));
  return
 }
 if($cmd eq'incident'||$cmd eq'incidents'){
  my$x=ci_reliability_summary();my@health=@{$x->{health_active}};my@branch=@{$x->{branch_active}};my@resolved=@{$x->{resolved}};
  if(!@health&&!@branch&&!@resolved){irc_msg($net,$r,icon('ci').' '.paint(3,bold('CI incidents')).$s.'none in retained history');return}
  if(@health){irc_msg($net,$r,icon('ci').' '.paint(4,bold('Health-impacting CI incidents')).$s.scalar(@health));my$limit=@health>3?3:scalar@health;for my$i(0..$limit-1){my$f=$health[$i];my$line=paint(10,irc_short($f->{name},65)).' on '.paint(10,irc_short($f->{branch},35)).' · '.paint(4,uc($f->{conclusion}||'failure')).' · open '.paint(14,$f->{at}?age($f->{at}):'time unknown');$line.=' — '.$f->{url}if$f->{url};irc_msg($net,$r,$line)}}
  if(@branch){irc_msg($net,$r,icon('ci').' '.paint(8,bold('Non-blocking branch incidents')).$s.scalar(@branch));my$limit=@branch>3?3:scalar@branch;for my$i(0..$limit-1){my$f=$branch[$i];my$line=paint(10,irc_short($f->{name},65)).' on '.paint(10,irc_short($f->{branch},35)).' · '.paint(8,uc($f->{conclusion}||'failure')).' · retained, does not degrade health';$line.=' — '.$f->{url}if$f->{url};irc_msg($net,$r,$line)}}
  if(@resolved){my$z=$resolved[0];irc_msg($net,$r,icon('health').' '.paint(11,bold('Latest recovery')).$s.paint(10,irc_short($z->{name},65)).' on '.paint(10,irc_short($z->{branch},35)).$s.'after '.paint(3,duration_text($z->{duration})).$s.'failed runs '.paint(14,$z->{failures}).($z->{recovery_url}?' — '.$z->{recovery_url}:''))}
  return
 }
 if($cmd eq'failures'){
  my@f=current_ci_failures();
  if(!@f){irc_msg($net,$r,icon('ci').' '.paint(3,bold('CI failures')).$s.'none currently tracked');return}
  my$limit=@f>3?3:scalar@f;
  my$health=current_ci_health_failure_count();my$branch=current_ci_branch_failure_count();
  irc_msg($net,$r,icon('ci').' '.paint($health?4:8,bold('Current CI failures')).$s.'health '.paint($health?4:3,$health).$s.'branch '.paint($branch?8:3,$branch).$s.'tracked '.paint(10,scalar(@f)).(@f>$limit?$s.'showing '.$limit:''));
  for my$i(0..$limit-1){
   my$f=$f[$i];my$impact=ci_incident_is_health($f)?'health':'branch';my$extra=(int($f->{attempt}||1)>1?' · attempt '.int($f->{attempt}):'').($f->{duration}?' · '.duration_text($f->{duration}):'');my$line=paint(10,irc_short($f->{name},70)).' on '.paint(10,irc_short($f->{branch},40)).
    ' — '.paint($impact eq'health'?4:8,uc($f->{conclusion}||'failure')).' · '.paint($impact eq'health'?4:8,$impact).$extra.($f->{at}?$s.paint(14,age($f->{at})):'');
   $line.=' — '.$f->{url} if$f->{url} ne'';
   irc_msg($net,$r,$line);
  }
  return
 }
 if($cmd eq'flaky'){
  if(!$CFG{actions_flaky_window}){irc_msg($net,$r,icon('ci').' '.paint(14,bold('CI flaky detector')).$s.'disabled');return}
  my@f=current_ci_flaky();
  if(!@f){irc_msg($net,$r,icon('ci').' '.paint(3,bold('CI flaky detector')).$s.'no workflow currently flapping');return}
  my$limit=@f>3?3:scalar@f;irc_msg($net,$r,icon('ci').' '.paint(8,bold('Flaky CI')).$s.scalar(@f).' tracked'.(@f>$limit?$s.'showing '.$limit:''));
  for my$i(0..$limit-1){my$f=$f[$i];my$line=paint(10,irc_short($f->{name},65)).' on '.paint(10,irc_short($f->{branch},35)).' · '.paint(8,$f->{transitions}.' changes').' / '.duration_text($CFG{actions_flaky_window});$line.=' — '.$f->{url} if$f->{url};irc_msg($net,$r,$line)}
  return
 }
 if($cmd eq'running'){
  my@c=current_ci_running();
  if(!@c){irc_msg($net,$r,icon('ci').' '.paint(3,bold('Running CI')).$s.'none currently tracked');return}
  my$limit=@c>$CFG{actions_running_max}?$CFG{actions_running_max}:scalar@c;
  irc_msg($net,$r,icon('ci').' '.paint(8,bold('Running CI')).$s.paint(8,scalar(@c)).' tracked'.(@c>$limit?$s.'showing '.$limit:''));
  for my$i(0..$limit-1){
   my$c=$c[$i];my$elapsed=$c->{started_at}?duration_text(time-$c->{started_at}):'?';
   my$attempt=int($c->{attempt}||1)>1?' · attempt '.int($c->{attempt}):'';my$line=paint(10,irc_short($c->{name},65)).' on '.paint(10,irc_short($c->{branch},35)).
    ' — '.paint(8,uc($c->{status}||'running')).' '.paint(14,$elapsed).$attempt;
   $line.=' — '.$c->{url} if($c->{url}||'')ne'';
   irc_msg($net,$r,$line);
  }
  return
 }
 if($cmd eq'expected'){
  if(!$CFG{actions_expect}){irc_msg($net,$r,icon('ci').' '.paint(14,bold('Expected CI')).$s.'disabled · set GITHUB_ACTIONS_EXPECT_AFTER_PUSH_SECONDS to enable');return}
  my@x=current_ci_expected();if(!@x){irc_msg($net,$r,icon('ci').' '.paint(3,bold('Expected CI')).$s.'none pending');return}
  my$limit=@x>3?3:scalar@x;irc_msg($net,$r,icon('ci').' '.paint(8,bold('Expected CI')).$s.scalar(@x).' waiting'.(@x>$limit?$s.'showing '.$limit:''));
  for my$i(0..$limit-1){my$x=$x[$i];my$sha=substr(clean($x->{sha}||''),0,7);my$wait=$x->{at}?duration_text(time-$x->{at}):'?';irc_msg($net,$r,paint(10,irc_short($x->{branch}||'repository',40)).' @ '.paint(14,$sha).' · waiting '.paint($x->{alerted}?4:8,$wait).($x->{alerted}?' · alerted':''))}
  return
 }
 if($cmd eq'schedule'){
  my$now=time;my$due=sub{my($t)=@_;return'due now'if!$t||$t<=$now;duration_text($t-$now)};my$fast=time<$RUN{actions_fast_until}?'fast '.duration_text($RUN{actions_fast_until}-time).' left':'idle';
  irc_msg($net,$r,icon('time').' '.paint(11,bold('Scheduler')).$s.'Events '.paint(10,$due->($RUN{next_poll})).$s.'Actions '.paint(10,$due->($RUN{actions_next})).' '.paint(14,"($fast)").$s.($CFG{traffic_enabled}?'Traffic '.paint(10,$due->($RUN{traffic_next})).$s:'').'RSS '.paint(10,$due->($RUN{rss_next})).$s.'GitHub REST '.(github_rest_allowed()?paint(3,'ready'):paint(8,'paused '.rate_resume_text())).$s.'heartbeat '.($CFG{irc_idle_ping}?paint(10,$CFG{irc_idle_ping}.'s/'.$CFG{irc_pong_timeout}.'s'):paint(14,'off')));
  return
 }
 if($cmd eq'summary'){
  my$h=health_report();my$red=current_ci_failure_count();my$health=current_ci_health_failure_count();my$branch=current_ci_branch_failure_count();my$run=current_ci_running_count();my$exp=current_ci_expected_count();my$q=queue_snapshot();
  irc_msg($net,$r,icon('health').' '.paint($h->{status} eq 'ok'?3:8,bold('Summary '.uc($h->{status}))).$s.
   'EpiKnet '.paint(!$NET{epiknet}{enabled}?14:$NET{epiknet}{up}?3:4,!$NET{epiknet}{enabled}?'OFF':$NET{epiknet}{up}?'ON':'OFF').$s.'Libera '.paint(!$NET{libera}{enabled}?14:$NET{libera}{up}?3:4,!$NET{libera}{enabled}?'OFF':$NET{libera}{up}?'ON':'OFF').$s.
   'Undernet '.paint(!$NET{undernet}{enabled}?14:$NET{undernet}{up}?3:4,!$NET{undernet}{enabled}?'OFF':$NET{undernet}{up}?'ON':'OFF').$s.
   'CI health '.paint($health?4:3,$health).' / branch '.paint($branch?8:3,$branch).' / tracked '.paint($red?8:3,$red).' / running '.paint($run?8:3,$run).($CFG{actions_expect}?' / expected '.paint($exp?8:3,$exp):'').$s.'queue '.paint($q->{total}?8:3,$q->{total}));
  my$tt=traffic_summary_data();
  irc_msg($net,$r,icon('github').' '.paint(11,bold('Sources')).$s.'hook '.paint(state_color_num(webhook_state()),webhook_state()).$s.'events '.paint(state_color_num(api_state()),api_state()).$s.'actions '.paint(state_color_num(actions_state()),actions_state()).$s.'traffic '.paint(state_color_num(traffic_state()),traffic_state()).$s.'RSS '.paint(state_color_num(rss_state()),rss_state()).$s.'latest '.paint(14,$STATE{last_event_at}?age($STATE{last_event_at}):'none'));
  irc_msg($net,$r,icon('stats').' '.paint(11,bold('Repo pulse')).$s.'14d clones '.paint(10,$tt->{clones}).' / '.paint(10,$tt->{clone_uniques}.' unique').$s.'views '.paint(10,$tt->{views}).' / '.paint(10,$tt->{view_uniques}.' unique').$s.'broadcast '.paint(10,$STATS{broadcast_completed}.'/'.$STATS{broadcast_enqueued}));
  return
 }
 if($cmd eq'pulse'||$cmd eq'now'){
  my$t=traffic_summary_data();my$h=health_report();my$q=queue_snapshot();my@bt=broadcast_target_snapshot($q);my$joined=scalar grep{$_->{joined}}@bt;
  my$ct=traffic_recent_trend('clones');my$vt=traffic_recent_trend('views');
  irc_msg($net,$r,icon('github').' '.paint(11,bold('Repository pulse')).$s.paint($h->{status}eq'ok'?3:8,uc($h->{status})).$s.
   'CI health '.paint(current_ci_health_failure_count()?4:3,current_ci_health_failure_count()).' / branch '.paint(current_ci_branch_failure_count()?8:3,current_ci_branch_failure_count()).' / running '.paint(current_ci_running_count()?8:3,current_ci_running_count()).$s.
   'fan-out '.paint($joined==scalar(@bt)?3:8,$joined.'/'.scalar(@bt)).$s.'queue '.paint($q->{total}?8:3,$q->{total}));
 irc_msg($net,$r,icon('stats').' '.paint(11,bold('Traffic now')).$s.
   'clones '.paint(10,$ct->{current}.' / '.$t->{last_clone}{uniques}.' unique').' today '.paint($ct->{delta}>0?3:$ct->{delta}<0?8:14,($ct->{delta}>0?'+':'').$ct->{delta}).$s.
   'views '.paint(10,$vt->{current}.' / '.$t->{last_view}{uniques}.' unique').' today '.paint($vt->{delta}>0?3:$vt->{delta}<0?8:14,($vt->{delta}>0?'+':'').$vt->{delta}).$s.
   '14d '.paint(10,$t->{clones}.' clones / '.$t->{views}.' views'));
  if($STATE{last_event_text}){irc_msg($net,$r,icon('latest').' '.paint(11,bold('Latest')).$s.paint(14,$STATE{last_event_at}?age($STATE{last_event_at}):'time unknown').$s.irc_short($STATE{last_event_text},250))}
  return
 }
 if($cmd eq'today'){
  my$t=traffic_summary_data();my$ct=traffic_recent_trend('clones');my$vt=traffic_recent_trend('views');my$a=traffic_audience_summary();
  irc_msg($net,$r,icon('stats').' '.paint(11,bold('Today')).$s.
   'clones '.paint(10,$ct->{current}).' / '.paint(10,$a->{today_clone_uniques}.' unique').' '.paint($ct->{delta}>0?3:$ct->{delta}<0?8:14,($ct->{delta}>0?'+':'').$ct->{delta}).$s.
   'views '.paint(10,$vt->{current}).' / '.paint(10,$a->{today_view_uniques}.' unique').' '.paint($vt->{delta}>0?3:$vt->{delta}<0?8:14,($vt->{delta}>0?'+':'').$vt->{delta}).$s.
   '14d '.paint(10,$t->{clones}.' clones / '.$t->{views}.' views'));
  if($STATE{last_event_text}){irc_msg($net,$r,icon('latest').' '.paint(11,bold('Latest activity')).$s.paint(14,$STATE{last_event_at}?age($STATE{last_event_at}):'time unknown').$s.irc_short($STATE{last_event_text},255))}
  return
 }
 if($cmd eq'snapshot'||$cmd eq'lateststats'||$cmd eq'clones'){
  my$l=traffic_last_closed_snapshot();
  if(!$l->{available}){irc_msg($net,$r,icon('stats').' '.paint(14,bold('Last closed traffic')).$s.'J-1 data not cached yet');return}
  my$sign=sub{$_[0]>0?'+'.$_[0]:$_[0]};
  irc_msg($net,$r,icon('stats').' '.paint(11,bold('Last complete GitHub traffic')).$s.paint(14,'J-'.$l->{lag_days}.' · '.$l->{date}.' · closed UTC day').$s.
   'clones '.paint(10,$l->{clones}).' / '.paint(10,$l->{clone_uniques}.' unique').$s.
   'views '.paint(10,$l->{views}).' / '.paint(10,$l->{view_uniques}.' unique'));
  if($l->{previous_date}){irc_msg($net,$r,icon('stats').' '.paint(11,bold('Since previous closed day')).$s.paint(14,$l->{previous_date}).$s.
   'clones '.paint($l->{clone_delta}>0?3:$l->{clone_delta}<0?8:14,$sign->($l->{clone_delta})).' / unique '.paint($l->{clone_unique_delta}>0?3:$l->{clone_unique_delta}<0?8:14,$sign->($l->{clone_unique_delta})).$s.
   'refreshed '.paint(14,$l->{refreshed_at}?age($l->{refreshed_at}):'time unknown'))}
  return
 }
 if($cmd eq'history'){
  my$h=traffic_history_summary();
  if(!$h->{days}){irc_msg($net,$r,icon('stats').' '.paint(14,bold('Traffic history')).$s.'no daily snapshots cached yet');return}
  irc_msg($net,$r,icon('stats').' '.paint(11,bold('Traffic history')).$s.
   paint(10,$h->{days}.' daily snapshot'.($h->{days}==1?'':'s')).$s.paint(14,$h->{from}.' → '.$h->{to}).$s.
   'retention '.paint(10,$h->{retention_days}.' days').$s.paint(14,'14d totals stay exact GitHub aggregates'));
  return
 }
 if($cmd eq'problems'){
  my$h=health_report();my@f=current_ci_health_failures();my$q=queue_snapshot();my@bt=broadcast_target_snapshot($q);my@p=@{$h->{issues}||[]};
  push@p,scalar(@f).' health-impacting CI failure'.(@f==1?'':'s') if@f;
  for my$b(@bt){push@p,$b->{label}.' '.$b->{channel}.' has '.$b->{pending}.' pending' if$b->{pending}}
  if(!@p){irc_msg($net,$r,icon('health').' '.paint(3,bold('Problems')).$s.'none · everything currently looks healthy');return}
  irc_msg($net,$r,icon('health').' '.paint(8,bold('Problems')).$s.scalar(@p).' item'.(@p==1?'':'s'));
  splice@p,6 if@p>6;for my$p(@p){irc_msg($net,$r,paint(8,'•').' '.irc_short($p,300))}
  return
 }
 if($cmd eq'audience'||$cmd eq'uniques'){
  my$a=traffic_audience_summary();
  if(!$STATE{last_traffic_ok}){irc_msg($net,$r,icon('stats').' '.paint(14,bold('Audience')).$s.'traffic data not cached yet');return}
  irc_msg($net,$r,icon('stats').' '.paint(11,bold('Audience · exact GitHub 14d')).$s.
   'clones '.paint(10,$a->{clones}).' / '.paint(10,$a->{clone_uniques}.' unique cloners').$s.
   'views '.paint(10,$a->{views}).' / '.paint(10,$a->{view_uniques}.' unique visitors'));
  irc_msg($net,$r,icon('stats').' '.paint(11,bold('Today')).$s.
   'clones '.paint(10,$a->{today_clones}).' / '.paint(10,$a->{today_clone_uniques}.' unique').$s.
   'views '.paint(10,$a->{today_views}).' / '.paint(10,$a->{today_view_uniques}.' unique').$s.
   'updated '.paint(14,$a->{last_ok}?age($a->{last_ok}):'never'));
  irc_msg($net,$r,icon('stats').' '.paint(11,bold('Audience depth')).$s.
   'clones / cloner '.paint(10,traffic_num($a->{clones_per_unique},2)).$s.
   'views / visitor '.paint(10,traffic_num($a->{views_per_unique},2)).$s.
   'daily unique avg '.paint(10,traffic_num($a->{avg_daily_clone_uniques},1).' cloners / '.traffic_num($a->{avg_daily_view_uniques},1).' visitors'));
  irc_msg($net,$r,paint(14,'Unique cloners/visitors are GitHub aggregate metrics; raw visitor IP addresses are not exposed.'));
  return
 }
 if($cmd eq'trend'){
  my$a=traffic_audience_summary();my$ct=traffic_recent_trend('clones');my$vt=traffic_recent_trend('views');
  my$cu=traffic_recent_trend('clone_uniques');my$vu=traffic_recent_trend('view_uniques');
  irc_msg($net,$r,icon('stats').' '.paint(11,bold('Traffic trend')).$s.
   'clones today '.paint(10,$ct->{current}).' '.paint($ct->{delta}>0?3:$ct->{delta}<0?8:14,($ct->{delta}>0?'+':'').$ct->{delta}).' vs previous'.$s.
   'views today '.paint(10,$vt->{current}).' '.paint($vt->{delta}>0?3:$vt->{delta}<0?8:14,($vt->{delta}>0?'+':'').$vt->{delta}).' vs previous');
  irc_msg($net,$r,icon('stats').' '.paint(11,bold('Unique audience trend')).$s.
   'cloners '.paint(10,$cu->{current}).' '.paint($cu->{delta}>0?3:$cu->{delta}<0?8:14,($cu->{delta}>0?'+':'').$cu->{delta}).$s.
   'visitors '.paint(10,$vu->{current}).' '.paint($vu->{delta}>0?3:$vu->{delta}<0?8:14,($vu->{delta}>0?'+':'').$vu->{delta}).$s.
   paint(14,'daily GitHub uniques, not IP addresses'));
  irc_msg($net,$r,icon('stats').' '.paint(11,bold('14d efficiency')).$s.
   'clones / unique cloner '.paint(10,traffic_num($a->{clones_per_unique},2)).$s.
   'views / unique visitor '.paint(10,traffic_num($a->{views_per_unique},2)).$s.
   'avg/day '.paint(10,traffic_num($a->{avg_clones},1).' clones / '.traffic_num($a->{avg_views},1).' views'));
  return
 }
 if($cmd eq'week'||$cmd eq'compare'){
  my$x=traffic_period_comparison(7);my$c=$x->{current};my$p=$x->{previous};
  if(!$c->{days_reported}){irc_msg($net,$r,icon('stats').' '.paint(14,bold('7-day comparison')).$s.'traffic data not cached yet');return}
  my$fmt=sub{my($z)=@_;my$sign=$z->{delta}>0?'+':'';traffic_num($z->{current},1).' ('.$sign.traffic_num($z->{delta},1).', '.$sign.traffic_num($z->{pct},1).'%)'};
  irc_msg($net,$r,icon('stats').' '.paint(11,bold('Last 7d vs previous 7d')).$s.
   'clones '.paint(10,$fmt->($x->{changes}{clones})).$s.'views '.paint(10,$fmt->($x->{changes}{views})).$s.
   paint(14,$c->{days_reported}.'/'.$p->{days_reported}.' reported days'));
  irc_msg($net,$r,icon('stats').' '.paint(11,bold('Daily unique average')).$s.
   'cloners '.paint(10,$fmt->($x->{changes}{avg_daily_clone_uniques})).$s.
   'visitors '.paint(10,$fmt->($x->{changes}{avg_daily_view_uniques})).$s.
   paint(14,'daily GitHub aggregates'));
  return
 }
 if($cmd eq'peaks'){
  my$p=traffic_peak_summary();
  if(!%{$p->{clones}}){irc_msg($net,$r,icon('stats').' '.paint(14,bold('Traffic peaks')).$s.'traffic data not cached yet');return}
  my$date=sub{substr(clean($_[0]{date}||''),0,10)||'?'};
  irc_msg($net,$r,icon('stats').' '.paint(11,bold('Clone peaks · 14d')).$s.
   'total '.paint(10,int($p->{clones}{clones}||0)).' on '.paint(14,$date->($p->{clones})).$s.
   'unique '.paint(10,int($p->{clone_uniques}{clone_uniques}||0)).' on '.paint(14,$date->($p->{clone_uniques})));
  irc_msg($net,$r,icon('stats').' '.paint(11,bold('Visitor peaks · 14d')).$s.
   'views '.paint(10,int($p->{views}{views}||0)).' on '.paint(14,$date->($p->{views})).$s.
   'unique '.paint(10,int($p->{view_uniques}{view_uniques}||0)).' on '.paint(14,$date->($p->{view_uniques})));
  return
 }
 if($cmd eq'freshness'){
  irc_msg($net,$r,icon('time').' '.paint(11,bold('Source freshness')).$s.
   'webhook '.paint(10,$STATE{last_hook_ok}?age($STATE{last_hook_ok}):'never').$s.
   'events '.paint(10,$RUN{last_api_ok}?age($RUN{last_api_ok}):'never').$s.
   'CI '.paint(10,$STATE{last_actions_ok}?age($STATE{last_actions_ok}):'never').$s.
   'traffic '.paint(10,$STATE{last_traffic_ok}?age($STATE{last_traffic_ok}):'never').$s.
   'portfolio '.paint(10,$STATE{last_account_ok}?age($STATE{last_account_ok}):'never').$s.
   'RSS '.paint(10,$STATE{last_rss_ok}?age($STATE{last_rss_ok}):'never'));
  return
 }
 if($cmd eq'top'){
  my@refs=traffic_top('referrers');my@paths=traffic_top('paths');
  my$tr=@refs?$refs[0]:undef;my$tp=@paths?$paths[0]:undef;
  irc_msg($net,$r,icon('stats').' '.paint(11,bold('Top traffic · 14d')).$s.
   'referrer '.($tr?paint(10,irc_short($tr->{referrer}||'direct',65)).' '.int($tr->{count}||0).' / '.int($tr->{uniques}||0).' unique':paint(14,'n/a')).$s.
   'path '.($tp?paint(10,irc_short($tp->{path}||'/',65)).' '.int($tp->{count}||0).' / '.int($tp->{uniques}||0).' unique':paint(14,'n/a')));
  return
 }
 if($cmd eq'dashboard'){
  if($CFG{dashboard_public_url}ne''){irc_msg($net,$r,icon('api').' '.paint(11,bold('Live dashboard')).$s.paint(10,$CFG{dashboard_public_url}));return}
  irc_msg($net,$r,icon('api').' '.paint(14,bold('Live dashboard')).$s.'public URL not configured · set '.paint(10,'DASHBOARD_PUBLIC_URL'));
  return
 }
 if($cmd eq'state'){
  my$st=state_status();my$p=$st->{primary};my$b=$st->{backup};
  irc_msg($net,$r,icon('shield').' '.paint(11,bold('Persistent state')).$s.'primary '.paint($p eq'ok'?3:$p eq'missing'?14:4,uc($p)).$s.'backup '.paint($b eq'ok'?3:$b eq'missing'?14:4,uc($b)).$s.'loaded '.paint(10,$st->{loaded_from}).$s.'last save '.paint(14,$st->{last_saved}?age($st->{last_saved}):'never').$s.'backups '.paint(10,$STATS{state_backups}).' / recoveries '.paint($STATS{state_recoveries}?8:3,$STATS{state_recoveries}).' / errors '.paint($STATS{state_save_errors}?4:3,$STATS{state_save_errors}));
  return
 }
 if($cmd eq'alerts'){
  my$h=health_report();irc_msg($net,$r,icon('health').' '.paint(11,bold('Operational alerts')).$s.($CFG{ops_alerts}?paint(3,'ON'):paint(14,'OFF')).$s.'health '.paint($h->{status} eq 'ok'?3:8,uc($h->{status})).$s.'debounce '.paint(10,$CFG{ops_debounce}.'s').$s.'degraded '.paint(10,$STATS{ops_degraded_alerts}).' / recovered '.paint(10,$STATS{ops_recovery_alerts}));
  return
 }
 if($cmd eq'recent'){
  my@h=recent_history($CFG{history_show});
  if(!@h){irc_msg($net,$r,icon('latest').' '.paint(14,'No activity history yet'));return}
  irc_msg($net,$r,icon('latest').' '.paint(11,bold('Recent activity')).$s.scalar(@h).' latest');
  for my$h(@h){
   my$when=$h->{at}?age($h->{at}):'time unknown';
   irc_msg($net,$r,paint(14,'['.uc($h->{source}||'event').' '.$when.']').' '.irc_short($h->{text},260));
  }
  return
 }
 if($cmd eq'queue'){
  my$q=queue_snapshot();my$old=$q->{oldest_at}?age($q->{oldest_at}):'none';
  irc_msg($net,$r,icon('queue').' '.paint(11,bold('Delivery queue')).$s.'total '.paint($q->{total}?8:3,$q->{total}).$s.'oldest '.paint(14,$old).$s.'remaining '.$q->{obligations}.$s.'partial events '.$q->{partial_events}.$s.'dropped '.paint($STATS{queue_dropped}?4:3,$STATS{queue_dropped}).' / partial '.paint(14,$STATS{queue_partial_dropped}));
  my@parts;for my$t(enabled_targets()){my$row=$q->{by_target}{$t->{id}};my$c=channel_config($t->{net},$t->{channel});my$st=$c&&$c->{joined}?paint(3,'ON'):$t->{net}{up}?paint(8,'WAIT'):paint(4,'OFF');push@parts,$t->{net}{label}.' '.paint(10,$t->{channel}).' '.$st.' pending '.paint($row->{pending}?8:3,$row->{pending}).' oldest '.paint($row->{overdue}?4:14,$row->{oldest_at}?age($row->{oldest_at}):'none')}
  while(@parts){irc_msg($net,$r,join($s,splice(@parts,0,2)))}
  return
 }
 if($cmd eq'last'){
  if($STATE{last_event_text}){my$src=uc($STATE{last_event_source}||'legacy');my$when=$STATE{last_event_at}?$s.paint(14,age($STATE{last_event_at})) :'';
   irc_msg($net,$r,icon('latest').' '.paint(6,bold('Latest')).' '.paint(14,"[$src]").$when.$s.$STATE{last_event_text})
  }else{irc_msg($net,$r,icon('latest').' '.paint(14,'No public activity cached yet'))}
  return
 }
 if($cmd eq'rate'){my$rest=github_rest_allowed()?paint(3,'REST ready'):paint(8,'REST paused '.rate_resume_text());irc_msg($net,$r,icon('rate').' '.tag().' API'.$s.'quota '.paint(10,"$RUN{rate_remaining}/$RUN{rate_limit}").$s.$rest.$s.'reset '.paint(10,reset_text()).$s.'last OK '.paint(3,age($RUN{last_api_ok})).$s.'events poll '.paint(6,maxn($CFG{reconcile},$RUN{poll_min}).'s').$s.'CI '.paint(6,actions_delay().'s'));return}
 if($cmd eq'traffic'){
  my$t=traffic_summary_data();my$st=traffic_state();
  if($st eq'off'){irc_msg($net,$r,icon('stats').' '.paint(14,bold('GitHub Traffic')).$s.'disabled');return}
  if($st eq'needs_token'){irc_msg($net,$r,icon('stats').' '.paint(8,bold('GitHub Traffic')).$s.'token with repository traffic permission required');return}
  if(!$STATE{last_traffic_ok}){irc_msg($net,$r,icon('stats').' '.paint($st eq'error'?4:8,bold('GitHub Traffic')).$s.uc($st).($RUN{traffic_error}?$s.irc_short($RUN{traffic_error},120):''));return}
  my$ct=traffic_recent_trend('clones');my$vt=traffic_recent_trend('views');
  irc_msg($net,$r,icon('stats').' '.paint(11,bold('GitHub Traffic · 14d')).$s.
   'clones '.paint(10,$t->{clones}).' / unique '.paint(10,$t->{clone_uniques}).$s.
   'views '.paint(10,$t->{views}).' / unique '.paint(10,$t->{view_uniques}).$s.
   'avg/day '.paint(6,traffic_num($t->{avg_clones},1).' clones / '.traffic_num($t->{avg_views},1).' views').$s.
   'updated '.paint(14,age($t->{last_ok})));
  irc_msg($net,$r,icon('stats').' '.paint(11,bold('Traffic today')).$s.
   'clones '.paint(10,$ct->{current}.' / '.int($t->{last_clone}{uniques}||0).' unique').' '.paint($ct->{delta}>0?3:$ct->{delta}<0?8:14,($ct->{delta}>0?'+':'').$ct->{delta}.' vs previous').$s.
   'views '.paint(10,$vt->{current}.' / '.int($t->{last_view}{uniques}||0).' unique').' '.paint($vt->{delta}>0?3:$vt->{delta}<0?8:14,($vt->{delta}>0?'+':'').$vt->{delta}.' vs previous').($ct->{date}?$s.paint(14,$ct->{date}):''));
  my$bc=$t->{best_clone};my$bv=$t->{best_view};
  irc_msg($net,$r,icon('stats').' '.paint(11,bold('Traffic peaks')).$s.
   'best clones '.paint(10,int($bc->{count}||0)).' / '.paint(10,int($bc->{uniques}||0).' unique').' '.paint(14,substr(clean($bc->{timestamp}||'?'),0,10)).$s.
   'best views '.paint(10,int($bv->{count}||0)).' / '.paint(10,int($bv->{uniques}||0).' unique').' '.paint(14,substr(clean($bv->{timestamp}||'?'),0,10)));
  return
 }
 if($cmd eq'referrers'){
  my@x=traffic_top('referrers');if(!@x){irc_msg($net,$r,icon('stats').' '.paint(14,'No GitHub referrer data cached'));return}
  irc_msg($net,$r,icon('stats').' '.paint(11,bold('Top referrers · 14d')).$s.join($s,map{paint(10,irc_short($_->{referrer}||'direct',45)).' '.int($_->{count}||0).' / '.int($_->{uniques}||0).' unique'}@x));return
 }
 if($cmd eq'paths'){
  my@x=traffic_top('paths');if(!@x){irc_msg($net,$r,icon('stats').' '.paint(14,'No GitHub path data cached'));return}
  irc_msg($net,$r,icon('stats').' '.paint(11,bold('Top paths · 14d')).$s.join($s,map{paint(10,irc_short($_->{path}||'/',55)).' '.int($_->{count}||0).' / '.int($_->{uniques}||0).' unique'}@x));return
 }
 if($cmd eq'broadcast'){
  my$q=queue_snapshot();my@b=broadcast_target_snapshot($q);
  irc_msg($net,$r,icon('events').' '.paint(11,bold('Broadcast fan-out')).$s.
   'targets '.paint(10,scalar(@b)).$s.'queued events '.paint($q->{total}?8:3,$q->{total}).$s.
   'enqueued '.paint(10,$STATS{broadcast_enqueued}).' / complete '.paint(3,$STATS{broadcast_completed}).$s.
   'delivery failures '.paint($STATS{broadcast_delivery_failures}?4:3,$STATS{broadcast_delivery_failures}));
  my@parts;
  for my$b(@b){
   my$state=$b->{joined}?paint(3,'ON'):$b->{online}?paint(8,'WAIT'):paint(4,'OFF');
   push@parts,$b->{label}.' '.paint(10,$b->{channel}).' '.$state.' sent '.paint(10,$b->{sent}).' pending '.paint($b->{pending}?8:3,$b->{pending}).' last '.paint(14,$b->{last_at}?age($b->{last_at}):'never');
  }
  while(@parts){irc_msg($net,$r,join($s,splice(@parts,0,2)))}
  my$h=@{$STATE{broadcast_history}}?$STATE{broadcast_history}[-1]:undef;
  if($h){my$total=scalar keys%{$h->{targets}||{}};my$done=scalar grep{$_}values%{$h->{targets}||{}};irc_msg($net,$r,paint(14,'last '.($h->{id}||'?')).$s.paint($done==$total?3:8,"delivered $done/$total").$s.irc_short($h->{text}||'',180))}
  return
 }
 if($cmd eq'stats'){
  my$aud=traffic_audience_summary();
  irc_msg($net,$r,icon('stats').' '.paint(11,bold('Repository audience · 14d')).$s.
   'clones '.paint(10,$aud->{clones}).' / '.paint(10,$aud->{clone_uniques}.' unique cloners').$s.
   'views '.paint(10,$aud->{views}).' / '.paint(10,$aud->{view_uniques}.' unique visitors').$s.
   'today '.paint(10,$aud->{today_clones}.' clones / '.$aud->{today_clone_uniques}.' unique · '.$aud->{today_views}.' views / '.$aud->{today_view_uniques}.' unique'));
  irc_msg($net,$r,icon('webhook').' '.paint(11,bold('Webhook')).$s.'received '.paint(10,$STATS{hook_received}).$s.'valid '.paint(3,$STATS{hook_valid}).$s.'sent '.paint(3,$STATS{hook_sent}).$s.'dupes '.paint(14,$STATS{hook_dupe}).$s.'rejected '.paint($STATS{hook_invalid}?4:3,$STATS{hook_invalid}).$s.'sig/hdr/json/repo '.paint(14,join('/',@STATS{qw(hook_bad_signature hook_missing_headers hook_bad_json hook_wrong_repo)})));
  irc_msg($net,$r,icon('refresh').' '.paint(11,bold('GitHub events')).$s.'polls '.paint(10,$STATS{poll_runs}).$s.'pages '.paint(10,$STATS{poll_pages}).$s.'new '.paint(3,$STATS{poll_new}).$s.'sent '.paint(3,$STATS{poll_sent}).$s.'commit subjects '.paint(10,$STATS{push_enriched}.'/'.$STATS{push_enrich_requests}).$s.'enrich errors/skips '.paint(($STATS{push_enrich_errors}?4:14),$STATS{push_enrich_errors}.'/'.$STATS{push_enrich_skipped}).$s.'304 '.paint(14,$STATS{poll_not_modified}).$s.'gaps '.paint($STATS{poll_gap}?8:3,$STATS{poll_gap}).$s.'errors '.paint($STATS{poll_errors}?4:3,$STATS{poll_errors}));
  irc_msg($net,$r,icon('ci').' '.paint(11,bold('GitHub Actions')).$s.'polls '.paint(10,$STATS{actions_polls}).$s.'pages '.paint(10,$STATS{actions_pages}).$s.'new '.paint(3,$STATS{actions_new}).$s.'fail '.paint($STATS{actions_failures}?4:3,$STATS{actions_failures}).$s.'recovered '.paint(3,$STATS{actions_recoveries}).$s.'slow '.paint(14,$STATS{actions_slow_alerts}).$s.'flaky '.paint(14,$STATS{actions_flaky_alerts}).$s.'sent '.paint(3,$STATS{actions_sent}).$s.'enrich skip '.paint(14,$STATS{actions_enrich_skipped}).$s.'304 '.paint(14,$STATS{actions_not_modified}).$s.'gaps '.paint($STATS{actions_gap}?8:3,$STATS{actions_gap}).$s.'errors '.paint($STATS{actions_errors}?4:3,$STATS{actions_errors}));
  irc_msg($net,$r,icon('stats').' '.paint(11,bold('GitHub Traffic')).$s.'state '.paint(traffic_state()eq'online'?3:traffic_state()eq'error'?4:8,uc(traffic_state())).$s.'cycles '.paint(10,$STATS{traffic_cycles}).$s.'requests '.paint(10,$STATS{traffic_requests}).$s.'403 '.paint($STATS{traffic_forbidden}?8:3,$STATS{traffic_forbidden}).$s.'errors '.paint($STATS{traffic_errors}?4:3,$STATS{traffic_errors}).$s.'last '.paint(14,$STATE{last_traffic_ok}?age($STATE{last_traffic_ok}):'never'));
  my$pa=account_summary();irc_msg($net,$r,icon('repo').' '.paint(11,bold($CFG{account}.' public portfolio')).$s.'state '.paint(account_state()eq'online'?3:account_state()eq'error'?4:8,uc(account_state())).$s.'repos '.paint(10,$pa->{repositories}).$s.'stars '.paint(10,$pa->{stars}).$s.'polls/pages '.paint(14,$STATS{account_polls}.'/'.$STATS{account_pages}).$s.'304 '.paint(14,$STATS{account_not_modified}).$s.'errors '.paint($STATS{account_errors}?4:3,$STATS{account_errors}).$s.'last '.paint(14,$STATE{last_account_ok}?age($STATE{last_account_ok}):'never'));
  irc_msg($net,$r,icon('events').' '.paint(11,bold('Broadcast')).$s.'enqueued '.paint(10,$STATS{broadcast_enqueued}).$s.'complete '.paint(3,$STATS{broadcast_completed}).$s.'attempts '.paint(10,$STATS{broadcast_delivery_attempts}).$s.'failures '.paint($STATS{broadcast_delivery_failures}?4:3,$STATS{broadcast_delivery_failures}).$s.'targets '.paint(10,scalar(enabled_targets())));
  irc_msg($net,$r,icon('forum').' '.paint(11,bold('Forum RSS')).$s.'polls '.paint(10,$STATS{rss_polls}).$s.'new '.paint(3,$STATS{rss_new}).$s.'sent '.paint(3,$STATS{rss_sent}).$s.'304 '.paint(14,$STATS{rss_not_modified}).$s.'same '.paint(14,$STATS{rss_unchanged}).$s.'errors '.paint($STATS{rss_errors}?4:3,$STATS{rss_errors}).$s.'queue '.paint(@{$STATE{pending}}?8:3,scalar@{$STATE{pending}}));
  return
 }
 if($cmd eq'rss'){
  my$rs=rss_state();my$st=paint(state_color_num($rs),bold(uc($rs)));my$last=$STATE{last_rss_ok}?paint(3,age($STATE{last_rss_ok})):paint(14,'never');
  my$title=$STATE{last_rss_title}?paint(10,irc_short($STATE{last_rss_title},80)):paint(14,'no item cached');
  irc_msg($net,$r,icon('forum').' '.paint(11,bold('Forum RSS')).$s.$st.$s.'url '.paint(10,$CFG{rss_url}).$s.'every '.paint(6,$CFG{rss_interval}.'s').$s.'last OK '.$last.$s.'latest '.$title);return
 }
 if($cmd eq'webhook'){
  my$ws=webhook_state();my$st=paint(state_color_num($ws),bold(uc($ws)));my$seen=$STATE{last_hook_ok}?paint(3,age($STATE{last_hook_ok})).' '.paint(10,$STATE{last_hook_event}):paint(14,'not seen yet');
  my$sig=$CFG{hook_secret}eq''?paint(14,'POST disabled'):$STATE{last_hook_ok}?paint(3,'HMAC-SHA256 verified'):paint(8,'HMAC-SHA256 ready');
  my$rej=$STATS{hook_invalid}?paint(4,$STATS{hook_invalid}.' rejected').' '.paint(14,'sig '.$STATS{hook_bad_signature}.' hdr '.$STATS{hook_missing_headers}.' json '.$STATS{hook_bad_json}.' repo '.$STATS{hook_wrong_repo}):paint(3,'no rejected signed requests');
  my$lastrej=$STATE{last_hook_reject_at}?$s.'last reject '.paint(14,age($STATE{last_hook_reject_at}).' '.$STATE{last_hook_reject_reason}):'';
  my$lasthttp=$RUN{http_last_at}?$s.'last HTTP '.paint(14,age($RUN{http_last_at}).' '.$RUN{http_last_method}.' '.$RUN{http_last_path}.' → '.$RUN{http_last_status}):'';
  irc_msg($net,$r,icon('webhook').' '.paint(11,bold('Webhook')).$s.$st.$s.'HTTP '.paint($RUN{listener}?3:4,$RUN{listener}?'LISTENING':'DOWN').$s.'endpoint '.paint(10,hook_status()).$s.'signature '.$sig.$s.'GitHub '.$seen.$s.$rej.$lastrej.$lasthttp);return
 }
 if($cmd eq'networks'){
  my@parts;
  for my$n(enabled_nets()){
   my@c=net_channels($n);my$transport=$n->{tls}?'TLS':'TCP';my$extra='';
   $extra=' SASL '.uc($n->{sasl_state}) if$n->{sasl_account}ne'';
   my$chstate=join(',',map{$_->{name}.($_->{joined}?'[ON]':'[WAIT]')}@c);
   push@parts,$n->{label}.' '.paint($n->{up}?3:4,$n->{up}?'ONLINE':'OFFLINE').' '.paint(10,"$n->{host}:$n->{port} $transport $chstate").$extra.' sent '.paint(10,$STATS{'irc_'.$n->{id}.'_sent'}||0).' RX '.paint(14,age($n->{last_rx}));
  }
  irc_msg($net,$r,paint(11,bold('IRC networks')).$s.join($s,@parts).$s.'heartbeat '.($CFG{irc_idle_ping}?paint(10,$CFG{irc_idle_ping}.'s').' timeout '.paint(10,$CFG{irc_pong_timeout}.'s'):paint(14,'off')).$s.'join retry/reject '.paint(14,$STATS{irc_join_retries}.'/'.$STATS{irc_join_rejects}));
  return
 }
 if($cmd eq'endpoints'){irc_msg($net,$r,icon('api').' '.paint(11,bold('Local HTTP')).$s.'dashboard /'.$s.'live-data ?api=dashboard'.$s.'status /status.json'.$s.'health /healthz'.$s.'live /livez'.$s.'ready /readyz'.$s.'CI reliability /ci.json'.$s.'broadcast /broadcast.json'.$s.'traffic /traffic.json'.$s.'account /account.json'.$s.'metrics '.($CFG{metrics_enabled}?'/metrics':'off').$s.'webhook '.$CFG{hook_path});return}
 if($cmd eq'icons'){irc_msg($net,$r,paint(11,bold('Icons')).$s.'mode '.paint(10,$CFG{icon_mode}).$s.icon('github').' GitHub '.$s.icon('forum').' Forum '.$s.icon('ci').' CI '.$s.icon('health').' OK '.$s.icon('webhook').' hook '.$s.icon('refresh').' poll');return}
 if($cmd eq'events'){irc_msg($net,$r,icon('events').' '.paint(11,bold('Public feed')).$s.'push issues comments PR reviews releases refs stars forks discussions CI failures/recovery optional slow/missing/flaky CI checks deploys pages repo changes'.$s.paint(14,'security alerts intentionally hidden'));return}
 if($cmd eq'portfolio'||$cmd eq'projects'){
  my$a=account_summary();
  if($a->{state}eq'off'){irc_msg($net,$r,icon('repo').' '.paint(14,bold($CFG{account}.' public portfolio')).$s.'disabled');return}
  if(!$a->{last_ok}){irc_msg($net,$r,icon('repo').' '.paint($a->{state}eq'error'?4:8,bold($CFG{account}.' public portfolio')).$s.uc($a->{state}).($a->{error}?$s.irc_short($a->{error},120):''));return}
  my$dt=$a->{trend}{stars}{delta};my$ds=$dt>0?'+'.$dt:"$dt";
  irc_msg($net,$r,icon('repo').' '.paint(11,bold($CFG{account}.' · public portfolio')).$s.
   'repos '.paint(10,$a->{repositories}).' / maintained '.paint(3,$a->{maintained}).$s.
   'active 30d '.paint($a->{active_30d}?3:14,$a->{active_30d}).$s.'stars '.paint(10,$a->{stars}).' ('.paint($dt>0?3:$dt<0?8:14,$ds).')'.$s.
   'forks '.paint(10,$a->{forks}).$s.'open issues '.paint($a->{open_issues}?8:3,$a->{open_issues}).$s.'stale '.paint($a->{stale}?8:3,$a->{stale}).$s.'updated '.paint(14,age($a->{last_ok})));
  irc_msg($net,$r,paint(11,bold('Public hygiene')).$s.'missing description '.paint($a->{missing_description}?8:3,$a->{missing_description}).$s.'license '.paint($a->{missing_license}?8:3,$a->{missing_license}).$s.'topics '.paint($a->{missing_topics}?8:3,$a->{missing_topics}).$s.'archived '.paint(14,$a->{archived}).$s.paint(14,'owner-only public metadata'));
  return
 }
 if($cmd eq'repos'){
  my$a=account_summary();my@x=@{$a->{recently_pushed}};if(!@x){irc_msg($net,$r,icon('repo').' '.paint(14,'No public '.$CFG{account}.' repository cached yet'));return}
  irc_msg($net,$r,icon('repo').' '.paint(11,bold($CFG{account}.' · recently pushed')).$s.join($s,map{paint(10,$_->{name}).' '.paint(14,iso8601_epoch($_->{pushed_at})?age(iso8601_epoch($_->{pushed_at})):'never').($_->{language}?' · '.$_->{language}:'')}@x));return
 }
 if($cmd eq'stars'){
  my$a=account_summary();my@x=@{$a->{most_starred}};if(!@x){irc_msg($net,$r,icon('repo').' '.paint(14,'No public '.$CFG{account}.' repository cached yet'));return}
  irc_msg($net,$r,icon('repo').' '.paint(11,bold($CFG{account}.' · most starred')).$s.join($s,map{paint(10,$_->{name}).' ★'.int($_->{stars}||0).' · forks '.int($_->{forks}||0)}@x));return
 }
 if($cmd eq'stale'){
  my$a=account_summary();my@x=@{$a->{stale_repositories}};if(!@x){irc_msg($net,$r,icon('repo').' '.paint(3,bold($CFG{account}.' · stale projects')).$s.'none beyond '.$CFG{account_stale_days}.' days');return}
  irc_msg($net,$r,icon('repo').' '.paint(8,bold($CFG{account}.' · stale projects')).$s.join($s,map{paint(10,$_->{name}).' '.paint(14,iso8601_epoch($_->{pushed_at})?age(iso8601_epoch($_->{pushed_at})):'never')}@x));return
 }
 if($cmd eq'changes'){
  my$x=account_change_rows();if(!@$x){irc_msg($net,$r,icon('repo').' '.paint(14,'No '.$CFG{account}.' portfolio change recorded yet'));return}
  irc_msg($net,$r,icon('repo').' '.paint(11,bold($CFG{account}.' · portfolio changes')).$s.join($s,map{paint(14,$_->{at}?age($_->{at}):'time unknown').' '.paint(10,irc_short($_->{text},100))}@$x));return
 }
 if($cmd eq'project'){
  if($arg eq''){irc_msg($net,$r,icon('repo').' usage: '.paint(10,'!github project <name>'));return}
  my($p)=grep{lc($_->{name})eq lc($arg)}@{$STATE{account_repos}};
  if(!$p){irc_msg($net,$r,icon('repo').' '.paint(4,"Unknown public $CFG{account} project '$arg'"));return}
  my$flags=join(', ',grep{length}($p->{archived}?'archived':'',$p->{fork}?'fork':'',$p->{disabled}?'disabled':''));$flags||='maintained';
  irc_msg($net,$r,icon('repo').' '.paint(11,bold($p->{full_name})).$s.paint(10,$flags).$s.'stars '.int($p->{stars}||0).$s.'forks '.int($p->{forks}||0).$s.'issues '.int($p->{open_issues}||0).$s.($p->{language}?$p->{language}.$s:'').'last push '.paint(14,iso8601_epoch($p->{pushed_at})?age(iso8601_epoch($p->{pushed_at})):'never').$s.$p->{html_url});return
 }
 if($cmd eq'repo'||$cmd eq'watch'){
  if(channel_config($net,$to)){
   my$t={net=>$net,channel=>$to};my$p=target_repo_route($t);
   my$selection=$p->{mode}eq'all'?'all watched repositories':$p->{mode}eq'none'?'none':join(', ',@{$p->{repos}});
   irc_msg($net,$r,icon('repo').' '.paint(11,bold('Announcements here')).$s.paint(10,$selection));
  }
  irc_msg($net,$r,icon('repo').' '.paint(11,bold('Watched globally')).$s.join($s,map{paint(10,$_->{name}).(repo_key($_->{name})eq repo_key($REPOS[0]{name})?' '.paint(14,'[primary]'):'')}@REPOS));return
 }
 if($cmd eq'routes'){
  for my$p(@{repo_route_rows()}){
   my$selection=$p->{mode}eq'all'?'all':$p->{mode}eq'none'?'none':join(', ',@{$p->{repos}});
   irc_msg($net,$r,icon('repo').' '.paint(11,$p->{key}).$s.paint(10,$selection));
  }
  return
 }
 if($cmd eq'help'){
  irc_msg($net,$r,icon('github').' '.paint(11,bold(APP_NAME.' · overview')).$s.join(' ',map{paint(10,$_)}qw(pulse now today summary status health problems dashboard recent last)));
  irc_msg($net,$r,icon('ci').' '.paint(11,bold('CI / delivery · ci [on|off] · ci cancelled [on|off]')).$s.join(' ',map{paint(10,$_)}qw(ci reliability slo incidents failures flaky running expected broadcast queue networks schedule)));
  irc_msg($net,$r,icon('stats').' '.paint(11,bold('Traffic')).$s.join(' ',map{paint(10,$_)}qw(snapshot lateststats clones traffic audience uniques trend week compare peaks history top referrers paths)));
  irc_msg($net,$r,icon('repo').' '.paint(11,bold($CFG{account}.' portfolio')).$s.join(' ',map{paint(10,$_)}qw(portfolio repos stars stale changes)).' '.paint(10,'project <name>'));
  irc_msg($net,$r,icon('shield').' '.paint(11,bold('Diagnostics')).$s.join(' ',map{paint(10,$_)}qw(freshness stats webhook auth rate state alerts endpoints icons events repo watch routes)));
  return
 }
 irc_msg($net,$r,icon('generic').' '.paint(4,"Unknown '$cmd'").$s.'try '.paint(10,'!github help'));
}
sub startup_announce {
 my($net)=@_;return unless$net&&$CFG{startup_announce}&&$net->{up};
 my$auth=$RUN{auth_state}eq'verified'&&$RUN{auth_events}eq'ok'?paint(3,'TOKEN VERIFIED').' '.paint(10,$RUN{auth_login}):$RUN{auth_state}eq'rejected'?paint(4,'TOKEN REJECTED').' '.paint(8,'anonymous fallback'):paint(8,auth_short());
 my$msg=icon('auth').' '.paint(11,bold(APP_NAME.' v'.VERSION)).sep().$auth.sep().
  icon('repo').' '.paint(10,scalar(@REPOS).' repositories').sep().
  icon('ci').' CI '.($CFG{actions_enabled}?paint(10,'watching failures'):paint(14,'off')).sep().
  icon('webhook').' '.($CFG{hook_secret}ne''?paint(8,'webhook listening'):paint(14,'webhook POST disabled')).sep().
  icon('forum').' RSS '.($CFG{rss_enabled}?paint(10,$CFG{rss_interval}.'s'):paint(14,'off')).sep().
  'network '.paint(10,$net->{label});
 my$sent=0;
 for my$ch(net_channels($net)){
  next unless$ch->{joined};next if$ch->{startup_sent}||$ch->{startup_pending_until};next if($ch->{send_retry_at}||0)>time;
  my$plain=$ch->{plain_only}?1:0;
  if(irc_msg($net,$ch->{name},$msg,$plain)){$ch->{startup_plain}=$plain;$ch->{startup_pending_until}=time+$CFG{delivery_settle};$sent++}
 }
 $net->{startup_sent}=1 if scalar(grep{$_->{joined}&&!$_->{startup_sent}&&!$_->{startup_pending_until}}net_channels($net))==0;
 $sent;
}

# ── Local status dashboard ───────────────────────────────────────────────────
sub html_escape {
 my($s)=@_;$s//=q{};
 $s=~s/&/&amp;/g;$s=~s/</&lt;/g;$s=~s/>/&gt;/g;$s=~s/"/&quot;/g;$s=~s/'/&#39;/g;
 $s;
}
sub html_linkify {
 my($s)=@_;$s=plain_irc($s//q{});my$out='';
 while($s=~/(.*?)(https?:\/\/[^\s<>"']+)(.*)/s){
  my($pre,$url,$rest)=($1,$2,$3);$out.=html_escape($pre);
  my$eu=html_escape($url);$out.='<a href="'.$eu.'" rel="noopener noreferrer">'.$eu.'</a>';$s=$rest;
 }
 $out.html_escape($s);
}
sub ops_health_key {
 my($h)=@_;return'ok'if$h->{status}eq'ok';'degraded:'.join('|',sort@{$h->{issues}||[]});
}
sub format_ops_alert {
 my($kind,$h)=@_;return icon('health').' '.paint(3,bold('Ops RECOVERED')).' — all monitored sources healthy' if$kind eq'recovered';
 icon('health').' '.paint(4,bold('Ops DEGRADED')).' — '.join('; ',@{$h->{issues}||[]});
}
sub check_ops_alerts {
 return 0 unless$CFG{ops_alerts};my$h=health_report();my$key=ops_health_key($h);my$now=int(time);
 if($STATE{ops_health_key} eq''){$STATE{ops_health_key}=$key;$STATE{ops_health_since}=$now;$STATE{ops_health_alerted}=0;save_state();return 1}
 if($key ne$STATE{ops_health_key}){$STATE{ops_health_key}=$key;$STATE{ops_health_since}=$now;$STATE{ops_health_alerted}=0;save_state();return 1}
 return 0 if$STATE{ops_health_alerted};return 0 if$now-int($STATE{ops_health_since}||$now)<$CFG{ops_debounce};
 if($h->{status}eq'degraded'){
  enqueue(format_ops_alert('degraded',$h),'ops',1);$STATE{ops_health_alerted}=1;$STATE{ops_degraded_announced}=1;$STATS{ops_degraded_alerts}++;save_state();return 1;
 }
 if($STATE{ops_degraded_announced}){
  enqueue(format_ops_alert('recovered',$h),'ops',1);$STATE{ops_health_alerted}=1;$STATE{ops_degraded_announced}=0;$STATS{ops_recovery_alerts}++;save_state();return 1;
 }
 $STATE{ops_health_alerted}=1;save_state();1;
}
sub health_report {
 my@issues;
 push@issues,'EpiKnet offline' if$NET{epiknet}{enabled}&&!$NET{epiknet}{up};
 push@issues,'Libera offline' if$NET{libera}{enabled}&&!$NET{libera}{up};
 push@issues,'Undernet offline' if$NET{undernet}{enabled}&&!$NET{undernet}{up};
 for my$n(enabled_nets()){
  next unless$n->{up};
  for my$ch(net_channels($n)){
   push@issues,$n->{label}.' '.$ch->{name}.' not joined' unless$ch->{joined};
   push@issues,$n->{label}.' '.$ch->{name}.' delivery rejected: '.$ch->{send_error} if$ch->{send_error};
  }
 }
 push@issues,"required IRC target $_ is not configured" for missing_required_targets();
 push@issues,'HTTP listener down' unless$RUN{listener};
 for my$x(repository_status_rows()){
  push@issues,"$x->{name} Events API $x->{events}"if$CFG{poll_enabled}&&$x->{events}=~/^(?:error|limited)$/;
  push@issues,"$x->{name} Actions $x->{actions}"if$CFG{actions_enabled}&&$x->{actions}=~/^(?:error|limited)$/;
 }
 my$r=rss_state();push@issues,"RSS $r" if$CFG{rss_enabled}&&$r eq'error';
 if($CFG{health_queue_age}){
  my $now=int(time);
  # Stable wording keeps the alert debounce key independent of elapsed time.
  push @issues,'queue age threshold reached' if grep {
   queue_age_seconds($_->{created},$now)>=$CFG{health_queue_age}
  } @{$STATE{pending}};
 }
 push@issues,'queue high '.scalar(@{$STATE{pending}}).'/'.MAX_PENDING if@{$STATE{pending}}>=$CFG{health_queue_warn};
 +{status=>@issues?'degraded':'ok',issues=>\@issues};
}
sub rate_resume_text {
 return'ready'if github_rest_allowed();
 my$s=int($RUN{rate_block_until}-time);$s=0 if$s<0;
 $s<60?"${s}s":$s<3600?int(($s+59)/60).'m':int(($s+3599)/3600).'h';
}
sub traffic_dashboard_html {
 my$st=traffic_state();my$s=traffic_summary_data();
 if($st eq'off'){return'<section class="card full"><div class="label">GitHub Traffic</div><div class="small">Traffic statistics disabled.</div></section>'}
 if($st eq'needs_token'){return'<section class="card full traffic-panel"><div class="label">GitHub Traffic · 14 days</div><div class="value warn">TOKEN PERMISSION REQUIRED</div><div class="small">Uses the existing GITHUB_TOKEN. Repository traffic endpoints require suitable repository traffic access.</div></section>'}
 if(!$STATE{last_traffic_ok}){my$d=html_escape($RUN{traffic_error}||'waiting for first traffic refresh');return'<section class="card full traffic-panel"><div class="label">GitHub Traffic · 14 days</div><div class="value '.($st eq'error'?'bad':'warn').'">'.html_escape(uc($st)).'</div><div class="small">'.$d.'</div></section>'}
 my@rows=traffic_daily_rows();my$maxc=1;my$maxv=1;for my$r(@rows){$maxc=$r->{clones}if($r->{clones}||0)>$maxc;$maxv=$r->{views}if($r->{views}||0)>$maxv}
 my$bars='';for my$r(@rows){my$cp=int(100*int($r->{clones}||0)/$maxc);my$vp=int(100*int($r->{views}||0)/$maxv);$cp=4 if$cp>0&&$cp<4;$vp=4 if$vp>0&&$vp<4;$bars.='<div class="traffic-day" title="'.html_escape(($r->{date}||'').' · '.int($r->{clones}||0).' clones · '.int($r->{views}||0).' views').'"><div class="traffic-bar clones" style="height:'.$cp.'%"></div><div class="traffic-bar views" style="height:'.$vp.'%"></div></div>'}
 my$daily='';for my$r(reverse@rows){$daily.='<tr><td>'.html_escape($r->{date}||'').'</td><td>'.int($r->{clones}||0).'</td><td>'.int($r->{clone_uniques}||0).'</td><td>'.int($r->{views}||0).'</td><td>'.int($r->{view_uniques}||0).'</td></tr>'}
 my@refs=traffic_top('referrers');my@paths=traffic_top('paths');
 my$refs=@refs?join('',map{'<div class="traffic-list-row"><span>'.html_escape($_->{referrer}||'direct').'</span><b>'.int($_->{count}||0).' / '.int($_->{uniques}||0).' unique</b></div>'}@refs):'<div class="small">No referrer data.</div>';
 my$paths=@paths?join('',map{'<div class="traffic-list-row"><span>'.html_escape($_->{path}||'/').'</span><b>'.int($_->{count}||0).' / '.int($_->{uniques}||0).' unique</b></div>'}@paths):'<div class="small">No path data.</div>';
 my$bc=ref($s->{best_clone})eq'HASH'?$s->{best_clone}:{};my$bv=ref($s->{best_view})eq'HASH'?$s->{best_view}:{};
 return'<section class="card full traffic-panel"><div class="label">GitHub Traffic · rolling 14 days <span class="source">'.html_escape(age($s->{last_ok})).'</span></div>'.
  '<div class="traffic-kpis">'.
   '<div class="traffic-kpi cyan"><span>Clones</span><b>'.$s->{clones}.'</b><small>'.$s->{clone_uniques}.' unique · '.traffic_num($s->{avg_clones},1).'/day</small></div>'.
   '<div class="traffic-kpi pink"><span>Views</span><b>'.$s->{views}.'</b><small>'.$s->{view_uniques}.' unique · '.traffic_num($s->{avg_views},1).'/day</small></div>'.
   '<div class="traffic-kpi green"><span>Best clone day</span><b>'.int($bc->{count}||0).'</b><small>'.html_escape(substr(clean($bc->{timestamp}||'?'),0,10)).' · '.int($bc->{uniques}||0).' unique</small></div>'.
   '<div class="traffic-kpi yellow"><span>Best view day</span><b>'.int($bv->{count}||0).'</b><small>'.html_escape(substr(clean($bv->{timestamp}||'?'),0,10)).' · '.int($bv->{uniques}||0).' unique</small></div>'.
  '</div><div class="traffic-spark">'.$bars.'</div><div class="traffic-legend"><span><i class="legend-clones"></i> clones</span><span><i class="legend-views"></i> views</span></div>'.
  '<div class="traffic-columns"><div><h3>Top referrers</h3>'.$refs.'</div><div><h3>Top paths</h3>'.$paths.'</div></div>'.
  '<div class="traffic-table-wrap"><table class="traffic-table"><thead><tr><th>Date</th><th>Clones</th><th>Clone uniques</th><th>Views</th><th>View uniques</th></tr></thead><tbody>'.$daily.'</tbody></table></div></section>';
}
sub dashboard_js {
 return <<'JS';
(()=>{
'use strict';

const $=id=>document.getElementById(id);
const esc=value=>String(value??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const num=value=>Number.isFinite(Number(value))?Number(value):0;
const upper=value=>String(value??'').toUpperCase();
const stateClass=value=>{
  const s=String(value??'').toLowerCase();
  if(['online','live','ok','ready','stable','token ok'].includes(s))return'ok';
  if(['error','offline','bad','token bad','auth error','degraded'].includes(s))return'bad';
  if(['off','disabled'].includes(s))return'off';
  return'warn';
};
const rel=ts=>{
  ts=num(ts);if(!ts)return'never';
  let s=Math.max(0,Math.floor(Date.now()/1000-ts));
  if(s<60)return`${s}s ago`;
  if(s<3600)return`${Math.floor(s/60)}m ago`;
  if(s<86400)return`${Math.floor(s/3600)}h ago`;
  return`${Math.floor(s/86400)}d ago`;
};
const duration=seconds=>{
  let s=Math.max(0,Math.floor(num(seconds)));if(!s)return'n/a';
  if(s<60)return`${s}s`;
  if(s<3600)return`${Math.floor(s/60)}m ${s%60}s`;
  if(s<86400)return`${Math.floor(s/3600)}h ${Math.floor((s%3600)/60)}m`;
  return`${Math.floor(s/86400)}d ${Math.floor((s%86400)/3600)}h`;
};
const linkify=text=>{
  text=String(text??'');let out='',last=0;
  const re=/https?:\/\/[^\s<>"']+/g;let m;
  while((m=re.exec(text))){
    out+=esc(text.slice(last,m.index));
    const u=esc(m[0]);out+=`<a href="${u}" rel="noopener noreferrer">${u}</a>`;
    last=m.index+m[0].length;
  }
  return out+esc(text.slice(last));
};
const html=(id,value)=>{const el=$(id);if(el&&el.innerHTML!==value)el.innerHTML=value};
const txt=(id,value)=>{const el=$(id);value=String(value??'');if(el&&el.textContent!==value)el.textContent=value};
const pill=(label,value,cls=stateClass(value))=>`<span class="pill"><span>${esc(label)}</span><b class="${cls}">${esc(value)}</b></span>`;
const statusPill=(label,state)=>pill(label,upper(state),stateClass(state));

let pollMs=3000;
let hiddenMs=20000;
let timeoutMs=4000;
let inFlight=false;
let timer=null;
let failures=0;
let lastSuccess=0;
let selectedRepo=$('repo-select')?.value||'';
let requestEpoch=0;
let activeController=null;

const endpoint=repo=>{
  const u=new URL(window.location.href);
  u.search='';
  u.searchParams.set('api','dashboard');
  if(repo)u.searchParams.set('repo',repo);
  u.hash='';
  return u.toString();
};
const repositoryPath=repo=>{
  const parts=String(repo||'').split('/');
  return parts.length===2&&parts.every(Boolean)?`/repo/${parts.map(encodeURIComponent).join('/')}`:'/';
};
const repositoryFromLocation=()=>{
  const parts=window.location.pathname.split('/').filter(Boolean);
  if(parts.length===3&&parts[0]==='repo'){
    try{return `${decodeURIComponent(parts[1])}/${decodeURIComponent(parts[2])}`}catch(_){return''}
  }
  return new URL(window.location.href).searchParams.get('repo')||'';
};
const configuredRepository=repo=>{
  const options=Array.from($('repo-select')?.options||[]);
  return options.find(x=>x.value.toLowerCase()===String(repo||'').toLowerCase())?.value||'';
};
const repositorySignal=row=>{
  if(!row)return{state:'warn',text:'collecting repository state'};
  const signals=[row.events,row.actions,row.traffic].map(x=>String(x||'waiting').toLowerCase());
  const active=signals.filter(x=>!['off','disabled'].includes(x));
  const failed=num(row.ci_health_failures)>0||active.some(x=>['error','offline','bad'].includes(x));
  const caution=num(row.ci_branch_failures)>0||active.some(x=>!['online','live','ok','ready','stable'].includes(x));
  const state=failed?'bad':caution?'warn':active.length?'ok':'off';
  return{state,text:`Events ${upper(row.events||'waiting')} · CI ${upper(row.actions||'waiting')} · Traffic ${upper(row.traffic||'waiting')}`};
};
function syncRepositoryControls(d,wanted){
  const repos=Array.isArray(d.repos)?d.repos.filter(x=>typeof x==='string'&&x.includes('/')):[];
  const rows=Array.isArray(d.repositories)?d.repositories:[];
  const tablist=$('repo-tabs');
  if(tablist){
    const current=Array.from(tablist.querySelectorAll('.repo-tab')).map(x=>x.dataset.repo||'');
    if(current.length!==repos.length||repos.some((x,i)=>x!==current[i])){
      tablist.replaceChildren(...repos.map(repo=>{
        const parts=repo.split('/'),button=document.createElement('button');
        button.type='button';button.className='repo-tab';button.dataset.repo=repo;
        const dot=document.createElement('i');dot.className='repo-tab-dot';dot.setAttribute('aria-hidden','true');
        const label=document.createElement('span');label.className='repo-tab-label';label.textContent=parts.slice(1).join('/')||repo;
        const owner=document.createElement('small');owner.textContent=parts[0]||'';
        button.append(dot,label,owner);
        if(repo.toLowerCase()===String(d.primary_repo||d.repo||'').toLowerCase()){
          const primary=document.createElement('b');primary.className='repo-primary-mark';primary.textContent='PRIMARY';button.append(primary);
        }
        return button;
      }));
    }
    Array.from(tablist.querySelectorAll('.repo-tab')).forEach(button=>{
      const active=button.dataset.repo.toLowerCase()===String(wanted||'').toLowerCase();
      const row=rows.find(x=>String(x.name||'').toLowerCase()===button.dataset.repo.toLowerCase());
      const signal=repositorySignal(row),dot=button.querySelector('.repo-tab-dot');
      button.classList.toggle('active',active);button.setAttribute('aria-pressed',active?'true':'false');
      button.title=`${button.dataset.repo} · ${signal.text}`;
      if(dot)dot.className=`repo-tab-dot ${signal.state}`;
    });
  }
  const selectedRow=rows.find(x=>String(x.name||'').toLowerCase()===String(wanted||'').toLowerCase());
  const signal=repositorySignal(selectedRow),dot=$('repo-context-dot');
  if(dot)dot.className=`repo-context-dot ${signal.state}`;
  txt('repo-context-health',signal.text);
  const index=Math.max(0,repos.findIndex(x=>x.toLowerCase()===String(wanted||'').toLowerCase()));
  txt('repo-count',`${repos.length} watched · ${repos.length?index+1:0}/${repos.length}`);
  const permalink=$('repo-permalink');if(permalink)permalink.href=repositoryPath(wanted);
}
function syncRepositorySelector(d){
  const select=$('repo-select');if(!select)return;
  const repos=Array.isArray(d.repos)?d.repos.filter(x=>typeof x==='string'&&x.includes('/')):[];
  const current=Array.from(select.options).map(x=>x.value);
  if(repos.length&&(current.length!==repos.length||repos.some((x,i)=>x!==current[i]))){
    select.replaceChildren(...repos.map(repo=>{const option=document.createElement('option');option.value=repo;option.textContent=repo;return option}));
  }
  const wanted=configuredRepository(d.selected_repo||d.repo||selectedRepo)||select.options[0]?.value||'';
  selectedRepo=wanted;select.value=wanted;
  syncRepositoryControls(d,wanted);
  txt('traffic-repo',wanted);txt('ci-repo',wanted);
  const link=$('repo-link');if(link)link.href=`https://github.com/${wanted.split('/').map(encodeURIComponent).join('/')}`;
  document.title=`IRC GitWatch ${d.version||'?'} · ${wanted}`;
}

const setLive=(state,detail)=>{
  const el=$('live-badge');if(!el)return;
  el.textContent=detail;el.className=state;
  $('live-wrap').dataset.state=state;
  $('live-wrap').title=detail+(lastSuccess?' · Last success '+new Date(lastSuccess).toLocaleTimeString():'');
};

let chartRange=14;
let lastDashboard=null;
const svgNS='http://www.w3.org/2000/svg';
const svgEl=(name,attrs={})=>{const n=document.createElementNS(svgNS,name);Object.entries(attrs).forEach(([k,v])=>n.setAttribute(k,v));return n};
function chartRows(d){const rows=Array.isArray(d.github_traffic?.daily)?d.github_traffic.daily:[];return rows.slice(-Math.max(1,chartRange))}
function renderChart(d){
  $('chart-tooltip').style.display='none';
  const svg=$('traffic-chart');if(!svg)return;const rows=chartRows(d);svg.textContent="";
  if(!rows.length){const t=svgEl('text',{x:'50%',y:'50%','text-anchor':'middle',class:'chart-axis'});t.textContent='No traffic data';svg.appendChild(t);return}
  const W=Math.max(250,Math.round(svg.getBoundingClientRect().width)||1000),H=238,pad={l:42,r:18,t:10,b:28},iw=W-pad.l-pad.r,ih=H-pad.t-pad.b;
  svg.setAttribute('viewBox',`0 0 ${W} ${H}`);
  const maxY=Math.max(1,...rows.flatMap(x=>[num(x.clones),num(x.views)]));
  const x=i=>pad.l+(rows.length===1?iw/2:iw*i/(rows.length-1));const y=v=>pad.t+ih-(num(v)/maxY)*ih;
  const defs=svgEl('defs');
  const g1=svgEl('linearGradient',{id:'cloneArea',x1:'0',y1:'0',x2:'0',y2:'1'});g1.append(svgEl('stop',{offset:'0%','stop-color':'#5794f2','stop-opacity':'.55'}),svgEl('stop',{offset:'100%','stop-color':'#5794f2','stop-opacity':'0'}));
  const g2=svgEl('linearGradient',{id:'viewArea',x1:'0',y1:'0',x2:'0',y2:'1'});g2.append(svgEl('stop',{offset:'0%','stop-color':'#56d2c9','stop-opacity':'.42'}),svgEl('stop',{offset:'100%','stop-color':'#56d2c9','stop-opacity':'0'}));defs.append(g1,g2);svg.appendChild(defs);
  for(let i=0;i<=4;i++){const yy=pad.t+ih*i/4;svg.appendChild(svgEl('line',{x1:pad.l,y1:yy,x2:W-pad.r,y2:yy,class:'chart-grid'}));const label=svgEl('text',{x:pad.l-8,y:yy+3,'text-anchor':'end',class:'chart-axis'});label.textContent=Math.round(maxY*(1-i/4));svg.appendChild(label)}
  const points=field=>rows.map((r,i)=>[x(i),y(r[field])]);const path=pts=>pts.map((q,i)=>(i?'L':'M')+q[0].toFixed(1)+' '+q[1].toFixed(1)).join(' ');const area=pts=>`${path(pts)} L ${pts[pts.length-1][0].toFixed(1)} ${(pad.t+ih).toFixed(1)} L ${pts[0][0].toFixed(1)} ${(pad.t+ih).toFixed(1)} Z`;
  const cp=points('clones'),vp=points('views');svg.appendChild(svgEl('path',{d:area(cp),class:'chart-area-clones'}));svg.appendChild(svgEl('path',{d:area(vp),class:'chart-area-views'}));svg.appendChild(svgEl('path',{d:path(cp),class:'chart-line-clones'}));svg.appendChild(svgEl('path',{d:path(vp),class:'chart-line-views'}));
  const tip=$('chart-tooltip');const showTip=(ev,row)=>{if(!tip)return;tip.innerHTML=`<b>${esc(row.date||'')}</b><br>Clones ${num(row.clones)} · unique ${num(row.clone_uniques)}<br>Views ${num(row.views)} · unique ${num(row.view_uniques)}`;placeTooltip(tip,ev)};const hideTip=()=>{if(tip)tip.style.display='none'};
  rows.forEach((row,i)=>{const hit=dayHit(i,rows,x,pad,iw,ih);hit.addEventListener('mousemove',ev=>showTip(ev,row));hit.addEventListener('mouseleave',hideTip);svg.appendChild(hit);svg.append(svgEl('circle',{cx:x(i),cy:y(row.clones),r:3,fill:'#5794f2',class:'chart-dot'}),svgEl('circle',{cx:x(i),cy:y(row.views),r:3,fill:'#56d2c9',class:'chart-dot'}));if(i===0||i===rows.length-1||(rows.length<=7&&iw>=rows.length*54)){const label=svgEl('text',{x:x(i),y:H-7,'text-anchor':i===0?'start':i===rows.length-1?'end':'middle',class:'chart-axis'});label.textContent=String(row.date||'').slice(5);svg.appendChild(label)}});
  const retained=num(d.github_traffic?.history?.days);txt('chart-updated',`updated ${d.last_traffic_ok?rel(d.last_traffic_ok):'never'} · ${retained}d retained · UTC`);
}

function renderUniqueChart(d){
  $('unique-chart-tooltip').style.display='none';
  const svg=$('unique-chart');if(!svg)return;
  const rows=chartRows(d);svg.textContent="";
  if(!rows.length){const t=svgEl('text',{x:'50%',y:'50%','text-anchor':'middle',class:'chart-axis'});t.textContent='No unique audience data';svg.appendChild(t);return}
  const W=Math.max(250,Math.round(svg.getBoundingClientRect().width)||600),H=238,pad={l:36,r:14,t:10,b:28},iw=W-pad.l-pad.r,ih=H-pad.t-pad.b;
  svg.setAttribute('viewBox',`0 0 ${W} ${H}`);
  const maxY=Math.max(1,...rows.flatMap(x=>[num(x.clone_uniques),num(x.view_uniques)]));
  const x=i=>pad.l+(rows.length===1?iw/2:iw*i/(rows.length-1));
  const y=v=>pad.t+ih-(num(v)/maxY)*ih;
  const defs=svgEl('defs');
  const g1=svgEl('linearGradient',{id:'clonerUniqueArea',x1:'0',y1:'0',x2:'0',y2:'1'});
  g1.append(svgEl('stop',{offset:'0%','stop-color':'#b877d9','stop-opacity':'.48'}),svgEl('stop',{offset:'100%','stop-color':'#b877d9','stop-opacity':'0'}));
  const g2=svgEl('linearGradient',{id:'visitorUniqueArea',x1:'0',y1:'0',x2:'0',y2:'1'});
  g2.append(svgEl('stop',{offset:'0%','stop-color':'#73bf69','stop-opacity':'.40'}),svgEl('stop',{offset:'100%','stop-color':'#73bf69','stop-opacity':'0'}));
  defs.append(g1,g2);svg.appendChild(defs);
  for(let i=0;i<=4;i++){
    const yy=pad.t+ih*i/4;
    svg.appendChild(svgEl('line',{x1:pad.l,y1:yy,x2:W-pad.r,y2:yy,class:'chart-grid'}));
    const label=svgEl('text',{x:pad.l-7,y:yy+3,'text-anchor':'end',class:'chart-axis'});
    label.textContent=Math.round(maxY*(1-i/4));svg.appendChild(label);
  }
  const points=field=>rows.map((r,i)=>[x(i),y(r[field])]);
  const path=pts=>pts.map((q,i)=>(i?'L':'M')+q[0].toFixed(1)+' '+q[1].toFixed(1)).join(' ');
  const area=pts=>`${path(pts)} L ${pts[pts.length-1][0].toFixed(1)} ${(pad.t+ih).toFixed(1)} L ${pts[0][0].toFixed(1)} ${(pad.t+ih).toFixed(1)} Z`;
  const cp=points('clone_uniques'),vp=points('view_uniques');
  svg.appendChild(svgEl('path',{d:area(cp),class:'chart-area-cloner-uniques'}));
  svg.appendChild(svgEl('path',{d:area(vp),class:'chart-area-visitor-uniques'}));
  svg.appendChild(svgEl('path',{d:path(cp),class:'chart-line-cloner-uniques'}));
  svg.appendChild(svgEl('path',{d:path(vp),class:'chart-line-visitor-uniques'}));
  const tip=$('unique-chart-tooltip');
  const showTip=(ev,row)=>{
    if(!tip)return;
    tip.innerHTML=`<b>${esc(row.date||'')}</b><br>Unique cloners ${num(row.clone_uniques)}<br>Unique visitors ${num(row.view_uniques)}<br><span style="color:#8d95a3">GitHub aggregate uniques · no raw IPs</span>`;
    placeTooltip(tip,ev);
  };
  const hideTip=()=>{if(tip)tip.style.display='none'};
  rows.forEach((row,i)=>{
    const hit=dayHit(i,rows,x,pad,iw,ih);
    hit.addEventListener('mousemove',ev=>showTip(ev,row));hit.addEventListener('mouseleave',hideTip);svg.appendChild(hit);
    svg.append(
      svgEl('circle',{cx:x(i),cy:y(row.clone_uniques),r:3,fill:'#b877d9',class:'chart-dot'}),
      svgEl('circle',{cx:x(i),cy:y(row.view_uniques),r:3,fill:'#73bf69',class:'chart-dot'})
    );
    if(i===0||i===rows.length-1||(rows.length<=7&&iw>=rows.length*54)){
      const label=svgEl('text',{x:x(i),y:H-7,'text-anchor':i===0?'start':i===rows.length-1?'end':'middle',class:'chart-axis'});
      label.textContent=String(row.date||'').slice(5);svg.appendChild(label);
    }
  });
  txt('unique-chart-range',`${rows.length}d daily curve · UTC`);
}

function renderHero(d){
  const t=d.github_traffic||{},b=d.broadcast||{},targets=b.targets||[];
  const closed=t.last_closed||{},closedAvailable=Boolean(closed.available&&closed.date),closedLag=Math.max(1,num(closed.lag_days)||1);
  const closedLabel=closedAvailable?`J-${closedLag} · ${closed.date}`:'J-1 · waiting';
  const closedClones=closedAvailable?`${num(closed.clones)} clones · ${num(closed.clone_uniques)} unique cloners`:'waiting for a closed GitHub day';
  txt('stat-clones',num(t.clones));txt('stat-clone-uniques',num(t.clone_uniques));txt('stat-views',num(t.views));txt('stat-view-uniques',num(t.view_uniques));
  txt('stat-clones-unique',`${num(t.clone_uniques)} unique cloners`);txt('stat-views-unique',`${num(t.view_uniques)} unique visitors`);
  txt('toolbar-audience',`${num(t.clone_uniques)} cloners · ${num(t.view_uniques)} visitors`);
  txt('toolbar-closed-label',closedLabel);txt('toolbar-latest-traffic',closedClones);
  const cd=$('stat-clones-delta'),vd=$('stat-views-delta');if(cd){cd.textContent=closedAvailable?`J-${closedLag} · ${num(closed.clones)} / ${num(closed.clone_uniques)} unique`:'J-1 waiting';cd.className='stat-delta'}if(vd){vd.textContent=closedAvailable?`J-${closedLag} · ${num(closed.views)} / ${num(closed.view_uniques)} unique`:'J-1 waiting';vd.className='stat-delta'}
  const cloneUniqueDelta=num(closed.clone_unique_delta),viewUniqueDelta=num(closed.view_unique_delta),hasPrevious=Boolean(closed.previous_date);
  txt('stat-clone-uniques-today',closedAvailable?`${num(closed.clone_uniques)} on J-${closedLag}`:'J-1 waiting');txt('stat-view-uniques-today',closedAvailable?`${num(closed.view_uniques)} on J-${closedLag}`:'J-1 waiting');
  const cud=$('stat-clone-uniques-delta'),vud=$('stat-view-uniques-delta');
  if(cud){cud.textContent=hasPrevious?`${cloneUniqueDelta>0?'+':''}${cloneUniqueDelta} vs ${closed.previous_date}`:'no previous closed day';cud.className=`stat-delta ${hasPrevious?(cloneUniqueDelta>0?'up':cloneUniqueDelta<0?'down':''):''}`}
  if(vud){vud.textContent=hasPrevious?`${viewUniqueDelta>0?'+':''}${viewUniqueDelta} vs ${closed.previous_date}`:'no previous closed day';vud.className=`stat-delta ${hasPrevious?(viewUniqueDelta>0?'up':viewUniqueDelta<0?'down':''):''}`}
  const a=t.audience||{},cmp=a.comparison_7d||{},change=cmp.changes?.clones||{},peak=a.best_clone_unique||{};
  txt('audience-clone-depth',`${num(a.clones_per_unique).toFixed(2)} / cloner`);
  txt('audience-unique-average',`${num(a.avg_daily_clone_uniques).toFixed(1)} cloners`);
  txt('audience-unique-peak',`${num(peak.clone_uniques)} · ${String(peak.date||'?').slice(0,10)}`);
  const wc=$('audience-week-change');if(wc){const pct=num(change.pct);wc.textContent=`${pct>0?'+':''}${pct.toFixed(1)}% vs previous`;wc.className=pct>0?'up':pct<0?'down':''}
  const joined=targets.filter(x=>x.joined).length;txt('pulse-webhook',upper(d.webhook));const pw=$('pulse-webhook');if(pw)pw.className=`pulse-value ${stateClass(d.webhook)}`;txt('pulse-ci',upper(d.github_actions));const pc=$('pulse-ci');if(pc)pc.className=`pulse-value ${stateClass(d.github_actions)}`;txt('pulse-fanout',`${joined}/${targets.length}`);const pf=$('pulse-fanout');if(pf)pf.className=`pulse-value ${joined===targets.length?'ok':'warn'}`;txt('pulse-queue',num(d.queue));const pq=$('pulse-queue');if(pq)pq.className=`pulse-value ${num(d.queue)?'warn':'ok'}`;txt('pulse-closed-label',closedLabel);txt('pulse-today',closedClones);txt('pulse-latest',d.last_event_at?rel(d.last_event_at):'none');
  const refs=t.referrers||[],paths=t.paths||[];html('top-referrers',refs.length?refs.map(x=>`<div class="list-row"><span>${esc(x.referrer||'direct')}</span><b>${num(x.count)} · ${num(x.uniques)} unique</b></div>`).join(''):'<div class="small">No referrer data.</div>');html('top-paths',paths.length?paths.map(x=>`<div class="list-row"><span>${esc(x.path||'/')}</span><b>${num(x.count)} · ${num(x.uniques)} unique</b></div>`).join(''):'<div class="small">No path data.</div>');
  renderChart(d);
  renderUniqueChart(d);
}

function renderIRC(d){
  const targets=d.broadcast?.targets||[];
  html('irc-pills',targets.map(t=>{
    const state=t.joined?'ON':t.online?'WAIT':'OFF';
    return pill(`${t.label} ${t.channel}`,state,t.joined?'ok':t.online?'warn':'bad');
  }).join(''));
  txt('irc-detail',`${targets.length} delivery targets · persistent fan-out queue · heartbeat ${d.irc?.heartbeat?.idle_ping_seconds||0}s`);
}

function renderReliability(d){
  const r=d.ci_reliability||{},state=String(r.state||'waiting').toLowerCase();
  const decisive=num(r.decisive_runs),resolved=num(r.resolved_incidents),active=num(r.health_incidents),branch=num(r.branch_incidents);
  const healthBranches=r.health_scope?.branches||[],healthScope=healthBranches.length?`health ${healthBranches.join(', ')}`:'health conservative';
  txt('ci-rel-window',`${num(r.window_days)||30}d window · ${num(r.runs)} runs retained · ${num(r.coverage_days)}d coverage · ${healthScope}`);
  txt('ci-rel-state',upper(state));const st=$('ci-rel-state');if(st)st.className=stateClass(state);
  txt('ci-rel-state-note',active?`${active} health incident${active===1?'':'s'}`:branch?`${branch} non-blocking branch incident${branch===1?'':'s'}`:decisive?'no active incident':'collecting baseline');
  txt('ci-rel-pass',decisive?`${num(r.pass_rate).toFixed(1)}%`:'n/a');const pass=$('ci-rel-pass');if(pass)pass.className=!decisive?'off':num(r.pass_rate)>=95?'ok':num(r.pass_rate)>=80?'warn':'bad';
  txt('ci-rel-outcomes',`${num(r.success)} success · ${num(r.failed)} failed · all branches`);
  txt('ci-rel-incidents',`${active} / ${branch} / ${resolved}`);const inc=$('ci-rel-incidents');if(inc)inc.className=active?'bad':branch?'warn':resolved?'ok':'off';
  txt('ci-rel-mttr',resolved?duration(r.mttr_seconds):'n/a');
  txt('ci-rel-p95',num(r.p95_duration_seconds)?duration(r.p95_duration_seconds):'n/a');
  txt('ci-rel-streak',num(r.green_streak));const streak=$('ci-rel-streak');if(streak)streak.className=num(r.green_streak)?'ok':'off';
}

function renderGitHub(d){
  const traffic=d.github_traffic||{},account=d.github_account||{};
  html('github-pills',
    statusPill('API',d.github_api)+
    statusPill('CI',d.github_actions)+
    statusPill('Reliability',d.ci_reliability?.state||'waiting')+
    statusPill('Traffic',traffic.state||'waiting')+
    statusPill(account.account||'account',account.state||'waiting')+
    pill('Auth',d.auth||'?')
  );
  const rate=d.github_rate||{};
  txt('github-detail',`quota ${rate.remaining??'?'} / ${rate.limit??'?'} · health ${num(d.current_ci_health_failures)} · branch ${num(d.current_ci_branch_failures)} · tracked ${num(d.current_ci_failures)} · running ${num(d.current_ci_running)} · expected ${num(d.current_ci_expected)} · flaky ${num(d.current_ci_flaky)}`);
}

function renderAccount(d){
  const a=d.github_account||{},trend=a.trend||{};
  txt('account-repositories',num(a.repositories));txt('account-maintained',num(a.maintained));txt('account-active',num(a.active_30d));txt('account-stars',num(a.stars));txt('account-forks',num(a.forks));txt('account-stale',num(a.stale));
  txt('account-updated',a.last_ok?`public owner-only · updated ${rel(a.last_ok)}`:`${upper(a.state||'waiting')} · ${a.error||'first inventory pending'}`);
  const sd=$('account-stars-delta'),delta=num(trend.stars?.delta),previous=trend.stars?.previous_date||'previous snapshot';if(sd){sd.textContent=`${delta>0?'+':''}${delta} vs ${previous}`;sd.className=delta>0?'up':delta<0?'down':''}
  txt('account-hygiene',`Missing: description ${num(a.missing_description)} · license ${num(a.missing_license)} · topics ${num(a.missing_topics)} · archived ${num(a.archived)} · forks ${num(a.forked)}`);
  const row=(x,meta)=>`<div class="list-row"><span><a href="${esc(x.html_url||'#')}" rel="noopener noreferrer">${esc(x.name||'?')}</a>${x.language?` · ${esc(x.language)}`:''}</span><b>${meta}</b></div>`;
  const recent=Array.isArray(a.recently_pushed)?a.recently_pushed:[],starred=Array.isArray(a.most_starred)?a.most_starred:[];
  html('account-recent',recent.length?recent.map(x=>row(x,x.pushed_at?rel(Date.parse(x.pushed_at)/1000):'never')).join(''):'<div class="small">No public repository cached yet.</div>');
  html('account-starred',starred.length?starred.map(x=>row(x,`★ ${num(x.stars)} · forks ${num(x.forks)} · issues ${num(x.open_issues)}`)).join(''):'<div class="small">No public repository cached yet.</div>');
  const changes=Array.isArray(a.changes)?a.changes:[];html('account-changes',changes.length?changes.map(x=>`<div class="history-row"><span class="source">${esc(upper(x.kind||'change'))}</span> <span class="muted">${x.at?rel(x.at):'time unknown'}</span> ${esc(x.text||'')}</div>`).join(''):'<div class="small">No portfolio change recorded yet.</div>');
}

function renderSources(d){
  html('source-pills',statusPill('Webhook',d.webhook)+statusPill('RSS',d.rss));
  const hook=d.last_webhook_ok?`webhook ${rel(d.last_webhook_ok)}`:'webhook not seen';
  const rss=d.last_rss_ok?`RSS ${rel(d.last_rss_ok)}`:'RSS waiting';
  txt('source-detail',`${hook} · ${rss}`);
}

function renderRuntime(d){
  const st=d.state||{},q=d.queue_detail||{};
  html('runtime-pills',
    pill('Queue',num(d.queue),num(d.queue)?'warn':'ok')+
    pill('State',upper(st.primary||'?'),st.primary==='ok'?'ok':'warn')+
    pill('Uptime',d.uptime||'?','')
  );
  txt('runtime-detail',`${num(q.obligations)} remaining · ${num(q.partial_events)} partial · oldest ${q.oldest_at?rel(q.oldest_at):'none'} · backup ${st.backup||'?'} · history ${num(d.history_count)}`);
}

function renderBroadcast(d){
  const groups=Object.entries((d.queue_detail||{}).by_repo||{})
    .filter(([,row])=>row.events).sort(([a],[b])=>a<b?-1:a>b?1:0)
    .map(([name,row])=>name+' · '+num(row.events)+' events / '+num(row.obligations)+' remaining'+(row.overdue?' (overdue)':''));
  txt('queue-groups',groups.join(' | '));
  const b=d.broadcast||{},targets=b.targets||[];html('broadcast-targets',targets.map(t=>{const state=t.joined?'ON':t.online?'WAIT':'OFF',cls=t.joined?'ok':t.online?'warn':'bad';return `<div class="audit-target"><strong>${esc(t.label)} · ${esc(t.channel)} <span class="${cls}">${state}</span></strong><small>sent ${num(t.sent)} · pending ${num(t.pending)} · oldest ${t.oldest_at?rel(t.oldest_at):'none'}${t.overdue?' (overdue)':''} · last ${t.last_at?rel(t.last_at):'never'}</small></div>`}).join(''));
  const recent=(b.recent||[])[0];if(recent){const vals=Object.values(recent.targets||{}),total=vals.length,done=vals.filter(Boolean).length;html('broadcast-recent',`Latest fan-out · ${esc(recent.id||'?')} · <b class="${done===total?'ok':'warn'}">${done}/${total} delivered</b> · ${linkify(recent.text||'')}`)}else html('broadcast-recent','No broadcast audit yet.');
}

function renderCounters(d){
  const c=d.counters||{},w=c.webhook||{},g=c.github_poll||{},a=c.actions||{},r=c.rss||{},t=c.traffic||{},p=c.account||{},b=d.broadcast||{};
  txt('counter-webhook',`recv ${num(w.received)} · valid ${num(w.valid)} · sent ${num(w.sent)} · dupes ${num(w.duplicates)} · hidden ${num(w.suppressed)} · rejected ${num(w.rejected)} · sig ${num(w.bad_signature)} · media ${num(w.bad_content_type)} · json ${num(w.invalid_json)}`);
  txt('counter-events',`runs ${num(g.runs)} · pages ${num(g.pages)} · new ${num(g.new)} · sent ${num(g.sent)} · 304 ${num(g.not_modified)} · errors ${num(g.errors)}`);
  txt('counter-actions',`polls ${num(a.polls)} · new ${num(a.new)} · failures ${num(a.failures)} · recovered ${num(a.recoveries)} · sent ${num(a.sent)} · errors ${num(a.errors)}`);
  txt('counter-broadcast',`enqueued ${num(b.enqueued)} · complete ${num(b.completed)} · attempts ${num(b.delivery_attempts)} · failures ${num(b.delivery_failures)}`);
  txt('counter-traffic',`cycles ${num(t.cycles)} · requests ${num(t.requests)} · 403 ${num(t.forbidden)} · errors ${num(t.errors)} · last ${d.last_traffic_ok?rel(d.last_traffic_ok):'never'}`);
  txt('counter-account',`polls ${num(p.polls)} · pages ${num(p.pages)} · 304 ${num(p.not_modified)} · repositories observed ${num(p.repos_seen)} · changes ${num(p.changes_detected)} · errors ${num(p.errors)}`);
  txt('counter-rss',`polls ${num(r.polls)} · new ${num(r.new)} · sent ${num(r.sent)} · 304 ${num(r.not_modified)} · errors ${num(r.errors)}`);
}

function renderTraffic(d){
  // v0.25 renders traffic through stat, chart, referrer and content panels.
}

let destination=null,pinnedDay='';
function jumpTo(id){
  const node=$(id);
  if(!node)return;
  node.tabIndex=-1;
  node.focus({preventScroll:true});
  node.scrollIntoView({block:'start'});
}
let alertKind='';
$('alert-types').addEventListener('click',ev=>{
  const btn=ev.target.closest('[data-kind]');
  if(!btn||!lastDashboard)return;
  alertKind=btn.dataset.kind;
  $('alert-items').scrollTop=0;
  renderFleet(lastDashboard);
});
function renderAlerts(rows,targets){
  const alerts=[];
  for(const t of targets){
    if(t.joined&&!t.delivery_error&&!num(t.overdue))continue;
    const details=[t.delivery_error?'Delivery rejected':!t.online?'Disconnected':!t.joined?'Not joined':'Delivery delayed'];
    if(num(t.pending))details.push(num(t.pending)+' pending');
    if(num(t.oldest_seconds))details.push('oldest '+duration(t.oldest_seconds));
    alerts.push({kind:'IRC',name:(t.label||t.network)+' · '+t.channel,detail:details.join(' · '),dest:'broadcast-targets'});
  }
  for(const {r,q} of rows){
    const ci=num(r.ci_failures),late=num(q.overdue);
    const errors=['events','actions','traffic'].filter(k=>['error','bad','offline','limited','needs_token'].includes(String(r[k]).toLowerCase()));
    const add=(kind,detail,dest)=>alerts.push({kind,name:r.name,detail,repo:r.name,dest});
    if(ci)add('CI',ci+' failed · '+num(r.ci_health_failures)+' affecting health','ci-panel');
    if(late)add('QUEUE',late+' overdue','broadcast-targets');
    if(errors.length)add('API',errors.map(k=>k+' '+String(r[k]).replace(/_/g,' ')).join(' · '),'overview');
  }
  $('alert-panel').hidden=!alerts.length;
  const tabs=$('alert-types');
  const counts=new Map();
  for(const a of alerts)counts.set(a.kind,(counts.get(a.kind)||0)+1);
  if(!counts.has(alertKind))alertKind='';
  tabs.hidden=counts.size<2;
  for(const button of tabs.children){
    const kind=button.dataset.kind;
    const count=kind?counts.get(kind):alerts.length;
    button.hidden=!count;
    button.setAttribute('aria-pressed',String(kind===alertKind));
    button.textContent=(kind||'All')+' · '+(count||0);
  }
  const visible=alerts.filter(a=>!alertKind||a.kind===alertKind);
  txt('alert-count',(alertKind?visible.length+' / ':'')+alerts.length+(alerts.length===1?' alert':' alerts'));
  const focus=document.activeElement?.dataset?.case;
  html('alert-items',visible.map(x=>'<button type="button" class="alert-item" data-case="'+esc(x.kind+' '+x.name)+'" data-dest="'+x.dest+'" data-project="'+esc(x.repo||'')+'">'+
    '<span>'+x.kind+'</span><strong>'+esc(x.name)+'</strong><span>'+esc(x.detail)+'</span><b aria-hidden="true">→</b></button>').join(''));
  if(focus&&document.activeElement===document.body){
    const next=Array.from($('alert-items').children).find(el=>el.dataset.case===focus);
    (next||$('open-review')).focus({preventScroll:true});
  }
}
function inspectDay(d){
  const rows=chartRows(d);
  $('day-inspector').hidden=!rows.length;
  if(!rows.length)return;
  let index=rows.findIndex(x=>x.date===pinnedDay);
  if(index<0){index=rows.length-1;pinnedDay=''}
  const day=rows[index],slider=$('day-slider');
  slider.max=rows.length-1;slider.value=index;slider.disabled=rows.length<2;
  slider.setAttribute('aria-valuetext',day.date+' UTC');
  txt('inspected-date',day.date+' UTC');
  $('day-latest').disabled=!pinnedDay;
  for(const k of ['clones','clone_uniques','views','view_uniques']){
    txt('day-'+k,day[k]==null?'—':String(num(day[k])));
  }
  for(const id of ['traffic-chart','unique-chart']){
    const svg=$(id);
    const hit=svg.querySelectorAll('rect')[index];
    if(!hit)continue;
    let line=svg.querySelector('.probe-line');
    if(!line){line=svgEl('line',{class:'probe-line',y1:10,y2:210});svg.appendChild(line)}
    line.setAttribute('x1',hit.getAttribute('data-center'));line.setAttribute('x2',hit.getAttribute('data-center'));
  }
}
function pinDay(index){
  if(!lastDashboard)return;
  const row=chartRows(lastDashboard)[index];
  if(!row)return;
  pinnedDay=row.date;inspectDay(lastDashboard);
}
function placeTooltip(tip,ev){
  tip.style.display='block';
  tip.style.left=Math.max(6,Math.min(innerWidth-tip.offsetWidth-8,ev.clientX+12))+'px';
  tip.style.top=Math.max(6,Math.min(innerHeight-tip.offsetHeight-8,ev.clientY+12))+'px';
}
function dayHit(i,rows,x,pad,iw,ih){
  const step=iw/Math.max(1,rows.length-1);
  const start=i===0?pad.l:x(i)-step/2;
  const end=i===rows.length-1?pad.l+iw:x(i)+step/2;
  const hit=svgEl('rect',{x:start,y:pad.t,width:end-start,height:ih,fill:'transparent','data-center':x(i)});
  hit.addEventListener('click',()=>pinDay(i));
  return hit;
}
function renderMap(d){
  const key=selectedRepo.toLowerCase();
  const targets=(d.broadcast?.targets||[]).filter(t=>
    (t.repo_route?.repos||[]).some(name=>name.toLowerCase()===key));
  const groups=new Map();
  for(const t of targets){
    if(!groups.has(t.network))groups.set(t.network,[]);
    groups.get(t.network).push(t);
  }
  const networkRows=Array.from(groups.entries());
  txt('map-count',targets.filter(t=>t.joined).length+' / '+targets.length+' joined');
  txt('map-repo',selectedRepo);
  const title=targets.map(t=>t.label+' '+t.channel+' · '+(t.joined?'joined':t.online?'not joined':'offline')).join('\n');
  $('route-link').title=title||'No IRC targets for this repository';
  $('route-link').setAttribute('aria-label','Show or hide channels. '+$('route-link').title);
  html('channel-list',targets.map(t=>{
    const tone=t.delivery_error||!t.online?'bad':!t.joined||num(t.overdue)?'warn':'ok';
    const label=t.delivery_error?'Rejected':!t.online?'Offline':t.joined?'Joined':'Not joined';
    return '<li><span>'+esc(t.label)+' · '+esc(t.channel)+'</span><b class="'+tone+'">'+label+(num(t.pending)?' · '+num(t.pending)+' pending':'')+'</b></li>';
  }).join('')||'<li>No channels configured</li>');
  const chart=$('route-map');
  if(!targets.length){
    chart._diagram=null;
    html('route-map','<text x="220" y="95" text-anchor="middle" fill="#b3c5da">No IRC routes for this repository</text>');
    return;
  }
  let diagram='<path d="M66 89H154" class="wire"/>';
  let nodes='';
  networkRows.forEach(([id,channels],i)=>{
    const y=89+(i-(groups.size-1)/2)*58;
    const count=channels.filter(t=>t.joined).length;
    const tone=channels.some(t=>t.delivery_error)||!count?'#ff8b89':count<channels.length||channels.some(t=>num(t.overdue))?'#ffca73':'#50e2c0';
    const curve='M210 89 C252 89 246 '+y+' 286 '+y;
    diagram+='<g style="color:'+tone+'"><path class="wire" d="'+curve+'"/><path class="wire '+(count?'flow':'broken')+'" d="'+curve+'"/></g>';
    nodes+='<g transform="translate(286 '+y+')" style="color:'+tone+'"><rect x="0" y="-19" width="148" height="38" rx="10" fill="#101e30" stroke="currentColor" stroke-opacity=".38"/><circle cx="0" r="4" fill="currentColor"/><text x="13" y="5" fill="#e0eafa">'+esc(channels[0].label||id)+'</text><text x="135" y="5" text-anchor="end" fill="currentColor">'+count+'/'+channels.length+'</text></g>';
  });
  diagram+='<g text-anchor="middle"><circle cx="44" cy="89" r="23" fill="#17283c" stroke="#6984a6"/><path d="M38 81v16m0-7q13 0 13-9" fill="none" stroke="#c7d6ef" stroke-width="2"/><g fill="#c7d6ef"><circle cx="38" cy="81" r="3"/><circle cx="38" cy="97" r="3"/><circle cx="51" cy="81" r="3"/></g><text x="44" y="134" fill="#c9d6ec">GitHub</text>'+
    '<circle cx="182" cy="89" r="40" fill="#51e4c4" fill-opacity=".06" stroke="#51e4c4" stroke-opacity=".24"/><circle cx="182" cy="89" r="29" fill="#12363e" stroke="#54ebca"/><path d="M163 89h10l5-12 8 24 6-12h9" fill="none" stroke="#5bf6cf" stroke-linejoin="round" stroke-linecap="round" stroke-width="3"/><text x="182" y="145" fill="#d0eeea">GitWatch</text></g>';
  const svg=diagram+nodes;
  if(chart._diagram!==svg){chart.innerHTML=svg;chart._diagram=svg}
}
function renderSparks(d){
  const rows=(d.github_traffic?.daily||[]).slice(-14);
  for(const key of ['clones','clone_uniques','views','view_uniques']){
    const el=$('trend-'+key);
    if(rows.length<2||rows.some(r=>r[key]==null)){el.innerHTML='';continue}
    const values=rows.map(r=>num(r[key])),max=Math.max(1,...values);
    const points=values.map((v,i)=>[2+96*i/(values.length-1),34-30*v/max]);
    const line=points.map(([x,y],i)=>(i?'L':'M')+x.toFixed(2)+' '+y.toFixed(2)).join('');
    const fill='shade-'+key;
    html(el.id,'<defs><linearGradient id="'+fill+'" x1="0" y1="0" x2="0" y2="1"><stop stop-color="currentColor" stop-opacity=".32"/><stop offset="1" stop-color="currentColor" stop-opacity="0"/></linearGradient></defs><path d="'+line+'V40H2Z" fill="url(#'+fill+')"/><path d="'+line+'" stroke="currentColor" stroke-width="2" stroke-linejoin="round" fill="none"/><circle cx="98" cy="'+points[points.length-1][1]+'" r="2" fill="currentColor"/>');
  }
}
function toggleChannels(){
  const show=$('channel-list').hidden;
  $('channel-list').hidden=!show;
  for(const id of ['route-link','map-toggle'])$(id).setAttribute('aria-expanded',String(show));
  txt('map-toggle',show?'Channels −':'Channels ＋');
}
$('route-link').addEventListener('click',toggleChannels);
$('map-toggle').addEventListener('click',toggleChannels);
function toggleRail(show){
  $('repo-rail').classList.toggle('expanded',show);
  $('rail-toggle').setAttribute('aria-expanded',String(show));
  if(show)$('repo-tabs').querySelector('.active')?.focus({preventScroll:true});
}
$('rail-toggle').addEventListener('click',()=>toggleRail(!$('repo-rail').classList.contains('expanded')));
document.addEventListener('click',e=>{
  if(!e.target.closest('#rail-toggle')&&$('repo-rail').classList.contains('expanded'))toggleRail(false);
});
document.addEventListener('keydown',e=>{
  if(e.key==='Escape'&&$('repo-rail').classList.contains('expanded')){
    toggleRail(false);$('rail-toggle').focus();
  }
});
function placeLive(){
  const parent=document.querySelector(innerWidth<=630?'.identity':'.toolbar-right');
  if($('live-wrap').parentElement!==parent)parent.insertBefore($('live-wrap'),parent.querySelector('#refresh-now'));
}
placeLive();window.addEventListener('resize',placeLive);
function highlightSection(){
  const links=Array.from(document.querySelectorAll('.jump a'));
  let active=links[0];
  for(const link of links){
    const target=$(link.hash.slice(1));
    if(target&&target.offsetWidth&&target.getBoundingClientRect().top<=100)active=link;
  }
  if(innerHeight+scrollY>=document.documentElement.scrollHeight-4)active=links[links.length-1];
  for(const link of links){
    if(link===active)link.setAttribute('aria-current','location');
    else link.removeAttribute('aria-current');
  }
}
window.addEventListener('scroll',highlightSection,{passive:true});
function renderOverview(d,rows){
  const issues=Array.isArray(d.health?.issues)?d.health.issues:[];
  const targets=d.broadcast?.targets||[];
  const joined=targets.filter(t=>num(t.joined)>0).length;
  const waiting=rows.filter(x=>x.attention);
  const q=d.queue_detail||{};
  const pending=num(q.obligations);
  const overdue=targets.reduce((sum,t)=>sum+num(t.overdue),0);
  const status=d.health?.status||'unknown';
  function signal(id,value,note,level){
    txt(id,value);txt(id+'-note',note);
    $(id).closest('.signal').dataset.level=level;
  }
  signal('service-signal',upper(status),issues.length?issues.length+' reported issues':status==='ok'?'No reported issues':'Check diagnostics',stateClass(status));
  signal('repos-signal',waiting.length+' / '+rows.length,waiting.length?waiting[0].r.name:'No review pending',waiting.length?'warn':'ok');
  signal('irc-signal',targets.length?joined+' / '+targets.length:'None',targets.length?'Channels joined':'No targets configured',!targets.length?'off':joined===targets.length?'ok':'bad');
  signal('queue-signal',pending+' pending',overdue?overdue+' overdue':pending?'Oldest '+(num(q.oldest_seconds)?duration(q.oldest_seconds):'<1s'):'Delivery queue clear',overdue?'bad':pending?'warn':'ok');
  renderAlerts(rows,targets);
  const box=$('issue-list');
  box.hidden=!issues.length;
  $('health-notes').hidden=!issues.length;
  txt('health-count',issues.length===1?'Service · '+issues[0]:issues.length+' service messages · '+(issues[0]||''));
  if(!issues.length)$('health-notes').open=false;
  else if($('alert-panel').hidden&&!$('health-notes').dataset.seen)$('health-notes').open=true;
  $('health-notes').dataset.seen=issues.length?'1':'';
  html('issue-list',issues.map(issue=>'<li>'+esc(issue)+'</li>').join(''));
  const traffic=d.github_traffic||{};
  const at=num(d.last_traffic_ok||traffic.last_ok);
  txt('traffic-age',at?'Last collection '+rel(at):'No successful collection yet');
  if(!at && !(traffic.daily||[]).length){
    for(const id of ['stat-clones','stat-clone-uniques','stat-views','stat-view-uniques'])txt(id,'—');
    $('traffic-section').classList.add('unavailable');
  }else $('traffic-section').classList.remove('unavailable');
}
function renderDays(d){
  inspectDay(d);
  const rows=chartRows(d);
  txt('day-count',rows.length+' days available · '+chartRange+'d selected');
  const cell=v=>v==null?'—':String(num(v));
  html('daily-data',rows.slice().reverse().map(r=>
    '<tr><th scope="row">'+esc(r.date)+'</th>'+
    [r.clones,r.clone_uniques,r.views,r.view_uniques].map(v=>'<td>'+cell(v)+'</td>').join('')+'</tr>'
  ).join('')||'<tr><td colspan="5">No daily samples</td></tr>');
  document.querySelectorAll('.range-btn').forEach(b=>b.setAttribute('aria-pressed',String(num(b.dataset.range)===chartRange)));
}
function renderFleet(d){
  const rows=(d.repositories||[]).map(r=>{
    const q=d.queue_detail?.by_repo?.[r.name.toLowerCase()]||{};
    const status=repositorySignal(r);
    const attention=['bad','warn'].includes(status.state)||num(q.overdue)>0||num(r.ci_failures)>0;
    return {r,q,status,attention};
  });
  rows.sort((a,b)=>Number(b.attention)-Number(a.attention)||num(b.q.overdue)-num(a.q.overdue)||num(b.r.ci_health_failures)-num(a.r.ci_health_failures));
  renderOverview(d,rows);
  const count=rows.filter(x=>x.attention).length;
  txt('fleet-count',rows.length+' watched · '+count+' to review');
  $('fleet-count').className=count?'warn':'muted';
  const query=$('repo-filter').value.trim().toLowerCase();
  const visible=rows.filter(x=>(!$('review-only').checked||x.attention)&&x.r.name.toLowerCase().includes(query));
  const order=$('repo-order').value;
  if(order==='name')visible.sort((a,b)=>a.r.name.localeCompare(b.r.name));
  if(order==='queue')visible.sort((a,b)=>num(b.q.obligations)-num(a.q.obligations));
  if(order==='ci')visible.sort((a,b)=>num(b.r.ci_failures)-num(a.r.ci_failures));
  txt('repo-results',visible.length+' / '+rows.length);
  const focus=document.activeElement?.dataset?.watch;
  html('fleet-list',visible.map(({r,q,status})=>{
    const selected=r.name.toLowerCase()===selectedRepo.toLowerCase();
    return '<button type="button" class="watch" data-watch="'+esc(r.name)+'" aria-pressed="'+selected+'">'+
      '<strong>'+esc(r.name)+'</strong><span class="'+status.state+'">'+esc(status.text)+'</span>'+
      '<span class="'+(num(r.ci_failures)?'warn':'')+'">'+num(r.ci_running)+' running · '+num(r.ci_failures)+' failed</span>'+
      '<span class="'+(num(q.overdue)?'bad':'')+'">'+num(q.obligations)+' pending'+(q.oldest_seconds?' · oldest '+duration(q.oldest_seconds):'')+
      (num(q.overdue)?' · '+num(q.overdue)+' overdue':'')+'</span></button>';
  }).join('')||'<p class="muted">No matching repositories</p>');
  if(focus && document.activeElement===document.body){
    const button=Array.from($('fleet-list').children).find(el=>el.dataset.watch===focus);
    (button||$('review-only')).focus({preventScroll:true});
  }
}
function renderOperations(d){
  const g=d.github_rate||{},dup=d.deduplication||{};
  const wait=num(g.blocked_until)-Date.now()/1000;
  const budget=num(g.limit)>0&&Number.isFinite(Number(g.remaining))&&g.remaining!=null;
  html('ops-list','<div><strong>GitHub API</strong>'+
    (budget?'<p>'+num(g.remaining)+' / '+num(g.limit)+' remaining</p><meter aria-label="Remaining requests" max="'+num(g.limit)+'" value="'+num(g.remaining)+'"></meter>':'<p>Quota unknown</p>')+
    (wait>0?'<p class="warn">Paused · '+duration(Math.ceil(wait))+' '+esc(g.reason)+'</p>':'')+
    '<p>'+num(g.reserve_skips)+' reserve skips · '+num(g.scan_aborts)+' scans stopped</p></div>'+
    '<div><strong>Duplicates suppressed</strong><p>'+num(dup.poll)+' poll · '+num(dup.actions)+' Actions</p><p>'+num(dup.ci_stale)+' stale CI updates ignored</p></div>'+
    Object.entries(d.irc?.connections||{}).map(([name,c])=>
      '<div><strong>'+esc(name)+'</strong> '+statusPill('IRC',d.irc[name]||'unknown')+
      '<p>'+(num(c.reconnect_in_seconds)?'Retry in '+duration(c.reconnect_in_seconds):num(c.connected_seconds)?'Connected '+duration(c.connected_seconds):'No uptime yet')+
      (c.pong_pending?' · awaiting PONG':'')+'</p><p>'+num(c.disconnects_total)+' disconnects · '+num(c.heartbeat_timeouts_total)+' timeouts</p></div>').join(''));
}
function renderActivity(d){
  txt('latest-source',upper(d.last_event_source||'event'));
  txt('latest-age',d.last_event_at?rel(d.last_event_at):'time unknown');
  html('latest-text',linkify(d.last_event_text||'No public activity cached yet'));

  const history=Array.isArray(d.recent_activity)?d.recent_activity:[];
  const query=$('activity-filter').value.trim().toLowerCase();
  const rows=history.filter(x=>!query||[x.source,x.text].join(' ').toLowerCase().includes(query));
  txt('activity-count',rows.length+' / '+history.length);
  html('recent-activity',rows.length?rows.map(x=>`<div class="history-row"><span class="source">${esc(upper(x.source||'event'))}</span> <span class="muted">${x.at?rel(x.at):'time unknown'}</span> ${linkify(x.text||'')}</div>`).join(''):'<div class="small">'+(query?'No matches':'No activity history yet')+'</div>');
}

function render(d){
  if(!d||typeof d!=='object')return;lastDashboard=d;
  const cfg=d.dashboard||{};
  pollMs=Math.max(1000,num(cfg.poll_seconds||3)*1000);
  hiddenMs=Math.max(5000,num(cfg.hidden_poll_seconds||20)*1000);
  timeoutMs=Math.max(1000,num(cfg.timeout_seconds||4)*1000);

  txt('version-badge',`v${d.version||'?'}`);
  document.body.classList.remove('repo-switching');
  syncRepositorySelector(d);

  const health=d.health?.status||'degraded';const hb=$('health-badge'),ht=$('health-text');if(hb){hb.className=health==='ok'?'ok':'warn';hb.textContent='●'}if(ht)ht.textContent=`HEALTH ${upper(health)}`

  renderHero(d);
  renderAccount(d);
  renderIRC(d);
  renderReliability(d);
  renderGitHub(d);
  renderSources(d);
  renderRuntime(d);
  renderBroadcast(d);
  renderCounters(d);
  renderTraffic(d);
  renderActivity(d);
  renderFleet(d);
  renderOperations(d);
  renderMap(d);renderSparks(d);highlightSection();
  renderDays(d);

  document.body.classList.remove('snapshot-old');
  $('sync-note').hidden=true;
  if(destination&&destination.repo===selectedRepo){
    const dest=destination.id;destination=null;
    jumpTo(dest);
  }
  lastSuccess=Date.now();
  setLive('ok','LIVE · updated now');
}

function nextDelay(){
  const base=document.hidden?hiddenMs:pollMs;
  return Math.min(Math.max(30000,base),base*Math.max(1,2**Math.min(failures,3)));
}
function schedule(){
  clearTimeout(timer);
  timer=setTimeout(refresh,nextDelay());
}
function reportDelay(message){
  document.body.classList.add('snapshot-old');
  txt('sync-note',selectedRepo+' · '+message+' · Automatic retry enabled');
  $('sync-note').hidden=false;
}
async function refresh(){
  if(inFlight){schedule();return}
  if(!navigator.onLine){reportDelay('Offline');setLive('warn','OFFLINE · waiting for network');schedule();return}

  const epoch=++requestEpoch;
  const requestedRepo=selectedRepo;
  inFlight=true;
  setLive('sync','LIVE · syncing…');
  const ctl=new AbortController();
  activeController=ctl;
  const killer=setTimeout(()=>ctl.abort(),timeoutMs);

  try{
    const res=await fetch(endpoint(requestedRepo),{
      headers:{Accept:'application/json'},
      cache:'no-store',
      credentials:'same-origin',
      signal:ctl.signal
    });
    if(!res.ok)throw new Error(`HTTP ${res.status}`);
    const data=await res.json();
    if(epoch!==requestEpoch||requestedRepo!==selectedRepo)return;
    if(String(data.selected_repo||data.repo||'').toLowerCase()!==requestedRepo.toLowerCase())throw new Error('repository mismatch');
    requestAnimationFrame(()=>{
      if(epoch!==requestEpoch||requestedRepo!==selectedRepo||!navigator.onLine)return;
      try{
        if(!data.health||!Array.isArray(data.repositories)||!Array.isArray(data.broadcast?.targets))throw new Error();
        render(data);
        failures=0;
        schedule();
      }catch(_){
        failures++;
        reportDelay('Invalid dashboard response');
        setLive('bad','STALE · invalid response');
      }
    });
  }catch(err){
    if(epoch!==requestEpoch)return;
    failures++;
    const stale=lastSuccess?` · last good ${Math.floor((Date.now()-lastSuccess)/1000)}s ago`:'';
    reportDelay((lastDashboard?'Last snapshot':'Data unavailable')+stale);
    setLive('bad',`STALE · ${err.name==='AbortError'?'timeout':err.message}${stale}`);
  }finally{
    clearTimeout(killer);
    if(epoch===requestEpoch){activeController=null;inFlight=false;schedule()}
  }
}

function activateRepository(repo,push){
  const wanted=configuredRepository(repo)||$('repo-select')?.options[0]?.value||'';
  if(!wanted)return;
  const changed=wanted.toLowerCase()!==selectedRepo.toLowerCase();
  alertKind='';
  destination=null;pinnedDay='';
  selectedRepo=wanted;
  const select=$('repo-select');if(select)select.value=wanted;
  document.querySelectorAll('.repo-tab').forEach(button=>{
    const active=String(button.dataset.repo||'').toLowerCase()===wanted.toLowerCase();
    button.classList.toggle('active',active);button.setAttribute('aria-pressed',active?'true':'false');
  });
  const options=Array.from(select?.options||[]),index=Math.max(0,options.findIndex(x=>x.value.toLowerCase()===wanted.toLowerCase()));
  txt('repo-count',`${options.length} watched · ${options.length?index+1:0}/${options.length}`);
  const permalink=$('repo-permalink');if(permalink)permalink.href=repositoryPath(wanted);
  const link=$('repo-link');if(link)link.href=`https://github.com/${wanted.split('/').map(encodeURIComponent).join('/')}`;
  if(push&&changed)history.pushState({repo:wanted},'',repositoryPath(wanted));
  requestEpoch++;
  if(activeController)activeController.abort();
  activeController=null;inFlight=false;lastDashboard=null;lastSuccess=0;clearTimeout(timer);
  document.body.classList.add('repo-switching');
  txt('sync-note','Loading '+wanted+'…');$('sync-note').hidden=false;
  txt('traffic-repo',wanted);txt('ci-repo',wanted);
  txt('repo-context-health','Loading repository context…');
  setLive('sync',`LIVE · loading ${wanted}…`);
  refresh();
}

const prefKey='gitwatch.dashboard.';
function pref(key,value){
  try{
    if(value===undefined)return sessionStorage.getItem(prefKey+key);
    sessionStorage.setItem(prefKey+key,String(value));
  }catch(_){return null}
}
function setRange(value){
  chartRange=[7,14,30,90].includes(Number(value))?Number(value):14;
  document.querySelectorAll('.range-btn').forEach(x=>{
    const active=Number(x.dataset.range)===chartRange;
    x.classList.toggle('active',active);
    x.setAttribute('aria-pressed',String(active));
  });
  if(lastDashboard){renderChart(lastDashboard);renderUniqueChart(lastDashboard);renderDays(lastDashboard)}
}
document.addEventListener('click',ev=>{
  const btn=ev.target.closest('.range-btn');if(!btn)return;
  setRange(btn.dataset.range);pref('range',chartRange);
});
function viewMode(ops){
  document.body.classList.toggle('ops-only',ops);
  $('view-ops').setAttribute('aria-pressed',String(ops));
  $('view-full').setAttribute('aria-pressed',String(!ops));
  highlightSection();
  if(!ops && lastDashboard){renderChart(lastDashboard);renderUniqueChart(lastDashboard);inspectDay(lastDashboard)}
}
document.querySelectorAll('a[href="#runtime"]').forEach(link=>link.addEventListener('click',()=>{$('runtime').open=true}));
setRange(pref('range'));
viewMode(pref('mode')==='ops');
for(const mode of ['ops','full']){
  $('view-'+mode).addEventListener('click',()=>{viewMode(mode==='ops');pref('mode',mode)});
}
document.addEventListener('keydown',e=>{
  if(e.key!=='/'||e.defaultPrevented||e.ctrlKey||e.altKey||e.metaKey||e.isComposing)return;
  if(e.target.closest?.('input,textarea,select,[contenteditable]'))return;
  e.preventDefault();
  $('overview').open=true;
  $('repo-filter').focus();$('repo-filter').select();
});
$('open-review').addEventListener('click',()=>{
  $('overview').open=true;
  $('repo-filter').value='';
  $('review-only').checked=true;
  if(lastDashboard)renderFleet(lastDashboard);
  $('review-only').focus({preventScroll:true});
  $('overview').scrollIntoView({block:'start'});
});
$('day-slider').addEventListener('input',ev=>pinDay(Number(ev.target.value)));
$('day-latest').addEventListener('click',()=>{pinnedDay='';if(lastDashboard)inspectDay(lastDashboard)});
$('repo-filter').addEventListener('input',()=>{if(lastDashboard)renderFleet(lastDashboard)});
$('repo-order').addEventListener('change',()=>{if(lastDashboard)renderFleet(lastDashboard)});
$('reset-repos').addEventListener('click',()=>{
  $('repo-filter').value='';$('review-only').checked=false;$('repo-order').value='review';
  if(lastDashboard)renderFleet(lastDashboard);
});
$('alert-items').addEventListener('click',ev=>{
  const button=ev.target.closest('[data-dest]');
  if(!button||!lastDashboard)return;
  const repo=button.dataset.project,id=button.dataset.dest;
  if(id==='overview'){
    $('overview').open=true;$('repo-filter').value=repo;$('review-only').checked=false;
    renderFleet(lastDashboard);
  }
  if(repo&&repo!==selectedRepo){activateRepository(repo,true);destination={repo,id}}
  else jumpTo(id);
});
$('refresh-now').addEventListener('click',refresh);
$('fleet-list').addEventListener('click',ev=>{
  const button=ev.target.closest('[data-watch]');
  if(button && button.dataset.watch!==selectedRepo)activateRepository(button.dataset.watch,true);
});
$('review-only').addEventListener('change',()=>{if(lastDashboard)renderFleet(lastDashboard)});
$('activity-filter').addEventListener('input',()=>{if(lastDashboard)renderActivity(lastDashboard)});
$('clear-filter').addEventListener('click',()=>{
  $('activity-filter').value='';$('activity-filter').focus();
  if(lastDashboard)renderActivity(lastDashboard);
});
let resizeTimer;
window.addEventListener('resize',()=>{
  clearTimeout(resizeTimer);
  resizeTimer=setTimeout(()=>{if(lastDashboard){renderChart(lastDashboard);renderUniqueChart(lastDashboard);inspectDay(lastDashboard)}},120);
});
const repoSelect=$('repo-select');if(repoSelect)repoSelect.addEventListener('change',()=>activateRepository(repoSelect.value,true));
const repoTabs=$('repo-tabs');if(repoTabs)repoTabs.addEventListener('click',ev=>{const button=ev.target.closest('.repo-tab');if(button)activateRepository(button.dataset.repo,true)});
window.addEventListener('popstate',()=>activateRepository(repositoryFromLocation(),false));
document.addEventListener('visibilitychange',()=>{
  clearTimeout(timer);
  if(document.hidden)schedule();else refresh();
});
window.addEventListener('online',refresh);
window.addEventListener('offline',()=>{
  requestEpoch++;
  if(activeController)activeController.abort();
  activeController=null;inFlight=false;
  reportDelay('Offline');setLive('warn','OFFLINE · waiting for network');schedule();
});

refresh();
})();
JS
}

sub dashboard_html {
 my$hook=uc(webhook_state());my$hook_class=lc($hook)eq'live'?'ok':lc($hook)eq'listening'?'warn':'off';
 my$api=uc(api_state());my$api_class=lc($api)eq'online'?'ok':lc($api)eq'error'?'bad':lc($api)=~/^(?:waiting|limited)$/?'warn':'off';
 my$ci=uc(actions_state());my$ci_class=lc($ci)eq'online'?'ok':lc($ci)eq'error'?'bad':lc($ci)=~/^(?:waiting|limited)$/?'warn':'off';
 my$rss=uc(rss_state());my$rss_class=lc($rss)eq'online'?'ok':lc($rss)eq'error'?'bad':lc($rss)eq'waiting'?'warn':'off';
 my$auth=auth_short();my$auth_class=$auth eq'TOKEN OK'?'ok':$auth eq'TOKEN BAD'||$auth eq'AUTH ERROR'?'bad':'warn';

 my$repo=html_escape($CFG{repo});my$ver=html_escape(VERSION);my$app=html_escape(APP_NAME);my$account_name=html_escape($CFG{account});my$up=html_escape(uptime());
 my@repo_switch_rows=repository_status_rows();
 my$repo_options=join('',map{my$name=$_->{name};'<option value="'.html_escape($name).'"'.(repo_key($name)eq repo_key($CFG{repo})?' selected':'').'>'.html_escape($name).'</option>'}@REPOS);
 my$repo_tabs=join('',map{
  my$row=$_;my($owner,$name)=split(m{/},$row->{name},2);my@signals=grep{$_ ne'off'}map{clean($row->{$_}||'waiting')}qw(events actions traffic);
  my$state=!@signals?'off':grep({$_ eq'error'||$_ eq'offline'}@signals)?'bad':grep({$_ ne'online'}@signals)?'warn':'ok';
  my$active=repo_key($row->{name})eq repo_key($CFG{repo});my$primary=$row->{primary}?'<b class="repo-primary-mark">PRIMARY</b>':'';
  '<button type="button" class="repo-tab'.($active?' active':'').'" data-repo="'.html_escape($row->{name}).'" aria-pressed="'.($active?'true':'false').'" title="'.html_escape($row->{name}).'"><i class="repo-tab-dot '.$state.'" aria-hidden="true"></i><span class="repo-tab-label">'.html_escape($name).'</span><small>'.html_escape($owner).'</small>'.$primary.'</button>'
 }@repo_switch_rows);
 my($selected_repo_row)=grep{repo_key($_->{name})eq repo_key($CFG{repo})}@repo_switch_rows;$selected_repo_row||=$repo_switch_rows[0]||{};
 my@selected_signals=grep{$_ ne'off'}map{clean($selected_repo_row->{$_}||'waiting')}qw(events actions traffic);
 my$repo_context_state=!@selected_signals?'off':grep({$_ eq'error'||$_ eq'offline'}@selected_signals)?'bad':grep({$_ ne'online'}@selected_signals)?'warn':'ok';
 my$repo_context_health=html_escape('Events '.uc($selected_repo_row->{events}||'waiting').' · CI '.uc($selected_repo_row->{actions}||'waiting').' · Traffic '.uc($selected_repo_row->{traffic}||'waiting'));
 my$repo_count=scalar(@REPOS);my($repo_index)=grep{repo_key($REPOS[$_]{name})eq repo_key($CFG{repo})}0..$#REPOS;$repo_index=0 unless defined$repo_index;
 my$repo_github_url=html_escape('https://github.com/'.$CFG{repo});
 my$repo_permalink=html_escape('/repo/'.join('/',map{http_url_encode($_)}split(m{/},$CFG{repo},2)));
 my$q=scalar@{$STATE{pending}};my$qclass=$q?'warn':'ok';
 my$epi=!$NET{epiknet}{enabled}?'OFF':$NET{epiknet}{up}?'ONLINE':'OFFLINE';my$epi_class=!$NET{epiknet}{enabled}?'off':$NET{epiknet}{up}?'ok':'bad';
 my$lib=!$NET{libera}{enabled}?'OFF':$NET{libera}{up}?'ONLINE':'OFFLINE';my$lib_class=!$NET{libera}{enabled}?'off':$NET{libera}{up}?'ok':'bad';
 my$und=!$NET{undernet}{enabled}?'OFF':$NET{undernet}{up}?'ONLINE':'OFFLINE';my$und_class=!$NET{undernet}{enabled}?'off':$NET{undernet}{up}?'ok':'bad';
 my$und_channels=html_escape(join(' · ',map{$_->{name}.' '.($_->{joined}?'JOINED':'WAIT')}net_channels($NET{undernet})));
 my$lib_sasl=$NET{libera}{sasl_account}ne''?' · SASL '.uc($NET{libera}{sasl_state}):' · SASL off';
 my$lh=html_escape(($RUN{listener}?'HTTP listening':'HTTP DOWN').' · '.($STATE{last_hook_ok}?age($STATE{last_hook_ok}).' · '.($STATE{last_hook_event}||'event'):'No signed GitHub delivery seen yet').($STATE{last_hook_reject_at}?' · last reject '.age($STATE{last_hook_reject_at}).' '.$STATE{last_hook_reject_reason}:''));
 my$api_detail=html_escape(!github_rest_allowed()?'rate limited · resume '.rate_resume_text():$RUN{last_api_error}ne''?$RUN{last_api_error}:$RUN{last_api_ok}?'last OK '.age($RUN{last_api_ok}).' · events '.maxn($CFG{reconcile},$RUN{poll_min}).'s':'waiting for first successful poll');
 my$red=current_ci_failure_count();my$health_failures=current_ci_health_failure_count();my$branch_failures=current_ci_branch_failure_count();my$running=current_ci_running_count();my$expected=current_ci_expected_count();
 my$ci_detail=html_escape((!github_rest_allowed()?'rate limited · resume '.rate_resume_text():$RUN{actions_error}ne''?$RUN{actions_error}:$STATE{last_actions_ok}?'last API '.age($STATE{last_actions_ok}).' · '.($STATE{last_action_name}||'workflow').' '.($STATE{last_action_conclusion}||''):'waiting for first Actions poll').' · health '.$health_failures.' · branch '.$branch_failures.' · tracked '.$red.' · running '.$running.($CFG{actions_expect}?' · expected '.$expected:'').($CFG{actions_flaky_window}?' · flaky '.current_ci_flaky_count():'').($CFG{actions_slow}?' · slow alert '.duration_text($CFG{actions_slow}):''));
 my$ci_rel=ci_reliability_summary();my$ci_rel_state=uc($ci_rel->{state}||'waiting');
 my$ci_rel_class=$ci_rel->{state}eq'stable'?'ok':$ci_rel->{state}eq'degraded'?'bad':$ci_rel->{state}eq'off'?'off':'warn';
 my$ci_rel_pass=$ci_rel->{decisive_runs}?traffic_num($ci_rel->{pass_rate},1).'%':'n/a';
 my$ci_rel_pass_class=!$ci_rel->{decisive_runs}?'off':$ci_rel->{pass_rate}>=95?'ok':$ci_rel->{pass_rate}>=80?'warn':'bad';
 my$ci_rel_scope=html_escape(@{$ci_rel->{health_scope}{branches}||[]}?join(', ',@{$ci_rel->{health_scope}{branches}}):'conservative');
 my$ci_rel_state_note=$ci_rel->{health_incidents}?$ci_rel->{health_incidents}.' health incident'.($ci_rel->{health_incidents}==1?'':'s'):$ci_rel->{branch_incidents}?$ci_rel->{branch_incidents}.' non-blocking branch incident'.($ci_rel->{branch_incidents}==1?'':'s'):$ci_rel->{decisive_runs}?'no active incident':'collecting baseline';
 my$ci_rel_incident_class=$ci_rel->{health_incidents}?'bad':$ci_rel->{branch_incidents}?'warn':$ci_rel->{resolved_incidents}?'ok':'off';
 my$rss_detail_txt=html_escape($RUN{rss_error}ne''?$RUN{rss_error}:$STATE{last_rss_ok}?age($STATE{last_rss_ok}).' · '.($STATE{last_rss_title}||'feed OK'):'waiting for first successful poll');
 my$rss_detail_html=$STATE{last_rss_link}ne''&&$STATE{last_rss_title}ne''
  ? age($STATE{last_rss_ok}).' · <a href="'.html_escape($STATE{last_rss_link}).'" rel="noopener noreferrer">'.html_escape($STATE{last_rss_title}).'</a>'
  : $rss_detail_txt;

 my$last=$STATE{last_event_text}?short(repair_activity_text($STATE{last_event_text},$STATE{last_event_source}),220):'No event cached yet';
 my$le=html_linkify($last);my$last_source=html_escape(uc($STATE{last_event_source}||'legacy'));
 my$last_age=html_escape($STATE{last_event_at}?age($STATE{last_event_at}):'time unknown');

 my$health=health_report();my$health_txt=uc($health->{status});my$health_class=$health->{status}eq'ok'?'ok':'warn';
 my$qsum=queue_snapshot();my@qparts;
 my @groups;
 for my $name (sort keys %{$qsum->{by_repo}}){
  my $row=$qsum->{by_repo}{$name};
  next unless $row->{events};
  push @groups,"$name · $row->{events} events / $row->{obligations} remaining".($row->{overdue}?' (overdue)':'');
 }
 my $queue_groups=html_escape(join(' | ',@groups));
 for my$t(enabled_targets()){push@qparts,$t->{net}{label}.' '.$t->{channel}.' pending '.int($qsum->{by_target}{$t->{id}}{pending})}
 my$qdetail=html_escape(join(' · ',@qparts,$qsum->{obligations}.' remaining').' · oldest '.($qsum->{oldest_at}?age($qsum->{oldest_at}):'none'));my$state_info=state_status();my$state_txt=html_escape('state '.$state_info->{primary}.' · backup '.$state_info->{backup});
 my$hero_traffic_age=html_escape($STATE{last_traffic_ok}?age($STATE{last_traffic_ok}):'waiting');
 my@hero_rows=traffic_daily_rows();my$hero_max=1;for my$hr(@hero_rows){my$v=int($hr->{clones}||0)+int($hr->{views}||0);$hero_max=$v if$v>$hero_max}
 my$hero_spark=join('',map{my$v=int($_->{clones}||0)+int($_->{views}||0);my$h=$v?int(100*$v/$hero_max):0;$h=12 if$h>0&&$h<12;'<i style="height:'.$h.'%" title="'.html_escape(($_->{date}||'').' · '.$v.' combined').'"></i>'}@hero_rows);
 my@initial_refs=traffic_top('referrers');my@initial_paths=traffic_top('paths');
 my$initial_refs_html=@initial_refs?join('',map{'<div class="list-row"><span>'.html_escape($_->{referrer}||'direct').'</span><b>'.int($_->{count}||0).' · '.int($_->{uniques}||0).' unique</b></div>'}@initial_refs):'<div class="small">No referrer data.</div>';
 my$initial_paths_html=@initial_paths?join('',map{'<div class="list-row"><span>'.html_escape($_->{path}||'/').'</span><b>'.int($_->{count}||0).' · '.int($_->{uniques}||0).' unique</b></div>'}@initial_paths):'<div class="small">No path data.</div>';
 my$account=account_summary();
 my$account_recent_html=@{$account->{recently_pushed}}?join('',map{'<div class="list-row"><span><a href="'.html_escape($_->{html_url}).'" rel="noopener noreferrer">'.html_escape($_->{name}).'</a>'.($_->{language}?' · '.html_escape($_->{language}):'').'</span><b>'.html_escape(iso8601_epoch($_->{pushed_at})?age(iso8601_epoch($_->{pushed_at})):'never').'</b></div>'}@{$account->{recently_pushed}}):'<div class="small">No public repository cached yet.</div>';
 my$account_starred_html=@{$account->{most_starred}}?join('',map{'<div class="list-row"><span><a href="'.html_escape($_->{html_url}).'" rel="noopener noreferrer">'.html_escape($_->{name}).'</a>'.($_->{language}?' · '.html_escape($_->{language}):'').'</span><b>★ '.int($_->{stars}||0).' · forks '.int($_->{forks}||0).' · issues '.int($_->{open_issues}||0).'</b></div>'}@{$account->{most_starred}}):'<div class="small">No public repository cached yet.</div>';
 my$account_age=html_escape($account->{last_ok}?'public owner-only · updated '.age($account->{last_ok}):uc($account->{state}).' · '.($account->{error}||'first inventory pending'));
 my$account_star_delta=int($account->{trend}{stars}{delta}||0);my$account_star_sign=$account_star_delta>0?'+':'';my$account_star_class=$account_star_delta>0?'up':$account_star_delta<0?'down':'';
 my$account_prev_label=html_escape($account->{trend}{stars}{previous_date}||'previous snapshot');
 my$account_changes=account_change_rows();my$account_changes_html=@$account_changes?join('',map{'<div class="history-row"><span class="source">'.html_escape(uc($_->{kind}||'change')).'</span> <span class="muted">'.html_escape($_->{at}?age($_->{at}):'time unknown').'</span> '.html_escape($_->{text}||'').'</div>'}@$account_changes):'<div class="small">No portfolio change recorded yet.</div>';
 my$audience=traffic_audience_summary();
 my$closed_traffic=traffic_last_closed_snapshot();my$traffic_history=traffic_history_summary();
 my$closed_lag=$closed_traffic->{available}?int($closed_traffic->{lag_days}||1):1;
 my$closed_label=html_escape($closed_traffic->{available}?'J-'.$closed_lag.' · '.$closed_traffic->{date}:'J-1 · waiting');
 my$closed_clones=html_escape($closed_traffic->{available}?$closed_traffic->{clones}.' clones · '.$closed_traffic->{clone_uniques}.' unique cloners':'waiting for a closed GitHub day');
 my$closed_previous=clean($closed_traffic->{previous_date}||'');
 my$closed_clone_unique_delta=int($closed_traffic->{clone_unique_delta}||0);my$closed_view_unique_delta=int($closed_traffic->{view_unique_delta}||0);
 my$closed_clone_unique_delta_text=html_escape($closed_previous ne''?($closed_clone_unique_delta>0?'+':'').$closed_clone_unique_delta.' vs '.$closed_previous:'no previous closed day');
 my$closed_view_unique_delta_text=html_escape($closed_previous ne''?($closed_view_unique_delta>0?'+':'').$closed_view_unique_delta.' vs '.$closed_previous:'no previous closed day');
 my$closed_clone_unique_delta_class=$closed_previous eq''?'':$closed_clone_unique_delta>0?'up':$closed_clone_unique_delta<0?'down':'';
 my$closed_view_unique_delta_class=$closed_previous eq''?'':$closed_view_unique_delta>0?'up':$closed_view_unique_delta<0?'down':'';
 my$aud_week=$audience->{comparison_7d};my$aud_clone_change=$aud_week->{changes}{clones};
 my$aud_peak=$audience->{best_clone_unique};my$aud_peak_value=int($aud_peak->{clone_uniques}||0);my$aud_peak_date=html_escape(substr(clean($aud_peak->{date}||'?'),0,10));
 my$aud_change_sign=$aud_clone_change->{pct}>0?'+':'';my$aud_change_class=$aud_clone_change->{delta}>0?'up':$aud_clone_change->{delta}<0?'down':'';
 my$traffic_html=eval{traffic_dashboard_html()};
 if(!defined($traffic_html)||$@){
  my$why=clean($@||'unknown render error');$RUN{traffic_render_error}=$why;
  logmsg('WARN',"Traffic dashboard render failed: $why");
  $traffic_html='<section class="card full traffic-panel"><div class="label">GitHub Traffic</div><div class="value bad">RENDER DEGRADED</div><div class="small">'.html_escape($why).'</div></section>';
 }else{$RUN{traffic_render_error}=''}
 my@hist=recent_history($CFG{history_show});my$history_html='';
 for my$h(@hist){$history_html.='<div class="history-row"><span class="source">'.html_escape(uc($h->{source}||'event')).'</span> <span class="muted">'.html_escape($h->{at}?age($h->{at}):'time unknown').'</span> '.html_linkify(repair_activity_text($h->{text},$h->{source})).'</div>'}
 $history_html='<div class="small">No activity history yet</div>' if$history_html eq'';
 my$hook_stats=html_escape("recv $STATS{hook_received} · valid $STATS{hook_valid} · sent $STATS{hook_sent} · dupes $STATS{hook_dupe} · hidden $STATS{hook_suppressed} · rejected $STATS{hook_invalid} · sig $STATS{hook_bad_signature} · media $STATS{hook_bad_content_type} · hdr $STATS{hook_missing_headers} · json $STATS{hook_bad_json} · repo $STATS{hook_wrong_repo}");
 my$poll_stats=html_escape("runs $STATS{poll_runs} · pages $STATS{poll_pages} · new $STATS{poll_new} · sent $STATS{poll_sent} · commit subjects $STATS{push_enriched}/$STATS{push_enrich_requests} · enrich errors $STATS{push_enrich_errors} · skipped $STATS{push_enrich_skipped} · 304 $STATS{poll_not_modified} · gaps $STATS{poll_gap} · errors $STATS{poll_errors}");
 my$actions_stats=html_escape("polls $STATS{actions_polls} · pages $STATS{actions_pages} · new $STATS{actions_new} · failures $STATS{actions_failures} · recovered $STATS{actions_recoveries} · slow $STATS{actions_slow_alerts} · missing $STATS{actions_missing_alerts} · flaky $STATS{actions_flaky_alerts} · sent $STATS{actions_sent} · enriched $STATS{actions_enriched} · enrich skipped $STATS{actions_enrich_skipped} · 304 $STATS{actions_not_modified} · gaps $STATS{actions_gap} · errors $STATS{actions_errors}");
 my$rss_stats=html_escape("polls $STATS{rss_polls} · new $STATS{rss_new} · sent $STATS{rss_sent} · 304 $STATS{rss_not_modified} · same $STATS{rss_unchanged} · errors $STATS{rss_errors}");

 my@bt=broadcast_target_snapshot($qsum);my$irc_pills='';my$broadcast_targets_html='';
 for my$b(@bt){
  my$cls=$b->{joined}?'ok':$b->{online}?'warn':'bad';my$state=$b->{joined}?'ON':$b->{online}?'WAIT':'OFF';
  $irc_pills.='<span class="pill"><b>'.html_escape($b->{label}.' '.$b->{channel}).'</b><span class="'.$cls.'">'.$state.'</span></span>';
  $broadcast_targets_html.='<div class="broadcast-target"><b>'.html_escape($b->{label}.' '.$b->{channel}).' <span class="'.$cls.'">'.$state.'</span></b><small>sent '.int($b->{sent}).' · pending '.int($b->{pending}).' · oldest '.html_escape($b->{oldest_at}?age($b->{oldest_at}):'none').($b->{overdue}?' (overdue)':'').' · last '.html_escape($b->{last_at}?age($b->{last_at}):'never').'</small></div>';
 }
 my$gh_pills='<span class="pill">API <b class="'.$api_class.'">'.$api.'</b></span><span class="pill">CI <b class="'.$ci_class.'">'.$ci.'</b></span><span class="pill">Traffic <b class="'.(traffic_state()eq'online'?'ok':traffic_state()eq'error'?'bad':'warn').'">'.html_escape(uc(traffic_state())).'</b></span><span class="pill">'.$account_name.' <b class="'.(account_state()eq'online'?'ok':account_state()eq'error'?'bad':account_state()eq'off'?'off':'warn').'">'.html_escape(uc(account_state())).'</b></span><span class="pill">Auth <b class="'.$auth_class.'">'.html_escape($auth).'</b></span>';
 my$source_pills='<span class="pill">Webhook <b class="'.$hook_class.'">'.$hook.'</b></span><span class="pill">RSS <b class="'.$rss_class.'">'.$rss.'</b></span>';
 my$sys_pills='<span class="pill">Queue <b class="'.($q?'warn':'ok').'">'.$q.'</b></span><span class="pill">State <b class="'.($state_info->{primary}eq'ok'?'ok':'warn').'">'.html_escape($state_info->{primary}).'</b></span><span class="pill">Uptime <b>'.$up.'</b></span>';
 my$hero_fanout_total=scalar(@bt);my$hero_fanout_joined=scalar grep{$_->{joined}}@bt;
 my$essential_pills=
  '<span class="pill">Webhook <b class="'.$hook_class.'">'.$hook.'</b></span>'.
  '<span class="pill">CI <b class="'.$ci_class.'">'.$ci.'</b></span>'.
  '<span class="pill">Fan-out <b class="'.($hero_fanout_joined==$hero_fanout_total?'ok':'warn').'">'.$hero_fanout_joined.'/'.$hero_fanout_total.'</b></span>'.
  '<span class="pill">Queue <b class="'.($q?'warn':'ok').'">'.$q.'</b></span>'.
  '<span class="pill">RSS <b class="'.$rss_class.'">'.$rss.'</b></span>';
 my$last_broadcast=@{$STATE{broadcast_history}}?$STATE{broadcast_history}[-1]:undef;my$broadcast_recent='';
 if($last_broadcast){my$total=scalar keys%{$last_broadcast->{targets}||{}};my$done=scalar grep{$_}values%{$last_broadcast->{targets}||{}};$broadcast_recent='<div class="broadcast-recent">Latest fan-out · '.html_escape($last_broadcast->{id}||'?').' · <b class="'.($done==$total?'ok':'warn').'">'.$done.'/'.$total.' delivered</b> · '.html_linkify(short($last_broadcast->{text}||'',180)).'</div>'}

 my $responsive=<<'CSS';
.top{position:relative;top:auto}
.jump,.activity-tools{display:flex;align-items:center;gap:8px;margin-bottom:8px}
.jump{position:sticky;top:0;background:#0b0c0ef7;z-index:15;border-bottom:1px solid var(--line)}
.jump a,.jump button,.activity-tools button,.activity-tools input,.watch{font:inherit;font-size:13px;border:1px solid var(--line2);border-radius:6px;padding:8px 12px;color:var(--text);background:var(--panel);cursor:pointer}
.jump a{background:none;border-color:transparent;text-decoration:none}
.jump button{margin-left:auto;color:#98c6ff}
.jump a:hover,.jump button:hover,.watch:hover,.watch[aria-pressed=true]{border-color:var(--accent);background:#152238}
.jump a,.jump button{display:flex;align-items:center;min-height:42px}
#overview,#operations,#activity,#ci-panel{scroll-margin-top:54px}
.fleet{margin-bottom:8px}.fleet label{display:flex;gap:6px;align-items:center;min-height:42px}
#fleet-count{font-size:13px;margin-left:12px}
#fleet-list{max-height:44vh;overflow:auto}
.watch{display:grid;grid-template-columns:1.2fr 2fr 1fr 1fr;width:100%;text-align:left;gap:8px;align-items:center;min-height:44px;margin-bottom:4px;overflow-wrap:anywhere}
#ops-list{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(240px,100%),1fr));gap:8px;margin-bottom:18px}
#ops-list>div{padding:14px;border:1px solid var(--line);border-radius:8px;background:var(--panel2);overflow-wrap:anywhere}
#ops-list p{color:#bac3d1;margin:8px 0 0;font-size:13px}#ops-list p.warn{color:var(--warn)}
#ops-list meter{width:100%}.activity-tools input{cursor:text;flex:1;min-width:0}
.repo-switching #repo-data,.repo-switching #fleet-list,.repo-switching #fleet-count{display:none}
#sync-note{overflow-wrap:anywhere}
:focus-visible{outline:2px solid #8bc4ff;outline-offset:-2px}
@media(max-width:900px){
 .watch{grid-template-columns:1fr 1fr}.watch strong,.watch span:first-of-type{grid-column:1/-1}
 .top .repo-rail,.top .repo-tabs,.top .repo-context,.toolbar-left,.toolbar-title,.repo-switcher,.toolbar-right{min-width:0;max-width:100%;box-sizing:border-box}
 .top .repo-rail{flex-direction:column;align-items:stretch;width:100%;flex-basis:auto}
 .repo-context,.panel-title,.toolbar-left,.toolbar-right,.repo-switcher{flex-wrap:wrap;white-space:normal;overflow-wrap:anywhere}
 .repo-tab,.range-btn,.activity-tools>*:not(span){min-height:44px}
 .activity-tools input,.repo-select{font-size:16px}
 .history-row,.panel-title>*,.repo-context>*{min-width:0;overflow-wrap:anywhere;white-space:normal}
}
@media(max-width:560px){
 .jump{gap:0;justify-content:space-between}.jump a,.jump button{font-size:12px;padding:6px 3px;margin:0;min-height:44px}
 .top .repo-select{width:100%;max-width:100%;min-width:0}
 .watch{font-size:13px;padding:10px}.toolbar-mark{display:none}
}
/* Dashboard 0.38 */
:root{--muted:#b3becc;--muted2:#a0aec0;--line:#303744;--bad:#ff7885;--warn:#ffd479}
#summary,#runtime{scroll-margin-top:54px}
.summary-head{display:flex;align-items:center;justify-content:space-between;gap:8px;margin:12px 0 8px;flex-wrap:wrap;font-size:15px}
.summary-head button{font:600 14px system-ui;color:var(--muted);background:#121820;border:1px solid #394658;padding:7px 16px;cursor:pointer}
.summary-head button:first-child{border-radius:7px 0 0 7px}
.summary-head button:last-child{border-radius:0 7px 7px 0}
.summary-head button[aria-pressed=true]{color:#eaf4ff;background:#183c66;border-color:#528ada}
.signals{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:8px;margin-bottom:8px}
.signal{--tone:#b4c6de;padding:12px 14px;display:grid;align-content:start;gap:5px;border:1px solid var(--line);border-left:3px solid var(--tone);border-radius:7px;background:linear-gradient(120deg,#19222e,#10141b);text-align:left;color:#dce7f4;cursor:pointer;font:600 13px/1.35 system-ui;text-decoration:none;overflow-wrap:anywhere;min-width:0}
.signal[data-level=ok]{--tone:#75d8af}.signal[data-level=bad]{--tone:#ff8792}.signal[data-level=warn]{--tone:#ffcf74}
.signal:hover{background:#1b2c40;text-decoration:none}
.signal strong{color:var(--tone);font-size:21px;font-variant-numeric:tabular-nums}
.signal small,.summary-head small,.daily small{color:var(--muted);font:400 13px/1.4 system-ui}
#issue-list{margin:0 0 8px;border-radius:6px;border:1px solid #755435;background:#271e18;color:#ffdbab;padding:9px 14px 9px 32px;font-size:14px;line-height:1.55;overflow-wrap:anywhere;max-height:12rem;overflow:auto}
#sync-note:not([hidden]){position:sticky;top:44px;background:#34291a;border:1px solid #cd944d;padding:10px;z-index:14}
.snapshot-old .signal{--tone:#c7cdd5;filter:grayscale(1)}
.ops-only #traffic-section,.ops-only #repo-data>.lower-grid,.ops-only .account-panel,.ops-only .toolbar-chip.repo-scope,.ops-only .pulse-strip>div:nth-child(5){display:none}
.unavailable .stat-meta,.unavailable .audience-strip{display:none}
.daily{margin-bottom:8px;max-height:390px;overflow:auto}
.daily table{width:100%;border-collapse:collapse;font:14px/1.5 system-ui;font-variant-numeric:tabular-nums}
.daily td,.daily th{border-bottom:1px solid var(--line);text-align:right;padding:7px}
.daily th:first-child{text-align:left}.daily tr:hover{background:#192639}
.daily thead{position:sticky;top:0;background:#1a222e}.daily small{margin-left:10px}
.panel-title,.stat-title,.history-row,.card summary{font-size:14px;line-height:1.45}
.stat-meta,.chart-legend,.toolbar-chip,.repo-tab-label,.panel-title small,.ci-reliability-cell small,.pulse-label,.repo-context,.stat-delta,.audience-cell span,.account-kpi span{font-size:12px;line-height:1.45}
.stat-meta,.toolbar-right,.panel-title,.chart-legend,.repo-context{flex-wrap:wrap}
.stat-meta>*,.panel-title>*,.toolbar-chip,.repo-context>*{min-width:0;white-space:normal;overflow-wrap:anywhere}
.chart-axis{fill:#b8c5d6;font-size:12px}.chart-dot{pointer-events:none}
@media(max-width:900px){
 .signals{grid-template-columns:repeat(2,minmax(0,1fr))}
 .summary-head button{min-height:44px}
 .signal strong{font-size:18px}.signal{padding:9px 10px}
 .daily table{font-size:12px}.daily th,.daily td{padding:5px 3px}
 .repo-context{width:100%;max-width:100%}
}
@media(max-width:560px){
 .toolbar-right .toolbar-chip.repo-scope{display:none}
 .signal strong{font-size:16px}.signal small{font-size:12px}
 .summary-head{font-size:14px}.summary-head button{padding:6px 11px}
 .daily{padding:6px}.daily small{display:block;margin-left:0}
 .stat-title{font-size:13px}.stat-meta{gap:4px}
}
@media(max-width:375px){
 .daily table{font-size:11px}.daily th,.daily td{padding:6px 1px}
}
@media(prefers-reduced-motion:reduce){*{animation:none!important;transition:none!important}}
#broadcast-targets{scroll-margin-top:60px}
#alert-panel{border:1px solid #6c4835;background:#1f1918;border-radius:8px;margin-bottom:8px}
.alert-head,.alert-item{display:flex;align-items:center;gap:12px;padding:10px 14px}
.alert-head{justify-content:space-between;color:#ffd2a5;font-size:14px}
#alert-items{max-height:240px;overflow:auto}
.alert-item{display:grid;grid-template-columns:58px minmax(0,1fr) minmax(0,1.3fr) 18px;font:14px/1.45 system-ui;text-align:left;width:100%;border:0;border-top:1px solid #47312b;min-height:48px;color:#eddfd7;background:none;cursor:pointer;overflow-wrap:anywhere}
.alert-item:hover,.alert-item:focus-visible{background:#332520}
.alert-item span:first-child{color:#ffb88a;font-size:12px;font-weight:700;letter-spacing:.04em}
.alert-item b{font-size:18px;color:#ffc797}
#health-notes{margin:0 0 8px}#health-count{overflow-wrap:anywhere;color:#ffcca2;cursor:pointer;padding:9px 10px;font-size:14px}
#issue-list{font-size:13px;max-height:120px}
.repo-switching #health-notes{display:none}
@media(max-width:700px){
 #alert-items{max-height:152px}
 .top .toolbar-left{width:100%}.top .toolbar-title{width:100%}
 .top .repo-switcher label{display:none}
 .top .repo-switcher{flex-wrap:nowrap}
 .top .repo-switcher .repo-select{flex:1;min-width:0;width:0}
 .top .repo-link{flex-shrink:0}
 .top .toolbar-right .toolbar-chip:last-child{display:none}
 .top .repo-tabs{padding-bottom:0}
 .top .repo-context{font-size:12px}
}
.repo-switching #alert-panel,.repo-switching #issue-list{display:none}
.fleet-tools,.date-tools{display:flex;align-items:center;gap:10px;flex-wrap:wrap;margin:8px 0}
.fleet-tools input[type=search],.fleet-tools select,.fleet-tools button,.date-tools button{border:1px solid #425167;border-radius:6px;color:#e3eefc;background:#131e2c;font:14px system-ui;padding:8px 12px;min-height:40px;min-width:0}
.fleet-tools input[type=search]{flex:1 1 200px}
.fleet-tools button,.fleet-tools select,.date-tools button{cursor:pointer}
.fleet-tools label{font-size:14px}
#repo-results{color:var(--muted);font-size:13px}
#day-inspector{margin-bottom:8px;background:#111923}
.date-tools{margin:0 0 8px;gap:16px}
.date-tools strong{font:600 14px system-ui;font-variant-numeric:tabular-nums}
.date-tools input{flex:1;min-width:0;height:36px;accent-color:#70aaff;cursor:pointer}
.date-tools button:disabled{opacity:.65;cursor:default}
.day-values{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:10px}
.day-values span{display:flex;align-items:center;justify-content:space-between;gap:6px;flex-wrap:wrap;font-size:14px;color:#c5cfdd;border-left:3px solid #5794f2;padding:0 10px}
.day-values span:nth-child(2){border-color:#b877d9}.day-values span:nth-child(3){border-color:#56d2c9}.day-values span:nth-child(4){border-color:#73bf69}
.day-values b{font:600 18px system-ui;font-variant-numeric:tabular-nums;color:#f1f7ff;overflow-wrap:anywhere}
.probe-line{stroke:#edf4ff;stroke-width:1.5;stroke-dasharray:4 4;pointer-events:none}
.chart-svg rect{cursor:crosshair}.tooltip{max-width:calc(100vw - 20px);font-size:13px;overflow-wrap:anywhere}
.range-btn{font-size:13px;min-width:42px;min-height:34px}
.card,.stat-panel{border-radius:8px}
@media(max-width:700px){
 .day-values{grid-template-columns:1fr 1fr}
 .date-tools input{order:3;flex:1 1 100%;height:44px}
 .date-tools{justify-content:space-between;gap:4px}
 .fleet-tools input[type=search],.fleet-tools select,.fleet-tools button,.date-tools button,.range-btn{min-height:44px;font-size:16px}
 .fleet-tools input[type=search]{flex:1 1 100%}
 .fleet-tools select{flex:auto}
 .alert-item{grid-template-columns:48px minmax(0,1fr) 16px;gap:4px 8px;padding:9px 10px}
 .alert-item span:nth-child(3){grid-column:2;font-size:13px}
 .alert-item b{grid-column:3;grid-row:1/3}
 .top{padding-top:6px;padding-bottom:6px;margin-bottom:4px}
 .top .repo-context{gap:4px 8px}
}
@media(pointer:coarse){.tooltip{display:none!important}}
/* RC3 */
:root{--bg:#090f1a;--panel:#111c2c;--panel2:#0e1726;--line:#223248;--line2:#364a64;--text:#eef4fd;--muted:#a9bad0;--muted2:#95a9c2;--accent:#56dec3;--accent2:#7becd2;--ok:#56dfb7;--bad:#ff9292;--warn:#ffd28a;--rail:230px}
html{scroll-padding-top:12px}
body{background:radial-gradient(ellipse at 68% 0,#102234 0,transparent 720px),var(--bg);font-variant-numeric:tabular-nums}
body,body button,body input,body select,body small,body .signal,body .signal small,body .alert-item,body .summary-head button,body .summary-head small,body .day-values b,body .daily table{font-family:Inter,"Segoe UI",Arial,sans-serif}
main{max-width:1640px;padding:0 32px 48px calc(var(--rail) + 32px);margin:0 auto}
.glyph{width:19px;height:19px;fill:none;stroke:currentColor;stroke-width:1.75;stroke-linecap:round;stroke-linejoin:round;flex:none}
.side{position:fixed;top:0;left:0;bottom:0;z-index:25;width:var(--rail);padding:24px 16px 16px;background:#0d1624;border-right:1px solid var(--line);display:flex;flex-direction:column;overflow:auto;scrollbar-width:thin}
.side>*{flex:none}.identity{display:flex;align-items:center;padding:0 6px;gap:12px}
.brand{height:39px;width:39px;display:grid;place-items:center;border-radius:12px;background:linear-gradient(130deg,#95f7d8,#39d2bf);color:#082227;box-shadow:0 5px 25px #31d9b21c}
.brand svg{height:29px;width:29px;stroke-width:2}
.identity h1{font-size:18px;line-height:1.2;letter-spacing:-.55px;color:var(--text);margin:0}
#version-badge{font-size:12px;color:var(--muted2);letter-spacing:.03em}
.nav-caption{color:#879cb6;letter-spacing:.15em;font-size:10px;font-weight:700;text-transform:uppercase;margin:34px 12px 12px}
.jump{display:flex;flex-direction:column;align-items:stretch;gap:4px;background:none;border:0;margin:0;position:static}
.jump a{display:flex;gap:13px;border:0;border-radius:9px;color:#b1c1d5;font-weight:500;min-height:44px;font-size:14px;padding:9px 13px}
.jump a[aria-current=location]{background:#153539;color:#76f3d4;font-weight:650}
.jump a:hover,.side .repo-tab:hover{background:#1b2b40;color:white}
.ops-only .jump a[href="#traffic-section"]{display:none}
.side .repo-rail,.side .repo-tabs,.side .repo-context{display:flex;flex-direction:column;align-items:stretch;border:0;gap:5px;width:100%;padding:0;flex:none;min-width:0;white-space:normal}
.side .repo-tab{display:grid;grid-template-columns:9px minmax(0,1fr) auto;grid-template-rows:auto auto;gap:3px 11px;background:none;border-radius:9px;border:1px solid transparent;box-shadow:none;padding:9px 12px;min-width:0}
.side .repo-tab.active{background:#17283e;border-color:#263e59}
.side .repo-tab-label,.side .repo-tab small{grid-column:2;max-width:100%;text-overflow:ellipsis;overflow:hidden;font:600 13px/1.35 Inter,Arial,sans-serif}
.side .repo-tab small{font-size:11px;font-weight:400;color:#93a9c2}
.side .repo-primary-mark{grid-column:3;grid-row:1/3;font-size:0;padding:0;background:none;border:0}
.side .repo-primary-mark:after{content:"★";font-size:13px;color:#ffcf80}
.side .repo-context{margin:8px 0 25px;align-items:flex-start;padding:0 12px;font-size:12px;gap:8px}
.side .repo-context-state{white-space:normal;display:block;line-height:1.65;color:#9eb2cc}
.side .repo-context-dot{display:none}
.side-health{margin-top:auto;border-top:1px solid var(--line);padding:16px 10px 0;font-size:11px;color:#b4c5d9;letter-spacing:.08em}
.top{display:flex;align-items:center;justify-content:space-between;margin:0 0 18px;padding:16px 0;background:none;border-bottom:1px solid var(--line);backdrop-filter:none;gap:10px}
.top .repo-switcher,.top .toolbar-right{margin:0;display:flex;align-items:center;gap:14px}
.top .repo-switcher label{color:var(--muted2);font:500 13px Arial,sans-serif;text-transform:none;letter-spacing:0}
.top .repo-select{color:#eaf3ff;font:600 14px Arial,sans-serif;background:#142236;padding:9px 13px;border:1px solid #2c415b;border-radius:8px;max-width:40vw}
#repo-link,.side .repo-permalink{font-size:13px;color:#82e6d3}
#live-wrap{display:flex;align-items:center;gap:9px;color:var(--ok);font-size:12px}
#live-wrap i{height:7px;width:7px;border-radius:50%;background:currentColor;box-shadow:0 0 0 4px #52efc015}
#live-wrap[data-state=bad],#live-wrap[data-state=warn]{color:var(--warn)}
#refresh-now{display:grid;place-items:center;width:38px;height:38px;border:1px solid #2c415b;border-radius:10px;background:#122137;color:var(--text);cursor:pointer}
#refresh-now:hover{color:var(--accent);border-color:currentColor}
#sync-note:not([hidden]){top:0}
.summary-head{margin:0 0 16px}
.summary-head>strong{font-size:24px;letter-spacing:-.65px;font-weight:650}
#summary .summary-head>strong{font-size:29px;letter-spacing:-1px}
.summary-head [role=group],.panel-toolbar{border:1px solid var(--line);padding:3px;border-radius:10px;background:#0b1523;display:flex}
.summary-head button,.range-btn{border:0!important;border-radius:7px!important;font-size:13px;background:none;padding:7px 17px;color:var(--muted);font-weight:600}
.summary-head button[aria-pressed=true],.range-btn.active{background:#1a3e45;color:#81f1dc;box-shadow:none}
.service-grid{display:grid;grid-template-columns:1.12fr 1fr;gap:16px;margin-bottom:16px}
.signals,.stat-row,.dashboard-row,.lower-grid{gap:14px;margin-bottom:16px}
.signals{grid-template-columns:repeat(2,minmax(0,1fr));margin:0}
.signal,.stat-panel,.routing,.card{border-radius:15px;border:1px solid var(--line);background:linear-gradient(118deg,#142135,#101a2b);box-shadow:0 4px 12px #03081618}
.signal{position:relative;display:flex;flex-direction:column;justify-content:center;align-items:flex-start;min-height:112px;padding:15px 18px;gap:4px}
.signal:hover{background:#192a41;border-color:#405973}
.signal span{display:flex;align-items:center;gap:9px;font-size:14px;font-weight:500;color:#bdcde3}
.signal .glyph{color:var(--tone)}
.signal strong{font-size:25px;letter-spacing:-.6px;line-height:1.25;color:var(--text)}
.signal:first-child strong{color:var(--tone);font-size:21px;letter-spacing:.02em}
.signal small{font-size:13px;overflow-wrap:anywhere;max-width:100%}
.routing{padding:16px 20px;display:flex;flex-direction:column;justify-content:space-between;min-width:0;background:radial-gradient(ellipse at 42% 50%,#11333d88,transparent 70%),radial-gradient(#29405977 .85px,transparent 1px) 0 0/14px 14px,#0f1b2b}
.map-heading,.map-foot{display:flex;align-items:center;justify-content:space-between;gap:6px;flex-wrap:wrap}
.map-heading strong{font-size:16px}
#map-count{font-size:12px;color:#c7d7e9;background:#1a2c42;border:1px solid #2c4159;border-radius:15px;padding:4px 10px}
.map-foot{font-size:12px;color:var(--muted);overflow-wrap:anywhere}
.map-foot a{color:var(--accent2)}
#route-link{display:block;width:100%}
#route-map{display:block;width:100%;height:174px;font-size:14px;font-weight:600;color:#55e3c2}
.wire{stroke:currentColor;fill:none;stroke-width:2;opacity:.34}
.wire.flow,.wire.broken{stroke-dasharray:6 14;opacity:.95}
.wire.flow{animation:route 4s linear infinite}
@keyframes route{to{stroke-dashoffset:-80}}
.snapshot-old .routing,.snapshot-old #alert-panel{filter:grayscale(1)}
.snapshot-old .wire.flow{animation:none}
#alert-panel{background:#221e25;border:1px solid #54363e;border-radius:14px;overflow:hidden}
.alert-head{padding:11px 18px;color:#ffc39f}
#alert-count{font-size:12px;color:#e8bcac}
.alert-item{border-color:#42313b;padding:10px 18px;background:none}
.alert-item span:first-child{background:#452d32;text-align:center;padding:4px;border-radius:6px;font-size:11px}
.alert-item span:nth-child(3){color:#dfc4be}
#health-count{color:#dcb4ab;font-size:13px}
.card{padding:16px 18px}
details.card>summary{letter-spacing:0;text-transform:none;font-size:14px;color:#deebff;justify-content:flex-start}
details.card>summary:after{margin-left:auto}
#fleet-count{font-size:12px;font-weight:500;margin:0}
#traffic-section{margin-top:24px;scroll-margin-top:12px}
#traffic-section .summary-head strong small{font-size:12px;padding:4px 9px;border-radius:7px;letter-spacing:0;margin-left:7px;background:#1c2b42}
.stat-panel{padding:16px;display:grid;grid-template-columns:auto minmax(0,1fr);align-items:center;gap:7px 8px;--series:#72acff}
.stat-panel:before{display:none}
.stat-panel.unique{--series:#c890ff}.stat-panel.views{--series:#56d2c9}.stat-panel.visitors{--series:#86d892}
.spark{width:100%;max-width:112px;height:40px;color:var(--series);justify-self:end}
.stat-title,.stat-meta{grid-column:1/-1;min-width:0}
.stat-title{font-size:14px;color:#c0cfe4}
.stat-value{color:#f3f6ff;font-size:30px;margin:0}
.stat-meta{margin:0;gap:4px;font-size:12px;line-height:1.4;overflow-wrap:anywhere}
.panel-title{font-size:16px;color:#e2edfa;letter-spacing:-.2px;margin-bottom:14px}
.chart-grid{stroke:#2b3c53;stroke-dasharray:4 4}
.chart-legend{gap:12px;flex-wrap:wrap}
.archive-chips{display:flex;gap:6px;flex-wrap:wrap;margin:10px 0}
.archive-chips .toolbar-chip{background:#121c2c;flex-wrap:wrap}
.audience-cell,.pulse-cell,.ci-reliability-cell,.account-kpi,.audit-target{border-radius:10px;background:#111c2c}
@media(min-width:1051px) and (max-width:1260px){
 :root{--rail:196px}.side{padding:20px 10px}.service-grid{grid-template-columns:1fr 1fr}
 main{padding-right:18px;padding-left:calc(var(--rail) + 18px)}
 .signal,.stat-panel{padding:12px}.signal span{font-size:13px}
}
@media(max-width:1050px){
 main{padding:0 16px 36px}
 .side{position:static;width:auto;display:block;background:none;padding:14px 0 0;border:0;overflow:visible}
 .identity{padding:0;gap:9px}.identity>div:last-child{display:flex;align-items:center;gap:8px}
 .brand{width:32px;height:32px}
 .nav-caption,.side-health{display:none}
 .jump{flex-direction:row;gap:4px;overflow-x:auto;border-bottom:1px solid var(--line);margin:10px 0 0;scrollbar-width:thin}
 .jump a{gap:6px;padding:8px 10px;justify-content:center;flex:none;min-height:40px}
 .jump .glyph{width:16px}.side .repo-rail{display:none}
 .top{padding:10px 0;flex-direction:row;align-items:center}
 .top .repo-select{max-width:46vw}
 .service-grid{grid-template-columns:1.1fr 1fr;gap:10px}
 .signals,.stat-row{gap:10px}.signal{padding:12px}
 .routing{padding:14px}
}
@media(max-width:850px){
 .service-grid{grid-template-columns:1fr}
 .signals{grid-template-columns:repeat(2,minmax(0,1fr))}
 #route-map{height:152px}
 .top .repo-switcher label{display:none}
 .top .repo-switcher{flex:1;min-width:0}
 .top .repo-switcher .repo-select{width:0;max-width:none;flex:1}
}
@media(max-width:630px){
 main{padding:0 12px 30px}
 .jump{gap:4px}.jump a{padding:8px;font-size:13px;min-height:44px}
 .jump a .glyph{display:none}
 .top{margin-bottom:14px}
 .toolbar-right #live-wrap{position:absolute;right:2px;top:-87px;font-size:11px}
 #live-badge{max-width:33vw;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
 #refresh-now{width:44px;height:44px}
 .top .repo-switcher{gap:7px}
 #summary .summary-head>strong{font-size:23px}
 .summary-head>strong{font-size:20px}
 .summary-head{margin-bottom:12px}
 .summary-head button,.range-btn{min-height:40px;padding:6px 12px}
 .signal strong{font-size:21px}.signal:first-child strong{font-size:17px}
 .signal span,.stat-title{font-size:13px;gap:6px}
 .signal small,.stat-meta{font-size:12px}
 .signal .glyph{width:16px}
 .signal{min-height:104px;gap:5px}
 .signal,.stat-panel,.card,.routing{padding:12px;border-radius:12px}
 .routing{padding-bottom:10px}
 #route-map{height:auto}
 .map-heading strong{font-size:14px}
 .alert-item{padding:10px}
 .stat-value{font-size:23px}
 .stat-panel{gap:5px}
 .stat-panel .stat-title{font-size:13px}
 .chart-legend{font-size:12px}
 #alert-items{max-height:180px}
 .summary-head [role=group]{padding:2px}
 #traffic-section .summary-head{gap:5px}
 .identity h1{font-size:16px}
 #version-badge{font-size:10px}
}
/* Compact navigation and route details */
.brand,.jump .glyph,.signal .glyph,#live-wrap i,.top .repo-switcher label{margin-right:9px}
.identity,.jump a,.signal span,#live-wrap,.top .repo-switcher,.top .toolbar-right,details.card>summary,.chart-legend{gap:0}
.signal strong{margin:4px 0}.signal{gap:0}
#refresh-now,#repo-link,#fleet-count,.chart-legend span+span,.chart-legend #chart-updated{margin-left:12px}
#rail-toggle{display:none}
#route-link{border:0;background:none;color:inherit;padding:0;cursor:pointer;font:inherit}
#route-link:hover .wire{opacity:1}
#route-link:focus-visible{outline-offset:3px}
#channel-list{margin:8px 0 0;padding:0;list-style:none;max-height:160px;overflow:auto}
#channel-list li{display:flex;justify-content:space-between;border-top:1px solid var(--line2);padding:9px 0;font-size:13px;overflow-wrap:anywhere}
#channel-list li b{margin-left:10px;text-align:right}
#map-toggle{font:inherit;font-weight:600;background:none;border:0;padding:0 6px;color:var(--accent2);cursor:pointer}
.repo-switching .routing{visibility:hidden}
.signal span,.signal small,.panel-title,.stat-meta,.watch,.map-foot,.summary-head{overflow-wrap:anywhere;min-width:0}
.stat-value{overflow-wrap:anywhere;min-width:0}
.stat-panel{grid-template-columns:minmax(0,max-content) minmax(0,1fr)}
.stat-meta span{margin-right:5px}
.chart-legend>span{display:inline-flex;align-items:center}
.chart-legend i{margin-right:5px}
.top .repo-select{min-height:40px}
#live-badge{font-size:12px}
#live-wrap[data-state=sync]{color:#a7bdd3}
@media(min-width:1051px){
 .side .jump a{margin-bottom:3px}
}
@media(max-width:1050px){
 .side{position:relative}
 .side .repo-rail.expanded{display:block;position:absolute;top:calc(100% + 64px);left:0;right:0;max-height:55vh;overflow:auto;background:#111f32;padding:10px;box-shadow:0 15px 25px #0006;border:1px solid var(--line2);border-radius:12px}
 .side .repo-tabs{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr))}
 .side .repo-context{margin-bottom:5px}
 #rail-toggle{display:flex;justify-content:center;align-items:center;width:40px;height:40px;border:1px solid var(--line2);border-radius:9px;background:#142236;color:var(--accent2);margin-right:7px;cursor:pointer}
 #rail-toggle[aria-expanded=true]{background:#205147}
 .top .repo-switcher{flex:1}
 .top .repo-select{min-width:0;flex:1}
 .identity h1{margin-right:8px}
 .jump a{margin-right:3px}
}
@media(max-width:630px){
 .toolbar-right #live-wrap{position:static}
 #live-wrap i{display:none}
 #live-badge{font-size:11px;max-width:28vw}
 .top{display:grid;grid-template-columns:minmax(0,1fr) auto;gap:7px}
 .top .repo-switcher .repo-select{font-size:14px;padding:8px 4px;min-height:44px}
 #repo-link{font-size:0;margin-left:4px}
 #repo-link:after{content:"↗";font-size:19px}
 #refresh-now{margin-left:4px;width:39px}
 .jump a{font-size:12px;padding:7px}
 .top #live-wrap{display:none}
 .identity #live-wrap{display:flex;margin-left:auto}
 .signal .glyph{margin-right:5px}
 .signal{padding:10px}
 .stat-title{font-size:13px;line-height:1.35}
 .chart-legend span+span,.chart-legend #chart-updated{margin-left:6px}
 .routing{padding:13px}
 #route-map{min-height:118px}
 #map-toggle{min-height:32px}
 .map-foot a{display:none}
}
@media(max-width:420px){
.side .jump{display:grid;grid-template-columns:repeat(3,1fr);overflow:visible}
.side .jump a{margin:0;min-height:40px;padding:4px}
}
@media(prefers-reduced-motion:reduce){.wire.flow{animation:none}}
#alert-types:not([hidden]){display:flex;flex-wrap:wrap;padding:0 12px 7px}
#alert-types button{background:#30262e;color:#efd6ce;font-weight:600;font-family:inherit;font-size:12px;border:1px solid #68464c;border-radius:8px;min-height:34px;margin:0 5px 5px 0;padding:5px 11px;cursor:pointer}
#alert-types button[aria-pressed=true]{color:#ffdcbb;border-color:#e8a678;background:#52352e}
#alert-types button:hover{border-color:#ffdcbb}
#alert-types button:focus-visible{outline:2px solid #62e5ca}
@media(max-width:630px){#alert-types button{min-height:42px;padding:4px 8px}}
CSS
 return <<"HTML";
<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>$app $ver</title>
<script src="?asset=dashboard-js" defer></script>
<style>
:root{color-scheme:dark;--bg:#0b0c0e;--panel:#111217;--panel2:#0e1014;--line:#24262d;--line2:#333640;--text:#e9edf2;--muted:#8d95a3;--muted2:#6f7784;--ok:#73bf69;--warn:#f2cc0c;--bad:#f2495c;--accent:#5794f2;--accent2:#73a5f5;--cyan:#56d2c9}
*{box-sizing:border-box}html{min-height:100%;scroll-behavior:smooth}body{margin:0;min-height:100vh;background:var(--bg);color:var(--text);font:14px/1.45 Inter,system-ui,-apple-system,Segoe UI,sans-serif}
body:before{content:"";position:fixed;inset:0;pointer-events:none;background:linear-gradient(90deg,transparent 0%,rgba(255,255,255,.012) 50%,transparent 100%)}
main{position:relative;z-index:1;max-width:1360px;margin:0 auto 40px;padding:0 18px}.top{position:sticky;top:0;z-index:20;display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:8px 16px;margin:0 -18px 12px;padding:10px 18px;background:rgba(11,12,14,.94);border-bottom:1px solid var(--line);backdrop-filter:blur(12px)}
h1{font-size:20px;font-weight:650;letter-spacing:-.02em;margin:0}.repo{color:#aab4c0;font-family:ui-monospace,SFMono-Regular,Consolas,monospace;font-size:11px;margin-top:1px}
.repo-switcher{display:flex;align-items:center;gap:6px;margin-top:3px}.repo-switcher label{color:var(--muted2);font:700 9px/1.2 Inter,system-ui,sans-serif;letter-spacing:.08em;text-transform:uppercase}.repo-select{max-width:310px;border:1px solid var(--line);border-radius:3px;background:#0f1115;color:#cfd7e1;padding:3px 24px 3px 7px;font:600 11px/1.25 ui-monospace,SFMono-Regular,Consolas,monospace;cursor:pointer}.repo-select:hover,.repo-select:focus{border-color:#3e6caa;outline:none}.repo-link{font-size:10px;white-space:nowrap}.panel-repo{color:var(--accent2);font:600 10px/1.2 ui-monospace,SFMono-Regular,Consolas,monospace}
.repo-rail{display:flex;align-items:center;justify-content:space-between;gap:10px;flex:1 0 100%;min-width:0;padding-top:8px;border-top:1px solid rgba(255,255,255,.055)}.repo-tabs{display:flex;align-items:stretch;gap:5px;min-width:0;overflow-x:auto;scrollbar-width:thin;padding-bottom:1px}.repo-tab{appearance:none;display:grid;grid-template-columns:auto auto;grid-template-rows:auto auto;column-gap:7px;align-items:center;min-width:142px;border:1px solid var(--line);border-radius:6px;background:#0f1115;color:var(--muted);padding:7px 9px;text-align:left;cursor:pointer;transition:border-color .12s ease,background .12s ease,color .12s ease}.repo-tab:hover{border-color:var(--line2);color:var(--text)}.repo-tab.active{border-color:#3e6caa;background:#151d2a;color:var(--text);box-shadow:inset 0 -2px 0 var(--accent)}.repo-tab-dot{grid-row:1/3;width:7px;height:7px;border-radius:50%;background:var(--muted2)}.repo-tab-dot.ok,.repo-context-dot.ok{background:var(--ok)}.repo-tab-dot.warn,.repo-context-dot.warn{background:var(--warn)}.repo-tab-dot.bad,.repo-context-dot.bad{background:var(--bad)}.repo-tab-label{font:700 11px/1.2 ui-monospace,SFMono-Regular,Consolas,monospace;white-space:nowrap}.repo-tab small{grid-column:2;color:var(--muted2);font-size:9px;line-height:1.2}.repo-primary-mark{grid-column:3;grid-row:1/3;align-self:center;color:var(--accent2);font-size:7px;letter-spacing:.08em}.repo-context{display:flex;align-items:center;justify-content:flex-end;gap:8px;color:var(--muted);font-size:9px;white-space:nowrap}.repo-context-state{display:flex;align-items:center;gap:6px}.repo-context-dot{width:7px;height:7px;border-radius:50%;background:var(--muted2)}.repo-permalink{padding-left:8px;border-left:1px solid var(--line)}.repo-switching .repo-scope,.repo-switching .stat-row,.repo-switching .dashboard-row,.repo-switching .audience-strip,.repo-switching .ci-reliability-panel{opacity:.48}.repo-scope,.stat-row,.dashboard-row,.audience-strip,.ci-reliability-panel{transition:opacity .15s ease}
.badge{border:1px solid var(--line);border-radius:999px;padding:5px 9px;color:var(--muted);white-space:nowrap;background:#10151c}
.grid{display:grid;grid-template-columns:repeat(12,minmax(0,1fr));gap:8px}.card{background:var(--panel);border:1px solid var(--line);border-radius:4px;padding:12px;box-shadow:none;transition:border-color .12s ease,background .12s ease}.card:hover{border-color:var(--line2);background:#13141a}
.label{font-size:12px;text-transform:uppercase;letter-spacing:.08em;color:var(--muted);margin-bottom:8px}.value{font-weight:700;font-size:17px}
.ok{color:var(--ok)}.warn{color:var(--warn)}.bad{color:var(--bad)}.off{color:var(--muted)}
.full{grid-column:1/-1}.small{font-size:13px;color:var(--muted);margin-top:7px;overflow-wrap:anywhere}
.stats{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:10px}.stat{padding:11px;border:1px solid var(--line);border-radius:9px;background:var(--bg)}
.stat b{display:block;color:var(--accent);font-size:12px;text-transform:uppercase;letter-spacing:.06em;margin-bottom:6px}.stat span{font-family:ui-monospace,SFMono-Regular,Consolas,monospace;font-size:13px}
.source{font-size:11px;padding:3px 7px;border:1px solid var(--line);border-radius:999px;color:var(--muted);margin-left:7px;vertical-align:middle}.muted{color:var(--muted)}.history-row{padding:7px 0;border-top:1px solid var(--line);overflow-wrap:anywhere}.history-row:first-child{border-top:0}
a{color:var(--accent);text-decoration:none}a:hover{text-decoration:underline}footer{margin-top:18px;color:var(--muted);font-size:12px}
.live-badge{display:inline-flex;align-items:center;gap:7px}.live-dot{width:7px;height:7px;border-radius:50%;background:currentColor;box-shadow:0 0 0 0 currentColor;animation:pulseLive 1.8s infinite}.live-badge.sync{color:var(--accent)}\@keyframes pulseLive{0%{box-shadow:0 0 0 0 currentColor}70%{box-shadow:0 0 0 7px transparent}100%{box-shadow:0 0 0 0 transparent}}.traffic-host{display:contents}.compact-card{padding:12px 14px}.compact-lines{display:flex;flex-wrap:wrap;gap:7px;margin-top:7px}.pill{display:inline-flex;align-items:center;gap:5px;border:1px solid var(--line);border-radius:999px;padding:4px 8px;background:rgba(0,0,0,.18);font-size:11px}.pill b{font-size:11px}.broadcast-grid{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:8px}.broadcast-target{border:1px solid var(--line);border-radius:10px;padding:10px;background:rgba(0,0,0,.17)}.broadcast-target b{display:block;font-size:12px}.broadcast-target small{display:block;color:var(--muted);margin-top:4px}.broadcast-recent{margin-top:10px;font-size:12px;color:var(--muted)}
.traffic-panel{background:var(--panel);border-color:#28323d}
.traffic-kpis{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:10px}.traffic-kpi{padding:14px;border:1px solid var(--line);border-radius:12px;background:rgba(0,0,0,.20)}
.traffic-kpi span{display:block;color:var(--muted);font-size:11px;text-transform:uppercase;letter-spacing:.06em}.traffic-kpi b{display:block;font-size:25px;margin:4px 0}.traffic-kpi small{color:var(--muted)}
.traffic-kpi.cyan b,.traffic-kpi.pink b{color:var(--accent2)}.traffic-kpi.green b,.traffic-kpi.yellow b{color:#b9c5d1}
.traffic-spark{height:130px;display:flex;align-items:flex-end;gap:5px;padding:14px;margin-top:12px;border:1px solid var(--line);border-radius:12px;background:rgba(0,0,0,.20)}
.traffic-day{flex:1;height:100%;display:flex;align-items:flex-end;gap:2px}.traffic-bar{flex:1;min-height:0;border-radius:5px 5px 2px 2px}.traffic-bar.clones{background:#607f9a}.traffic-bar.views{background:#8aa9bf}
.traffic-legend{display:flex;gap:16px;color:var(--muted);font-size:11px;margin:7px 0}.traffic-legend i{display:inline-block;width:9px;height:9px;border-radius:2px;margin-right:5px}.legend-clones{background:#607f9a}.legend-views{background:#8aa9bf}
.traffic-columns{display:grid;grid-template-columns:1fr 1fr;gap:12px;margin-top:12px}.traffic-columns>div{border:1px solid var(--line);border-radius:12px;padding:12px;background:rgba(0,0,0,.16)}.traffic-columns h3{font-size:12px;margin:0 0 7px;color:var(--accent)}
.traffic-list-row{display:flex;justify-content:space-between;gap:10px;border-top:1px solid var(--line);padding:6px 0;font-size:12px}.traffic-list-row:first-of-type{border-top:0}.traffic-list-row span{overflow-wrap:anywhere}.traffic-list-row b{white-space:nowrap;color:var(--muted)}
.traffic-table-wrap{overflow-x:auto;margin-top:12px}.traffic-table{width:100%;border-collapse:collapse;font-size:12px}.traffic-table th,.traffic-table td{padding:7px 9px;border-bottom:1px solid var(--line);text-align:right}.traffic-table th:first-child,.traffic-table td:first-child{text-align:left}.traffic-table th{color:var(--muted)}
.toolbar-left{display:flex;align-items:center;gap:10px;min-width:0}.toolbar-mark{width:27px;height:27px;border-radius:5px;display:grid;place-items:center;background:#161922;border:1px solid var(--line2);color:var(--accent);font-weight:800}.toolbar-title{min-width:0}.toolbar-right{display:flex;align-items:center;gap:6px;flex-wrap:wrap;justify-content:flex-end}.toolbar-chip{display:inline-flex;align-items:center;gap:6px;border:1px solid var(--line);background:#111217;border-radius:4px;padding:5px 8px;color:var(--muted);font-size:10px}.toolbar-chip strong{color:var(--text);font-weight:600}
.stat-row{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:8px;margin-bottom:8px}.stat-panel{min-height:108px;padding:11px 12px;border:1px solid var(--line);border-radius:4px;background:var(--panel);position:relative;overflow:hidden}.stat-panel:before{content:"";position:absolute;left:0;top:0;bottom:0;width:2px;background:var(--accent);opacity:.85}.stat-panel .stat-title{font-size:11px;color:var(--muted);font-weight:600}.stat-panel .stat-value{font-size:30px;line-height:1;margin-top:12px;letter-spacing:-.035em;font-weight:600;color:#f2f5f8}.stat-panel .stat-meta{display:flex;justify-content:space-between;gap:8px;margin-top:9px;color:var(--muted);font-size:10px}.stat-panel .stat-delta.up{color:var(--ok)}.stat-panel .stat-delta.down{color:var(--warn)}.stat-panel.clone:before{background:#5794f2}.stat-panel.unique:before{background:#73a5f5}.stat-panel.views:before{background:#56d2c9}.stat-panel.visitors:before{background:#73bf69}
.dashboard-row{display:grid;grid-template-columns:minmax(0,1.7fr) minmax(320px,1fr);gap:8px;margin-bottom:8px}.panel-title{display:flex;align-items:center;justify-content:space-between;gap:12px;margin-bottom:8px;color:#c7cdd5;font-size:11px;font-weight:600}.panel-title small{color:var(--muted2);font-weight:500}.chart-panel{min-height:305px}.chart-wrap{height:238px;position:relative}.chart-svg{display:block;width:100%;height:100%;overflow:visible}.chart-grid{stroke:#252831;stroke-width:1}.chart-axis{fill:#747d8b;font-size:10px}.chart-line-clones{fill:none;stroke:#5794f2;stroke-width:2}.chart-line-views{fill:none;stroke:#56d2c9;stroke-width:2}.chart-dot{stroke:#0b0c0e;stroke-width:2}.chart-area-clones{fill:url(#cloneArea);opacity:.17}.chart-area-views{fill:url(#viewArea);opacity:.11}.chart-legend{display:flex;gap:14px;align-items:center;color:var(--muted);font-size:10px;margin-top:5px;flex-wrap:wrap}.chart-legend i{width:9px;height:2px;display:inline-block;margin-right:5px;vertical-align:middle}.legend-blue{background:#5794f2}.legend-cyan{background:#56d2c9}.legend-unique-cloners{background:#b877d9}.legend-unique-visitors{background:#73bf69}
.unique-chart-panel{min-height:305px}.unique-chart-panel .chart-wrap{height:238px}.unique-chart-note{color:var(--muted2);font-size:10px;margin-top:5px}
.chart-line-cloner-uniques{fill:none;stroke:#b877d9;stroke-width:2}.chart-line-visitor-uniques{fill:none;stroke:#73bf69;stroke-width:2}.chart-area-cloner-uniques{fill:url(#clonerUniqueArea);opacity:.14}.chart-area-visitor-uniques{fill:url(#visitorUniqueArea);opacity:.11}
.audience-strip{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:6px;margin-bottom:8px}.audience-cell{display:flex;align-items:center;justify-content:space-between;gap:10px;background:var(--panel);border:1px solid var(--line);border-radius:4px;padding:8px 10px}.audience-cell span{color:var(--muted);font-size:9px;text-transform:uppercase;letter-spacing:.06em}.audience-cell strong{font-size:11px;text-align:right;color:#dce2e8}.audience-cell strong.up{color:var(--ok)}.audience-cell strong.down{color:var(--warn)}
.pulse-strip{display:grid;grid-template-columns:repeat(6,minmax(0,1fr));gap:6px;margin-bottom:8px}.pulse-cell{display:flex;align-items:center;justify-content:space-between;gap:8px;background:var(--panel);border:1px solid var(--line);border-radius:4px;padding:8px 10px}.pulse-cell .pulse-label{color:var(--muted);font-size:9px;text-transform:uppercase;letter-spacing:.06em}.pulse-cell .pulse-value{font-size:11px;text-align:right}
.ci-reliability-panel{margin-bottom:8px;border-color:#2b3442}.ci-reliability-grid{display:grid;grid-template-columns:repeat(6,minmax(0,1fr));gap:6px}.ci-reliability-cell{min-width:0;border:1px solid var(--line);border-radius:4px;background:#0f1115;padding:9px 10px}.ci-reliability-cell span{display:block;color:var(--muted);font-size:9px;text-transform:uppercase;letter-spacing:.06em}.ci-reliability-cell strong{display:block;margin-top:3px;font-size:16px;line-height:1.2;color:#dce2e8;overflow-wrap:anywhere}.ci-reliability-cell small{display:block;margin-top:4px;color:var(--muted2);font-size:9px;overflow-wrap:anywhere}.ci-reliability-cell strong.ok{color:var(--ok)}.ci-reliability-cell strong.warn{color:var(--warn)}.ci-reliability-cell strong.bad{color:var(--bad)}.ci-reliability-cell strong.off{color:var(--muted)}
.pulse-panel{display:flex;flex-direction:column;gap:8px}.pulse-row{display:flex;align-items:center;justify-content:space-between;gap:10px;padding-bottom:7px;border-bottom:1px solid var(--line)}.pulse-row:last-child{border-bottom:0}.pulse-label{color:var(--muted);font-size:10px;text-transform:uppercase;letter-spacing:.06em}.pulse-value{font-size:12px;color:#dce2e8;text-align:right}.pulse-value.ok{color:var(--ok)}.pulse-value.warn{color:var(--warn)}.pulse-value.bad{color:var(--bad)}
.lower-grid{display:grid;grid-template-columns:1fr 1fr;gap:8px;margin-bottom:8px}.list-panel{min-height:182px}.list-row{display:flex;justify-content:space-between;gap:12px;padding:7px 0;border-top:1px solid var(--line);font-size:11px}.list-row:first-child{border-top:0}.list-row span{color:#c9d0d8;overflow-wrap:anywhere}.list-row b{color:var(--muted);white-space:nowrap;font-weight:550}.panel-toolbar{display:flex;gap:4px;align-items:center}.range-btn{appearance:none;border:1px solid var(--line);background:#0f1115;color:var(--muted);border-radius:3px;padding:3px 7px;font-size:10px;cursor:pointer}.range-btn.active{border-color:#3e6caa;background:#172033;color:#dce9fa}.range-btn:hover{border-color:var(--line2);color:var(--text)}
.account-panel{margin-bottom:8px}.account-kpis{display:grid;grid-template-columns:repeat(6,minmax(0,1fr));gap:6px;margin:8px 0}.account-kpi{display:flex;align-items:center;justify-content:space-between;gap:8px;border:1px solid var(--line);border-radius:4px;background:#0f1115;padding:8px 10px}.account-kpi span{color:var(--muted);font-size:9px;text-transform:uppercase;letter-spacing:.06em}.account-kpi strong{font-size:15px}.account-meta{display:flex;justify-content:space-between;gap:12px;color:var(--muted);font-size:10px;margin-top:7px;flex-wrap:wrap}
.tooltip{position:fixed;z-index:40;pointer-events:none;background:#181a20;border:1px solid #343741;border-radius:4px;padding:7px 9px;color:#dce2e8;font-size:10px;box-shadow:0 8px 24px rgba(0,0,0,.35);display:none}.audit-summary{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:6px}.audit-target{padding:8px;border:1px solid var(--line);background:#0f1115;border-radius:3px}.audit-target strong{display:block;font-size:11px}.audit-target small{color:var(--muted);font-size:10px}
.hero{border:1px solid var(--line2);border-radius:15px;padding:15px 17px;margin-bottom:10px;background:#10151c;box-shadow:0 12px 34px rgba(0,0,0,.18)}
.hero-head{display:flex;justify-content:space-between;align-items:flex-start;gap:18px}.hero-title{font-size:11px;text-transform:uppercase;letter-spacing:.11em;color:#9aa6b5;font-weight:800}.hero-sub{margin-top:3px;color:var(--muted);font-size:11px}
.hero-metrics{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:8px;margin-top:12px}.hero-metric{padding:10px 11px;border:1px solid var(--line);border-radius:10px;background:#0e1319}.hero-metric span{display:block;color:var(--muted);font-size:9px;text-transform:uppercase;letter-spacing:.08em;font-weight:800}.hero-metric b{display:block;font-size:22px;line-height:1.1;margin-top:3px;letter-spacing:-.02em}.hero-metric small{display:block;color:var(--muted);margin-top:3px;font-size:10px}.hero-metric.clone b,.hero-metric.views b{color:var(--accent2)}.hero-metric.unique b,.hero-metric.visitors b{color:#c8d1dc}
.essential-strip{display:flex;align-items:center;justify-content:space-between;gap:12px;border:1px solid var(--line);border-radius:11px;padding:8px 10px;margin-bottom:11px;background:#0e1319}.essential-pills{display:flex;flex-wrap:wrap;gap:6px}.essential-note{color:var(--muted);font-size:11px;white-space:nowrap}
.section-title{grid-column:1/-1;display:flex;align-items:center;justify-content:space-between;margin:6px 2px -2px;color:var(--muted);font-size:11px;text-transform:uppercase;letter-spacing:.11em;font-weight:850}.section-title span{font-size:10px;text-transform:none;letter-spacing:0;font-weight:500}
.ops-grid{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:10px}.ops-grid .compact-card{min-height:116px}
.card.traffic-panel{border-color:rgba(103,232,249,.20);box-shadow:0 18px 60px rgba(0,0,0,.22)}
.hero-trends{display:flex;gap:8px;align-items:center;margin-top:9px}.trend-chip{display:inline-flex;align-items:center;gap:5px;color:var(--muted);font-size:10px;border-top:1px solid var(--line);padding-top:7px;min-width:0}.trend-chip b{color:#cbd5df;font-weight:700}.trend-up{color:var(--ok)!important}.trend-down{color:var(--warn)!important}.hero-spark{height:28px;display:flex;align-items:flex-end;gap:2px;margin-left:auto;min-width:160px;max-width:260px;flex:1}.hero-spark i{display:block;flex:1;min-width:2px;background:#3c5367;border-radius:2px 2px 0 0;opacity:.82}
details.card>summary{cursor:pointer;list-style:none;display:flex;align-items:center;justify-content:space-between;gap:12px;color:#a8b3c0;font-size:11px;text-transform:uppercase;letter-spacing:.09em;font-weight:800}details.card>summary::-webkit-details-marker{display:none}details.card>summary:after{content:"＋";font-size:14px;color:var(--muted)}details.card[open]>summary:after{content:"−"}details.card[open]>summary{margin-bottom:12px}.details-note{color:var(--muted);font-size:10px;text-transform:none;letter-spacing:0;font-weight:500}
\@media(max-width:900px){.stat-row{grid-template-columns:repeat(2,minmax(0,1fr))}.dashboard-row,.lower-grid{grid-template-columns:1fr}.chart-panel,.unique-chart-panel{min-height:275px}.pulse-strip,.ci-reliability-grid{grid-template-columns:repeat(3,minmax(0,1fr))}.audience-strip,.account-kpis{grid-template-columns:repeat(2,minmax(0,1fr))}.pulse-panel{min-height:auto}}
\@media(max-width:760px){.repo-rail{align-items:flex-start;flex-direction:column}.repo-tabs{width:100%}.repo-context{justify-content:flex-start;white-space:normal}.repo-tab{min-width:132px}}
\@media(max-width:560px){.stat-row{grid-template-columns:1fr 1fr}.stat-panel .stat-value{font-size:24px}.top{align-items:flex-start;flex-direction:column}.toolbar-right{justify-content:flex-start}.repo-switcher{flex-wrap:wrap}.repo-select{max-width:min(78vw,310px)}.chart-wrap,.unique-chart-panel .chart-wrap{height:205px}.pulse-strip,.ci-reliability-grid,.audience-strip{grid-template-columns:repeat(2,minmax(0,1fr))}.audit-summary{grid-template-columns:repeat(2,minmax(0,1fr))}}
\@media(max-width:900px){.hero-metrics,.ops-grid{grid-template-columns:repeat(2,minmax(0,1fr))}.essential-strip{align-items:flex-start;flex-direction:column}.essential-note{white-space:normal}}
\@media(max-width:900px){.grid{grid-template-columns:repeat(2,minmax(0,1fr))}.stats,.traffic-kpis,.broadcast-grid{grid-template-columns:repeat(2,minmax(0,1fr))}}
\@media(max-width:520px){.grid,.stats,.traffic-kpis,.traffic-columns,.broadcast-grid,.hero-metrics,.ops-grid,.account-kpis{grid-template-columns:1fr}.full{grid-column:1}.hero{padding:15px}.top{align-items:flex-start}.hero-head{flex-direction:column}.essential-strip{padding:9px}}
$responsive
</style>
</head>
<body><main>
<aside class="side">
<div class="identity"><div class="brand"><svg class="glyph" viewBox="0 0 24 24" aria-hidden="true"><path d="M2 12h5l3-9 4 18 3-9h5"/></svg></div><div><h1>$app</h1><span id="version-badge">v$ver</span></div></div>
<div class="nav-caption">Workspace</div>
<nav class="jump" aria-label="Dashboard sections"><a href="#summary"><svg class="glyph" viewBox="0 0 24 24" aria-hidden="true"><path d="M3 3h7v7H3z M14 3h7v7h-7z M3 14h7v7H3z M14 14h7v7h-7z"/></svg><span>Overview</span></a><a href="#traffic-section"><svg class="glyph" viewBox="0 0 24 24" aria-hidden="true"><path d="M3 20V4m0 16h18M7 15l4-5 4 2 6-8"/></svg><span>Traffic</span></a><a href="#ci-panel"><svg class="glyph" viewBox="0 0 24 24" aria-hidden="true"><path d="M4 13l5 5L20 6M3 4h8"/></svg><span>CI</span></a><a href="#operations"><svg class="glyph" viewBox="0 0 24 24" aria-hidden="true"><path d="M3 4l18 8-18 8 4-8zM7 12h14"/></svg><span>Delivery</span></a><a href="#activity"><svg class="glyph" viewBox="0 0 24 24" aria-hidden="true"><path d="M2 12h5l3-9 4 18 3-9h5"/></svg><span>Activity</span></a><a href="#runtime"><svg class="glyph" viewBox="0 0 24 24" aria-hidden="true"><path d="M4 4h16v16H4zM8 9l3 3-3 3m6 0h3"/></svg><span>Runtime</span></a></nav>
<div class="nav-caption">Repositories</div><div class="repo-rail" id="repo-rail"><nav class="repo-tabs" id="repo-tabs" aria-label="Watched repositories">$repo_tabs</nav><div class="repo-context"><span id="repo-count">$repo_count watched · @{[$repo_index+1]}/$repo_count</span><span class="repo-context-state"><i class="repo-context-dot $repo_context_state" id="repo-context-dot" aria-hidden="true"></i><span id="repo-context-health" aria-live="polite">$repo_context_health</span></span><a class="repo-permalink" id="repo-permalink" href="$repo_permalink">Permalink</a></div></div>
<div class="side-health"><span id="health-badge" class="$health_class">●</span> <strong id="health-text">HEALTH $health_txt</strong></div>
</aside>
<div class="top"><div class="repo-switcher"><button type="button" id="rail-toggle" aria-label="Watched repositories" aria-expanded="false" aria-controls="repo-rail"><svg viewBox="0 0 24 24" class="glyph" aria-hidden="true"><path d="M3 6h18M3 12h18M3 18h18"/></svg></button><label for="repo-select">Repository</label><select class="repo-select" id="repo-select" aria-label="Displayed GitHub repository">$repo_options</select><a class="repo-link" id="repo-link" href="$repo_github_url" rel="noopener noreferrer">GitHub ↗</a></div><div class="toolbar-right"><span id="live-wrap"><i></i><strong id="live-badge">Connecting…</strong></span><button type="button" id="refresh-now" aria-label="Refresh" title="Refresh"><svg class="glyph" viewBox="0 0 24 24" aria-hidden="true"><path d="M21 5v6h-6M3 19v-6h6M20 10a8 8 0 0 0-14-4M4 14a8 8 0 0 0 14 4"/></svg></button></div></div>
<p class="warn" role="status" id="sync-note" hidden></p>
<section id="summary" aria-label="Service overview">
<div class="summary-head"><strong>Overview</strong><div role="group" aria-label="Dashboard view"><button type="button" id="view-full" aria-pressed="true">Full</button><button type="button" id="view-ops" aria-pressed="false">Ops</button></div></div>
<div class="service-grid"><div class="signals">
<a class="signal" href="#runtime"><span><svg class="glyph" viewBox="0 0 24 24" aria-hidden="true"><path d="M12 21S3 17 3 10V5l9-3 9 3v5c0 7-9 11-9 11zM8 11l3 3 5-6"/></svg>Service health</span><strong id="service-signal">$health_txt</strong><small id="service-signal-note">Runtime diagnostics</small></a>
<button class="signal" type="button" id="open-review"><span><svg class="glyph" viewBox="0 0 24 24" aria-hidden="true"><path d="M6 4v16M6 12q12 0 12-8M3 4h6M3 20h6M15 4h6"/></svg>Repos to review</span><strong id="repos-signal">—</strong><small id="repos-signal-note">Open review list</small></button>
<a class="signal" href="#operations"><span><svg class="glyph" viewBox="0 0 24 24" aria-hidden="true"><path d="M3 8h18M3 16h18M10 3L6 21M18 3l-4 18"/></svg>IRC targets</span><strong id="irc-signal">$hero_fanout_joined / $hero_fanout_total</strong><small id="irc-signal-note">Channels joined</small></a>
<a class="signal" href="#operations"><span><svg class="glyph" viewBox="0 0 24 24" aria-hidden="true"><path d="M3 6h18M3 12h12M3 18h6"/></svg>Deliveries</span><strong id="queue-signal">—</strong><small id="queue-signal-note">Checking queue</small></a>
</div>
<div class="routing"><div class="map-heading"><strong>IRC routing</strong><span id="map-count"></span></div>
<button id="route-link" type="button" aria-controls="channel-list" aria-expanded="false"><svg id="route-map" viewBox="0 0 440 178" aria-hidden="true"></svg></button>
<div class="map-foot"><span id="map-repo">$repo</span><button id="map-toggle" type="button" aria-expanded="false" aria-controls="channel-list">Channels ＋</button><a href="#broadcast-targets">Delivery ↗</a></div><ul id="channel-list" hidden></ul></div></div>
<div id="alert-panel" hidden><div class="alert-head"><strong>Needs attention</strong><span id="alert-count"></span></div><div id="alert-types" role="group" aria-label="Filter alerts" hidden><button type="button" data-kind="">All</button><button type="button" data-kind="IRC">IRC</button><button type="button" data-kind="CI">CI</button><button type="button" data-kind="QUEUE">QUEUE</button><button type="button" data-kind="API">API</button></div><div id="alert-items"></div></div>
<details id="health-notes" hidden><summary id="health-count"></summary><ul id="issue-list" hidden></ul></details></section>
<details class="card fleet" id="overview"><summary>Repositories <span id="fleet-count"></span></summary>
<div class="fleet-tools"><input id="repo-filter" aria-keyshortcuts="/" title="Search repositories (/)" type="search" placeholder="Find repository" aria-label="Filter by repository name">
<select id="repo-order" aria-label="Repository order"><option value="review">Priority</option><option value="queue">Most pending</option><option value="ci">Most CI failures</option><option value="name">Name A–Z</option></select>
<label><input type="checkbox" id="review-only"> Needs review only</label><span id="repo-results"></span><button type="button" id="reset-repos">Reset</button></div><div id="fleet-list"></div></details>
<div id="repo-data">
<section id="traffic-section" aria-label="Selected repository traffic">
<div class="summary-head"><strong>Repository traffic <small>14 days</small></strong><small id="traffic-age"></small></div>
<div class="stat-row">
 <section class="stat-panel clone"><div class="stat-title">Clones · 14 days</div><div class="stat-value" id="stat-clones">$audience->{clones}</div><svg class="spark" id="trend-clones" viewBox="0 0 100 40" aria-hidden="true"></svg><div class="stat-meta"><span id="stat-clones-unique">$audience->{clone_uniques} unique cloners</span><span id="stat-clones-delta" class="stat-delta">@{[$closed_traffic->{available}?'J-'.$closed_lag.' · '.$closed_traffic->{clones}.' / '.$closed_traffic->{clone_uniques}.' unique':'J-1 waiting']}</span></div></section>
 <section class="stat-panel unique"><div class="stat-title">Unique cloners · 14 days</div><div class="stat-value" id="stat-clone-uniques">$audience->{clone_uniques}</div><svg class="spark" id="trend-clone_uniques" viewBox="0 0 100 40" aria-hidden="true"></svg><div class="stat-meta"><span id="stat-clone-uniques-today">@{[$closed_traffic->{available}?$closed_traffic->{clone_uniques}.' on J-'.$closed_lag:'J-1 waiting']}</span><span id="stat-clone-uniques-delta" class="stat-delta $closed_clone_unique_delta_class">$closed_clone_unique_delta_text</span></div></section>
 <section class="stat-panel views"><div class="stat-title">Views · 14 days</div><div class="stat-value" id="stat-views">$audience->{views}</div><svg class="spark" id="trend-views" viewBox="0 0 100 40" aria-hidden="true"></svg><div class="stat-meta"><span id="stat-views-unique">$audience->{view_uniques} unique visitors</span><span id="stat-views-delta" class="stat-delta">@{[$closed_traffic->{available}?'J-'.$closed_lag.' · '.$closed_traffic->{views}.' / '.$closed_traffic->{view_uniques}.' unique':'J-1 waiting']}</span></div></section>
 <section class="stat-panel visitors"><div class="stat-title">Unique visitors · 14 days</div><div class="stat-value" id="stat-view-uniques">$audience->{view_uniques}</div><svg class="spark" id="trend-view_uniques" viewBox="0 0 100 40" aria-hidden="true"></svg><div class="stat-meta"><span id="stat-view-uniques-today">@{[$closed_traffic->{available}?$closed_traffic->{view_uniques}.' on J-'.$closed_lag:'J-1 waiting']}</span><span id="stat-view-uniques-delta" class="stat-delta $closed_view_unique_delta_class">$closed_view_unique_delta_text</span></div></section>
</div>

<div class="dashboard-row">
 <section class="card chart-panel"><div class="panel-title"><span>Clones &amp; views · <b class="panel-repo" id="traffic-repo">$repo</b></span><div class="panel-toolbar"><button class="range-btn" data-range="7">7d</button><button class="range-btn active" data-range="14">14d</button><button class="range-btn" data-range="30">30d</button><button class="range-btn" data-range="90">90d</button></div></div><div class="chart-wrap"><svg id="traffic-chart" class="chart-svg" role="img" aria-label="GitHub clones and views over time"></svg><div id="chart-tooltip" class="tooltip"></div></div><div class="chart-legend"><span><i class="legend-blue"></i>Clones</span><span><i class="legend-cyan"></i>Views</span><span id="chart-updated">updated $hero_traffic_age · $traffic_history->{days}d retained</span></div></section>
 <section class="card unique-chart-panel"><div class="panel-title"><span>Unique audience</span><small id="unique-chart-range">14d daily curve</small></div><div class="chart-wrap"><svg id="unique-chart" class="chart-svg" role="img" aria-label="Daily unique cloners and unique visitors"></svg><div id="unique-chart-tooltip" class="tooltip"></div></div><div class="chart-legend"><span><i class="legend-unique-cloners"></i>Unique cloners</span><span><i class="legend-unique-visitors"></i>Unique visitors</span></div><div class="unique-chart-note">GitHub aggregates unique cloners and visitors; raw IP addresses are not exposed.</div></section>
</div>

<div class="card" id="day-inspector" hidden>
<div class="date-tools"><strong id="inspected-date"></strong><input type="range" min="0" max="0" step="1" value="0" id="day-slider" aria-label="Inspect a UTC day"><button id="day-latest" type="button">Latest</button></div>
<div class="day-values"><span>Clones <b id="day-clones"></b></span><span>Cloners <b id="day-clone_uniques"></b></span><span>Views <b id="day-views"></b></span><span>Visitors <b id="day-view_uniques"></b></span></div>
</div>
<details class="card daily"><summary>Daily figures · UTC <small id="day-count"></small></summary>
<table aria-label="Daily traffic for the selected range"><thead><tr><th scope="col">Date</th><th scope="col">Clones</th><th scope="col">Cloners</th><th scope="col">Views</th><th scope="col">Visitors</th></tr></thead><tbody id="daily-data"></tbody></table>
</details>
<div class="archive-chips"><span class="toolbar-chip repo-scope"><span id="toolbar-closed-label">$closed_label</span> <strong id="toolbar-latest-traffic">$closed_clones</strong></span><span class="toolbar-chip repo-scope">Audience <strong id="toolbar-audience">$audience->{clone_uniques} cloners · $audience->{view_uniques} visitors</strong></span><span class="toolbar-chip">UTC · rolling 14d</span></div><div class="audience-strip">
 <div class="audience-cell"><span>Clone depth</span><strong id="audience-clone-depth">@{[traffic_num($audience->{clones_per_unique},2)]} / cloner</strong></div>
 <div class="audience-cell"><span>Daily unique avg</span><strong id="audience-unique-average">@{[traffic_num($audience->{avg_daily_clone_uniques},1)]} cloners</strong></div>
 <div class="audience-cell"><span>Unique clone peak</span><strong id="audience-unique-peak">$aud_peak_value · $aud_peak_date</strong></div>
 <div class="audience-cell"><span>7d clones</span><strong id="audience-week-change" class="$aud_change_class">$aud_change_sign@{[traffic_num($aud_clone_change->{pct},1)]}% vs previous</strong></div>
</div>

</section>
<div class="pulse-strip">
 <div class="pulse-cell"><span class="pulse-label">Webhook</span><span class="pulse-value $hook_class" id="pulse-webhook">$hook</span></div>
 <div class="pulse-cell repo-scope"><span class="pulse-label">CI</span><span class="pulse-value $ci_class" id="pulse-ci">$ci</span></div>
 <div class="pulse-cell"><span class="pulse-label">Fan-out</span><span class="pulse-value" id="pulse-fanout">$hero_fanout_joined/$hero_fanout_total</span></div>
 <div class="pulse-cell"><span class="pulse-label">Queue</span><span class="pulse-value" id="pulse-queue">$q</span></div>
 <div class="pulse-cell repo-scope"><span class="pulse-label" id="pulse-closed-label">$closed_label</span><span class="pulse-value" id="pulse-today">$closed_clones</span></div>
 <div class="pulse-cell"><span class="pulse-label">Latest</span><span class="pulse-value" id="pulse-latest">$last_age</span></div>
</div>

<section class="card ci-reliability-panel" id="ci-panel">
 <div class="panel-title"><span>CI reliability · <b class="panel-repo" id="ci-repo">$repo</b></span><small id="ci-rel-window">$ci_rel->{window_days}d window · $ci_rel->{runs} runs retained · $ci_rel->{coverage_days}d coverage · health $ci_rel_scope</small></div>
 <div class="ci-reliability-grid">
  <div class="ci-reliability-cell"><span>Signal</span><strong id="ci-rel-state" class="$ci_rel_class">$ci_rel_state</strong><small id="ci-rel-state-note">$ci_rel_state_note</small></div>
  <div class="ci-reliability-cell"><span>Pass rate</span><strong id="ci-rel-pass" class="$ci_rel_pass_class">$ci_rel_pass</strong><small id="ci-rel-outcomes">$ci_rel->{success} success · $ci_rel->{failed} failed · all branches</small></div>
  <div class="ci-reliability-cell"><span>Incidents</span><strong id="ci-rel-incidents" class="$ci_rel_incident_class">$ci_rel->{health_incidents} / $ci_rel->{branch_incidents} / $ci_rel->{resolved_incidents}</strong><small>health / branch / resolved</small></div>
  <div class="ci-reliability-cell"><span>Mean recovery</span><strong id="ci-rel-mttr">@{[$ci_rel->{resolved_incidents}?duration_text($ci_rel->{mttr_seconds}):'n/a']}</strong><small>failure to next green</small></div>
  <div class="ci-reliability-cell"><span>Runtime p95</span><strong id="ci-rel-p95">@{[$ci_rel->{p95_duration_seconds}?duration_text($ci_rel->{p95_duration_seconds}):'n/a']}</strong><small>completed runs</small></div>
  <div class="ci-reliability-cell"><span>Green streak</span><strong id="ci-rel-streak" class="@{[$ci_rel->{green_streak}?'ok':'off']}">$ci_rel->{green_streak}</strong><small>latest all-branch runs</small></div>
 </div>
</section>

<div class="lower-grid"><section class="card list-panel"><div class="panel-title"><span>Top referrers</span><small>GitHub Traffic</small></div><div id="top-referrers">$initial_refs_html</div></section><section class="card list-panel"><div class="panel-title"><span>Popular content</span><small>GitHub Traffic</small></div><div id="top-paths">$initial_paths_html</div></section></div>

<section class="card full account-panel"><div class="panel-title"><span>$account_name · public project portfolio</span><small id="account-updated">$account_age</small></div>
 <div class="account-kpis">
  <div class="account-kpi"><span>Repositories</span><strong id="account-repositories">$account->{repositories}</strong></div>
  <div class="account-kpi"><span>Maintained</span><strong id="account-maintained" class="ok">$account->{maintained}</strong></div>
  <div class="account-kpi"><span>Active 30d</span><strong id="account-active">$account->{active_30d}</strong></div>
  <div class="account-kpi"><span>Stars</span><strong id="account-stars">$account->{stars}</strong></div>
  <div class="account-kpi"><span>Forks</span><strong id="account-forks">$account->{forks}</strong></div>
  <div class="account-kpi"><span>Stale &gt; $CFG{account_stale_days}d</span><strong id="account-stale" class="@{[$account->{stale}?'warn':'ok']}">$account->{stale}</strong></div>
 </div>
 <div class="lower-grid"><div><div class="panel-title"><span>Recently pushed</span><small>freshness</small></div><div id="account-recent">$account_recent_html</div></div><div><div class="panel-title"><span>Most starred</span><small>public signals</small></div><div id="account-starred">$account_starred_html</div></div></div>
 <div class="account-meta"><span id="account-hygiene">Missing: description $account->{missing_description} · license $account->{missing_license} · topics $account->{missing_topics} · archived $account->{archived} · forks $account->{forked}</span><span id="account-stars-delta" class="$account_star_class">$account_star_sign$account_star_delta vs $account_prev_label</span></div>
 <div class="panel-title" style="margin-top:10px"><span>Recent portfolio changes</span><small>silent audit · no broadcast</small></div><div id="account-changes">$account_changes_html</div>
</section>

<section id="operations" class="card full" style="margin-bottom:8px"><div class="panel-title"><span>Service diagnostics</span><small>All repositories</small></div><div id="ops-list"></div>
<div class="panel-title"><span>Delivery integrity</span><small>independent IRC target audit</small></div><div class="audit-summary" id="broadcast-targets">$broadcast_targets_html</div><div class="small" id="queue-groups" style="overflow-wrap:anywhere">$queue_groups</div><div class="broadcast-recent" id="broadcast-recent">$broadcast_recent</div></section>
<section id="activity" class="card full" style="margin-bottom:8px"><div class="panel-title"><span>Recent activity</span><small><span id="latest-source">$last_source</span> · <span id="latest-age">$last_age</span></small></div><div id="latest-text" class="value" style="font-size:14px;margin-bottom:8px">$le</div><div class="activity-tools"><input id="activity-filter" type="search" aria-label="Filter history by source or text" placeholder="Filter by source or text"><span id="activity-count"></span><button type="button" id="clear-filter">Clear</button></div><div id="recent-activity">$history_html</div></section>

<details class="card full" id="runtime" style="margin-bottom:8px"><summary>Runtime diagnostics <span class="details-note">IRC · GitHub APIs · sources · state</span></summary><div class="ops-grid"><div class="card compact-card"><div class="label">IRC fan-out</div><div class="compact-lines" id="irc-pills">$irc_pills</div><div class="small" id="irc-detail">@{[scalar(@bt)]} delivery targets · one persistent queue</div></div><div class="card compact-card"><div class="label">GitHub</div><div class="compact-lines" id="github-pills">$gh_pills</div><div class="small" id="github-detail">$api_detail · $ci_detail</div></div><div class="card compact-card"><div class="label">Sources</div><div class="compact-lines" id="source-pills">$source_pills</div><div class="small" id="source-detail">$lh · RSS $rss_detail_txt</div></div><div class="card compact-card"><div class="label">Runtime</div><div class="compact-lines" id="runtime-pills">$sys_pills</div><div class="small" id="runtime-detail">$qdetail · $state_txt</div></div></div></details>
<details class="card full"><summary>Persistent counters <span class="details-note">technical diagnostics</span></summary><div class="stats"><div class="stat"><b>Webhook</b><span id="counter-webhook">$hook_stats</span></div><div class="stat"><b>GitHub events</b><span id="counter-events">$poll_stats</span></div><div class="stat"><b>GitHub Actions</b><span id="counter-actions">$actions_stats</span></div><div class="stat"><b>Broadcast</b><span id="counter-broadcast">enqueued $STATS{broadcast_enqueued} · complete $STATS{broadcast_completed} · attempts $STATS{broadcast_delivery_attempts} · failures $STATS{broadcast_delivery_failures}</span></div><div class="stat"><b>GitHub Traffic</b><span id="counter-traffic">cycles $STATS{traffic_cycles} · requests $STATS{traffic_requests} · 403 $STATS{traffic_forbidden} · errors $STATS{traffic_errors}</span></div><div class="stat"><b>$account_name portfolio</b><span id="counter-account">polls $STATS{account_polls} · pages $STATS{account_pages} · 304 $STATS{account_not_modified} · repositories observed $STATS{account_repos_seen} · changes $STATS{account_changes_detected} · errors $STATS{account_errors}</span></div><div class="stat"><b>Forum RSS</b><span id="counter-rss">$rss_stats</span></div></div></details>
<footer>$app · live dashboard · Exact GitHub totals use a rolling 14-day UTC window; daily curves retain up to @{[MAX_TRAFFIC_DAYS]} days. “Unique” means GitHub unique cloners/visitors, not IP addresses. Portfolio data is restricted to public repositories owned by $account_name. · <a href="?api=dashboard">dashboard JSON</a> · <a href="?api=ci">CI reliability JSON</a> · <a href="?api=broadcast">broadcast JSON</a> · <a href="?api=traffic">traffic JSON</a> · <a href="?api=account">account JSON</a></footer>
</div></main></body></html>
HTML
}
sub status_payload {
 my $queue=queue_snapshot();
 my@targets=map{my$c=channel_config($_->{net},$_->{channel});{network=>$_->{net}{id},label=>$_->{net}{label},channel=>$_->{channel},transport=>$_->{net}{tls}?'tls':'tcp',joined=>$c&&$c->{joined}?1:0,join_error=>$c?clean($c->{join_error}||''):'',delivery_error=>$c?clean($c->{send_error}||''):'',delivery_retry_at=>$c?int($c->{send_retry_at}||0):0,plain_only=>$c&&$c->{plain_only}?1:0,awaiting=>delivery_receipt($_->{id})?1:0}}enabled_targets();
 my@repositories=repository_status_rows();
 +{
  version=>VERSION,repo=>$REPOS[0]{name},repos=>[configured_repo_names()],repositories=>\@repositories,uptime=>uptime(),icon_mode=>$CFG{icon_mode},
  irc=>{
   epiknet=>(!$NET{epiknet}{enabled}?'off':$NET{epiknet}{up}?'online':'offline'),
   libera=>(!$NET{libera}{enabled}?'off':$NET{libera}{up}?'online':'offline'),
   undernet=>(!$NET{undernet}{enabled}?'off':$NET{undernet}{up}?'online':'offline'),
   targets=>\@targets,repo_routes=>repo_route_rows(),required_targets=>[required_target_ids()],
   connections=>connection_snapshot(),
   heartbeat=>{idle_ping_seconds=>$CFG{irc_idle_ping},pong_timeout_seconds=>$CFG{irc_pong_timeout},timeouts=>$STATS{irc_heartbeat_timeouts}},
  },
  webhook=>webhook_state(),webhook_detail=>{last_reject_reason=>$STATE{last_hook_reject_reason}||'',last_reject_at=>$STATE{last_hook_reject_at}||0,duplicates=>$STATS{hook_dupe},suppressed=>$STATS{hook_suppressed},bad_signature=>$STATS{hook_bad_signature},bad_content_type=>$STATS{hook_bad_content_type},missing_headers=>$STATS{hook_missing_headers},invalid_json=>$STATS{hook_bad_json},wrong_repo=>$STATS{hook_wrong_repo},read_rejected=>$STATS{hook_read_rejected}},
  deduplication=>{poll=>$STATS{dedupe_poll},actions=>$STATS{dedupe_actions},ci_stale=>$STATS{dedupe_ci_stale}},
  github_api=>api_state(),github_actions=>actions_state(),ci_reliability=>{%{ci_reliability_summary()},repo=>$CFG{repo}},github_traffic=>{%{traffic_payload()},render_error=>$RUN{traffic_render_error}||''},github_account=>account_status_payload(),broadcast=>broadcast_payload($queue),
  current_ci_failures=>current_ci_failure_count(),current_ci_health_failures=>current_ci_health_failure_count(),current_ci_branch_failures=>current_ci_branch_failure_count(),current_ci_running=>current_ci_running_count(),current_ci_expected=>current_ci_expected_count(),current_ci_flaky=>current_ci_flaky_count(),auth=>auth_short(),rss=>rss_state(),
  health=>health_report(),http_listener=>{listening=>$RUN{listener}?1:0,started_at=>$RUN{http_listener_started}||0,error=>$RUN{http_listener_error}||'',bind=>$CFG{hook_bind},port=>$CFG{hook_port},last_at=>$RUN{http_last_at}||0,last_method=>$RUN{http_last_method}||'',last_path=>$RUN{http_last_path}||'',last_status=>$RUN{http_last_status}||0,root_post_alias=>$CFG{hook_root_alias}?1:0},state=>state_status(),ops_alerts=>{enabled=>$CFG{ops_alerts}?1:0,debounce_seconds=>$CFG{ops_debounce},degraded=>$STATS{ops_degraded_alerts},recovered=>$STATS{ops_recovery_alerts}},github_rate=>{commit_cache_hits=>$STATS{commit_cache_hits},reserve_skips=>$STATS{reserve_skips},scan_aborts=>$STATS{scan_aborts},enrichment_reserve=>$CFG{enrich_reserve},remaining=>$RUN{rate_remaining},limit=>$RUN{rate_limit},reset=>$RUN{rate_reset},blocked_until=>$RUN{rate_block_until}||0,reason=>$RUN{rate_block_reason}||''},
  queue=>scalar(@{$STATE{pending}}),queue_detail=>$queue,history_count=>scalar(@{$STATE{history}}),last_event_source=>$STATE{last_event_source}||'',last_event_at=>$STATE{last_event_at}||0,
  counters=>{
   webhook=>{received=>$STATS{hook_received},valid=>$STATS{hook_valid},sent=>$STATS{hook_sent},duplicates=>$STATS{hook_dupe},suppressed=>$STATS{hook_suppressed},rejected=>$STATS{hook_invalid},bad_signature=>$STATS{hook_bad_signature},bad_content_type=>$STATS{hook_bad_content_type},missing_headers=>$STATS{hook_missing_headers},invalid_json=>$STATS{hook_bad_json},wrong_repo=>$STATS{hook_wrong_repo},read_rejected=>$STATS{hook_read_rejected},disabled=>$STATS{hook_disabled_requests}},
   github_poll=>{runs=>$STATS{poll_runs},pages=>$STATS{poll_pages},gaps=>$STATS{poll_gap},new=>$STATS{poll_new},sent=>$STATS{poll_sent},not_modified=>$STATS{poll_not_modified},errors=>$STATS{poll_errors},commit_enrichment_enabled=>$CFG{commit_enrich}?1:0,commit_enrichment_max_per_scan=>$CFG{commit_enrich_max},commit_enrichment_requests=>$STATS{push_enrich_requests},commit_enriched=>$STATS{push_enriched},commit_enrichment_errors=>$STATS{push_enrich_errors},commit_enrichment_skipped=>$STATS{push_enrich_skipped}},
   actions=>{polls=>$STATS{actions_polls},pages=>$STATS{actions_pages},gaps=>$STATS{actions_gap},new=>$STATS{actions_new},failures=>$STATS{actions_failures},recoveries=>$STATS{actions_recoveries},slow_alerts=>$STATS{actions_slow_alerts},missing_alerts=>$STATS{actions_missing_alerts},flaky_alerts=>$STATS{actions_flaky_alerts},expect_cleared=>$STATS{actions_expect_cleared},sent=>$STATS{actions_sent},enriched=>$STATS{actions_enriched},enrich_skipped=>$STATS{actions_enrich_skipped},not_modified=>$STATS{actions_not_modified},errors=>$STATS{actions_errors}},
   traffic=>{cycles=>$STATS{traffic_cycles},requests=>$STATS{traffic_requests},errors=>$STATS{traffic_errors},forbidden=>$STATS{traffic_forbidden}},
   account=>{polls=>$STATS{account_polls},pages=>$STATS{account_pages},not_modified=>$STATS{account_not_modified},errors=>$STATS{account_errors},repos_seen=>$STATS{account_repos_seen},changes_detected=>$STATS{account_changes_detected}},
   rss=>{polls=>$STATS{rss_polls},new=>$STATS{rss_new},sent=>$STATS{rss_sent},not_modified=>$STATS{rss_not_modified},unchanged=>$STATS{rss_unchanged},errors=>$STATS{rss_errors}},
   irc=>{epiknet_sent=>$STATS{irc_epiknet_sent},libera_sent=>$STATS{irc_libera_sent},undernet_sent=>$STATS{irc_undernet_sent},undernet_teuk_sent=>$STATS{irc_undernet_teuk_sent},undernet_miaw_sent=>$STATS{irc_undernet_miaw_sent},delivery_rejected=>$STATS{irc_delivery_rejected},epiknet_reconnects=>$STATS{irc_epiknet_reconnects},libera_reconnects=>$STATS{irc_libera_reconnects},undernet_reconnects=>$STATS{irc_undernet_reconnects},heartbeat_pings=>$STATS{irc_heartbeat_pings},heartbeat_timeouts=>$STATS{irc_heartbeat_timeouts},join_retries=>$STATS{irc_join_retries},join_rejects=>$STATS{irc_join_rejects},command_throttled=>$STATS{command_throttled}},
   queue=>{dropped=>$STATS{queue_dropped},partial_dropped=>$STATS{queue_partial_dropped}},state=>{backups=>$STATS{state_backups},recoveries=>$STATS{state_recoveries},save_errors=>$STATS{state_save_errors}},ops=>{degraded=>$STATS{ops_degraded_alerts},recovered=>$STATS{ops_recovery_alerts}},rate_limit_hits=>$STATS{rate_limit_hits},
  },
  last_github_ok=>$RUN{last_api_ok}||0,last_actions_ok=>$STATE{last_actions_ok}||0,last_traffic_ok=>$STATE{last_traffic_ok}||0,last_account_ok=>$STATE{last_account_ok}||0,
  last_webhook_ok=>$STATE{last_hook_ok}||0,last_rss_ok=>$STATE{last_rss_ok}||0,
 };
}
sub prom_escape {
 my($s)=@_;$s//=q{};$s=clean($s);$s=~s/\\/\\\\/g;$s=~s/"/\\"/g;$s=~s/\n/\\n/g;$s;
}
sub prometheus_metrics {
 my$q=queue_snapshot();my$limited=github_rest_allowed()?0:1;my@out;my$tr=traffic_summary_data();my$aud=traffic_audience_summary();my$latest=traffic_latest_snapshot();my$closed=traffic_last_closed_snapshot();my$hist=traffic_history_summary();my$acct=account_summary();
 for my $key(qw(commit_cache_hits reserve_skips scan_aborts dedupe_poll dedupe_actions dedupe_ci_stale)){
  my $metric="githubwatch_github_".$key."_total";
  push @out,"# TYPE $metric counter","$metric $STATS{$key}";
 }
 my $links=connection_snapshot();
 for my $key(qw(connected_seconds reconnect_in_seconds pong_pending last_pong_at heartbeat_timeouts_total unexpected_pongs_total disconnects_total)){
  my $metric="githubwatch_irc_connection_$key";
  push @out,"# TYPE $metric ".($key=~/_total$/?'counter':'gauge');
  for my $id(sort keys %$links){
   push @out,$metric.'{network="'.prom_escape($id).'"} '.$links->{$id}{$key};
  }
 }
 push@out,'# HELP githubwatch_info IRC GitWatch build information';
 push@out,'# TYPE githubwatch_info gauge';
 push@out,'githubwatch_info{version="'.prom_escape(VERSION).'",repo="'.prom_escape($REPOS[0]{name}).'",account="'.prom_escape($CFG{account}).'"} 1';
 push@out,'# TYPE githubwatch_repository_configured gauge';push@out,'# TYPE githubwatch_repository_events_up gauge';push@out,'# TYPE githubwatch_repository_actions_up gauge';
 push@out,'# TYPE githubwatch_repository_ci_failures gauge';push@out,'# TYPE githubwatch_repository_ci_health_failures gauge';push@out,'# TYPE githubwatch_repository_ci_branch_failures gauge';push@out,'# TYPE githubwatch_repository_ci_running gauge';push@out,'# TYPE githubwatch_repository_events_last_ok_timestamp gauge';push@out,'# TYPE githubwatch_repository_actions_last_ok_timestamp gauge';push@out,'# TYPE githubwatch_repository_traffic_last_ok_timestamp gauge';
 for my$repo(@REPOS){my$x=with_repo_context($repo,sub{+{events=>api_state(),actions=>actions_state(),failures=>current_ci_failure_count(),health_failures=>current_ci_health_failure_count(),branch_failures=>current_ci_branch_failure_count(),running=>current_ci_running_count(),events_at=>int($RUN{last_api_ok}||0),actions_at=>int($STATE{last_actions_ok}||0),traffic_at=>int($STATE{last_traffic_ok}||0)}});my$l='{repo="'.prom_escape($repo->{name}).'"}';push@out,'githubwatch_repository_configured'.$l.' 1';push@out,'githubwatch_repository_events_up'.$l.' '.($x->{events}eq'online'?1:0);push@out,'githubwatch_repository_actions_up'.$l.' '.($x->{actions}eq'online'?1:0);push@out,'githubwatch_repository_ci_failures'.$l.' '.$x->{failures};push@out,'githubwatch_repository_ci_health_failures'.$l.' '.$x->{health_failures};push@out,'githubwatch_repository_ci_branch_failures'.$l.' '.$x->{branch_failures};push@out,'githubwatch_repository_ci_running'.$l.' '.$x->{running};push@out,'githubwatch_repository_events_last_ok_timestamp'.$l.' '.$x->{events_at};push@out,'githubwatch_repository_actions_last_ok_timestamp'.$l.' '.$x->{actions_at};push@out,'githubwatch_repository_traffic_last_ok_timestamp'.$l.' '.$x->{traffic_at}}
 push@out,'# TYPE githubwatch_uptime_seconds gauge';push@out,'githubwatch_uptime_seconds '.int(time-$RUN{started});
 push@out,'# TYPE githubwatch_http_listener_up gauge';push@out,'githubwatch_http_listener_up '.($RUN{listener}?1:0);
 push@out,'# TYPE githubwatch_irc_connected gauge';
 for my$n(enabled_nets()){push@out,'githubwatch_irc_connected{network="'.prom_escape($n->{id}).'"} '.($n->{up}?1:0)}
 push@out,'# TYPE githubwatch_irc_target_configured gauge';
 for my$t(enabled_targets()){push@out,'githubwatch_irc_target_configured{network="'.prom_escape($t->{net}{id}).'",channel="'.prom_escape($t->{channel}).'"} 1'}
 push@out,'# TYPE githubwatch_irc_target_joined gauge';
 for my$t(enabled_targets()){my$c=channel_config($t->{net},$t->{channel});push@out,'githubwatch_irc_target_joined{network="'.prom_escape($t->{net}{id}).'",channel="'.prom_escape($t->{channel}).'"} '.($c&&$c->{joined}?1:0)}
 for my $field (qw(capacity obligations partial_events overdue age_warn_seconds)){
  push @out,"# TYPE githubwatch_queue_$field gauge","githubwatch_queue_$field ".$q->{$field};
 }
 for my $field (qw(events obligations oldest_seconds)){
  my $metric="githubwatch_queue_repo_$field";
  push @out,"# TYPE $metric gauge";
  for my $repo (sort keys %{$q->{by_repo}}){
   push @out,$metric.'{repo="'.prom_escape($repo).'"} '.$q->{by_repo}{$repo}{$field};
  }
 }
 push@out,'# TYPE githubwatch_queue_items gauge';push@out,'githubwatch_queue_items '.$q->{total};
 push@out,'# TYPE githubwatch_queue_pending gauge';
 for my$n(enabled_nets()){push@out,'githubwatch_queue_pending{network="'.prom_escape($n->{id}).'"} '.int($q->{$n->{id}}||0)}
 push@out,'# TYPE githubwatch_queue_target_pending gauge';
 for my$t(enabled_targets()){push@out,'githubwatch_queue_target_pending{network="'.prom_escape($t->{net}{id}).'",channel="'.prom_escape($t->{channel}).'"} '.int($q->{by_target}{$t->{id}}{pending})}
 push@out,'# TYPE githubwatch_queue_oldest_seconds gauge';push@out,'githubwatch_queue_oldest_seconds '.$q->{oldest_seconds};
 push@out,'# TYPE githubwatch_queue_pending_oldest_seconds gauge';
 for my$n(enabled_nets()){my$k=$n->{id}.'_oldest_at';push@out,'githubwatch_queue_pending_oldest_seconds{network="'.prom_escape($n->{id}).'"} '.queue_age_seconds($q->{$k},int(time))}
 push@out,'# TYPE githubwatch_queue_target_oldest_seconds gauge';
 for my$t(enabled_targets()){push@out,'githubwatch_queue_target_oldest_seconds{network="'.prom_escape($t->{net}{id}).'",channel="'.prom_escape($t->{channel}).'"} '.$q->{by_target}{$t->{id}}{oldest_seconds}}
 push@out,'# TYPE githubwatch_broadcast_target_deliveries_total counter';
 push@out,'# TYPE githubwatch_broadcast_target_last_delivery_timestamp gauge';
 for my$t(enabled_targets()){
  my$d=$STATE{delivery_stats}{$t->{id}}; $d={}unless ref($d)eq'HASH';
  my$labels='{network="'.prom_escape($t->{net}{id}).'",channel="'.prom_escape($t->{channel}).'"}';
  push@out,'githubwatch_broadcast_target_deliveries_total'.$labels.' '.int($d->{sent}||0);
  push@out,'githubwatch_broadcast_target_last_delivery_timestamp'.$labels.' '.int($d->{last_at}||0);
 }
 push@out,'# TYPE githubwatch_ci_failures_current gauge';push@out,'githubwatch_ci_failures_current '.current_ci_failure_count();
 push@out,'# TYPE githubwatch_ci_health_failures_current gauge';push@out,'githubwatch_ci_health_failures_current '.current_ci_health_failure_count();
 push@out,'# TYPE githubwatch_ci_branch_failures_current gauge';push@out,'githubwatch_ci_branch_failures_current '.current_ci_branch_failure_count();
 push@out,'# TYPE githubwatch_ci_running_current gauge';push@out,'githubwatch_ci_running_current '.current_ci_running_count();
 push@out,'# TYPE githubwatch_ci_expected_current gauge';push@out,'githubwatch_ci_expected_current '.current_ci_expected_count();
 push@out,'# TYPE githubwatch_ci_flaky_current gauge';push@out,'githubwatch_ci_flaky_current '.current_ci_flaky_count();
 my$rel=ci_reliability_summary();
 push@out,'# TYPE githubwatch_ci_runs_retained gauge';push@out,'githubwatch_ci_runs_retained '.scalar(@{$STATE{ci_run_history}});
 push@out,'# TYPE githubwatch_ci_reliability_window_runs gauge';push@out,'githubwatch_ci_reliability_window_runs '.int($rel->{runs}||0);
 push@out,'# TYPE githubwatch_ci_reliability_pass_ratio gauge';push@out,'githubwatch_ci_reliability_pass_ratio '.sprintf('%.6f',($rel->{pass_rate}||0)/100);
 push@out,'# TYPE githubwatch_ci_incidents_active gauge';push@out,'githubwatch_ci_incidents_active '.int($rel->{active_incidents}||0);
 push@out,'# TYPE githubwatch_ci_health_incidents_active gauge';push@out,'githubwatch_ci_health_incidents_active '.int($rel->{health_incidents}||0);
 push@out,'# TYPE githubwatch_ci_branch_incidents_active gauge';push@out,'githubwatch_ci_branch_incidents_active '.int($rel->{branch_incidents}||0);
 push@out,'# TYPE githubwatch_ci_incidents_resolved gauge';push@out,'githubwatch_ci_incidents_resolved '.int($rel->{resolved_incidents}||0);
 push@out,'# TYPE githubwatch_ci_mttr_seconds gauge';push@out,'githubwatch_ci_mttr_seconds '.int($rel->{mttr_seconds}||0);
 push@out,'# TYPE githubwatch_ci_duration_p95_seconds gauge';push@out,'githubwatch_ci_duration_p95_seconds '.int($rel->{p95_duration_seconds}||0);
 push@out,'# TYPE githubwatch_ci_green_streak gauge';push@out,'githubwatch_ci_green_streak '.int($rel->{green_streak}||0);
 push@out,'# TYPE githubwatch_github_traffic_clones gauge';push@out,'githubwatch_github_traffic_clones '.int($tr->{clones}||0);
 push@out,'# TYPE githubwatch_github_traffic_clone_uniques gauge';push@out,'githubwatch_github_traffic_clone_uniques '.int($tr->{clone_uniques}||0);
 push@out,'# TYPE githubwatch_github_traffic_views gauge';push@out,'githubwatch_github_traffic_views '.int($tr->{views}||0);
 push@out,'# TYPE githubwatch_github_traffic_view_uniques gauge';push@out,'githubwatch_github_traffic_view_uniques '.int($tr->{view_uniques}||0);
 push@out,'# TYPE githubwatch_github_unique_cloners_14d gauge';push@out,'githubwatch_github_unique_cloners_14d '.int($tr->{clone_uniques}||0);
 push@out,'# TYPE githubwatch_github_unique_visitors_14d gauge';push@out,'githubwatch_github_unique_visitors_14d '.int($tr->{view_uniques}||0);
 push@out,'# TYPE githubwatch_github_unique_cloners_today gauge';push@out,'githubwatch_github_unique_cloners_today '.int($aud->{today_clone_uniques}||0);
 push@out,'# TYPE githubwatch_github_unique_visitors_today gauge';push@out,'githubwatch_github_unique_visitors_today '.int($aud->{today_view_uniques}||0);
 push@out,'# TYPE githubwatch_github_clones_per_unique_cloner gauge';push@out,'githubwatch_github_clones_per_unique_cloner '.sprintf('%.6f',$aud->{clones_per_unique}||0);
 push@out,'# TYPE githubwatch_github_views_per_unique_visitor gauge';push@out,'githubwatch_github_views_per_unique_visitor '.sprintf('%.6f',$aud->{views_per_unique}||0);
 push@out,'# TYPE githubwatch_github_clone_unique_ratio gauge';push@out,'githubwatch_github_clone_unique_ratio '.sprintf('%.6f',($aud->{clone_unique_rate}||0)/100);
 push@out,'# TYPE githubwatch_github_view_unique_ratio gauge';push@out,'githubwatch_github_view_unique_ratio '.sprintf('%.6f',($aud->{view_unique_rate}||0)/100);
 push@out,'# TYPE githubwatch_github_daily_unique_cloners_average gauge';push@out,'githubwatch_github_daily_unique_cloners_average '.sprintf('%.6f',$aud->{avg_daily_clone_uniques}||0);
 push@out,'# TYPE githubwatch_github_daily_unique_visitors_average gauge';push@out,'githubwatch_github_daily_unique_visitors_average '.sprintf('%.6f',$aud->{avg_daily_view_uniques}||0);
 push@out,'# TYPE githubwatch_github_latest_daily_clones gauge';push@out,'githubwatch_github_latest_daily_clones '.int($latest->{clones}||0);
 push@out,'# TYPE githubwatch_github_latest_daily_clone_uniques gauge';push@out,'githubwatch_github_latest_daily_clone_uniques '.int($latest->{clone_uniques}||0);
 push@out,'# TYPE githubwatch_github_latest_daily_views gauge';push@out,'githubwatch_github_latest_daily_views '.int($latest->{views}||0);
 push@out,'# TYPE githubwatch_github_latest_daily_view_uniques gauge';push@out,'githubwatch_github_latest_daily_view_uniques '.int($latest->{view_uniques}||0);
 push@out,'# TYPE githubwatch_github_latest_daily_partial gauge';push@out,'githubwatch_github_latest_daily_partial '.($latest->{partial}?1:0);
 push@out,'# TYPE githubwatch_github_last_closed_daily_available gauge';push@out,'githubwatch_github_last_closed_daily_available '.($closed->{available}?1:0);
 push@out,'# TYPE githubwatch_github_last_closed_daily_lag_days gauge';push@out,'githubwatch_github_last_closed_daily_lag_days '.int($closed->{lag_days}||0);
 push@out,'# TYPE githubwatch_github_last_closed_daily_clones gauge';push@out,'githubwatch_github_last_closed_daily_clones '.int($closed->{clones}||0);
 push@out,'# TYPE githubwatch_github_last_closed_daily_clone_uniques gauge';push@out,'githubwatch_github_last_closed_daily_clone_uniques '.int($closed->{clone_uniques}||0);
 push@out,'# TYPE githubwatch_github_traffic_history_days gauge';push@out,'githubwatch_github_traffic_history_days '.int($hist->{days}||0);
 push@out,'# TYPE githubwatch_github_traffic_last_ok_timestamp gauge';push@out,'githubwatch_github_traffic_last_ok_timestamp '.int($STATE{last_traffic_ok}||0);
 for my$m(qw(repositories maintained active_30d archived stale stars forks open_issues missing_description missing_license missing_topics)){
  push@out,'# TYPE githubwatch_github_account_'.$m.' gauge';push@out,'githubwatch_github_account_'.$m.' '.int($acct->{$m}||0);
 }
 push@out,'# TYPE githubwatch_github_account_last_ok_timestamp gauge';push@out,'githubwatch_github_account_last_ok_timestamp '.int($STATE{last_account_ok}||0);
 push@out,'# TYPE githubwatch_github_account_enabled gauge';push@out,'githubwatch_github_account_enabled '.($CFG{account_enabled}?1:0);
 push@out,'# TYPE githubwatch_github_account_changes_retained gauge';push@out,'githubwatch_github_account_changes_retained '.scalar(@{$STATE{account_changes}});
 push@out,'# TYPE githubwatch_github_account_repo_stars gauge';push@out,'# TYPE githubwatch_github_account_repo_forks gauge';push@out,'# TYPE githubwatch_github_account_repo_open_issues gauge';push@out,'# TYPE githubwatch_github_account_repo_last_push_timestamp gauge';
 for my$r(@{$STATE{account_repos}}){
  my$l='{account="'.prom_escape($CFG{account}).'",repo="'.prom_escape($r->{name}).'",language="'.prom_escape($r->{language}).'",archived="'.($r->{archived}?1:0).'",fork="'.($r->{fork}?1:0).'"}';
  push@out,'githubwatch_github_account_repo_stars'.$l.' '.int($r->{stars}||0);
  push@out,'githubwatch_github_account_repo_forks'.$l.' '.int($r->{forks}||0);
  push@out,'githubwatch_github_account_repo_open_issues'.$l.' '.int($r->{open_issues}||0);
  push@out,'githubwatch_github_account_repo_last_push_timestamp'.$l.' '.int(iso8601_epoch($r->{pushed_at}));
 }
 push@out,'# TYPE githubwatch_github_rest_limited gauge';push@out,'githubwatch_github_rest_limited '.$limited;
 my$ss=state_status();push@out,'# TYPE githubwatch_state_primary_valid gauge';push@out,'githubwatch_state_primary_valid '.($ss->{primary}eq'ok'?1:0);push@out,'# TYPE githubwatch_state_backup_valid gauge';push@out,'githubwatch_state_backup_valid '.($ss->{backup}eq'ok'?1:0);push@out,'# TYPE githubwatch_ops_alerts_enabled gauge';push@out,'githubwatch_ops_alerts_enabled '.($CFG{ops_alerts}?1:0);
 my@c=(
  ['githubwatch_http_requests_total',$STATS{http_requests}],['githubwatch_dashboard_api_requests_total',$STATS{dashboard_api_requests}],['githubwatch_dashboard_api_errors_total',$STATS{dashboard_api_errors}],['githubwatch_http_bad_requests_total',$STATS{http_bad_requests}],['githubwatch_http_chunked_requests_total',$STATS{http_chunked_requests}],['githubwatch_http_expect_continue_total',$STATS{http_expect_continue}],['githubwatch_webhook_root_alias_hits_total',$STATS{hook_root_alias_hits}],['githubwatch_webhook_received_total',$STATS{hook_received}],['githubwatch_webhook_valid_total',$STATS{hook_valid}],['githubwatch_webhook_duplicate_total',$STATS{hook_dupe}],['githubwatch_webhook_suppressed_total',$STATS{hook_suppressed}],['githubwatch_webhook_rejected_total',$STATS{hook_invalid}],['githubwatch_webhook_bad_signature_total',$STATS{hook_bad_signature}],['githubwatch_webhook_bad_content_type_total',$STATS{hook_bad_content_type}],['githubwatch_webhook_missing_headers_total',$STATS{hook_missing_headers}],['githubwatch_webhook_invalid_json_total',$STATS{hook_bad_json}],['githubwatch_webhook_wrong_repo_total',$STATS{hook_wrong_repo}],['githubwatch_webhook_read_rejected_total',$STATS{hook_read_rejected}],
  ['githubwatch_events_polls_total',$STATS{poll_runs}],['githubwatch_events_errors_total',$STATS{poll_errors}],['githubwatch_push_commit_enrichment_requests_total',$STATS{push_enrich_requests}],['githubwatch_push_commit_enriched_total',$STATS{push_enriched}],['githubwatch_push_commit_enrichment_errors_total',$STATS{push_enrich_errors}],['githubwatch_push_commit_enrichment_skipped_total',$STATS{push_enrich_skipped}],
  ['githubwatch_actions_polls_total',$STATS{actions_polls}],['githubwatch_actions_failures_total',$STATS{actions_failures}],['githubwatch_actions_recoveries_total',$STATS{actions_recoveries}],['githubwatch_actions_slow_alerts_total',$STATS{actions_slow_alerts}],['githubwatch_actions_missing_alerts_total',$STATS{actions_missing_alerts}],['githubwatch_actions_flaky_alerts_total',$STATS{actions_flaky_alerts}],['githubwatch_actions_errors_total',$STATS{actions_errors}],
  ['githubwatch_broadcast_enqueued_total',$STATS{broadcast_enqueued}],['githubwatch_broadcast_completed_total',$STATS{broadcast_completed}],['githubwatch_broadcast_delivery_attempts_total',$STATS{broadcast_delivery_attempts}],['githubwatch_broadcast_delivery_failures_total',$STATS{broadcast_delivery_failures}],['githubwatch_irc_delivery_rejected_total',$STATS{irc_delivery_rejected}],
  ['githubwatch_traffic_cycles_total',$STATS{traffic_cycles}],['githubwatch_traffic_requests_total',$STATS{traffic_requests}],['githubwatch_traffic_errors_total',$STATS{traffic_errors}],['githubwatch_traffic_forbidden_total',$STATS{traffic_forbidden}],
  ['githubwatch_account_polls_total',$STATS{account_polls}],['githubwatch_account_pages_total',$STATS{account_pages}],['githubwatch_account_not_modified_total',$STATS{account_not_modified}],['githubwatch_account_errors_total',$STATS{account_errors}],['githubwatch_account_repositories_seen_total',$STATS{account_repos_seen}],['githubwatch_account_changes_detected_total',$STATS{account_changes_detected}],
  ['githubwatch_irc_heartbeat_pings_total',$STATS{irc_heartbeat_pings}],['githubwatch_irc_heartbeat_timeouts_total',$STATS{irc_heartbeat_timeouts}],['githubwatch_irc_join_retries_total',$STATS{irc_join_retries}],['githubwatch_irc_join_rejects_total',$STATS{irc_join_rejects}],['githubwatch_http_listener_starts_total',$STATS{http_listener_starts}],
  ['githubwatch_irc_undernet_sent_total',$STATS{irc_undernet_sent}],['githubwatch_irc_undernet_teuk_sent_total',$STATS{irc_undernet_teuk_sent}],['githubwatch_irc_undernet_miaw_sent_total',$STATS{irc_undernet_miaw_sent}],
  ['githubwatch_rss_polls_total',$STATS{rss_polls}],['githubwatch_rss_errors_total',$STATS{rss_errors}],['githubwatch_queue_partial_dropped_total',$STATS{queue_partial_dropped}],['githubwatch_queue_dropped_total',$STATS{queue_dropped}],['githubwatch_state_backups_total',$STATS{state_backups}],['githubwatch_state_recoveries_total',$STATS{state_recoveries}],['githubwatch_state_save_errors_total',$STATS{state_save_errors}],['githubwatch_ops_degraded_alerts_total',$STATS{ops_degraded_alerts}],['githubwatch_ops_recovery_alerts_total',$STATS{ops_recovery_alerts}],['githubwatch_rate_limit_hits_total',$STATS{rate_limit_hits}],
 );
 for my$c(@c){push@out,'# TYPE '.$c->[0].' counter';push@out,$c->[0].' '.int($c->[1]||0)}
 join("\n",@out)."\n";
}
sub normalized_http_path {
 my($p)=@_;$p//=q{};$p=~s/[?#].*$//;$p=~s{/$}{} if length($p)>1;$p||'/';
}
sub http_url_encode {
 my($s)=@_;$s//=q{};$s=encode('UTF-8',$s);$s=~s/([^A-Za-z0-9._~-])/sprintf('%%%02X',ord($1))/ge;$s;
}
sub http_url_decode {
 my($s)=@_;$s//=q{};$s=~tr/+/ /;$s=~s/%([0-9A-Fa-f]{2})/chr(hex($1))/ge;$s;
}
sub http_query_param {
 my($path,$want)=@_;return q{}unless defined$path&&$path=~/\?(.*?)(?:#.*)?$/;
 for my$p(split/[&;]/,$1){
  my($k,$v)=split/=/,$p,2;$k=http_url_decode($k);next unless$k eq$want;
  return http_url_decode($v//'');
 }
 q{};
}
sub dashboard_repo_path_spec {
 my($path)=@_;$path=normalized_http_path($path);
 return(0,undef)unless$path=~m{^/repo/([^/]+)/([^/]+)$};
 my$name=http_url_decode($1).'/'.http_url_decode($2);
 (1,repo_spec($name));
}
sub dashboard_payload {
 my$s=status_payload();
 $s->{primary_repo}=$REPOS[0]{name};
 $s->{repo}=$CFG{repo};
 $s->{selected_repo}=$CFG{repo};
 $s->{server_time}=int(time);
 $s->{last_event_text}=repair_activity_text($STATE{last_event_text}||'',$STATE{last_event_source});
 $s->{recent_activity}=[
  map{{source=>clean($_->{source}||'event'),at=>int($_->{at}||0),text=>repair_activity_text($_->{text}||'',$_->{source})}}
  recent_history($CFG{history_show})
 ];
 $s->{dashboard}={
  mode=>'component-poll',
  poll_seconds=>$CFG{dashboard_poll},
  hidden_poll_seconds=>$CFG{dashboard_hidden},
  timeout_seconds=>$CFG{dashboard_timeout},
  public_url=>$CFG{dashboard_public_url},
  repository_path=>'/repo/'.join('/',map{http_url_encode($_)}split(m{/},$CFG{repo},2)),
 };
 $s;
}

# ── Webhook HTTP ─────────────────────────────────────────────────────────────
sub cteq { my($a,$b)=@_;return 0 unless defined$a&&defined$b&&length$a==length$b;my@a=unpack'C*',$a;my@b=unpack'C*',$b;my$d=0;$d|=$a[$_]^$b[$_]for 0..$#a;!$d }
sub http_write_all {
 my($c,$bytes)=@_;return 0 unless$c;my$off=0;my$len=length($bytes);
 while($off<$len){
  my$n=syswrite($c,$bytes,$len-$off,$off);
  return 0 unless defined$n&&$n>0;$off+=$n;
 }
 1;
}
sub http_response {
 my($c,$code,$type,$body,$head_only,$body_is_bytes)=@_;
 my%r=(100=>'Continue',200=>'OK',202=>'Accepted',400=>'Bad Request',401=>'Unauthorized',404=>'Not Found',405=>'Method Not Allowed',411=>'Length Required',413=>'Payload Too Large',415=>'Unsupported Media Type',417=>'Expectation Failed',500=>'Internal Server Error',503=>'Service Unavailable');
 $body//=q{};my$b=$body_is_bytes?$body:encode('UTF-8',$body);
 my$h="HTTP/1.1 $code ".($r{$code}||'Status')."\r\n".
       "Content-Type: $type; charset=utf-8\r\n".
       "Content-Length: ".length($b)."\r\n".
       "Cache-Control: no-store\r\n".
       "X-Content-Type-Options: nosniff\r\n".
       "X-Frame-Options: DENY\r\n".
       "Referrer-Policy: no-referrer\r\n".
       "X-Robots-Tag: noindex, nofollow, noarchive\r\n".
       "Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; script-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'\r\n".
       "Connection: close\r\n\r\n";
 $RUN{http_last_status}=$code if$code>=200;
 http_write_all($c,encode('UTF-8',$h)) or return 0;
 http_write_all($c,$b) unless$head_only;
 1;
}
sub http_continue {
 my($c)=@_;$STATS{http_expect_continue}++;
 http_write_all($c,"HTTP/1.1 100 Continue\r\n\r\n");
}
sub http_reply { my($c,$code,$body)=@_;$body//=q{};$body.="\n"unless$body=~/\n\z/;http_response($c,$code,'text/plain',$body,0) }

sub read_more_http {
 my($c,$bufref,$min)=@_;
 while(length($$bufref)<$min){
  my$x='';my$n=sysread($c,$x,8192);die"closed\n"unless defined$n&&$n>0;
  $$bufref.=$x;die"large\n"if length($$bufref)>$CFG{hook_max}+131072;
 }
 1;
}
sub read_http_line {
 my($c,$bufref)=@_;
 while(index($$bufref,"\r\n")<0){
  die"headers\n"if length($$bufref)>65536;
  my$x='';my$n=sysread($c,$x,8192);die"closed\n"unless defined$n&&$n>0;$$bufref.=$x;
 }
 my$pos=index($$bufref,"\r\n");my$line=substr($$bufref,0,$pos,'');substr($$bufref,0,2,'');$line;
}
sub decode_chunked_http_body {
 my($c,$bufref)=@_;my$body='';
 while(1){
  my$line=read_http_line($c,$bufref);$line=~s/;.*$//;
  die"chunk\n"unless$line=~/^[0-9A-Fa-f]+$/;my$size=hex($line);
  if($size==0){
   # Consume trailer headers until the empty line. GitHub does not currently
   # need them, but accepting them makes the parser proxy/RFC friendly.
   while(1){my$trailer=read_http_line($c,$bufref);last if$trailer eq''}
   last;
  }
  die"large\n"if length($body)+$size>$CFG{hook_max};
  read_more_http($c,$bufref,$size+2);
  $body.=substr($$bufref,0,$size,'');
  die"chunk\n"unless substr($$bufref,0,2,'') eq"\r\n";
 }
 $body;
}
sub read_http {
 my($c)=@_;my$buf='';local$SIG{ALRM}=sub{die"timeout\n"};alarm $CFG{http_read_timeout};
 while(index($buf,"\r\n\r\n")<0){
  die"headers\n"if length$buf>65536;
  my$x='';my$n=sysread($c,$x,8192);die"closed\n"unless defined$n&&$n>0;$buf.=$x
 }
 my($head,$body)=split(/\r\n\r\n/,$buf,2);$body//=q{};
 my@l=split(/\r\n/,$head);my($method,$path,$proto)=split(/\s+/,shift@l||'',3);
 die"request\n"unless$method&&$path&&$proto&&$proto=~m{^HTTP/1\.[01]$};
 $method=uc($method);
 my%h;
 for(@l){
  next if/^[ \t]/; # obsolete folded headers are ignored rather than trusted.
  if(/^([^:]+):\s*(.*)$/){my($k,$v)=(lc($1),$2);$h{$k}=exists$h{$k}?$h{$k}.','.$v:$v}
 }
 my$te=lc($h{'transfer-encoding'}||'');my$chunked=$te=~/(?:^|,)\s*chunked\s*(?:,|$)/?1:0;
 die"transfer\n"if$te ne''&&!$chunked;
 die"smuggle\n"if$chunked&&defined$h{'content-length'};

 my$expect=lc($h{expect}||'');
 if($expect ne''){
  die"expect\n"unless$expect eq'100-continue';
  http_continue($c) or die"continue\n";
 }

 if($chunked){
  $STATS{http_chunked_requests}++;$body=decode_chunked_http_body($c,\$body);
 }else{
  my$len=0;
  if(defined$h{'content-length'}){
   die"length\n"unless$h{'content-length'}=~/^\d+$/;$len=int$h{'content-length'};
  }elsif($method eq'POST'){
   die"length\n";
  }
  die"large\n"if$len>$CFG{hook_max};
  read_more_http($c,\$body,$len) if length($body)<$len;
  $body=substr($body,0,$len);
 }
 alarm 0;($method,$path,\%h,$body);
}
sub note_hook_reject {
 my($reason)=@_;$reason=clean($reason||'rejected');$STATE{last_hook_reject_reason}=$reason;$STATE{last_hook_reject_at}=int(time);
 my%map=(bad_signature=>'hook_bad_signature',unsupported_media_type=>'hook_bad_content_type',missing_headers=>'hook_missing_headers',invalid_json=>'hook_bad_json',wrong_repository=>'hook_wrong_repo',read_rejected=>'hook_read_rejected',disabled=>'hook_disabled_requests');
 my$k=$map{$reason};$STATS{$k}++ if$k&&exists$STATS{$k};1;
}
sub webhook_json_content_type {
 my($raw)=@_;my($media)=split/;/,lc(clean($raw||'')),2;$media=clean($media);
 $media eq'application/json'||$media=~m{^application/[a-z0-9.!#$&^_+-]+\+json$};
}
sub hook_reject {
 my($c,$code,$reason,$body)=@_;$STATS{hook_invalid}++ unless$reason eq'disabled';note_hook_reject($reason);http_reply($c,$code,$body||'rejected');0;
}
sub handle_hook {
 my($c)=@_;my($m,$path,$h,$body);
 my$ok=eval{($m,$path,$h,$body)=read_http($c);1};alarm 0;
 if(!$ok){my$e=$@;$STATS{http_bad_requests}++;note_hook_reject('read_rejected');my$code=$e=~/large/?413:$e=~/length/?411:$e=~/expect/?417:400;http_reply($c,$code,'rejected');return}

 my$want=normalized_http_path($CFG{hook_path});
 my$got =normalized_http_path($path);
 my$api=http_query_param($path,'api');my$asset=http_query_param($path,'asset');my$repo_query=http_query_param($path,'repo');
 my($is_repo_route,$route_repo)=dashboard_repo_path_spec($got);
 return http_reply($c,404,'unknown repository')if$is_repo_route&&!$route_repo;
 my$is_dashboard_route=($got eq'/'||$got eq$want||$is_repo_route);
 my$dashboard_repo=$repo_query ne''?repo_spec_query($repo_query):($route_repo||$REPOS[0]);
 return http_reply($c,404,'unknown repository')if$is_dashboard_route&&$repo_query ne''&&!$dashboard_repo;
 $STATS{http_requests}++;
 my$is_dashboard_poll=($m eq'GET'||$m eq'HEAD')&&$is_dashboard_route&&($api eq'dashboard'||$asset eq'dashboard-js');
 unless($is_dashboard_poll){$RUN{http_last_at}=time;$RUN{http_last_method}=$m;$RUN{http_last_path}=clean($got)}

 # Same-path assets and JSON mean one Apache ProxyPass for the webhook path is enough.
 if(($m eq'GET'||$m eq'HEAD')&&$is_dashboard_route&&$asset eq'dashboard-js'){
  http_response($c,200,'application/javascript',dashboard_js(),$m eq'HEAD');return;
 }
 if(($m eq'GET'||$m eq'HEAD')&&$is_dashboard_route&&$api ne''){
  if($api eq'dashboard'){
   $STATS{dashboard_api_requests}++;
   my$json=eval{with_repo_context($dashboard_repo,sub{encode_json(dashboard_payload())})};
   if(!defined($json)||$@){$STATS{dashboard_api_errors}++;http_reply($c,500,'dashboard API error');return}
   http_response($c,200,'application/json',$json,$m eq'HEAD',1);return;
  }
  if($api eq'broadcast'){http_response($c,200,'application/json',encode_json(broadcast_payload()),$m eq'HEAD',1);return}
  if($api eq'traffic'){my$j=with_repo_context($dashboard_repo,sub{encode_json(traffic_payload())});http_response($c,200,'application/json',$j,$m eq'HEAD',1);return}
  if($api eq'account'){http_response($c,200,'application/json',encode_json(account_payload()),$m eq'HEAD',1);return}
  if($api eq'ci'){my$j=with_repo_context($dashboard_repo,sub{encode_json(ci_reliability_payload())});http_response($c,200,'application/json',$j,$m eq'HEAD',1);return}
  http_reply($c,404,'unknown dashboard API');return;
 }

 # Progressive HTML shell. POST on the same path remains the HMAC webhook.
 if(($m eq'GET'||$m eq'HEAD')&&$is_dashboard_route){
  my$html=with_repo_context($dashboard_repo,sub{dashboard_html()});
  http_response($c,200,'text/html',$html,$m eq'HEAD');
  return;
 }
 if(($m eq'GET'||$m eq'HEAD')&&$got eq'/status.json'){
  http_response($c,200,'application/json',encode_json(status_payload()),$m eq'HEAD',1);
  return;
 }
 if(($m eq'GET'||$m eq'HEAD')&&$got eq'/dashboard.json'){
  $STATS{dashboard_api_requests}++;
  my$rs=repo_spec_query($repo_query);return http_reply($c,404,'unknown repository')unless$rs;
  my$json=eval{with_repo_context($rs,sub{encode_json(dashboard_payload())})};
  if(!defined($json)||$@){$STATS{dashboard_api_errors}++;http_reply($c,500,'dashboard API error');return}
  http_response($c,200,'application/json',$json,$m eq'HEAD',1);return;
 }
 if(($m eq'GET'||$m eq'HEAD')&&$got eq'/livez'){
  http_response($c,200,'text/plain',"OK\n",$m eq'HEAD');return;
 }
 if(($m eq'GET'||$m eq'HEAD')&&$got eq'/readyz'){
  my$h=health_report();my($code,$body)=$h->{status}eq'ok'?(200,"READY\n"):(503,"NOT READY: ".join("; ",@{$h->{issues}})."\n");
  http_response($c,$code,'text/plain',$body,$m eq'HEAD');return;
 }
 if(($m eq'GET'||$m eq'HEAD')&&$got eq'/healthz'){
  my$h=health_report();
  my($code,$body);
  if($h->{status} eq 'ok'){($code,$body)=(200,"OK\n")}
  else{($code,$body)=(503,"DEGRADED: ".join("; ",@{$h->{issues}})."\n")}
  http_response($c,$code,'text/plain',$body,$m eq'HEAD');
  return;
 }
 if(($m eq'GET'||$m eq'HEAD')&&$got eq'/broadcast.json'){
  http_response($c,200,'application/json',encode_json(broadcast_payload()),$m eq'HEAD',1);return;
 }
 if(($m eq'GET'||$m eq'HEAD')&&$got eq'/traffic.json'){
  my$rs=repo_spec_query($repo_query);return http_reply($c,404,'unknown repository')unless$rs;my$j=with_repo_context($rs,sub{encode_json(traffic_payload())});http_response($c,200,'application/json',$j,$m eq'HEAD',1);return;
 }
 if(($m eq'GET'||$m eq'HEAD')&&$got eq'/account.json'){
  http_response($c,200,'application/json',encode_json(account_payload()),$m eq'HEAD',1);return;
 }
 if(($m eq'GET'||$m eq'HEAD')&&$got eq'/ci.json'){
  my$rs=repo_spec_query($repo_query);return http_reply($c,404,'unknown repository')unless$rs;my$j=with_repo_context($rs,sub{encode_json(ci_reliability_payload())});http_response($c,200,'application/json',$j,$m eq'HEAD',1);return;
 }
 if(($m eq'GET'||$m eq'HEAD')&&$got eq'/metrics'){
  return http_reply($c,404,'not found') unless$CFG{metrics_enabled};
  http_response($c,200,'text/plain; version=0.0.4',prometheus_metrics(),$m eq'HEAD');
  return;
 }

 return http_reply($c,405,'POST only') if$m ne'POST';
 my$hook_route=($got eq$want)||($CFG{hook_root_alias}&&$got eq'/');
 return http_reply($c,404,'not found') unless$hook_route;
 $STATS{hook_root_alias_hits}++ if$got eq'/'&&$want ne'/';

 $STATS{hook_received}++;
 if($CFG{hook_secret}eq''){hook_reject($c,401,'disabled','webhook disabled');return}

 my$expected='sha256='.hmac_sha256_hex($body,$CFG{hook_secret});
 if(!cteq($h->{'x-hub-signature-256'}||'',$expected)){
  hook_reject($c,401,'bad_signature','bad signature');return
 }
 if(!webhook_json_content_type($h->{'content-type'}||'')){
  hook_reject($c,415,'unsupported_media_type','application/json required');return
 }

 my$event=clean($h->{'x-github-event'}||'');
 my$delivery=clean($h->{'x-github-delivery'}||'');
 if(!$event||!$delivery){hook_reject($c,400,'missing_headers','missing headers');return}
 if($STATE{deliveries}{$delivery}){$STATS{hook_dupe}++;http_reply($c,200,'duplicate');return}

 my$p=eval{decode_json($body)};
 if(!$p||ref$p ne'HASH'){hook_reject($c,400,'invalid_json','invalid JSON');return}
 my$pr=ref($p->{repository})eq'HASH'?clean($p->{repository}{full_name}||''):'';
 my$spec=repo_spec($pr);$spec=$REPOS[0]if$event eq'ping'&&$pr eq'';
 if(!$spec){hook_reject($c,401,'wrong_repository','wrong repository');return}

 with_repo_context($spec,sub{
  $STATS{hook_valid}++;$STATE{last_hook_ok}=time;$STATE{last_hook_event}=$event;$STATE{deliveries}{$delivery}=time;
  my $branch=ref($p->{repository})eq'HASH'?($p->{repository}{default_branch}||''):'';
  note_ci_default_branch($branch) if $event ne 'workflow_run';
  if($event eq'ping'){save_state();http_reply($c,200,'pong');return 1}
  if(!public_event($event)||!supported_hook_event($event)){$STATS{hook_suppressed}++;save_state();http_reply($c,202,'accepted but hidden');return 1}

  my$n=normalize_hook($event,$p);
  my$f=fingerprint($n);
  my $ci=($n->{kind}||'') eq 'ci';
  my $observed=$ci ? ci_observations() : undef;
  my $stale=$ci && ci_obsolete($n,$observed);
  if($STATE{fingerprints}{$f} || $stale){
   $STATS{dedupe_ci_stale}++ if $stale;
   $STATS{hook_dupe}++;save_state();http_reply($c,200,'already seen');return 1;
  }
  kick_actions() if ($n->{kind}||'') eq 'push';
  if($ci){
   update_running_ci_event($n,1);
   if(($n->{action}||'') eq 'completed'){
    my $run={%{$p->{workflow_run}},status=>'completed',workflow_id=>$n->{workflow_id}};
    record_ci_run_history([$run]);
    if(ci_historical($n,$observed)){
     $STATS{dedupe_ci_stale}++;$STATS{hook_suppressed}++;
     $STATE{fingerprints}{$f}=time;save_state();
     http_reply($c,202,'historical result recorded');return 1;
    }
    note_last_ci($n);
    my$recovered=ci_track_state($n);track_ci_flap($n,1);
    $STATS{actions_recoveries}++ if$recovered;
   }
   note_ci_default_branch($branch);
   kick_actions();
  }
  expect_ci_for_push($n)if($n->{kind}||'')eq'push';
  $STATE{fingerprints}{$f}=time;
  if(!webhook_event_should_announce($n)){$STATS{hook_suppressed}++;save_state();http_reply($c,202,'accepted but not announced');return 1}
  enqueue_event($n,'hook',0,$n->{repo}||$CFG{repo});http_reply($c,202,'queued');1;
 });
}
sub start_hook {
 my($quiet)=@_;return 1 if$RUN{listener};
 my$l=IO::Socket::INET->new(LocalAddr=>$CFG{hook_bind},LocalPort=>$CFG{hook_port},Proto=>'tcp',Listen=>16,ReuseAddr=>1);
 if(!$l){$RUN{http_listener_error}=clean($!||'bind failed');logmsg('ERROR',"HTTP listener bind failed on $CFG{hook_bind}:$CFG{hook_port}: $RUN{http_listener_error}");return 0}
 $l->autoflush(1);$RUN{listener}=$l;$RUN{http_listener_started}=time;$RUN{http_listener_error}='';$STATS{http_listener_starts}++;
 logmsg('INFO',"HTTP listener ready on http://$CFG{hook_bind}:$CFG{hook_port}/ — webhook POST ".($CFG{hook_secret}ne''?'enabled':'disabled')) unless$quiet;
 1;
}
sub drop_http_listener {
 my($why)=@_;logmsg('WARN',"HTTP listener reset: $why")if$why;
 eval{close$RUN{listener}if$RUN{listener}};$RUN{listener}=undef;$RUN{http_listener_error}=clean($why||'listener reset');$RUN{next_http_retry}=time+2;
}
sub ensure_http_listener {
 return 1 if$RUN{listener};return 0 if time<($RUN{next_http_retry}||0);
 my$ok=start_hook();$RUN{next_http_retry}=time+5 unless$ok;$ok;
}

sub webhook_test_server_cli {
 my($requests)=@_;$requests=int($requests||0);
 if($requests<1||$requests>100){print STDERR "usage: ".APP_NAME." --webhook-test-server REQUESTS\n";return 64}
 if(env_text('IRC_GITWATCH_TEST_MODE','')ne'1'){print STDERR "webhook test server is available only in explicit test mode\n";return 64}
 if($CFG{hook_secret}eq''){print STDERR "webhook test server requires GITHUB_WEBHOOK_SECRET\n";return 64}
 $CFG{hook_bind}='127.0.0.1';$CFG{hook_port}=0;$CFG{hook_root_alias}=0;
 load_state();return 2 unless start_hook(1);
 $CFG{hook_port}=$RUN{listener}->sockport;
 print "READY $CFG{hook_port}\n";STDOUT->flush;
 for(1..$requests){
  my$c=$RUN{listener}->accept();return 2 unless$c;
  $c->autoflush(1);my$ok=eval{handle_hook($c);1};
  eval{http_reply($c,500,'internal error')}unless$ok;close$c;
 }
 close$RUN{listener};$RUN{listener}=undef;0;
}

# ── Reconciliation / lifecycle ───────────────────────────────────────────────
sub repository_maintenance_once {
 my$now=time;my$fresh=\$RUN{events_fresh};my$actions_fresh=\$RUN{actions_fresh};
 return 1 if check_missing_ci();

 # CI alerts take priority over catch-up. Enrichment gets one REST turn when
 # possible; if GitHub is rate-limited, the base failure is flushed immediately.
 return process_ci_enrichment() if @{$STATE{ci_enrich_pending}};
 return continue_events_scan($fresh) if$RUN{events_scan}&&github_rest_allowed();
 return continue_actions_scan($actions_fresh) if$RUN{actions_scan}&&github_rest_allowed();

 my@jobs;
 push@jobs,[$RUN{next_poll},'events'] if$CFG{poll_enabled}&&github_rest_allowed();
 push@jobs,[$RUN{actions_next},'actions'] if$CFG{actions_enabled}&&github_rest_allowed();
 push@jobs,[$RUN{traffic_next},'traffic'] if$CFG{traffic_enabled}&&$CFG{token}ne''&&github_rest_allowed();
 return 0 unless@jobs;@jobs=sort{$a->[0]<=>$b->[0]}@jobs;return 0 if$jobs[0][0]>$now;
 my$job=$jobs[0][1];
 return reconcile($fresh)if$job eq'events';return reconcile_actions($actions_fresh)if$job eq'actions';return reconcile_traffic()if$job eq'traffic';0;
}
sub maintenance_once {
 my($rss_fresh)=@_;my$now=time;
 if($RUN{auth_retry} && github_rest_allowed()){auth_check();return 1}
 return 1 if check_ops_alerts();

 # Round-robin repository turns prevent a busy Actions or traffic catch-up on
 # one project from starving another project or the shared IRC/HTTP loop.
 my$n=scalar@REPOS;my$start=int($RUN{repo_cursor}||0)%$n;
 for my$i(0..$n-1){my$idx=($start+$i)%$n;my$did=with_repo_context($REPOS[$idx],sub{repository_maintenance_once()});if($did){$RUN{repo_cursor}=($idx+1)%$n;return$did}}

 return continue_account_scan()if$RUN{account_scan}&&github_rest_allowed();
 my@jobs;
 push@jobs,[$RUN{account_next},'account']if$CFG{account_enabled}&&github_rest_allowed();
 push@jobs,[$RUN{rss_next},'rss']if$CFG{rss_enabled};
 return 0 unless@jobs;@jobs=sort{$a->[0]<=>$b->[0]}@jobs;return 0 if$jobs[0][0]>$now;
 return reconcile_account()if$jobs[0][1]eq'account';return reconcile_rss($rss_fresh)if$jobs[0][1]eq'rss';0;
}
sub reconnect_one {
 my$now=time;my@due=sort{$a->{next_reconnect}<=>$b->{next_reconnect}}
  grep{$_->{enabled}&&!$_->{up}&&$now>=$_->{next_reconnect}}@NETS;
 return 0 unless@due;
 my$net=$due[0];
 if(irc_connect($net)){startup_announce($net)}else{schedule_reconnect($net)}
 1;
}

sub graceful_shutdown { my($sig)=@_;return if$RUN{stopping};$RUN{stopping}=1;logmsg('INFO',"Shutdown requested by $sig");save_state();irc_raw($_,'QUIT :IRC GitWatch shutting down') for online_nets() }
$SIG{TERM}=sub{graceful_shutdown('SIGTERM')};$SIG{INT}=sub{graceful_shutdown('SIGINT')};

# ── Built-in tests / CLI ─────────────────────────────────────────────────────
sub selftest_names {
 grep{length}split/\n/,<<'SELFTEST_NAMES';
security.webhook.hmac-sha256
security.constant-time-compare
events.fingerprint.webhook-poll-equivalence
events.fingerprint.sha-difference
events.public-event-filter
irc.control-code-cleaning
events.push-zero-commit-format
events.commit-subject-first-line
events.webhook-push-subject-sha
events.webhook-multi-push-compare-url
events.poll-commit-response-subject
events.poll-missing-push-enrichment
events.poll-enrichment-disabled-fallback
irc.trailing-url-byte-preservation
utf8.encoded-byte-length
config.default-profile-valid
dashboard.shell-contract
security.dashboard-token-redacted
security.dashboard-secret-redacted
http.trailing-slash-normalization
rss.rss2-item-count
rss.rss2-cdata-title
rss.rss2-entity-decoding
rss.rss2-author-category
rss.rss2-link
rss.identity-stability
rss.atom-title
rss.atom-link
rss.irc-format
rss.outer-markdown-cleaning
rss.dashboard-section
utf8.xml-decoding
utf8.windows1252-mojibake-repair
utf8.latin1-mojibake-repair
utf8.lossy-poll-repair
utf8.lossy-rss-repair
utf8.damaged-poll-repair
utf8.damaged-rss-repair
utf8.non-event-text-preserved
irc.plain-text-control-stripping
irc.compat-icons
irc.compat-content
irc.ascii-icons
irc.emoji-icons
security.bidi-control-removal
rss.identity-ignores-title-edit
dashboard.activity-control-stripping
dashboard.legacy-activity-healing
security.sha256-determinism
ci.failed-run-normalization
ci.webhook-poll-fingerprint
ci.failed-run-format
ci.success-announcement-policy
delivery.all-targets-complete
delivery.partial-target-detection
ci.recovery-state-transition
ci.recovery-announcement-policy
irc.sasl-short-frame
irc.sasl-long-frame-chunking
irc.reconnect-backoff
github.retry-after-rate-limit
github.pagination-next-link
ci.scope-key
ci.failure-registration
ci.failure-recovery-clear
state.atomic-save-mode-0600
state.v11-schema
health.report-contract
github.secondary-rate-limit-backoff
github.success-resets-rate-streak
github.expired-rate-limit-clear
queue.bounded-drop-accounting
ci.enrichment-rate-limit-fallback
scheduler.disabled-jobs-idle
history.recent-order-and-cleaning
time.iso8601-and-duration
ci.running-run-registration
ci.running-run-completion
ci.slow-run-format
ci.expected-run-registration
ci.expected-run-clear
ci.seen-sha-prevents-expectation
ci.missing-run-alert
ci.duration-and-attempt-format
ci.missing-run-format
irc.disabled-heartbeat-idle
ci.flaky-transition-detection
ci.flaky-run-format
webhook.rejection-accounting
queue.snapshot-contract
metrics.prometheus-contract-and-redaction
state.atomic-raw-write
state.document-read
state.backup-creation
state.status-primary-and-backup
ops.degraded-and-recovered-format
irc.undernet-channel-model
delivery.epiknet-target-id
delivery.undernet-target-id-uniqueness
irc.keyed-join-command
security.channel-key-redaction
traffic.summary-aggregates
traffic.daily-row-order
traffic.history-merge
traffic.history-retention
traffic.latest-snapshot
traffic.last-closed-j1
traffic.last-closed-j2-fallback
traffic.last-closed-excludes-current
traffic.period-comparison
traffic.unique-peak-summary
traffic.github-unique-semantics
traffic.top-referrer-order
traffic.api-payload-contract
traffic.dashboard-latest-snapshot
traffic.irc-snapshot-command
irc.undernet-key-default
irc.channel-down-transition
irc.channel-join-transition
http.listener-without-webhook-secret
account.public-repository-normalization
account.private-and-foreign-filter
account.portfolio-summary
account.quality-and-trend-summary
account.change-detection
account.history-payload-contract
account.json-utf8-roundtrip
account.dashboard-contract
account.prometheus-contract
account.irc-command-contract
ci.reliability-pass-ratio
ci.reliability-recovery-summary
ci.reliability-duration-and-streak
ci.reliability-payload-retention
ci.history-deduplication
ci.reliability-dashboard-contract
ci.reliability-javascript-contract
ci.reliability-prometheus-contract
ci.reliability-status-contract
ci.reliability-irc-command-contract
ci.reliability-active-incident
ci.health-branch-list-normalization
ci.health-conservative-fallback
ci.default-branch-learning
ci.health-config-override
ci.health-and-branch-split
ci.branch-only-signal
ci.health-scope-payload-contract
ci.health-dashboard-contract
ci.health-prometheus-contract
ci.health-status-contract
ci.default-branch-state-roundtrip
dashboard.long-range-html-contract
dashboard.long-range-javascript-contract
dashboard.unique-audience-chart
dashboard.no-raw-ip-label
dashboard.audience-kpi-strip
dashboard.unique-audience-javascript
traffic.audience-trend-payload
dashboard.live-layout-contract
dashboard.component-poll-contract
dashboard.polling-javascript-contract
dashboard.chart-range-and-tooltip
traffic.audience-field-contract
traffic.trend-public-url-contract
http.query-parameter-parser
dashboard.api-payload-contract
dashboard.repository-selector-html
dashboard.repository-selector-javascript
dashboard.repository-rail-html
dashboard.repository-context-javascript
dashboard.repository-payload-scope
http.repository-deep-link-parser
delivery.configured-target-enqueue
delivery.four-target-completion
delivery.epiknet-wire-format
delivery.libera-wire-format
delivery.undernet-wire-format
traffic.best-day-selection
traffic.dashboard-render-regression
http.sigpipe-ignored
http.root-alias-normalization
http.chunked-body-decoding
http.json-utf8-single-encoding
http.text-utf8-encoding
status.api-contract
SELFTEST_NAMES
}
sub active_selftest_names {
 my@names=selftest_names();
 push@names,'security.status-hook-secret-redacted'if$CFG{hook_secret}ne'';
 push@names,'security.status-token-redacted'if$CFG{token}ne'';
 @names;
}
sub selftest {
 my@t;
 push@t,hmac_sha256_hex('Hello, World!',q{It's a Secret to Everybody})eq'757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17';
 push@t,cteq('abc','abc')&&!cteq('abc','abd');
 my$wh=normalize_hook('push',{sender=>{login=>'octocat'},pusher=>{name=>'Different'},repository=>{full_name=>$CFG{repo}},ref=>'refs/heads/master',after=>'abc123',size=>1,commits=>[{id=>'abc123',message=>'hello'}],head_commit=>{id=>'abc123',message=>'hello'}});
 my$po=normalize_poll({type=>'PushEvent',actor=>{login=>'octocat'},repo=>{name=>$CFG{repo}},payload=>{ref=>'refs/heads/master',head=>'abc123',size=>1,commits=>[{sha=>'abc123',message=>'hello'}]}});
 my%other=%$wh;$other{sha}='different';push@t,fingerprint($wh)eq fingerprint($po);push@t,fingerprint($wh)ne fingerprint(\%other);push@t,public_event('push')&&!public_event('secret_scanning_alert');
 push@t,clean("hello\x03".'04evil' . "\x02")eq'hello 04evil';
 push@t,format_event({kind=>'push',repo=>$CFG{repo},actor=>'teuk',ref=>'master',sha=>'abc123',count=>0,url=>'https://x'})!~/0 commits/;
 push@t,!!(commit_subject("\n  First useful line  \r\nLong body")eq'First useful line');
 my$wh_text=plain_irc(format_event($wh));push@t,!!($wh_text=~/pushed 1 commit to master @ abc123 — hello — https:\/\//);
 my$compare="https://github.com/$CFG{repo}/compare/old...new";push@t,!!(github_push_url($CFG{repo},'abc123',$compare,2)eq$compare&&github_push_url($CFG{repo},'abc123','https://example.test/escape',2)eq"https://github.com/$CFG{repo}/commit/abc123");
 push@t,!!(commit_subject_from_response({status=>200,content=>encode_json({commit=>{message=>"Enriched subject\n\nLong body"}})})eq'Enriched subject');
 my@old_push_stats=@STATS{qw(push_enrich_requests push_enriched push_enrich_errors push_enrich_skipped)};my$missing_push=normalize_poll({type=>'PushEvent',actor=>{login=>'octocat'},repo=>{name=>$CFG{repo}},payload=>{ref=>'refs/heads/main',head=>'f'x40}});my$enriched=enrich_poll_push($missing_push,{status=>200,success=>1,headers=>{},content=>encode_json({commit=>{message=>"Fetched from commit API\nBody"}})});push@t,!!($enriched&&$missing_push->{title}eq'Fetched from commit API'&&$STATS{push_enrich_requests}==$old_push_stats[0]+1&&$STATS{push_enriched}==$old_push_stats[1]+1);
 my$old_commit_enrich=$CFG{commit_enrich};$CFG{commit_enrich}=0;my$disabled_push=normalize_poll({type=>'PushEvent',actor=>{login=>'octocat'},repo=>{name=>$CFG{repo}},payload=>{ref=>'refs/heads/main',head=>'e'x40}});my$disabled=enrich_poll_push($disabled_push,{status=>200,success=>1,headers=>{},content=>encode_json({commit=>{message=>'Must not be used'}})});push@t,!!(!$disabled&&$disabled_push->{title}eq''&&$STATS{push_enrich_requests}==$old_push_stats[0]+1&&$STATS{push_enrich_skipped}==$old_push_stats[3]+1);$CFG{commit_enrich}=$old_commit_enrich;@STATS{qw(push_enrich_requests push_enriched push_enrich_errors push_enrich_skipped)}=@old_push_stats;
 my$long_url='https://github.com/octocat/Hello-World/commit/'.('f'x40);my$bounded=byte_limit_preserving_url(('Long subject 'x40).' — '.$long_url,150);push@t,!!(length(encode('UTF-8',$bounded))<=150&&$bounded=~/… — \Q$long_url\E\z/);
 push@t,length(encode('UTF-8','ANONYMOUS — UTF-8 ✓'))>length('ANONYMOUS — UTF-8 ✓');push@t,!config_errors();
 my$html=dashboard_html();push@t,!!($html=~/<title>IRC GitWatch/&&$html=~/<main>/);
 push@t,$CFG{token}eq''||index($html,$CFG{token})<0;
 push@t,$CFG{hook_secret}eq''||index($html,$CFG{hook_secret})<0;
 push@t,normalized_http_path('/githubhook/') eq normalized_http_path('/githubhook');

 my$rss_sample=q{<?xml version="1.0"?><rss version="2.0"><channel>
 <item><title><![CDATA[Hello & <friends>]]></title><link>https://teuk.org/forum/t/999</link><guid>topic-999</guid><pubDate>Sat, 08 Aug 2026 12:00:00 GMT</pubDate><category>Mediabot</category><dc:creator>TeuK</dc:creator></item>
 <item><title>Second &amp; safe</title><link>https://teuk.org/forum/t/998</link><guid>topic-998</guid></item>
 </channel></rss>};
 my$rp=parse_rss($rss_sample);
 push@t,ref($rp)eq'ARRAY'&&@$rp==2;
 push@t,$rp->[0]{title}eq'Hello & <friends>';
 push@t,$rp->[1]{title}eq'Second & safe';
 push@t,$rp->[0]{author}eq'TeuK'&&$rp->[0]{category}eq'Mediabot';
 push@t,$rp->[0]{link}eq'https://teuk.org/forum/t/999';
 push@t,rss_item_id($rp->[0])eq rss_item_id($rp->[0]);

 my$atom=q{<feed><entry><title>Atom title</title><id>urn:1</id><updated>2026-08-08T12:00:00Z</updated><author><name>TeuK</name></author><link href="https://teuk.org/forum/t/1"/></entry></feed>};
 my$ap=parse_rss($atom);
 push@t,ref($ap)eq'ARRAY'&&@$ap==1&&$ap->[0]{title}eq'Atom title';
 push@t,$ap->[0]{link}eq'https://teuk.org/forum/t/1';
 push@t,!!(format_rss($rp->[0])=~/Forum/&&format_rss($rp->[0])=~m{/t/999});
 my$wrapped_rss={%{$rp->[0]},title=>'** MB736 — Wrapped forum title **'};my$wrapped_text=plain_irc(format_rss($wrapped_rss));push@t,!!($wrapped_text=~/MB736 — Wrapped forum title/&&$wrapped_text!~/\*\*/);
 push@t,index(dashboard_html(),'Forum RSS')>=0;

 my$utf8_original="📰 MB683 à Keep the Security Scroll";
 my$utf8_bytes=encode('UTF-8',$utf8_original);
 push@t,decode_xml_bytes($utf8_bytes,'application/rss+xml; charset=utf-8')eq$utf8_original;
 my$moji=decode('Windows-1252',$utf8_bytes);
 push@t,repair_mojibake($moji)eq$utf8_original;
 my$latin1_original="↑ GitHub: teuk updated master — https://example.test/commit/abc";
 my$latin1_moji=decode('ISO-8859-1',encode('UTF-8',$latin1_original));
 push@t,repair_mojibake($latin1_moji)eq$latin1_original;
 push@t,repair_activity_text('â GitHub: teuk updated master @ c592159 â https://example.test/commit/abc','poll')eq'↑ GitHub: teuk updated master @ c592159 — https://example.test/commit/abc';
 push@t,repair_activity_text('â Forum: MB709 â Lumos Maxima Stage â" by TeuK in Mediabot â https://example.test/t/281','rss')eq'◆ Forum: MB709 — Lumos Maxima Stage — by TeuK in Mediabot — https://example.test/t/281';
 my$damaged_poll='â'.chr(0x86).' GitHub: teuk updated master @ c592159 â'.chr(0x80).' https://example.test/commit/abc';
 my$damaged_rss='â'.chr(0x97).' Forum: MB709 â'.chr(0x80).' Lumos Maxima Stage â'.chr(0x94).'" by TeuK in Mediabot â'.chr(0x80).' https://example.test/t/281';
 push@t,repair_activity_text($damaged_poll,'poll')eq'↑ GitHub: teuk updated master @ c592159 — https://example.test/commit/abc';
 push@t,repair_activity_text($damaged_rss,'rss')eq'◆ Forum: MB709 — Lumos Maxima Stage — by TeuK in Mediabot — https://example.test/t/281';
 push@t,repair_activity_text('note â conserver','poll')eq'note â conserver';
 push@t,plain_irc("\x0311Forum\x0f : \x0310Title\x0f")eq'Forum : Title';

 my$old_mode=$CFG{icon_mode};
 $CFG{icon_mode}='compat';push@t,icon('forum')eq'◆'&&icon('health')eq'✓';
 push@t,irc_content("🛡️ MB683 à Keep")eq'MB683 à Keep';
 $CFG{icon_mode}='ascii';push@t,icon('forum')eq'F'&&icon('github')eq'*';
 $CFG{icon_mode}='emoji';push@t,length(icon('forum'))>=1;
 $CFG{icon_mode}=$old_mode;

 push@t,clean("safe\x{202e}evil")eq'safeevil';

 my%edited=%{$rp->[0]};$edited{title}='Edited title';
 push@t,rss_item_id($rp->[0])eq rss_item_id(\%edited);

 my$old_last=$STATE{last_event_text};my$old_src=$STATE{last_event_source};my$old_at=$STATE{last_event_at};
 $STATE{last_event_text}="\x0311Forum\x0f : \x0310Clean\x0f — https://example.test/x";$STATE{last_event_source}='rss';$STATE{last_event_at}=time-60;
 my$dh=dashboard_html();push@t,$dh=~/Forum : Clean/&&$dh!~/11Forum/&&$dh!~/10Clean/&&$dh=~/<a href="https:\/\/example\.test\/x"/;
 $STATE{last_event_text}='◆ Forum: ðŸ›¡, Broken — https://teuk.org/forum/t/999';$STATE{last_event_source}='legacy';$STATE{last_event_at}=0;
 push@t,heal_legacy_latest_from_rss($rp,1)&&$STATE{last_event_source}eq'rss'&&$STATE{last_event_text}=~/Hello/;
 $STATE{last_event_text}=$old_last;$STATE{last_event_source}=$old_src;$STATE{last_event_at}=$old_at;

 push@t,sha256_hex('same')eq sha256_hex('same')&&sha256_hex('same')ne sha256_hex('different');

 my$ci_api=normalize_action_run({
  id=>4242,run_attempt=>2,status=>'completed',conclusion=>'failure',name=>'debian13',
  display_title=>'MB test',head_branch=>'master',head_sha=>'abcdef0123456789',
  actor=>{login=>'teuk'},repository=>{full_name=>$CFG{repo},default_branch=>'main'},event=>'push',html_url=>'https://github.com/x/actions/runs/4242',
 });
 my$ci_hook=normalize_hook('workflow_run',{
  action=>'completed',sender=>{login=>'teuk'},repository=>{full_name=>$CFG{repo},default_branch=>'main'},
  workflow_run=>{id=>4242,run_attempt=>2,conclusion=>'failure',name=>'debian13',
   display_title=>'MB test',head_branch=>'master',head_sha=>'abcdef0123456789',
   event=>'push',html_url=>'https://github.com/x/actions/runs/4242'},
 });
 push@t,$ci_api->{kind}eq'ci'&&$ci_api->{default_branch}eq'main'&&$ci_hook->{default_branch}eq'main'&&ci_bad($ci_api->{conclusion})&&ci_should_announce($ci_api);
 push@t,fingerprint($ci_api)eq fingerprint($ci_hook);
 push@t,format_event($ci_api)=~/CI/&&format_event($ci_api)=~/FAILURE/;
 my$ci_ok={%$ci_api,conclusion=>'success'};push@t,!$CFG{actions_fail_only}||!ci_should_announce($ci_ok);

 my@targets=enabled_targets();my$item={delivered=>{map{($_->{id}=>1)}@targets}};
 push@t,all_networks_delivered($item);
 if(@targets>1){my$item2={delivered=>{%{$item->{delivered}}}};delete$item2->{delivered}{$targets[-1]{id}};push@t,!all_networks_delivered($item2)}else{push@t,1}

 my$badci={%$ci_api};ci_track_state($badci);
 my$goodci={%$ci_api,conclusion=>'success',id=>4243};push@t,ci_track_state($goodci)&&$goodci->{recovery};
 push@t,!$CFG{actions_recovery}||ci_should_announce($goodci);

 my@short_sasl=sasl_plain_lines('user','pass');push@t,@short_sasl==1&&length($short_sasl[0])<=400;
 my@long_sasl=sasl_plain_lines('u'x250,'p'x250);push@t,@long_sasl>=2&&!grep{length($_)>400}@long_sasl;

 my$tn={id=>'test',reconnect_delay=>10,next_reconnect=>0};schedule_reconnect($tn);
 push@t,$tn->{next_reconnect}>time&&$tn->{reconnect_delay}==20;

 my($old_block,$old_reason,$old_rem,$old_reset)=@RUN{qw(rate_block_until rate_block_reason rate_remaining rate_reset)};
 my$fake={status=>429,headers=>{'retry-after'=>'5','x-ratelimit-remaining'=>'0','x-ratelimit-reset'=>int(time)+60}};
 push@t,note_rate_limit($fake,'selftest',1)>=5&&!github_rest_allowed();
 @RUN{qw(rate_block_until rate_block_reason rate_remaining rate_reset)}=($old_block,$old_reason,$old_rem,$old_reset);

 my$nl=next_link({headers=>{link=>'<https://api.github.test/page=2>; rel="next", <https://api.github.test/page=3>; rel="last"'}});
 push@t,$nl eq'https://api.github.test/page=2';

 my$wid={%$ci_api,workflow_id=>12345,ref=>'master'};
 push@t,ci_scope_key($wid)=~/^id:12345\x1fmaster$/;
 my$old_bad={%{$STATE{ci_bad_state}}};$STATE{ci_bad_state}={};
 ci_track_state($wid);push@t,current_ci_failure_count()==1&&(current_ci_failures())[0]{name} ne'';
 my$wid_ok={%$wid,conclusion=>'success',id=>99999};ci_track_state($wid_ok);push@t,current_ci_failure_count()==0;
 $STATE{ci_bad_state}=$old_bad;

 my$old_state_file=$CFG{state_file};my$tmp_state="/tmp/githubwatch-selftest-$$.json";$CFG{state_file}=$tmp_state;
 unlink$tmp_state;push@t,save_state()&&-f$tmp_state&&sprintf('%04o',(stat($tmp_state))[2]&07777)eq'0600';my($saved_doc)=read_state_document($tmp_state);push@t,$saved_doc&&$saved_doc->{state_version}==11&&ref($saved_doc->{traffic_history})eq'HASH'&&ref($saved_doc->{account_history})eq'HASH'&&ref($saved_doc->{account_changes})eq'ARRAY';unlink$tmp_state;$CFG{state_file}=$old_state_file;

 my$hr=health_report();push@t,ref($hr)eq'HASH'&&($hr->{status}eq'ok'||$hr->{status}eq'degraded')&&ref($hr->{issues})eq'ARRAY';

 my($old_rl_until,$old_rl_reason,$old_rl_streak)=@RUN{qw(rate_block_until rate_block_reason rate_secondary_streak)};
 my$old_hits=$STATS{rate_limit_hits};my$fake429={status=>429,headers=>{},content=>'{"message":"You have exceeded a secondary rate limit"}'};
 push@t,note_rate_limit($fake429,'selftest',1)>=60&&$RUN{rate_block_until}>time;
 note_github_success({status=>200,headers=>{}});push@t,$RUN{rate_secondary_streak}==0;
 $RUN{rate_block_until}=time-1;$RUN{rate_block_reason}='old';push@t,github_rest_allowed()&&$RUN{rate_block_reason}eq'';
 @RUN{qw(rate_block_until rate_block_reason rate_secondary_streak)}=($old_rl_until,$old_rl_reason,$old_rl_streak);$STATS{rate_limit_hits}=$old_hits;

 my$old_pending=[@{$STATE{pending}}];my($old_drop,$old_partial)=@STATS{qw(queue_dropped queue_partial_dropped)};
 $STATE{pending}=[map{{text=>"q$_",source=>'test',created=>time,delivered=>($_==0?{epiknet=>time}:{}),counted=>0}}0..MAX_PENDING-1];
 drop_queue_for_space();push@t,@{$STATE{pending}}==MAX_PENDING-1&&$STATS{queue_dropped}==$old_drop+1&&$STATS{queue_partial_dropped}==$old_partial+1;
 $STATE{pending}=$old_pending;@STATS{qw(queue_dropped queue_partial_dropped)}=($old_drop,$old_partial);

 my$old_enrich=[@{$STATE{ci_enrich_pending}}];my$old_skip=$STATS{actions_enrich_skipped};my$old_block_until=$RUN{rate_block_until};my$old_sf=$CFG{state_file};
 my$self_sf="/tmp/githubwatch-enrich-selftest-$$.json";$CFG{state_file}=$self_sf;unlink$self_sf;
 $STATE{ci_enrich_pending}=[{event=>{%$ci_api},created=>time}];$RUN{rate_block_until}=time+60;
 push@t,flush_ci_enrichment_pending()&&@{$STATE{ci_enrich_pending}}==0&&$STATS{actions_enrich_skipped}==$old_skip+1;
 @{$STATE{pending}}=grep{($_->{source}||'') ne'actions'}@{$STATE{pending}};
 unlink$self_sf;$CFG{state_file}=$old_sf;$STATE{ci_enrich_pending}=$old_enrich;$STATS{actions_enrich_skipped}=$old_skip;$RUN{rate_block_until}=$old_block_until;

 my($old_poll_enabled,$old_actions_enabled,$old_rss_enabled,$old_traffic_enabled,$old_account_enabled)=@CFG{qw(poll_enabled actions_enabled rss_enabled traffic_enabled account_enabled)};
 @CFG{qw(poll_enabled actions_enabled rss_enabled traffic_enabled account_enabled)}=(0,0,0,0,0);push@t,maintenance_once(\my$r0)==0;
 @CFG{qw(poll_enabled actions_enabled rss_enabled traffic_enabled account_enabled)}=($old_poll_enabled,$old_actions_enabled,$old_rss_enabled,$old_traffic_enabled,$old_account_enabled);

 my$old_history=[map{{%$_}}@{$STATE{history}}];$STATE{history}=[];
 record_history("\x0311Hello\x0f world",'test',time-10);record_history('Second','rss',time);
 my@recent=recent_history(2);push@t,@recent==2&&$recent[0]{text}eq'Second'&&$recent[1]{text}eq'Hello world';
 $STATE{history}=$old_history;

 push@t,iso8601_epoch('2026-08-23T10:00:00Z')>0&&duration_text(3661)eq'1h 1m';

 my$old_running={%{$STATE{ci_running}}};my$old_slow_seen={%{$STATE{ci_slow_seen}}};my$old_slow_cfg=$CFG{actions_slow};
 $STATE{ci_running}={};$STATE{ci_slow_seen}={};$CFG{actions_slow}=0;
 my$run_raw={id=>777,status=>'in_progress',name=>'long-test',head_branch=>'master',head_sha=>'deadbeef',workflow_id=>88,run_attempt=>1,
  run_started_at=>'2026-08-23T10:00:00Z',html_url=>'https://github.com/x/actions/runs/777',actor=>{login=>'teuk'}};
 push@t,refresh_running_ci([$run_raw],0)&&current_ci_running_count()==1&&(current_ci_running())[0]{name}eq'long-test';
 my$done_raw={%$run_raw,status=>'completed',conclusion=>'success'};push@t,refresh_running_ci([$done_raw],0)&&current_ci_running_count()==0;
 $STATE{ci_running}=$old_running;$STATE{ci_slow_seen}=$old_slow_seen;$CFG{actions_slow}=$old_slow_cfg;

 push@t,format_event({kind=>'ci_slow',repo=>$CFG{repo},id=>9,attempt=>1,title=>'slow-test',ref=>'master',started_at=>time-3700,url=>'https://x'})=~/CI SLOW/;

 my$old_expect=$CFG{actions_expect};my$old_expected={%{$STATE{ci_expected}}};my$old_miss=$STATS{actions_missing_alerts};my$old_clear=$STATS{actions_expect_cleared};
 $CFG{actions_expect}=300;$STATE{ci_expected}={};
 my$pushx={kind=>'push',sha=>'abcdef1234567890',ref=>'master',actor=>'teuk',url=>'https://github.com/x/commit/abcdef1234567890'};
 push@t,expect_ci_for_push($pushx)&&current_ci_expected_count()==1;
 push@t,clear_ci_expectation('abcdef1234567890')&&current_ci_expected_count()==0;
 my$old_seen_sha={%{$STATE{ci_sha_seen}}};$STATE{ci_sha_seen}={};note_ci_sha_seen('abcdef1234567890');push@t,!expect_ci_for_push($pushx);$STATE{ci_sha_seen}={};
 expect_ci_for_push($pushx);$STATE{ci_expected}{'abcdef1234567890'}{at}=int(time)-301;
 my$old_pending_n=scalar@{$STATE{pending}};my$old_expect_sf=$CFG{state_file};my$expect_sf="/tmp/githubwatch-expect-selftest-$$.json";$CFG{state_file}=$expect_sf;unlink$expect_sf;
 push@t,check_missing_ci()&&$STATE{ci_expected}{'abcdef1234567890'}{alerted};
 splice@{$STATE{pending}},$old_pending_n if@{$STATE{pending}}>$old_pending_n;unlink$expect_sf;$CFG{state_file}=$old_expect_sf;
 $STATE{ci_expected}=$old_expected;$STATE{ci_sha_seen}=$old_seen_sha;$CFG{actions_expect}=$old_expect;$STATS{actions_missing_alerts}=$old_miss;$STATS{actions_expect_cleared}=$old_clear;

 my$durci=format_event({kind=>'ci',title=>'test-ci',conclusion=>'failure',ref=>'master',sha=>'abcdef123',attempt=>2,started_at=>100,completed_at=>165,url=>'https://x'});
 my$durci_plain=plain_irc($durci);push@t,!!($durci_plain=~/attempt 2/&&$durci_plain=~/\x{2014} 1m \x{2014}/);
 push@t,format_event({kind=>'ci_missing',sha=>'abcdef123',ref=>'master',started_at=>time-301,url=>'https://x'})=~/CI MISSING/;
 my$old_ping_cfg=$CFG{irc_idle_ping};$CFG{irc_idle_ping}=0;push@t,heartbeat_once()==0;$CFG{irc_idle_ping}=$old_ping_cfg;

 my$old_flaky_win=$CFG{actions_flaky_window};my$old_flaky_n=$CFG{actions_flaky_transitions};my$old_flap={%{$STATE{ci_flap_state}}};my$old_flaky_alerts=$STATS{actions_flaky_alerts};my$old_fp={%{$STATE{fingerprints}}};my$old_q_flap=[@{$STATE{pending}}];
 $CFG{actions_flaky_window}=600;$CFG{actions_flaky_transitions}=2;$STATE{ci_flap_state}={};
 my$f1={%$ci_api,workflow_id=>987,ref=>'master',conclusion=>'failure',id=>1001};my$f2={%$f1,conclusion=>'success',id=>1002};my$f3={%$f1,conclusion=>'failure',id=>1003};
 push@t,!track_ci_flap($f1,1)&&!track_ci_flap($f2,1)&&track_ci_flap($f3,1)&&current_ci_flaky_count()==1;
 push@t,format_event({kind=>'ci_flaky',title=>'test-ci',ref=>'master',transitions=>3,window=>600,url=>'https://x'})=~/CI FLAKY/;
 $CFG{actions_flaky_window}=$old_flaky_win;$CFG{actions_flaky_transitions}=$old_flaky_n;$STATE{ci_flap_state}=$old_flap;$STATS{actions_flaky_alerts}=$old_flaky_alerts;$STATE{fingerprints}=$old_fp;$STATE{pending}=$old_q_flap;

 my($old_rej_reason,$old_rej_at)=@STATE{qw(last_hook_reject_reason last_hook_reject_at)};my($old_invalid,$old_sig)=@STATS{qw(hook_invalid hook_bad_signature)};
 note_hook_reject('bad_signature');push@t,$STATE{last_hook_reject_reason}eq'bad_signature'&&$STATE{last_hook_reject_at}>0&&$STATS{hook_bad_signature}==$old_sig+1;
 @STATE{qw(last_hook_reject_reason last_hook_reject_at)}=($old_rej_reason,$old_rej_at);@STATS{qw(hook_invalid hook_bad_signature)}=($old_invalid,$old_sig);

 my$qcheck=queue_snapshot();push@t,ref($qcheck)eq'HASH'&&exists$qcheck->{total}&&exists$qcheck->{oldest_at}&&!(grep{!exists$qcheck->{$_->{id}}||!exists$qcheck->{$_->{id}.'_oldest_at'}}enabled_nets());
 my$pm=prometheus_metrics();push@t,$pm=~/githubwatch_info/&&$pm=~/githubwatch_ci_running_current/&&$pm=~/githubwatch_ci_expected_current/&&$pm=~/githubwatch_ci_flaky_current/&&$pm=~/githubwatch_webhook_bad_signature_total/&&$pm=~/githubwatch_push_commit_enrichment_requests_total/&&$pm=~/githubwatch_push_commit_enriched_total/&&$pm=~/githubwatch_queue_pending_oldest_seconds/&&$pm=~/githubwatch_irc_heartbeat_pings_total/&&$pm=~/githubwatch_github_latest_daily_clones/&&$pm=~/githubwatch_github_last_closed_daily_clones/&&$pm=~/githubwatch_github_last_closed_daily_clone_uniques/&&$pm=~/githubwatch_github_traffic_history_days/&&$pm!~/GITHUB_TOKEN/;

 my$old_state_sf=$CFG{state_file};my$old_sb=$CFG{state_backup};my$sf="/tmp/githubwatch-state-v018-selftest-$$.json";$CFG{state_file}=$sf;$CFG{state_backup}=1;unlink$sf;unlink"$sf.bak";
 my($wok,$werr)=write_raw_atomic_0600($sf,encode_json({state_version=>6,saved_at=>123,foo=>'bar'}));push@t,$wok;
 my($rd,undef,$rerr)=read_state_document($sf);push@t,$rd&&$rd->{foo}eq'bar'&&$rerr eq'';
 push@t,backup_current_state()&&-f"$sf.bak";my$ssx=state_status();push@t,$ssx->{primary}eq'ok'&&$ssx->{backup}eq'ok';
 unlink$sf;unlink"$sf.bak";$CFG{state_file}=$old_state_sf;$CFG{state_backup}=$old_sb;
 my$oph={status=>'degraded',issues=>['Libera offline']};push@t,ops_health_key($oph)=~/Libera offline/&&format_ops_alert('degraded',$oph)=~/DEGRADED/&&format_ops_alert('recovered',{status=>'ok',issues=>[]})=~/RECOVERED/;

 # v0.20 multi-network/multi-channel delivery invariants. The Undernet
 # secondary is optional, while its primary keeps a channel-qualified ID.
 my@uc=net_channels($NET{undernet});
 push@t,$NET{undernet}&&@uc==($CFG{undernet_miaw}ne''?2:1);
 push@t,delivery_target_id($NET{epiknet},$CFG{irc_channel})eq'epiknet';
 push@t,@uc==2?delivery_target_id($NET{undernet},$uc[0]{name})ne delivery_target_id($NET{undernet},$uc[1]{name}):@uc==1&&delivery_target_id($NET{undernet},$uc[0]{name})eq'undernet:'.lc($uc[0]{name});
 my$sentinel='SELFTEST_CHANNEL_KEY_DO_NOT_EXPOSE';
 my$old_ukey=$NET{undernet}{channels}[0]{key};$NET{undernet}{channels}[0]{key}=$sentinel;
 push@t,join_command($NET{undernet},$NET{undernet}{channels}[0])=~/\Q$sentinel\E/;
 my$secret_surfaces=dashboard_html().encode_json(status_payload()).prometheus_metrics();
 push@t,index($secret_surfaces,$sentinel)<0;
 $NET{undernet}{channels}[0]{key}=$old_ukey;

 # v0.20 traffic calculations modeled on GitHub's 14-day traffic data.
 my$old_tc={%{$STATE{traffic_clones}}};my$old_tv={%{$STATE{traffic_views}}};my$old_th={map{($_=>{%{$STATE{traffic_history}{$_}}})}keys%{$STATE{traffic_history}}};
 my$old_tr=[map{{%$_}}@{$STATE{traffic_referrers}}];my$old_tp=[map{{%$_}}@{$STATE{traffic_paths}}];my$old_tat=$STATE{last_traffic_ok};
 $STATE{traffic_clones}={count=>12,uniques=>5,clones=>[
  {timestamp=>'2026-08-26T00:00:00Z',count=>4,uniques=>2},
  {timestamp=>'2026-08-27T00:00:00Z',count=>8,uniques=>3},
 ]};
 $STATE{traffic_views}={count=>30,uniques=>11,views=>[
  {timestamp=>'2026-08-26T00:00:00Z',count=>10,uniques=>4},
  {timestamp=>'2026-08-27T00:00:00Z',count=>20,uniques=>7},
 ]};
 $STATE{traffic_referrers}=[{referrer=>'small.test',count=>2,uniques=>1},{referrer=>'example.test',count=>9,uniques=>4}];
 $STATE{traffic_paths}=[{path=>'/' . $CFG{repo},title=>'repo',count=>12,uniques=>6}];
 $STATE{last_traffic_ok}=time;
 my$ts=traffic_summary_data();push@t,$ts->{clones}==12&&$ts->{clone_uniques}==5&&$ts->{views}==30&&$ts->{view_uniques}==11&&int($ts->{avg_clones})==6&&$ts->{avg_clone_uniques}==2.5&&$ts->{avg_view_uniques}==5.5;
 my@td=traffic_daily_rows();push@t,@td==2&&$td[1]{clones}==8&&$td[1]{views}==20;
 push@t,traffic_merge_history()==2&&scalar(keys%{$STATE{traffic_history}})==2;
 $STATE{traffic_history}{'2026-01-01'}={date=>'2026-01-01',clones=>3,clone_uniques=>1,views=>5,view_uniques=>2};
 my@long_td=traffic_daily_rows();my$ths=traffic_history_summary();push@t,@long_td==3&&$long_td[0]{date}eq'2026-01-01'&&$ths->{days}==3&&$ths->{retention_days}==MAX_TRAFFIC_DAYS;
 my$latest28=traffic_latest_snapshot();push@t,$latest28->{date}eq'2026-08-27'&&$latest28->{clones}==8&&$latest28->{clone_uniques}==3&&$latest28->{clone_delta}==4;
 my$noon28=timegm(0,0,12,28,7,2026);my$closed28=traffic_last_closed_snapshot($noon28);
 push@t,$closed28->{available}&&$closed28->{date}eq'2026-08-27'&&$closed28->{target_date}eq'2026-08-27'&&$closed28->{lag_days}==1&&!$closed28->{fallback}&&$closed28->{clones}==8&&$closed28->{clone_uniques}==3;
 my$noon29=timegm(0,0,12,29,7,2026);my$closed29=traffic_last_closed_snapshot($noon29);
 push@t,$closed29->{available}&&$closed29->{date}eq'2026-08-27'&&$closed29->{target_date}eq'2026-08-28'&&$closed29->{lag_days}==2&&$closed29->{fallback};
 push@{$STATE{traffic_clones}{clones}},{timestamp=>'2026-08-28T00:00:00Z',count=>99,uniques=>88};
 push@{$STATE{traffic_views}{views}},{timestamp=>'2026-08-28T00:00:00Z',count=>77,uniques=>66};
 my$closed_excluding_current=traffic_last_closed_snapshot($noon28);
 push@t,$closed_excluding_current->{date}eq'2026-08-27'&&$closed_excluding_current->{clones}==8&&$closed_excluding_current->{clone_uniques}==3;
 pop@{$STATE{traffic_clones}{clones}};pop@{$STATE{traffic_views}{views}};
 my$pc=traffic_period_comparison(1);push@t,$pc->{current}{clones}==8&&$pc->{previous}{clones}==4&&$pc->{changes}{clones}{delta}==4;
 my$pk=traffic_peak_summary();push@t,$pk->{clone_uniques}{clone_uniques}==3&&$pk->{view_uniques}{view_uniques}==7;
 my$ta=traffic_audience_summary();push@t,$ta->{raw_ip_addresses_available}==0&&$ta->{unique_metric}eq'github_aggregated_unique'&&$ta->{clones_per_unique}>2;
 my@tt=traffic_top('referrers');push@t,@tt==2&&$tt[0]{referrer}eq'example.test'&&$tt[1]{referrer}eq'small.test';
 my$tpayload=traffic_payload();push@t,ref($tpayload)eq'HASH'&&ref($tpayload->{daily})eq'ARRAY'&&ref($tpayload->{audience})eq'HASH'&&ref($tpayload->{latest})eq'HASH'&&ref($tpayload->{last_closed})eq'HASH'&&ref($tpayload->{history})eq'HASH'&&$tpayload->{history}{days}==3&&$tpayload->{semantics}{raw_ip_addresses_available}==0&&($CFG{token}eq''||index(encode_json($tpayload),$CFG{token})<0);
 my$snapshot_html=dashboard_html();push@t,$snapshot_html=~/id="toolbar-closed-label">J-\d+ · 2026-08-27/&&$snapshot_html=~/id="toolbar-latest-traffic">8 clones · 3 unique cloners/&&$snapshot_html=~/id="pulse-today">8 clones · 3 unique cloners/;
 my$snapshot_wire='';open my$snapshot_fh,'>',\$snapshot_wire or die"snapshot selftest: $!";binmode$snapshot_fh,':raw';my$snapshot_net={id=>'snapshot-test',label=>'Snapshot test',up=>1,socket=>$snapshot_fh,nick=>'githubwatch'};my$old_cooldown=$CFG{cmd_cooldown};$CFG{cmd_cooldown}=0;command($snapshot_net,'tester','#test','!github snapshot');$CFG{cmd_cooldown}=$old_cooldown;close$snapshot_fh;my$snapshot_text=decode('UTF-8',$snapshot_wire);push@t,$snapshot_text=~/Last complete GitHub traffic/&&$snapshot_text=~/J-\d+.*2026-08-27/&&$snapshot_text=~/clones .*8.*3 unique/s&&$snapshot_text=~/Since previous closed day/;
 $STATE{traffic_clones}=$old_tc;$STATE{traffic_views}=$old_tv;$STATE{traffic_history}=$old_th;$STATE{traffic_referrers}=$old_tr;$STATE{traffic_paths}=$old_tp;$STATE{last_traffic_ok}=$old_tat;

 # v0.20.1 regression tests: Undernet key fallback, partial membership,
 # and an HTTP listener that stays alive even when webhook POST is disabled.
 push@t,defined$CFG{undernet_teuk_key};
 my($old_joined0,$old_err0,$old_next0)=@{$NET{undernet}{channels}[0]}{qw(joined join_error next_join)};
 mark_channel_down($NET{undernet},$NET{undernet}{channels}[0]{name},'selftest');push@t,!$NET{undernet}{channels}[0]{joined}&&$NET{undernet}{channels}[0]{next_join}>time;
 push@t,mark_channel_joined($NET{undernet},$NET{undernet}{channels}[0]{name})&&$NET{undernet}{channels}[0]{joined};
 @{$NET{undernet}{channels}[0]}{qw(joined join_error next_join)}=($old_joined0,$old_err0,$old_next0);

 my($old_hbind,$old_hport,$old_hsecret)=@CFG{qw(hook_bind hook_port hook_secret)};my$old_listener=$RUN{listener};my$old_hstarts=$STATS{http_listener_starts};
 $CFG{hook_bind}='127.0.0.1';$CFG{hook_port}=0;$CFG{hook_secret}='';$RUN{listener}=undef;
 push@t,start_hook(1)&&$RUN{listener}&&eval{$RUN{listener}->sockport}>0;
 close$RUN{listener} if$RUN{listener};$RUN{listener}=$old_listener;@CFG{qw(hook_bind hook_port hook_secret)}=($old_hbind,$old_hport,$old_hsecret);$STATS{http_listener_starts}=$old_hstarts;

 # v0.29 public account portfolio: strict owner/privacy boundary, deterministic
 # analytics and read-only exposure across dashboard, JSON, IRC and metrics.
 my$owner=$CFG{account};
 my$good_repo=account_normalize_repo({id=>1,name=>'alpha',full_name=>$owner.'/alpha',owner=>{login=>$owner},private=>0,html_url=>'javascript:bad',description=>'Alpha ↑ — Perl',language=>'Perl',default_branch=>'main',archived=>0,disabled=>0,fork=>0,stargazers_count=>5,forks_count=>2,open_issues_count=>3,size=>10,created_at=>'2020-01-01T00:00:00Z',updated_at=>'2099-01-01T00:00:00Z',pushed_at=>'2099-01-01T00:00:00Z',license=>{spdx_id=>'MIT'},topics=>['bot','github']});
 my$stale_repo=account_normalize_repo({id=>2,name=>'old',full_name=>$owner.'/old',owner=>{login=>$owner},private=>0,description=>'',language=>'Perl',archived=>0,disabled=>0,fork=>0,stargazers_count=>1,forks_count=>0,open_issues_count=>0,pushed_at=>'2000-01-01T00:00:00Z',topics=>[]});
 my$archived_repo=account_normalize_repo({id=>3,name=>'archive',full_name=>$owner.'/archive',owner=>{login=>$owner},private=>0,description=>'Archive',archived=>1,disabled=>0,fork=>0,stargazers_count=>2,forks_count=>1,open_issues_count=>0,pushed_at=>'2001-01-01T00:00:00Z',license=>{spdx_id=>'GPL-3.0'},topics=>['archive']});
 push@t,$good_repo&&$good_repo->{html_url}eq'https://github.com/'.$owner.'/alpha'&&$good_repo->{stars}==5&&@{$good_repo->{topics}}==2;
 push@t,!account_normalize_repo({name=>'private',full_name=>$owner.'/private',owner=>{login=>$owner},private=>1})&&!account_normalize_repo({name=>'foreign',full_name=>'other/foreign',owner=>{login=>'other'},private=>0});
 my($old_ar,$old_ah,$old_ac,$old_aok,$old_ae,$old_aerr,$old_astale)=($STATE{account_repos},$STATE{account_history},$STATE{account_changes},$STATE{last_account_ok},$CFG{account_enabled},$RUN{account_error},$CFG{account_stale_days});
 $CFG{account_enabled}=1;$CFG{account_stale_days}=180;$RUN{account_error}='';$STATE{account_repos}=[$good_repo,$stale_repo,$archived_repo];$STATE{account_changes}=[];$STATE{last_account_ok}=time;
 $STATE{account_history}={utc_date(time-86400)=>{date=>utc_date(time-86400),repositories=>2,maintained=>2,active_30d=>0,archived=>0,stale=>1,stars=>6,forks=>2,open_issues=>2}};
 my$as=account_summary();push@t,$as->{repositories}==3&&$as->{maintained}==2&&$as->{active_30d}==1&&$as->{archived}==1&&$as->{stale}==1&&$as->{stars}==8&&$as->{forks}==3&&$as->{open_issues}==3;
 push@t,$as->{missing_description}==1&&$as->{missing_license}==1&&$as->{missing_topics}==1&&$as->{trend}{stars}{delta}==2&&$as->{most_starred}[0]{name}eq'alpha'&&$as->{recently_pushed}[0]{name}eq'alpha';
 my$changed_repo={%$good_repo,stars=>7,pushed_at=>'2099-02-01T00:00:00Z'};my$detected=account_record_changes([$changed_repo,$stale_repo]);my$change_rows=account_change_rows();push@t,$detected==3&&@$change_rows==3&&scalar(grep{$_->{kind}eq'stars'&&$_->{text}=~/5.*7/}@$change_rows)&&scalar(grep{$_->{kind}eq'removed'&&$_->{repo}eq$owner.'/archive'}@$change_rows);
 account_record_history();my$account_payload_test=account_payload();push@t,$account_payload_test->{scope}eq'public owner repositories only'&&ref($account_payload_test->{repos})eq'ARRAY'&&ref($account_payload_test->{history})eq'ARRAY'&&ref($account_payload_test->{history_summary})eq'HASH'&&ref($account_payload_test->{changes})eq'ARRAY'&&$account_payload_test->{history_summary}{retention_days}==MAX_ACCOUNT_DAYS&&$account_payload_test->{repos}[0]{full_name}=~m{^\Q$owner\E/}i;
 my$account_json_roundtrip=decode_json(encode_json($account_payload_test));push@t,$account_json_roundtrip->{repos}[0]{description}eq'Alpha ↑ — Perl';
 my$account_dash=dashboard_html();my$account_js=dashboard_js();push@t,index($account_dash,$owner.' · public project portfolio')>=0&&$account_dash=~/id="account-repositories"/&&$account_dash=~/\?api=account/&&$account_js=~/function renderAccount\(d\)/&&$account_js=~/github_account/;
 my$account_metrics=prometheus_metrics();push@t,$account_metrics=~/githubwatch_github_account_repositories 3/&&$account_metrics=~/githubwatch_github_account_repo_stars\{[^\n]*repo="alpha"[^\n]*\} 5/;
 my$account_wire='';open my$account_fh,'>',\$account_wire or die"account selftest: $!";binmode$account_fh,':raw';my$account_net={id=>'account-test',label=>'Account test',up=>1,socket=>$account_fh,nick=>'gitwatch'};my$account_cd=$CFG{cmd_cooldown};$CFG{cmd_cooldown}=0;command($account_net,'tester','#test','!github portfolio');command($account_net,'tester','#test','!github project alpha');command($account_net,'tester','#test','!github changes');$CFG{cmd_cooldown}=$account_cd;close$account_fh;my$account_text=decode('UTF-8',$account_wire);push@t,$account_text=~/public portfolio/&&index($account_text,$owner.'/alpha')>=0&&index($account_text,'https://github.com/'.$owner.'/alpha')>=0&&$account_text=~/portfolio changes/;
 ($STATE{account_repos},$STATE{account_history},$STATE{account_changes},$STATE{last_account_ok},$CFG{account_enabled},$RUN{account_error},$CFG{account_stale_days})=($old_ar,$old_ah,$old_ac,$old_aok,$old_ae,$old_aerr,$old_astale);

 # v0.30 retains a bounded Actions history and derives deterministic SRE-style
 # reliability, recovery and runtime signals without another GitHub API call.
 my($old_ci_history,$old_ci_bad,$old_ci_default,$old_ci_actions_enabled,$old_ci_health_branches)=($STATE{ci_run_history},$STATE{ci_bad_state},$STATE{ci_default_branch},$CFG{actions_enabled},$CFG{actions_health_branches});
 my$ci_now=int(time);$CFG{actions_enabled}=1;$CFG{actions_health_branches}='';$STATE{ci_default_branch}='';$STATE{ci_bad_state}={};
 my$build_scope="id:101\x1fmain";my$lint_scope="id:202\x1fmain";my$ci_url='https://github.com/'.$CFG{repo}.'/actions/runs/';
 $STATE{ci_run_history}=[
  normalize_ci_history_entry({id=>1,workflow_id=>101,scope=>$build_scope,name=>'Build',branch=>'main',conclusion=>'failure',at=>$ci_now-1000,duration=>100,url=>$ci_url.'1'}),
  normalize_ci_history_entry({id=>2,workflow_id=>101,scope=>$build_scope,name=>'Build',branch=>'main',conclusion=>'failure',at=>$ci_now-800,duration=>120,url=>$ci_url.'2'}),
  normalize_ci_history_entry({id=>3,workflow_id=>101,scope=>$build_scope,name=>'Build',branch=>'main',conclusion=>'success',at=>$ci_now-400,duration=>90,url=>$ci_url.'3'}),
  normalize_ci_history_entry({id=>4,workflow_id=>202,scope=>$lint_scope,name=>'Lint',branch=>'main',conclusion=>'success',at=>$ci_now-300,duration=>30,url=>$ci_url.'4'}),
  normalize_ci_history_entry({id=>5,workflow_id=>101,scope=>$build_scope,name=>'Build',branch=>'main',conclusion=>'success',at=>$ci_now-200,duration=>80,url=>$ci_url.'5'}),
 ];
 my$rel30=ci_reliability_summary($ci_now);
 push@t,$rel30->{state}eq'watch'&&$rel30->{runs}==5&&$rel30->{decisive_runs}==5&&$rel30->{success}==3&&$rel30->{failed}==2&&$rel30->{pass_rate}==60;
 push@t,$rel30->{resolved_incidents}==1&&$rel30->{active_incidents}==0&&$rel30->{mttr_seconds}==600&&$rel30->{longest_recovery_seconds}==600;
 push@t,$rel30->{p50_duration_seconds}==90&&$rel30->{p95_duration_seconds}==120&&$rel30->{green_streak}==3&&$rel30->{resolved}[0]{failures}==2;
 my$rel_payload=ci_reliability_payload();push@t,$rel_payload->{retained_runs}==5&&$rel_payload->{retention}{days}==MAX_CI_DAYS&&$rel_payload->{retention}{max_runs}==MAX_CI_RUNS&&ref($rel_payload->{recent})eq'ARRAY';
 my@ci_done=gmtime($ci_now-10);my@ci_started=gmtime($ci_now-70);
 my$ci_done_iso=sprintf('%04d-%02d-%02dT%02d:%02d:%02dZ',$ci_done[5]+1900,$ci_done[4]+1,$ci_done[3],$ci_done[2],$ci_done[1],$ci_done[0]);
 my$ci_started_iso=sprintf('%04d-%02d-%02dT%02d:%02d:%02dZ',$ci_started[5]+1900,$ci_started[4]+1,$ci_started[3],$ci_started[2],$ci_started[1],$ci_started[0]);
 $STATE{ci_run_history}=[];my$raw_ci_run={id=>99,run_attempt=>2,workflow_id=>303,status=>'completed',conclusion=>'success',name=>'Release',head_branch=>'main',head_sha=>'abc123',run_started_at=>$ci_started_iso,updated_at=>$ci_done_iso,html_url=>$ci_url.'99',actor=>{login=>$owner}};
 push@t,record_ci_run_history([$raw_ci_run])==1&&record_ci_run_history([$raw_ci_run])==0&&@{$STATE{ci_run_history}}==1&&$STATE{ci_run_history}[0]{duration}==60&&$STATE{ci_run_history}[0]{attempt}==2;
 $STATE{ci_run_history}=[map{{%$_}}grep{defined}(@{$rel30->{recent}})];$STATE{ci_run_history}=[reverse@{$STATE{ci_run_history}}];
 my$ci_dash=dashboard_html();my$ci_js=dashboard_js();push@t,$ci_dash=~/CI reliability/&&$ci_dash=~/id="ci-rel-pass"/&&$ci_dash=~/id="ci-rel-incidents"/&&$ci_dash=~/\?api=ci/;
 push@t,$ci_js=~/function renderReliability\(d\)/&&$ci_js=~/ci_reliability/&&$ci_js=~/ci-rel-streak/&&$ci_js=~/const duration=/;
 my$ci_metrics=prometheus_metrics();push@t,$ci_metrics=~/githubwatch_ci_reliability_pass_ratio 0\.600000/&&$ci_metrics=~/githubwatch_ci_mttr_seconds 600/&&$ci_metrics=~/githubwatch_ci_duration_p95_seconds 120/;
 my$ci_status=status_payload();push@t,ref($ci_status->{ci_reliability})eq'HASH'&&$ci_status->{ci_reliability}{resolved_incidents}==1&&$ci_status->{ci_reliability}{repo}eq$CFG{repo};
 my$ci_wire='';open my$ci_fh,'>',\$ci_wire or die"CI reliability selftest: $!";binmode$ci_fh,':raw';my$ci_net={id=>'ci-test',label=>'CI test',up=>1,socket=>$ci_fh,nick=>'gitwatch'};my$ci_cd=$CFG{cmd_cooldown};$CFG{cmd_cooldown}=0;command($ci_net,'tester','#test','!github reliability');command($ci_net,'tester','#test','!github incidents');$CFG{cmd_cooldown}=$ci_cd;close$ci_fh;my$ci_text=decode('UTF-8',$ci_wire);push@t,$ci_text=~/CI reliability/&&$ci_text=~/60%/&&$ci_text=~/CI recovery/&&$ci_text=~/Latest recovery/;
 $STATE{ci_bad_state}={$build_scope=>{run_id=>6,at=>$ci_now-60,conclusion=>'failure',name=>'Build',branch=>'main',url=>$ci_url.'6',attempt=>1,duration=>45}};my$rel_degraded=ci_reliability_summary($ci_now);push@t,$rel_degraded->{state}eq'degraded'&&$rel_degraded->{active_incidents}==1&&$rel_degraded->{health_incidents}==1&&$rel_degraded->{active}[0]{name}eq'Build';
 my@health_branch_list=ci_branch_list(' main, release ,MAIN, ');push@t,@health_branch_list==2&&$health_branch_list[0]eq'main'&&$health_branch_list[1]eq'release';
 $STATE{ci_default_branch}='';my$compat_scope=ci_health_scope();push@t,$compat_scope->{mode}eq'compatibility'&&!@{$compat_scope->{branches}}&&ci_incident_is_health({branch=>'temporary'});
 my$learned=learn_ci_default_branch([{repository=>{full_name=>$CFG{repo},default_branch=>'main'}}]);my$learned_scope=ci_health_scope();push@t,$learned&&$STATE{ci_default_branch}eq'main'&&$learned_scope->{mode}eq'default_branch'&&$learned_scope->{branches}[0]eq'main';
 $CFG{actions_health_branches}='stable, release, stable';my$config_scope=ci_health_scope();push@t,$config_scope->{mode}eq'configured'&&$config_scope->{source}eq'GITHUB_ACTIONS_HEALTH_BRANCHES'&&@{$config_scope->{branches}}==2&&$config_scope->{branches}[0]eq'stable';$CFG{actions_health_branches}='';
 my$branch_scope="id:303\x1fdependabot/test";$STATE{ci_bad_state}{$branch_scope}={run_id=>7,at=>$ci_now-30,conclusion=>'failure',name=>'Dependency audit',branch=>'dependabot/test',url=>$ci_url.'7',attempt=>1,duration=>20};my$rel_split=ci_reliability_summary($ci_now);push@t,$rel_split->{state}eq'degraded'&&$rel_split->{active_incidents}==2&&$rel_split->{health_incidents}==1&&$rel_split->{branch_incidents}==1&&@{$rel_split->{health_active}}==1&&@{$rel_split->{branch_active}}==1;
 delete$STATE{ci_bad_state}{$build_scope};my$rel_branch=ci_reliability_summary($ci_now);push@t,$rel_branch->{state}eq'watch'&&$rel_branch->{active_incidents}==1&&$rel_branch->{health_incidents}==0&&$rel_branch->{branch_incidents}==1;
 my$health_payload=ci_reliability_payload();push@t,$health_payload->{health_scope}{mode}eq'default_branch'&&$health_payload->{health_scope}{branches}[0]eq'main'&&$health_payload->{branch_active}[0]{impact}eq'branch';
 my$health_dash=dashboard_html();my$health_js=dashboard_js();push@t,$health_dash=~/health \/ branch \/ resolved/&&$health_dash=~/non-blocking branch incident/&&$health_js=~/r\.health_incidents/&&$health_js=~/r\.branch_incidents/;
 my$health_metrics=prometheus_metrics();push@t,$health_metrics=~/githubwatch_ci_health_failures_current 0/&&$health_metrics=~/githubwatch_ci_branch_failures_current 1/&&$health_metrics=~/githubwatch_ci_health_incidents_active 0/&&$health_metrics=~/githubwatch_ci_branch_incidents_active 1/;
 my$health_status=status_payload();push@t,$health_status->{current_ci_failures}==1&&$health_status->{current_ci_health_failures}==0&&$health_status->{current_ci_branch_failures}==1;
 my$health_state=repo_state_from({ci_default_branch=>'trunk'});push@t,$health_state->{ci_default_branch}eq'trunk'&&ref($health_state->{ci_bad_state})eq'HASH';
 ($STATE{ci_run_history},$STATE{ci_bad_state},$STATE{ci_default_branch},$CFG{actions_enabled},$CFG{actions_health_branches})=($old_ci_history,$old_ci_bad,$old_ci_default,$old_ci_actions_enabled,$old_ci_health_branches);

 # v0.34 keeps exact 14-day aggregates separate from accumulated daily
 # history and makes the last closed UTC day explicit without hiding the
 # backwards-compatible latest (possibly partial) snapshot from API clients.
 my$dash28=dashboard_html();my$js28=dashboard_js();
 push@t,$dash28=~/id="toolbar-closed-label">J-\d+/&&$dash28=~/id="toolbar-latest-traffic"/&&$dash28=~/id="pulse-closed-label"/&&$dash28=~/data-range="30"/&&$dash28=~/data-range="90"/&&$dash28=~/retain up to 400 days/;
 push@t,$js28=~/rows\.slice\(-Math\.max\(1,chartRange\)\)/&&$js28=~/toolbar-closed-label/&&$js28=~/t\.last_closed/&&$js28=~/closed\.clone_uniques/&&$js28=~/history\?\.days/;

 # v0.27 unique-audience graph and analysis: GitHub aggregates are visible,
 # useful and never mislabeled as raw-IP observations.
 my$dash27=dashboard_html();my$js27=dashboard_js();my$aud27=traffic_audience_summary();
 push@t,$dash27=~/id="unique-chart"/&&$dash27=~/Unique audience/&&$dash27=~/Unique cloners/&&$dash27=~/Unique visitors/;
 push@t,$dash27=~/raw IP addresses are not exposed/&&$dash27!~/Unique IP/i&&$dash27!~/IP uniques/i;
 push@t,$dash27=~/class="audience-strip"/&&$dash27=~/Clone depth/&&$dash27=~/Daily unique avg/&&$dash27=~/7d clones/;
 push@t,$js27=~/renderUniqueChart\(d\)/&&$js27=~/clone_uniques/&&$js27=~/view_uniques/&&$js27=~/clonerUniqueArea/&&$js27=~/audience-week-change/;
 push@t,ref($aud27->{clone_unique_trend})eq'HASH'&&ref($aud27->{view_unique_trend})eq'HASH'&&ref($aud27->{comparison_7d})eq'HASH';

 # v0.25 Grafana-inspired live dashboard / meaningful audience semantics.
 my$dash25=dashboard_html();my$js25=dashboard_js();my$dp25=dashboard_payload();my$aud25=traffic_audience_summary();
 push@t,$dash25=~/id="traffic-chart"/&&$dash25=~/class="stat-row"/&&$dash25=~/Top referrers/&&$dash25=~/Popular content/&&$dash25=~/<details class="card full"/;
 push@t,$dash25!~/<meta\s+http-equiv=["']refresh/i&&$dash25=~/\?asset=dashboard-js/&&$dash25=~/id="live-badge"/&&$dash25=~/Unique cloners/&&$dash25=~/Unique visitors/;
 push@t,$js25=~/fetch\(endpoint\(requestedRepo\)/&&$js25=~/visibilitychange/&&$js25=~/AbortController/&&$js25=~/requestAnimationFrame/&&$js25=~/renderChart\(d\)/&&$js25=~/createElementNS/&&$js25!~/location\.reload/;
 push@t,$js25=~/chartRange/&&$js25=~/range-btn/&&$js25=~/chart-tooltip/;
 push@t,ref($aud25)eq'HASH'&&exists$aud25->{clone_uniques}&&exists$aud25->{view_uniques}&&exists$aud25->{today_clone_uniques}&&exists$aud25->{today_view_uniques};
 push@t,traffic_trend_text('clones')=~/today/&&($CFG{dashboard_public_url}eq''||$CFG{dashboard_public_url}=~m{^https?://}i);
 push@t,http_query_param('/githubhook?api=dashboard&x=1','api')eq'dashboard'&&http_query_param('/githubhook?asset=dashboard-js','asset')eq'dashboard-js';
 push@t,ref($dp25)eq'HASH'&&ref($dp25->{recent_activity})eq'ARRAY'&&ref($dp25->{dashboard})eq'HASH'&&$dp25->{dashboard}{mode}eq'component-poll';
 push@t,$dash25=~/id="repo-select"/&&$dash25=~/<option value="\Q$CFG{repo}\E" selected>/&&$dash25=~/id="traffic-repo">\Q$CFG{repo}\E</;
 push@t,$js25=~/history\.pushState/&&$js25=~/popstate/&&$js25=~/repositoryPath/&&$js25=~/selected_repo/;
 push@t,$dash25=~/id="repo-tabs"/&&$dash25=~/class="repo-tab active"/&&$dash25=~/repo-primary-mark/&&$dash25=~/id="repo-context-health"/&&$dash25=~/id="repo-permalink"/;
 push@t,$js25=~/function syncRepositoryControls\(d,wanted\)/&&$js25=~/repositorySignal/&&$js25=~/repo-tab-dot/&&$js25=~/repo-switching/&&$js25=~/repo-context-health/;
 push@t,$dp25->{selected_repo}eq$CFG{repo}&&$dp25->{primary_repo}eq$REPOS[0]{name}&&$dp25->{dashboard}{repository_path}eq'/repo/'.join('/',split(m{/},$CFG{repo},2));
 my($repo_path_match,$repo_path_spec)=dashboard_repo_path_spec('/repo/'.join('/',split(m{/},$CFG{repo},2)));my($plain_path_match)=dashboard_repo_path_spec('/status.json');push@t,$repo_path_match&&$repo_path_spec&&$repo_path_spec->{name}eq$CFG{repo}&&!$plain_path_match;

 # v0.21 deterministic configured-target broadcast regression.
 my@fan_save=map{{enabled=>$_->{enabled},up=>$_->{up},socket=>$_->{socket},next_send=>$_->{next_send},send_cursor=>$_->{send_cursor},
  joined=>[map{$_->{joined}}net_channels($_)]}}@NETS;
 my$old_send=$CFG{send_interval};my$old_fan_state=$CFG{state_file};my$old_fan_backup=$CFG{state_backup};
 my$old_pending_fan=$STATE{pending};my$old_bhist=$STATE{broadcast_history};my$old_dstats=$STATE{delivery_stats};
 my($old_bseq,$old_benq,$old_bdone,$old_battempt,$old_bfail)=($STATE{broadcast_seq},@STATS{qw(broadcast_enqueued broadcast_completed broadcast_delivery_attempts broadcast_delivery_failures)});
 my@fan_files;for my$i(0..2){my$f="/tmp/githubwatch-fanout-$$-$i.txt";unlink$f;open my$fh,'+>',$f or die"fanout file: $!";binmode$fh,':raw';push@fan_files,[$f,$fh]}
 for my$i(0..$#NETS){my$n=$NETS[$i];$n->{enabled}=1;$n->{up}=1;$n->{socket}=$fan_files[$i][1];$n->{next_send}=0;$n->{send_cursor}=0;$_->{joined}=1 for net_channels($n)}
 $CFG{send_interval}=0;$CFG{state_file}="/tmp/githubwatch-fanout-state-$$.json";$CFG{state_backup}=0;
 $STATE{pending}=[];$STATE{broadcast_history}=[];$STATE{delivery_stats}={};$STATE{broadcast_seq}=0;
 enqueue('FANOUT-REGRESSION','selftest',1);my@fan_ids=current_target_ids();my$fan_expected=2+scalar(net_channels($NET{undernet}));push@t,@fan_ids==$fan_expected&&@{$STATE{pending}}==1&&@{$STATE{pending}[0]{targets}}==$fan_expected;
 for(1..3){drain_queue();settle_irc_deliveries(time+10)}
 push@t,@{$STATE{pending}}==0&&$STATS{broadcast_completed}>$old_bdone;
 my@fan_wire;for my$x(@fan_files){my($f,$fh)=@$x;seek$fh,0,0;local$/;push@fan_wire,<$fh>;close$fh;unlink$f}
 push@t,index($fan_wire[0],'PRIVMSG '.$CFG{irc_channel}.' :')>=0&&$fan_wire[0]=~/FANOUT-REGRESSION/s;
 push@t,index($fan_wire[1],'PRIVMSG '.$CFG{libera_channel}.' :')>=0&&$fan_wire[1]=~/FANOUT-REGRESSION/s;
 push@t,index($fan_wire[2],'PRIVMSG '.$CFG{undernet_teuk}.' :')>=0&&($CFG{undernet_miaw}eq''||index($fan_wire[2],'PRIVMSG '.$CFG{undernet_miaw}.' :')>=0)&&$fan_wire[2]=~/FANOUT-REGRESSION/s;
 unlink$CFG{state_file};unlink"$CFG{state_file}.bak";
 for my$i(0..$#NETS){my$n=$NETS[$i];my$s=$fan_save[$i];$n->{enabled}=$s->{enabled};$n->{up}=$s->{up};$n->{socket}=$s->{socket};$n->{next_send}=$s->{next_send};$n->{send_cursor}=$s->{send_cursor};my@c=net_channels($n);for my$j(0..$#c){$c[$j]{joined}=$s->{joined}[$j]}}
 $CFG{send_interval}=$old_send;$CFG{state_file}=$old_fan_state;$CFG{state_backup}=$old_fan_backup;
 $STATE{pending}=$old_pending_fan;$STATE{broadcast_history}=$old_bhist;$STATE{delivery_stats}=$old_dstats;$STATE{broadcast_seq}=$old_bseq;
 @STATS{qw(broadcast_enqueued broadcast_completed broadcast_delivery_attempts broadcast_delivery_failures)}=($old_benq,$old_bdone,$old_battempt,$old_bfail);

 # v0.20.3 exact regression for the production Traffic dashboard crash.
 my$best3=traffic_best_day([
  {timestamp=>'2026-08-26T00:00:00Z',count=>2,uniques=>1},
  {timestamp=>'2026-08-27T00:00:00Z',count=>7,uniques=>3},
 ],'count');
 push@t,ref($best3)eq'HASH'&&$best3->{count}==7&&$best3->{uniques}==3;
 my$old_render_tc={%{$STATE{traffic_clones}}};my$old_render_tv={%{$STATE{traffic_views}}};my$old_render_ok=$STATE{last_traffic_ok};my$old_render_token=$CFG{token};
 $STATE{traffic_clones}={count=>9,uniques=>4,clones=>[{timestamp=>'2026-08-27T00:00:00Z',count=>9,uniques=>4}]};
 $STATE{traffic_views}={count=>13,uniques=>6,views=>[{timestamp=>'2026-08-27T00:00:00Z',count=>13,uniques=>6}]};
 $STATE{last_traffic_ok}=time;$CFG{token}='selftest-token';
 my$render_regression=eval{traffic_dashboard_html()};
 push@t,!!(defined($render_regression)&&!$@&&$render_regression=~/Best view day/);
 $STATE{traffic_clones}=$old_render_tc;$STATE{traffic_views}=$old_render_tv;$STATE{last_traffic_ok}=$old_render_ok;$CFG{token}=$old_render_token;

 # v0.20.2 HTTP parser/proxy compatibility.
 push@t,defined($SIG{PIPE})&&$SIG{PIPE} eq'IGNORE';
 my$old_alias=$CFG{hook_root_alias};$CFG{hook_root_alias}=1;push@t,$CFG{hook_root_alias}&&normalized_http_path('/')eq'/';$CFG{hook_root_alias}=$old_alias;
 pipe(my$chunk_r,my$chunk_w);binmode$chunk_r,':raw';binmode$chunk_w,':raw';
 print{$chunk_w}"4\r\nWiki\r\n5\r\npedia\r\n0\r\n\r\n";close$chunk_w;my$empty='';
 my$chunk_out=eval{decode_chunked_http_body($chunk_r,\$empty)};close$chunk_r;
 push@t,defined$chunk_out&&$chunk_out eq'Wikipedia';

 # JSON::PP encode_json already returns UTF-8 octets. The HTTP layer must not
 # encode those octets a second time, while character bodies still need one
 # UTF-8 encoding pass.
 pipe(my$json_r,my$json_w);binmode$json_r,':raw';binmode$json_w,':raw';
 my$json_chars="↑ — ◆ ✨";my$json_octets=encode_json({text=>$json_chars});
 http_response($json_w,200,'application/json',$json_octets,0,1);close$json_w;local$/;my$json_wire=<$json_r>;close$json_r;
 my($json_head,$json_body)=split/\r\n\r\n/,$json_wire,2;my$json_doc=eval{decode_json($json_body)};
 push@t,$json_doc&&$json_doc->{text}eq$json_chars&&$json_head=~/Content-Length:\s*\Q@{[length($json_body)]}\E\r/i;
 pipe(my$text_r,my$text_w);binmode$text_r,':raw';binmode$text_w,':raw';
 http_response($text_w,200,'text/plain',$json_chars,0);close$text_w;my$text_wire=<$text_r>;close$text_r;
 my(undef,$text_body)=split/\r\n\r\n/,$text_wire,2;my$text_decoded=eval{decode('UTF-8',$text_body,FB_CROAK)};
 push@t,defined($text_decoded)&&$text_decoded eq$json_chars;

 my$sp=status_payload();
 push@t,ref($sp)eq'HASH'&&$sp->{version}eq VERSION&&exists$sp->{rss}&&exists$sp->{github_api}&&exists$sp->{github_actions}&&exists$sp->{current_ci_running}&&exists$sp->{current_ci_expected}&&exists$sp->{current_ci_flaky}&&ref($sp->{webhook_detail})eq'HASH'&&!ref($sp->{queue})&&ref($sp->{queue_detail})eq'HASH'&&ref($sp->{irc})eq'HASH'&&exists$sp->{irc}{undernet}&&ref($sp->{irc}{targets})eq'ARRAY'&&!(grep{!exists$_->{joined}}@{$sp->{irc}{targets}})&&ref($sp->{http_listener})eq'HASH'&&ref($sp->{github_traffic})eq'HASH'&&ref($sp->{github_account})eq'HASH'&&ref($sp->{github_account}{changes})eq'ARRAY'&&ref($sp->{broadcast})eq'HASH'&&ref($sp->{broadcast}{targets})eq'ARRAY'&&ref($sp->{state})eq'HASH'&&ref($sp->{counters})eq'HASH'&&ref($sp->{counters}{github_poll})eq'HASH'&&exists$sp->{counters}{github_poll}{commit_enriched}&&ref($sp->{counters}{traffic})eq'HASH'&&ref($sp->{counters}{account})eq'HASH'&&exists$sp->{last_event_at};
 push@t,index(encode_json($sp),$CFG{hook_secret})<0 if$CFG{hook_secret}ne'';
 push@t,index(encode_json($sp),$CFG{token})<0 if$CFG{token}ne'';

 my@names=active_selftest_names();
 if(@names!=@t){print APP_NAME.' '.VERSION.' selftest: FAILED (test registry '.scalar(@names).' != results '.scalar(@t).")\n";print "failed checks: selftest.registry-cardinality\n";return 1}
 my@bad=grep{!$t[$_]}0..$#t;my$bad=@bad;print APP_NAME.' '.VERSION.' selftest: '.($bad?'FAILED':'OK').' ('.(@t-$bad).'/'.scalar@t.")\n";
 print 'failed checks: '.join(',',map{($_+1).'('.$names[$_].')'}@bad)."\n"if$bad;
 $bad?1:0;
}
sub fixture_check {
 my($checks,$name,$value)=@_;
 push@$checks,[$name,$value?1:0];
}
sub state_fixture_check_cli {
 my($path,$expected)=@_;
 if(!defined$path||$path eq''||!defined$expected||$expected!~/^v0\.(?:29|30)$/){
  print STDERR "usage: ".APP_NAME." --state-fixture-check FILE v0.29|v0.30\n";
  return 64;
 }
 my@checks;my($doc,undef,$err)=read_state_document($path);
 fixture_check(\@checks,'fixture.document-readable',$doc&&$err eq'');
 if(!$doc){
  print APP_NAME." $expected state fixture: FAILED (0/1)\n";
  print "failed checks: fixture.document-readable ($err)\n";
  return 1;
 }
 fixture_check(\@checks,'fixture.schema-v11',int($doc->{state_version}||0)==11);
 fixture_check(\@checks,'fixture.release-marker',clean($doc->{version}||'')eq substr($expected,1));

 $CFG{account}='teuk';$CFG{state_file}=$path;$CFG{state_backup}=0;
 load_state();
 fixture_check(\@checks,'fixture.primary-load',$RUN{state_loaded_from}eq'primary');
 fixture_check(\@checks,'fixture.event-marker',exists$STATE{event_seen}{'fixture-event-'.($expected eq'v0.29'?'v029':'v030')});
 fixture_check(\@checks,'fixture.traffic-history-normalized',ref($STATE{traffic_history})eq'HASH'&&scalar(keys%{$STATE{traffic_history}})==1);
 fixture_check(\@checks,'fixture.stats-schema-migrated',$STATE{stats_version}==3);
 fixture_check(\@checks,'fixture.poll-counters-coherent',$STATS{poll_new}>=$STATS{poll_sent});

 if($expected eq'v0.29'){
  fixture_check(\@checks,'fixture.v029-array-traffic-source',ref($doc->{traffic_history})eq'ARRAY');
  fixture_check(\@checks,'fixture.v029-legacy-pending-normalized',@{$STATE{pending}}==1&&ref($STATE{pending}[0])eq'HASH'&&$STATE{pending}[0]{id}ne''&&$STATE{pending}[0]{text}=~/abc0290/);
  fixture_check(\@checks,'fixture.v029-history-preserved',@{$STATE{history}}==1&&$STATE{history}[0]{text}=~/abc0290/);
  fixture_check(\@checks,'fixture.v029-ci-history-optional',!exists($doc->{ci_run_history})&&@{$STATE{ci_run_history}}==0);
  fixture_check(\@checks,'fixture.v029-public-account-preserved',@{$STATE{account_repos}}==1&&$STATE{account_repos}[0]{full_name}eq'teuk/irc-gitwatch');
  fixture_check(\@checks,'fixture.v029-poll-new-migration',$STATS{poll_new}==4&&$STATS{poll_sent}==4);
 }else{
  fixture_check(\@checks,'fixture.v030-ci-source-has-duplicate',ref($doc->{ci_run_history})eq'ARRAY'&&@{$doc->{ci_run_history}}==3);
  fixture_check(\@checks,'fixture.v030-ci-history-deduplicated',@{$STATE{ci_run_history}}==2);
  fixture_check(\@checks,'fixture.v030-ci-history-sorted',$STATE{ci_run_history}[0]{id}==29&&$STATE{ci_run_history}[1]{id}==30);
  fixture_check(\@checks,'fixture.v030-ci-history-normalized',$STATE{ci_run_history}[1]{key}eq'30:1:success'&&$STATE{ci_run_history}[1]{duration}==60);
  fixture_check(\@checks,'fixture.v030-account-change-preserved',@{$STATE{account_changes}}==1&&$STATE{account_changes}[0]{kind}eq'stars');
  fixture_check(\@checks,'fixture.v030-map-traffic-source',ref($doc->{traffic_history})eq'HASH');
 }

 my@bad=grep{!$checks[$_][1]}0..$#checks;my$bad=@bad;
 print APP_NAME." $expected state fixture: ".($bad?'FAILED':'OK').' ('.(@checks-$bad).'/'.scalar(@checks).")\n";
 print 'failed checks: '.join(',',map{$checks[$_][0]}@bad)."\n"if$bad;
 $bad?1:0;
}
# Test mode only. All GitHub clients share this scripted, offline transport.
sub quota_fixture_cli {
 return 65 if -e $CFG{state_file} || @REPOS<2;
 my (%checks,@requests,@responses);
 my $check=sub { $checks{$_[0]}=$_[1]?1:0 };
 my $reply=sub {
  my($status,$data,$headers)=@_;
  +{status=>$status,success=>$status==200?1:0,reason=>'fixture',headers=>$headers||{},content=>encode_json($data)};
 };
 no warnings 'redefine';
 local *logmsg=sub {};
 local *HTTP::Tiny::get=sub {
  my($self,$url,$opts)=@_;
  push @requests,[$url,$opts->{headers}{'If-None-Match'}//''];
  die "unexpected request\n" unless @responses;
  shift @responses;
 };
 my $resume=sub { $RUN{rate_block_until}=time-1;github_rest_allowed() };
 my $now=int(time);
 $CFG{rate_safety}=2;
 my $zero={'x-ratelimit-remaining'=>'0','x-ratelimit-reset'=>$now+300};
 note_rate_limit($reply->(429,{}, {%$zero,'retry-after'=>5}),'test',1);
 $check->('primary-longer',$RUN{rate_block_until}==$now+302);
 note_rate_limit($reply->(429,{}, {'retry-after'=>10}),'test',1);
 $check->('no-shortening',$RUN{rate_block_until}==$now+302);
 $resume->();
 $check->('no-stale-headers',!note_rate_limit($reply->(403,{}),'test',1) && github_rest_allowed());
 note_rate_limit($reply->(429,{}, {%$zero,'retry-after'=>400}),'test',1);
 $check->('retry-longer',$RUN{rate_block_until}>=$now+402);
 $resume->();
 $CFG{actions_enabled}=$CFG{poll_enabled}=$CFG{traffic_enabled}=1;
 $CFG{token}='fixture';
 my $busy=$reply->(429,{}, {'retry-after'=>60});
 @responses=($busy);
 auth_check();
 $check->('auth-paused',@requests==1 && $RUN{auth_retry} && !github_rest_allowed());
 auth_check();$check->('blocked-auth',@requests==1);
 $resume->();
 @responses=($reply->(200,{login=>'fixture'}),$busy);
 my $rss=0;maintenance_once(\$rss);
 $check->('probe-stop',@requests==3 && !github_rest_allowed() && !$RUN{auth_retry});
 $check->('auth-preserved',$RUN{token} eq 'fixture' && $RUN{actions_auth_mode} ne 'anonymous-fallback');
 $resume->();
 @responses=($reply->(403,{message=>'secondary rate limit'}));
 traffic_fetch_stage('clones');
 $check->('traffic-limited',!github_rest_allowed() && $RUN{traffic_permission} ne 'forbidden');
 $resume->();
 @responses=($reply->(403,{message=>'access denied'}));
 traffic_fetch_stage('clones');
 $check->('traffic-denied',github_rest_allowed() && $RUN{traffic_permission} eq 'forbidden');
 $CFG{traffic_enabled}=0;
 $CFG{enrich_reserve}=10;$CFG{commit_enrich}=1;
 update_rate($reply->(200,{}, {'x-ratelimit-remaining'=>10,'x-ratelimit-reset'=>$now+300}));
 my $push=sub { +{kind=>'push',sha=>'a'x40,repo=>$REPOS[$_[0]]{name},title=>''} };
 my $budget=1;
 $check->('reserve',!enrich_poll_push($push->(0),undef,\$budget) && $budget==1 && $STATS{reserve_skips}==1);
 $check->('core-available',github_rest_allowed());
 my $before=@requests;
 my $ci={kind=>'workflow',id=>32,repo=>$CFG{repo},conclusion=>'failure',name=>'CI',ref=>'main',actor=>'fixture'};
 push @{$STATE{ci_enrich_pending}},{event=>$ci,created=>time};
 process_ci_enrichment();
 $check->('ci-base-delivered',!@{$STATE{ci_enrich_pending}} && @requests==$before && @{$STATE{pending}}==1 && $STATS{reserve_skips}==2);
 $RUN{rate_reset}=$now-1;
 @responses=($reply->(200,{commit=>{message=>'first'}}),$reply->(200,{commit=>{message=>'second'}}));
 my $n=@requests;
 my $a=$push->(0);enrich_poll_push($a,undef,\$budget);
 $check->('reserve-expired',$budget==0 && $a->{title} eq 'first');
 for(1..9){enrich_poll_push($push->(0),undef,\$budget)}
 $check->('cache-nine',@requests==$n+1 && $STATS{commit_cache_hits}==9);
 my $b=$push->(1);enrich_poll_push($b);
 $check->('cache-scope',$b->{title} eq 'second' && @requests==$n+2);
 my $short=$push->(0);$short->{sha}='abcdef1';
 enrich_poll_push($short,$reply->(200,{commit=>{message=>'short'}}));
 $check->('short-uncached',!exists $commit_titles{lc($short->{repo}.':abcdef1')});
 my $bad=$push->(0);$bad->{sha}='d'x40;
 enrich_poll_push($bad,$reply->(500,{}));
 $check->('failure-uncached',!exists $commit_titles{lc($bad->{repo}.':'.$bad->{sha})});
 for(1..257){
  my $item=$push->(0);$item->{sha}=sprintf('%040x',$_);
  enrich_poll_push($item,$reply->(200,{commit=>{message=>'bounded'}}));
 }
 $check->('cache-bound',keys(%commit_titles)==256 && @commit_order==256 && !exists $commit_titles{lc($a->{repo}.':'.$a->{sha})});
 $CFG{actions_per_page}=2;$CFG{actions_max_pages}=$CFG{events_max_pages}=3;
 my $fresh=0;
 my $disk=sub {open my $f,'<:raw',$CFG{state_file} or die $!;local $/;decode_json(<$f>)};
 for my $family(qw(events actions)){
  my $ev=$family eq 'events';
  my $key=$ev?'etag':'actions_etag';
  my $scan=$family.'_scan';
  my $first=sub {
   if($ev){$RUN{next_poll}=0;reconcile(\$fresh)}
   else{$RUN{actions_next}=0;reconcile_actions(\$fresh)}
  };
  my $next=sub { $ev?continue_events_scan(\$fresh):continue_actions_scan(\$fresh) };
  my $items=$ev?[map {+{id=>$_,type=>'WatchEvent',actor=>{login=>'fixture'}}} 1..100]:
   {workflow_runs=>[map {+{id=>$_,name=>'CI',status=>'completed',conclusion=>'success'}} 1..2]};
  my $page=$reply->(200,$items,{etag=>'new',link=>'<https://api.github.com/fixture?page=2>; rel="next"'});
  $STATE{$key}='old';
  @responses=($page,$reply->(500,{}),$page,$reply->(200,$ev?[]:{workflow_runs=>[]},{etag=>'page2'}),$reply->(304,{}));
  $first->();
  $check->("$family.staged",$RUN{$scan} && $STATE{$key} eq 'old');
  save_state();
  $check->("$family.disk-old",$disk->()->{$key} eq 'old');
  $next->();
  $check->("$family.abort",!$RUN{$scan} && $STATE{$key} eq 'old' && !$requests[-1][1]);
  $first->();
  $check->("$family.retry",$requests[-1][1] eq 'old');
  $next->();
  $check->("$family.commit",!$RUN{$scan} && $STATE{$key} eq 'new' && $disk->()->{$key} eq 'new');
  my $queued=@{$STATE{pending}};
  $first->();
  $check->("$family.304",$requests[-1][1] eq 'new' && @{$STATE{pending}}==$queued && !@responses);
  @responses=($reply->(200,$ev?[]:{workflow_runs=>[]}));
  $first->();
  $check->("$family.clear-old",$STATE{$key} eq '' && $disk->()->{$key} eq '');
 }
 $STATE{etag}='primary';$STATE{actions_etag}='primary-ci';
 $check->('other-repo',with_repo_context($REPOS[1],sub{!$STATE{etag} && !$STATE{actions_etag}}));
 $check->('restored-repo',$STATE{etag} eq 'primary' && $STATE{actions_etag} eq 'primary-ci');
 $check->('abort-counter',status_payload()->{github_rate}{scan_aborts}==2);
 $check->('metrics',prometheus_metrics()=~/githubwatch_github_commit_cache_hits_total 9\b/);
 print encode_json(\%checks)."\n";return 0;
}
sub reconciliation_test_fixture_cli {
 my($path,$mode,$repo_name)=@_;
 if(env_text('IRC_GITWATCH_TEST_MODE','')ne'1'){
  print STDERR "reconciliation fixture runner is available only in explicit test mode\n";
  return 64;
 }
 return quota_fixture_cli() if ($mode//'') eq 'quota';
 if(!defined$path||$path eq''||!defined$mode||$mode!~/^(?:baseline|incremental|actions|actions-baseline)$/){
  print STDERR "usage: ".APP_NAME." --reconciliation-test-fixture FILE baseline|incremental|actions|actions-baseline [repository]\n";
  return 64;
 }
 open my$fh,'<:raw',$path or do{print STDERR "cannot read $path: $!\n";return 66};
 local$/;my$raw=<$fh>;close$fh;
 my$events=eval{decode_json($raw)};
 if(!$events||ref($events)ne'ARRAY'){
  print STDERR "reconciliation fixture must contain a JSON array\n";
  return 65;
 }
 load_state();my$spec=repo_spec_query($repo_name//'');if(!$spec){print STDERR "unknown configured repository\n";return 64}
 my$out=with_repo_context($spec,sub{
  my$fresh=$mode=~/baseline$/?1:0;
  if($mode=~/^actions/){$CFG{actions_enrich}=0;process_actions_batch(\$fresh,$events)}
  else{process_events_batch(\$fresh,$events)}
  my@pending_sources=map{clean($_->{source}||'')}@{$STATE{pending}};my@pending_texts=map{plain_irc($_->{text}||'')}@{$STATE{pending}};my@pending_targets;
  for my$item(@{$STATE{pending}}){my$targets=ref($item->{targets})eq'ARRAY'?$item->{targets}:[];push@pending_targets,[map{clean($_)}@$targets]}
  my@history_sources=map{clean($_->{source}||'')}@{$STATE{history}};
  +{repo=>$CFG{repo},mode=>$mode,events=>scalar(@$events),event_seen=>scalar(keys%{$STATE{event_seen}}),fingerprints=>scalar(keys%{$STATE{fingerprints}}),deliveries=>scalar(keys%{$STATE{deliveries}}),pending=>scalar(@{$STATE{pending}}),pending_sources=>\@pending_sources,pending_texts=>\@pending_texts,pending_targets=>\@pending_targets,history_sources=>\@history_sources,broadcast_enqueued=>int($STATS{broadcast_enqueued}||0),poll_new=>int($STATS{poll_new}||0),poll_sent=>int($STATS{poll_sent}||0),push_enrich_requests=>int($STATS{push_enrich_requests}||0),push_enriched=>int($STATS{push_enriched}||0),push_enrich_errors=>int($STATS{push_enrich_errors}||0),push_enrich_skipped=>int($STATS{push_enrich_skipped}||0),hook_valid=>int($STATS{hook_valid}||0),hook_dupe=>int($STATS{hook_dupe}||0)};
 });
 print encode_json($out)."\n";
 0;
}
sub delivery_test_summary {
 my($phase)=@_;my$item=@{$STATE{pending}}?$STATE{pending}[0]:{};
 my$audit=@{$STATE{broadcast_history}}?$STATE{broadcast_history}[-1]:{};
 my$at=ref($audit->{targets})eq'HASH'?$audit->{targets}:{};
 my%sent=map{my$id=$_;($id=>int($STATE{delivery_stats}{$id}{sent}||0))}current_target_ids();
 +{
  phase=>$phase,pending=>scalar(@{$STATE{pending}}),history=>scalar(@{$STATE{history}}),
  item_source=>clean($item->{source}||''),item_counted=>$item->{counted}?1:0,
  item_targets=>ref($item->{targets})eq'ARRAY'?[map{clean($_)}@{$item->{targets}}]:[],
  item_delivered=>ref($item->{delivered})eq'HASH'?[sort keys%{$item->{delivered}}]:[],
  audit_status=>clean($audit->{status}||''),audit_targets=>[sort keys%$at],
  audit_delivered=>scalar(grep{int($at->{$_}||0)>0}keys%$at),delivery_sent=>\%sent,
  broadcast_enqueued=>int($STATS{broadcast_enqueued}||0),
  broadcast_completed=>int($STATS{broadcast_completed}||0),
  delivery_attempts=>int($STATS{broadcast_delivery_attempts}||0),
  delivery_failures=>int($STATS{broadcast_delivery_failures}||0),
  delivery_rejected=>int($STATS{irc_delivery_rejected}||0),
  awaiting=>scalar(keys%{$RUN{delivery_receipts}||{}}),
  target_errors=>{map{my$t=$_;my$c=channel_config($t->{net},$t->{channel});($t->{id}=>clean($c->{send_error}||''))}enabled_targets()},
  startup_sent=>{map{my$t=$_;my$c=channel_config($t->{net},$t->{channel});($t->{id}=>$c->{startup_sent}?1:0)}enabled_targets()},
  startup_pending=>{map{my$t=$_;my$c=channel_config($t->{net},$t->{channel});($t->{id}=>$c->{startup_pending_until}?1:0)}enabled_targets()},
  hook_sent=>int($STATS{hook_sent}||0),
 };
}
sub routing_test_step_cli {
 my($phase,$wire_dir)=@_;
 if(env_text('IRC_GITWATCH_TEST_MODE','')ne'1'){print STDERR "routing runner requires explicit test mode\n";return 64}
 if(!defined($phase)||$phase!~/\A(?:seed|global|inspect|partial|deliver|commands|pressure|cancel-(?:off|on|status|invalid|denied|events|all-(?:off|on|status|invalid|denied|events)))\z/||!defined($wire_dir)||$wire_dir!~m{^/}||!-d$wire_dir){print STDERR "invalid routing fixture arguments\n";return 64}
 return 1 if config_check();load_state();$CFG{send_interval}=0;$CFG{cmd_cooldown}=0;
 if($phase eq'seed'){
  return 65 if@{$STATE{pending}}||@{$STATE{broadcast_history}};
  my@src=qw(hook poll actions);my$i=0;
  for my$spec(@REPOS){with_repo_context($spec,sub{
   my$e={kind=>'push',repo=>$spec->{name},actor=>'fixture',ref=>'main',sha=>'abc123',count=>1,title=>'ROUTING-MARKER',url=>"https://github.com/$spec->{name}/commit/abc123"};
   enqueue_event($e,$src[$i++%3],1,$e->{repo});1;
  })}
 }elsif($phase eq'cancel-all-events'){
  for my$kind(qw(ci ci ci workflow_job check_run check_suite commit_status ci_slow ci_missing ci_flaky push)){
   my$i=++$RUN{fixture_seq};
   my$e={kind=>$kind,repo=>$CFG{repo},action=>'completed',conclusion=>$i==1?'cancelled':$i==2?'success':'failure',title=>"fixture-$i",ref=>'main',id=>$i,url=>'https://example.org/'};
   enqueue_event($e,$i==2?'poll':$i==3?'actions':'hook',1,$CFG{repo});
  }
  enqueue('feed','rss',1);enqueue('health','ops',1);
 }elsif($phase eq'cancel-events'){
  for my$kind(qw(ci ci ci workflow_job check_run check_suite ci ci push)){
   my$i=++$RUN{fixture_seq};
   my$e={kind=>$kind,repo=>$CFG{repo},action=>'completed',conclusion=>$i==7?'failure':$i==8?'success':'cancelled',title=>"fixture-$i",ref=>'main',id=>$i,url=>'https://example.org/'};
   enqueue_event($e,$i==2?'poll':$i==3?'actions':'hook',1,$CFG{repo});
  }
 }elsif($phase eq'pressure'){
  return 65 if @{$STATE{pending}};
  enqueue("pressure-$_",'rss',1) for 1..MAX_PENDING;
  my ($first,$second)=current_target_ids();
  return 65 unless $second;
  my $head=$STATE{pending}[0];
  $head->{delivered}{$first}=int(time);
  $RUN{delivery_receipts}{$second}={item_id=>$head->{id},confirm_at=>time+5};
  enqueue('overflow','rss',1);
  settle_irc_deliveries(time+10);
 }elsif($phase eq'global'){enqueue('ROUTING-FORUM','rss',1);enqueue('ROUTING-OPS','ops',1)}
 elsif($phase ne'inspect'){
  my@handles;
  for my$net(enabled_nets()){
   next if$phase eq'partial'&&$net->{id}eq'libera';
   my$path="$wire_dir/$net->{id}.wire";
   open my$fh,'>:raw',$path or return 66;$fh->autoflush(1);push@handles,$fh;
   $net->{socket}=$fh;$net->{up}=1;$net->{next_send}=0;$_->{joined}=1 for net_channels($net);
   if($net->{id}eq'undernet'&&$phase=~/^cancel-(.+)$/){
    my$m=$1;
    my$a=$m eq'invalid'?'canceled off':$m eq'status'?'cancelled':$m eq'on'?'cancelled on':'cancelled off';
    if($m=~s/^all-//){$a=$m eq'status'?'':$m eq'invalid'?'off now':$m eq'denied'?'off':$m}
    command($net,'fixture','#primary',"!github ci $a",$m eq'denied'?'u@evil':'u@host');
   }
   if($phase eq'commands'){for my$ch(net_channels($net)){command($net,'fixture',$ch->{name},'!github watch');command($net,'fixture',$ch->{name},'!github routes');command($net,'fixture',$ch->{name},'!github queue')}}
  }
  if($phase ne'commands'){
   for(1..MAX_PENDING*scalar(enabled_targets())+1){
    last unless drain_queue();settle_irc_deliveries(time+$CFG{delivery_settle}+1);
    $_->{next_send}=0 for enabled_nets();
   }
  }
  $_->{socket}=undef for enabled_nets();close$_ for@handles;
 }
 save_state();
 print encode_json({pending=>[map{{%$_}}@{$STATE{pending}}],metrics=>prometheus_metrics(),routes=>repo_route_rows(),audit=>$STATE{broadcast_history},stats=>{map{($_=>$STATS{$_})}qw(broadcast_enqueued broadcast_completed broadcast_delivery_attempts)},status=>status_payload(),sent=>$STATE{delivery_stats}})."\n";
 0;
}
# Local socket pairs exercise the actual registration and runtime readers.
sub connection_test_step {
 require Socket;
 local $SIG{ALRM}=sub { die "connection fixture timeout\n" };
 alarm 8;
 my %checks;
 my $check=sub { $checks{$_[0]}=$_[1]?1:0 };
 my $link=sub {
  socketpair(my $client,my $server,Socket::AF_UNIX(),Socket::SOCK_STREAM(),0) or die $!;
  $server->autoflush(1);
  return ($client,$server);
 };
 $CFG{startup_announce}=0;
 $CFG{irc_idle_ping}=30;
 $CFG{irc_pong_timeout}=15;
 $CFG{reconnect_stable}=60;
 $CFG{reconnect_max}=40;
 my $net=$NET{epiknet};
 my $nick=$net->{nick};
 my ($ch)=net_channels($net);
 my ($client,$server)=$link->();
 $net->{tls}=0;
 $net->{sasl_account}=$net->{sasl_password}='';
 $net->{reconnect_delay}=20;
 {
  no warnings 'redefine';
  local *irc_open_socket=sub { $client };
  print {$server} ":srv 001 $nick :Welcome\r\n:$nick!u\@h JOIN :$ch->{name}\r\nPING :after-join\r\n";
  $check->('registration',irc_connect($net) && $ch->{joined});
 }
 $check->('coalesced',$net->{buf} eq "PING :after-join\r\n");
 read_irc($net) if $net->{buf}=~/\n/;
 my $wire='';
 sysread($server,$wire,8192);
 $check->('pong-wire',$wire=~/PONG :after-join\r\n/);
 my $feed=sub { print {$server} $_[0]."\r\n";read_irc($net) };
 $net->{last_rx}=time-50;
 heartbeat_once();
 my $token=$net->{ping_token};
 $check->('ping',$net->{pong_deadline} && length $token);
 $feed->(":srv NOTICE $nick :still here");
 $check->('notice-not-pong',$net->{pong_deadline});
 $feed->(":srv PONG srv :stale");
 $check->('stale-pong',$net->{pong_deadline} && $net->{unexpected_pongs}==1);
 print {$server} "\@time=fixture :srv PONG srv :";
 read_irc($net);
 $check->('fragment-retained',$net->{pong_deadline} && length $net->{buf});
 $feed->($token);
 $check->('valid-pong',!$net->{pong_deadline} && $net->{last_pong_at});
 $net->{last_rx}=time-50;heartbeat_once();
 $check->('fresh-token',$net->{ping_token} ne $token);
 $feed->("PONG :$net->{ping_token}");
 $check->('short-pong',!$net->{pong_deadline});
 $feed->(":other!u\@h PRIVMSG $ch->{name} :text 474 $nick $ch->{name} :example");
 $check->('chat-is-not-numeric',$net->{up} && $ch->{joined});
 {
  local $CFG{ci_editors}=$net->{id}.':fixture!u@host';
  local $CFG{cmd_cooldown}=0;
  $feed->(":fixture!u\@host PRIVMSG $ch->{name} :!github ci cancelled off");
  $check->('ci-cancelled-command',$STATE{ci_cancelled_off}{repo_route_key($net,$ch->{name})});
 }
 enqueue('local test','rss',1);
 drain_queue();settle_irc_deliveries(time+100);
 $check->('single-count',$STATS{irc_epiknet_sent}==1);
 enqueue('pending','rss',1);
 drain_queue();
 $check->('live-receipt',delivery_receipt('epiknet'));
 $net->{last_rx}=time-50;heartbeat_once();
 $net->{pong_deadline}=time-1;heartbeat_once();
 $check->('timeout',!$net->{up} && !$ch->{joined} && $net->{heartbeat_timeouts}==1);
 $check->('retained',!delivery_receipt('epiknet') && queue_snapshot()->{by_target}{epiknet}{pending}==1);
 $check->('backoff',$net->{reconnect_delay}==40 && $net->{next_reconnect}>time);
 irc_disconnect($net,'duplicate');
 $check->('idempotent',$net->{disconnects}==1);
 my $state=status_payload()->{irc}{connections}{epiknet};
 $check->('status',$state->{reconnect_in_seconds}>0 && $state->{disconnects_total}==1 && !$state->{pong_pending});
 $check->('metrics',prometheus_metrics()=~/githubwatch_irc_connection_heartbeat_timeouts_total\{network="epiknet"\} 1\b/);
 ($client,$server)=$link->();
 connection_ready($net,$client,'');
 $check->('flap-preserved',$net->{reconnect_delay}==40 && !$net->{next_reconnect});
 $net->{connected_at}=time-120;
 close $server;read_irc($net);
 $check->('eof-clean',!$net->{socket} && !$net->{ping_token} && !$net->{buf});
 $check->('stable-reset',$net->{reconnect_delay}==20 && !$net->{up});
 $net=$NET{undernet};$nick=$net->{nick};
 my ($first,$second)=net_channels($net);
 ($client,$server)=$link->();$client->autoflush(1);
 $CFG{reconnect_stable}=0;$net->{reconnect_delay}=40;
 connection_ready($net,$client,'');
 $check->('legacy-reset',$net->{reconnect_delay}==10);
 $_->{joined}=1 for ($first,$second);
 drain_queue();drain_queue();
 my $tid=delivery_target_id($net,$second->{name});
 my $other=delivery_target_id($net,$first->{name});
 $check->('two-receipts',delivery_receipt($tid) && delivery_receipt($other));
 $feed->(":srv 442 $nick $second->{name} :not on channel");
 $check->('442-local',$net->{up} && $first->{joined} && !$second->{joined} && !$second->{plain_only});
 $check->('442-receipts',!delivery_receipt($tid) && delivery_receipt($other));
 settle_irc_deliveries(time+100);
 $check->('442-pending',queue_snapshot()->{by_target}{$tid}{pending}==2);
 $check->('join-delay',$second->{next_join}>time && !rejoin_channels_once());
 $second->{next_join}=0;rejoin_channels_once();
 sysread($server,$wire,8192);
 $check->('join-wire',index($wire,"JOIN $second->{name}")>=0 && index($wire,"JOIN $first->{name}")<0);
 $feed->(":$nick!u\@h JOIN :$second->{name}");
 $check->('joined',$second->{joined} && !$second->{next_join});
 drain_queue();drain_queue();settle_irc_deliveries(time+100);
 $check->('resume',queue_snapshot()->{by_target}{$tid}{pending}==1);
 alarm 0;
 print encode_json(\%checks)."\n";return 0;
}
sub delivery_test_step_cli {
 my($phase,$wire_dir)=@_;
 if(env_text('IRC_GITWATCH_TEST_MODE','')ne'1'){
  print STDERR "delivery fixture runner is available only in explicit test mode\n";return 64;
 }
 if(!defined$phase||$phase!~/^(?:connection|seed|partial|reject-secondary|startup-reject|startup-double-reject|resume)$/||!defined$wire_dir||$wire_dir!~m{^/}||!-d$wire_dir){
  print STDERR "usage: ".APP_NAME." --delivery-test-step connection|seed|partial|reject-secondary|startup-reject|startup-double-reject|resume /absolute/wire-directory\n";return 64;
 }
 load_state();$CFG{send_interval}=0;
 return connection_test_step() if $phase eq'connection';
 if($phase eq'seed'){
  if(@{$STATE{pending}}||@{$STATE{broadcast_history}}){print STDERR "delivery seed requires an empty state\n";return 65}
  enqueue('IRC-GITWATCH-DELIVERY-RESUME','hook',1);save_state();
  print encode_json(delivery_test_summary($phase))."\n";return 0;
 }

 my@handles;
 for my$net(enabled_nets()){
  $net->{up}=1;$net->{next_send}=0;$net->{send_cursor}=0;
  $_->{joined}=1 for net_channels($net);
  if($phase eq'partial'&&$net->{id}eq'libera'){
   open my$fh,'<:raw','/dev/null' or do{print STDERR "cannot open failure socket: $!\n";return 66};
   push@handles,$fh;$net->{socket}=$fh;next;
  }
  my$path="$wire_dir/$net->{id}.$phase.wire";
  open my$fh,'>:raw',$path or do{print STDERR "cannot create $path: $!\n";return 66};
  $fh->autoflush(1);push@handles,$fh;$net->{socket}=$fh;
 }
 if($phase eq'partial'){
  my$under=$NET{undernet};my@channels=net_channels($under);$channels[1]{joined}=0 if@channels>1;
  local$SIG{__WARN__}=sub{};drain_queue();settle_irc_deliveries(time+10);
 }elsif($phase eq'reject-secondary'){
  drain_queue();settle_irc_deliveries(time+10);
  drain_queue();
  my$under=$NET{undernet};$under->{buf}=':irc.test 404 '.$under->{nick}.' '.$CFG{undernet_miaw}." :Cannot send to channel\r\n";
  read_irc($under);
 }elsif($phase eq'startup-reject'||$phase eq'startup-double-reject'){
  my$under=$NET{undernet};startup_announce($under);
  $under->{buf}=':irc.test 404 '.$under->{nick}.' '.$CFG{undernet_miaw}." :Cannot send to channel\r\n";
  read_irc($under);settle_irc_deliveries(time+10);
  my$c=channel_config($under,$CFG{undernet_miaw});$c->{send_retry_at}=0;
  startup_announce($under);
  if($phase eq'startup-double-reject'){
   $under->{buf}=':irc.test 404 '.$under->{nick}.' '.$CFG{undernet_miaw}." :Cannot send to channel\r\n";
   read_irc($under);
  }else{settle_irc_deliveries(time+10)}
 }else{
  for(1..4){drain_queue();settle_irc_deliveries(time+10)}
 }
 save_state();
 for my$net(enabled_nets()){$net->{socket}=undef;$net->{up}=0}
 eval{close$_}for@handles;
 print encode_json(delivery_test_summary($phase))."\n";0;
}
sub state_recovery_test_summary {
 my($phase,$loaded_from,$save_ok)=@_;my$item=@{$STATE{pending}}?$STATE{pending}[0]:{};
 my$audit=@{$STATE{broadcast_history}}?$STATE{broadcast_history}[-1]:{};
 my$targets=ref($item->{targets})eq'ARRAY'?$item->{targets}:[];
 my$delivered=ref($item->{delivered})eq'HASH'?$item->{delivered}:{};
 my$at=ref($audit->{targets})eq'HASH'?$audit->{targets}:{};my$ss=state_status();
 my@pm=stat($CFG{state_file});my@bm=stat(state_backup_path());
 +{
  phase=>$phase,loaded_from=>clean($loaded_from||$RUN{state_loaded_from}||'none'),save_ok=>$save_ok?1:0,
  pending=>scalar(@{$STATE{pending}}),history=>scalar(@{$STATE{history}}),item_source=>clean($item->{source}||''),
  item_counted=>$item->{counted}?1:0,item_targets=>[map{clean($_)}@$targets],item_delivered=>[sort keys%$delivered],
  audit_status=>clean($audit->{status}||''),audit_delivered=>scalar(grep{int($at->{$_}||0)>0}keys%$at),
  event_seen=>exists($STATE{event_seen}{'state-recovery-event'})?1:0,
  delivery_seen=>exists($STATE{deliveries}{'state-recovery-delivery'})?1:0,
  fingerprint_seen=>exists($STATE{fingerprints}{'state-recovery-fingerprint'})?1:0,
  history_marker=>scalar(grep{plain_irc($_->{text}||'')eq'IRC-GITWATCH-STATE-RECOVERY'}@{$STATE{history}}),
  hook_sent=>int($STATS{hook_sent}||0),broadcast_enqueued=>int($STATS{broadcast_enqueued}||0),
  state_recoveries=>int($STATS{state_recoveries}||0),state_backups=>int($STATS{state_backups}||0),
  primary=>$ss->{primary},backup=>$ss->{backup},primary_version=>int($ss->{primary_version}||0),backup_version=>int($ss->{backup_version}||0),
  primary_mode=>@pm?sprintf('%04o',$pm[2]&07777):'',backup_mode=>@bm?sprintf('%04o',$bm[2]&07777):'',
 };
}
sub state_recovery_test_step_cli {
 my($phase)=@_;
 if(env_text('IRC_GITWATCH_TEST_MODE','')ne'1'){
  print STDERR "state recovery runner is available only in explicit test mode\n";return 64;
 }
 if(!defined$phase||$phase!~/^(?:seed|recover)$/){
  print STDERR "usage: ".APP_NAME." --state-recovery-test-step seed|recover\n";return 64;
 }
 load_state();
 if($phase eq'seed'){
  if(-e$CFG{state_file}||-e state_backup_path()||@{$STATE{pending}}){
   print STDERR "state recovery seed requires empty primary and backup paths\n";return 65;
  }
  enqueue('IRC-GITWATCH-STATE-RECOVERY','hook',1);
  my$item=$STATE{pending}[0];my@targets=item_target_ids($item);my$at=int(time);
  if(@targets!=4){print STDERR "state recovery seed requires exactly four enabled IRC targets\n";return 65}
  for my$tid(@targets[0,1]){$item->{delivered}{$tid}=$at;note_broadcast_delivery($item,$tid,$at)}
  mark_source_sent($item);
  $STATE{event_seen}{'state-recovery-event'}=$at;
  $STATE{deliveries}{'state-recovery-delivery'}=$at;
  $STATE{fingerprints}{'state-recovery-fingerprint'}=$at;
  return 1 unless save_state();return 1 unless save_state();
  print encode_json(state_recovery_test_summary($phase,$RUN{state_loaded_from},1))."\n";return 0;
 }
 my$loaded_from=$RUN{state_loaded_from};my$before=state_recovery_test_summary('before-repair',$loaded_from,0);
 my$save_ok=save_state();my$after=state_recovery_test_summary('after-repair',$loaded_from,$save_ok);
 print encode_json({phase=>$phase,before=>$before,after=>$after})."\n";$save_ok?0:1;
}
sub doctor_line {
 my($kind,$name,$detail)=@_;$detail//=q{};
 print sprintf("%-5s %-18s %s\n","[$kind]",$name,$detail);
}
sub doctor_tls {
 my($net)=@_;return(0,'network missing')unless$net;
 my$s;
 if($net->{tls}){
  $s=IO::Socket::SSL->new(PeerHost=>$net->{host},PeerPort=>$net->{port},Timeout=>8,SSL_verify_mode=>SSL_VERIFY_PEER,SSL_hostname=>$net->{host});
  return(0,clean(IO::Socket::SSL::errstr()||$!||'TLS failed'))unless$s;
  close$s;return(1,'TLS OK');
 }
 $s=IO::Socket::INET->new(PeerHost=>$net->{host},PeerPort=>$net->{port},Proto=>'tcp',Timeout=>8);
 return(0,clean($!||'TCP failed'))unless$s;close$s;(1,'TCP OK');
}
sub doctor {
 my($fail,$warn)=(0,0);
 my@ce=config_errors();
 if(@ce){doctor_line('FAIL','configuration',join('; ',@ce));$fail++}
 else{doctor_line('PASS','configuration','valid')}

 my$ss=state_status();
 if($ss->{primary}eq'ok'){
  my@st=stat($CFG{state_file});my$mode=@st?sprintf('%04o',$st[2]&07777):'?';doctor_line($mode eq'0600'?'PASS':'WARN','state',"primary JSON OK · mode $mode · backup $ss->{backup}");$warn++ if$mode ne'0600';
 }elsif($ss->{backup}eq'ok'){doctor_line('WARN','state',"primary $ss->{primary} · recoverable backup OK");$warn++}
 elsif($ss->{primary}eq'missing'&&$ss->{backup}eq'missing'){doctor_line('WARN','state','not created yet');$warn++}
 else{doctor_line('FAIL','state',"primary $ss->{primary} · backup $ss->{backup}");$fail++}

 auth_check();
 if($RUN{auth_state}eq'verified'&&$RUN{auth_events}eq'ok'){doctor_line('PASS','GitHub auth',"TOKEN OK · $RUN{auth_login}")}
 elsif($RUN{auth_state}eq'anonymous'){doctor_line('WARN','GitHub auth','anonymous public mode');$warn++}
 else{doctor_line('FAIL','GitHub auth',auth_short().' · '.clean($RUN{auth_error}));$fail++}

 for my$repo(@REPOS){with_repo_context($repo,sub{
  my$label=$CFG{repo};
  if(github_rest_allowed()){
   my$r=eval{$HTTP->get("https://api.github.com/repos/$CFG{repo}/events?per_page=1",{headers=>api_headers($RUN{token},0)})};note_rate_limit($r,'doctor events')if$r&&ref$r eq'HASH';
   if($r&&ref$r eq'HASH'&&$r->{status}==200){doctor_line('PASS',$label.' Events',"$RUN{rate_remaining}/$RUN{rate_limit} remaining")}
   else{doctor_line('FAIL',$label.' Events',$r&&ref$r eq'HASH'?"HTTP $r->{status} $r->{reason}":clean($@||'request failed'));$fail++}
  }else{doctor_line('WARN',$label.' Events','rate limited · resume '.rate_resume_text());$warn++}

  if($CFG{actions_enabled}){
   if(github_rest_allowed()){
    my$token=$RUN{actions_auth_mode}eq'anonymous-fallback'?'':$RUN{token};my$r=eval{$HTTP->get("https://api.github.com/repos/$CFG{repo}/actions/runs?per_page=1",{headers=>api_headers($token,0)})};note_rate_limit($r,'doctor actions')if$r&&ref$r eq'HASH';
    if($r&&ref$r eq'HASH'&&$r->{status}==200){doctor_line('PASS',$label.' Actions','readable')}
    elsif($token ne''){doctor_line('WARN',$label.' Actions','authenticated access unavailable; public fallback may still work');$warn++}
    else{doctor_line('FAIL',$label.' Actions',$r&&ref$r eq'HASH'?"HTTP $r->{status} $r->{reason}":clean($@||'request failed'));$fail++}
   }else{doctor_line('WARN',$label.' Actions','rate limited · skipped');$warn++}
  }else{doctor_line('PASS',$label.' Actions','disabled')}

  if($CFG{traffic_enabled}){
   if($CFG{token}eq''){doctor_line('WARN',$label.' Traffic','token required for repository traffic stats');$warn++}
   elsif(!github_rest_allowed()){doctor_line('WARN',$label.' Traffic','rate limited · skipped');$warn++}
   else{my$d=traffic_fetch_stage('clones');if(defined$d){doctor_line('PASS',$label.' Traffic','clones endpoint readable')}elsif($RUN{traffic_permission}eq'forbidden'){doctor_line('WARN',$label.' Traffic','HTTP 403 · token needs repository traffic permission');$warn++}else{doctor_line('WARN',$label.' Traffic',clean($RUN{traffic_error}||'unavailable'));$warn++}}
  }else{doctor_line('PASS',$label.' Traffic','disabled')}
  1;
 })}

 if($CFG{account_enabled}){
  if(!github_rest_allowed()){doctor_line('WARN',$CFG{account}.' portfolio','rate limited · skipped');$warn++}
  else{
   my$r=account_fetch_page($CFG{account_url},0);
   if($r){doctor_line('PASS',$CFG{account}.' portfolio',scalar(@{$r->{repos}}).' public owner repository record(s) on first page')}
   else{doctor_line('WARN',$CFG{account}.' portfolio',clean($RUN{account_error}||'unavailable'));$warn++}
  }
 }else{doctor_line('PASS',$CFG{account}.' portfolio','disabled')}

 if($CFG{rss_enabled}){
  my$i=fetch_rss();
  if(defined$i){doctor_line('PASS','Forum RSS',scalar(@$i).' item(s) or unchanged')}
  else{doctor_line('FAIL','Forum RSS',$RUN{rss_error});$fail++}
 }else{doctor_line('PASS','Forum RSS','disabled')}

 for my$net(enabled_nets()){
  my($ok,$d)=doctor_tls($net);my$transport=$net->{tls}?'TLS':'TCP';
  doctor_line($ok?'PASS':'FAIL',"IRC $transport $net->{label}",$d);
  $fail++ unless$ok;
 }

 doctor_line($fail?'FAIL':$warn?'WARN':'PASS','result',$fail?"$fail failure(s), $warn warning(s)":$warn?"$warn warning(s)":'all checks passed');
 $fail?2:0;
}

sub http_check_cli {
 return 1 if config_check();
 if(!start_hook()){print "HTTP listener: ERROR — $RUN{http_listener_error}\n";return 2}
 my$port=eval{$RUN{listener}->sockport}||$CFG{hook_port};
 print "HTTP listener: OK — $CFG{hook_bind}:$port — webhook POST ".($CFG{hook_secret}ne''?'enabled':'disabled')."\n";
 close$RUN{listener};$RUN{listener}=undef;0;
}
sub undernet_check_cli {
 return 1 if config_check();return 3 unless$CFG{undernet_enabled};
 my$net=$NET{undernet};my$old_start=$CFG{startup_announce};$CFG{startup_announce}=0;
 for my$ch(net_channels($net)){$ch->{joined}=0;$ch->{join_error}='';$ch->{next_join}=0;$ch->{startup_sent}=0}
 if(!irc_connect($net)){$CFG{startup_announce}=$old_start;print "Undernet: ERROR — registration/connect failed\n";return 2}
 my$deadline=time+20;
 while(time<$deadline&&$net->{up}){
  if($net->{buf}=~/\n/){read_irc($net)}
  else{
   my$sel=IO::Select->new($net->{socket});my@r=$sel->can_read(.25);read_irc($net)if@r;
  }
  rejoin_channels_once();
  my@c=net_channels($net);last if@c&&scalar(grep{$_->{joined}}@c)==scalar@c;
 }
 my@c=net_channels($net);my$ok=@c&&scalar(grep{$_->{joined}}@c)==scalar@c;
 my@parts=map{$_->{name}.'='.($_->{joined}?'joined':'not-joined'.($_->{join_error} ne''?'('.$_->{join_error}.')':''))}@c;
 print "Undernet: ".($ok?'OK':'ERROR')." — nick=$net->{nick} — ".join(' — ',@parts)."\n";
 irc_raw($net,'QUIT :IRC GitWatch check complete') if$net->{up};eval{close$net->{socket}if$net->{socket}};$net->{socket}=undef;$net->{up}=0;$CFG{startup_announce}=$old_start;
 $ok?0:2;
}

sub summary {
 print APP_NAME.' '.VERSION."\n".
  "repo=$CFG{repo}\n".
  "repos=".join(',',configured_repo_names())."\n".
  "token=".($CFG{token}ne''?'configured':'empty')."\n".
  "http=$CFG{hook_bind}:$CFG{hook_port}; webhook_post=".($CFG{hook_secret}ne''?'enabled':'disabled')."; root_alias=".($CFG{hook_root_alias}?'on':'off')."\n".
  "events_poll=".($CFG{poll_enabled}?$CFG{reconcile}."s, catch-up <=$CFG{events_max_pages} pages, commit enrichment=".($CFG{commit_enrich}?'on (max '.$CFG{commit_enrich_max}.'/scan)':'off'):'disabled')."\n".
  "actions=".($CFG{actions_enabled}?"adaptive $CFG{actions_fast}s/$CFG{actions_idle}s, catch-up <=$CFG{actions_max_pages} pages, ".($CFG{actions_fail_only}?'failures + recovery':'all completed').", enrichment=".($CFG{actions_enrich}?'on':'off').", slow=".($CFG{actions_slow}?duration_text($CFG{actions_slow}):'off').", expect=".($CFG{actions_expect}?duration_text($CFG{actions_expect}).($CFG{actions_expect_branches} ne''?' ['.$CFG{actions_expect_branches}.']':''):'off').", flaky=".($CFG{actions_flaky_window}?duration_text($CFG{actions_flaky_window}).'/'.$CFG{actions_flaky_transitions}:'off'):'disabled')."\n".
  "account=".($CFG{account_enabled}?$CFG{account}." public owner repositories every $CFG{account_interval}s, catch-up <=$CFG{account_max_pages} pages, stale=$CFG{account_stale_days}d, changes<=$CFG{account_changes_max}":'disabled')."\n".
  "history=$CFG{history_max} entries, show=$CFG{history_show}; metrics=".($CFG{metrics_enabled}?'on':'off')."; traffic=".($CFG{traffic_enabled}?$CFG{traffic_interval}.'s':'off')."; dashboard=$CFG{dashboard_poll}s/$CFG{dashboard_hidden}s".($CFG{dashboard_public_url}?" public":" local-only")."\n".
  "state_backup=".($CFG{state_backup}?'on':'off')."; ops_alerts=".($CFG{ops_alerts}?'on':'off').($CFG{ops_alerts}?" debounce=$CFG{ops_debounce}s":'')."\n".
  "rss=".($CFG{rss_enabled}?$CFG{rss_url}.' every '.$CFG{rss_interval}.'s':'disabled')."\n".
  "epiknet=".($CFG{epiknet_enabled}?"$CFG{irc_host}:$CFG{irc_port} $CFG{irc_channel} as $CFG{irc_nick}":'disabled')."\n".
  "libera=".($CFG{libera_enabled}?"$CFG{libera_host}:$CFG{libera_port} $CFG{libera_channel} as $CFG{libera_nick}":'disabled')."\n".
  "undernet=".($CFG{undernet_enabled}?"$CFG{undernet_host}:$CFG{undernet_port} ".($CFG{undernet_tls}?'TLS':'TCP').' '.join(',',map{$_->{name}}net_channels($NET{undernet}))." as $CFG{undernet_nick}":'disabled')."\n".
  "icons=$CFG{icon_mode}\n".
  "limits=secondary<=$CFG{secondary_max}s http-read=$CFG{http_read_timeout}s heartbeat=".($CFG{irc_idle_ping}?"$CFG{irc_idle_ping}s/$CFG{irc_pong_timeout}s":'off')."\n";
 for my$p(@{repo_route_rows()}){print 'repo_route='.$p->{key}.' -> '.($p->{mode}eq'all'?'all':$p->{mode}eq'none'?'none':join(',',@{$p->{repos}}))."\n"}
}

if(@ARGV){
 if($ARGV[0]eq'--version'){print APP_NAME.' '.VERSION."\n";exit 0}
 if($ARGV[0]eq'--selftest-list'){my@names=active_selftest_names();printf "%03d %s\n",$_+1,$names[$_]for 0..$#names;exit 0}
 if($ARGV[0]eq'--selftest'){exit selftest()}
 if($ARGV[0]eq'--state-fixture-check'){exit state_fixture_check_cli($ARGV[1],$ARGV[2])}
 if($ARGV[0]eq'--reconciliation-test-fixture'){exit reconciliation_test_fixture_cli($ARGV[1],$ARGV[2],$ARGV[3])}
 if($ARGV[0]eq'--delivery-test-step'){exit delivery_test_step_cli($ARGV[1],$ARGV[2])}
 if($ARGV[0]eq'--routing-test-step'){exit routing_test_step_cli($ARGV[1],$ARGV[2])}
 if($ARGV[0]eq'--state-recovery-test-step'){exit state_recovery_test_step_cli($ARGV[1])}
 if($ARGV[0]eq'--webhook-test-server'){exit webhook_test_server_cli($ARGV[1])}
 if($ARGV[0]eq'--config-check'){summary();exit config_check()}
 if($ARGV[0]eq'--doctor'){exit doctor()}
 if($ARGV[0]eq'--http-check'){exit http_check_cli()}
 if($ARGV[0]eq'--undernet-check'){exit undernet_check_cli()}
 if($ARGV[0]eq'--state-check'){exit state_check_cli()}
 if($ARGV[0]eq'--auth-check'){exit 1 if config_check();auth_check();exit 0 if$RUN{auth_state}eq'verified'&&$RUN{auth_events}eq'ok';exit 3 if$RUN{auth_state}eq'anonymous';exit 2}
 if($ARGV[0]eq'--actions-check'){
  exit 1 if config_check();exit 3 unless$CFG{actions_enabled};auth_check();
  my$bad=0;for my$repo(@REPOS){with_repo_context($repo,sub{my$x=fetch_actions_page($CFG{actions_url},1);if(!$x){print "GitHub Actions $CFG{repo}: ERROR — $RUN{actions_error}\n";$bad++;return 1}my$r=$x->{runs};my@c=grep{clean($_->{status}//'')eq'completed'}@$r;if(@c){my$e=normalize_action_run($c[0]);print "GitHub Actions $CFG{repo}: OK — ".scalar(@$r)." run(s) — latest=$e->{title} — $e->{conclusion}\n"}else{print "GitHub Actions $CFG{repo}: OK — ".scalar(@$r)." run(s) — no completed run in window\n"}1})}exit($bad?2:0);
 }
 if($ARGV[0]eq'--traffic-check'){exit 1 if config_check();my$bad=0;for my$repo(@REPOS){my$rc=with_repo_context($repo,sub{traffic_check_cli()});$bad=$rc if$rc>$bad}exit$bad}
 if($ARGV[0]eq'--account-check'){exit 1 if config_check();exit account_check_cli()}
 if($ARGV[0]eq'--rss-check'){
  exit 1 if config_check();exit 3 unless$CFG{rss_enabled};
  my$i=fetch_rss();if(!defined$i){print "Forum RSS: ERROR — $RUN{rss_error}\n";exit 2}
  my$newest=@$i?clean($i->[0]{title}):'no items';
  print "Forum RSS: OK — ".scalar(@$i)." item(s) — newest=$newest\n";exit 0;
 }
}

# ── Daemon ───────────────────────────────────────────────────────────────────
exit 1 if config_check();
load_state();start_hook() or die "Cannot start local HTTP/webhook listener\n";auth_check();
logmsg('INFO',APP_NAME.' '.VERSION." ready — repos=".join(',',configured_repo_names())." — auth=".auth_short().
 ' — networks='.join(',',map{$_->{label}}enabled_nets()).
 ' — webhook='.hook_status().' — events='.maxn($CFG{reconcile},$RUN{poll_min}).'s'.
 ' — actions='.($CFG{actions_enabled}?"adaptive $CFG{actions_fast}s/$CFG{actions_idle}s":'off').
 ' — account='.($CFG{account_enabled}?$CFG{account}.'/'.$CFG{account_interval}.'s':'off').
 ' — rss='.($CFG{rss_enabled}?$CFG{rss_interval}.'s':'off'));

my$rss_fresh=$STATE{rss_id_version}==2&&keys(%{$STATE{rss_seen}})?0:1;
$_->{next_reconnect}=time for enabled_nets();

while(!$RUN{stopping}){
 my$did=0;
 $did+=ensure_http_listener()?0:0;

 # Serve already-arrived IRC and HTTP/webhook traffic before attempting a
 # reconnect. A failing optional IRC network must never starve the local HTTP
 # listener again.
 my$pending_net;
 for my$net(online_nets()){
  if($net->{buf}=~/\n/||($net->{tls}&&(eval{$net->{socket}->pending}||0)>0)){$pending_net=$net;last}
 }
 if($pending_net){read_irc($pending_net);$did++}

 my@watch;
 push@watch,map{$_->{socket}}online_nets();
 push@watch,$RUN{listener}if$RUN{listener};
 if(@watch){
  my$sel=IO::Select->new(@watch);
  for my$fh($sel->can_read(0)){
   if($RUN{listener}&&fileno($fh)==fileno($RUN{listener})){
    my$c=$RUN{listener}->accept();
    if(!$c){drop_http_listener('accept failed: '.clean($!));$did++;next}
    $c->autoflush(1);
    my$ok=eval{handle_hook($c);1};
    if(!$ok){my$e=clean($@||'handler failure');logmsg('WARN','HTTP/webhook handler error ['.($RUN{http_last_method}||'?').' '.($RUN{http_last_path}||'?').']: '.$e);eval{http_reply($c,500,'internal error')}}
    close$c;$did++;next;
   }
   for my$net(online_nets()){
    if(fileno($fh)==fileno($net->{socket})){read_irc($net);$did++;last}
   }
  }
 }

 $did+=heartbeat_once();
 $did+=rejoin_channels_once();
 $did+=settle_irc_deliveries();
 $did+=startup_announce($_) for online_nets();
 $did+=drain_queue();

 # One network reconnect per turn. Undernet returns as soon as registration is
 # complete; its channel JOIN confirmations are handled asynchronously above.
 $did+=reconnect_one();

 # Exactly one maintenance family per turn.
 $did+=maintenance_once(\$rss_fresh);

 sleep .10 unless$did;
}
save_state();logmsg('INFO',APP_NAME.' stopped cleanly');exit 0;
