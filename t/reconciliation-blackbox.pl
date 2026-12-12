#!/usr/bin/env perl
use strict;
use warnings;

use Digest::SHA qw(hmac_sha256_hex);
use File::Temp qw(tempdir);
use IO::Select;
use IO::Socket::INET;
use JSON::PP qw(decode_json encode_json);
use POSIX qw(_exit);

my $repo='octocat/Hello-World';
my $repo2='octocat/Second-World';
my $secret='synthetic-local-reconciliation-secret';
my $webhook_dir='t/fixtures/webhooks';
my $reconcile_dir='t/fixtures/reconciliation';
my $temp_dir=tempdir('irc-gitwatch-reconcile-XXXXXX',TMPDIR=>1,CLEANUP=>1);
my $diagnostic_file="$temp_dir/children.stderr";
my $server_pid=0;
my $server_sequence=0;
my @checks;

sub record_check {
 my($name,$ok)=@_;push@checks,[$name,$ok?1:0];
}

sub slurp {
 my($path)=@_;open my$fh,'<:raw',$path or die"cannot read $path: $!\n";
 local$/;my$raw=<$fh>;close$fh;$raw;
}

sub state_document {
 my($path)=@_;my$raw=slurp($path);my$doc=eval{decode_json($raw)};
 die"invalid state JSON: $path\n"unless$doc&&ref($doc)eq'HASH';$doc;
}

sub configure_test_environment {
 my($state)=@_;
 $ENV{GITHUB_REPO}=$repo;
 $ENV{GITHUB_REPOS}=$repo2;
 $ENV{GITHUB_TOKEN}='';
 $ENV{IRC_GITWATCH_TEST_MODE}=1;
 $ENV{GITHUB_WEBHOOK_SECRET}=$secret;
 $ENV{GITHUB_STATE_FILE}=$state;
 $ENV{STATE_BACKUP_ENABLED}=0;
 $ENV{GITHUB_WEBHOOK_MAX_BODY}=1024;
 $ENV{GITHUB_WEBHOOK_ROOT_ALIAS}=0;
 $ENV{GITHUB_POLL_ENABLED}=0;
 $ENV{GITHUB_ACTIONS_ENABLED}=0;
 $ENV{GITHUB_TRAFFIC_ENABLED}=0;
 $ENV{GITHUB_ACCOUNT_ENABLED}=0;
 $ENV{RSS_ENABLED}=0;
 $ENV{EPIKNET_ENABLED}=1;
 $ENV{LIBERA_ENABLED}=0;
 $ENV{UNDERNET_ENABLED}=0;
 $ENV{METRICS_ENABLED}=1;
}

sub stop_server_hard {
 return unless$server_pid;
 kill'KILL',$server_pid;waitpid($server_pid,0);$server_pid=0;
}
END{stop_server_hard()}

sub start_server {
 my($state,$requests)=@_;$server_sequence++;
 pipe(my$ready_r,my$ready_w)or die"pipe: $!\n";
 $server_pid=fork();die"fork: $!\n"unless defined$server_pid;
 if(!$server_pid){
  close$ready_r;open STDOUT,'>&',$ready_w or _exit(125);close$ready_w;
  open STDERR,'>>:raw',$diagnostic_file or _exit(125);
  configure_test_environment($state);
  exec{$^X}$^X,'irc-gitwatch.pl','--webhook-test-server',$requests or _exit(126);
 }
 close$ready_w;my$select=IO::Select->new($ready_r);
 die"webhook test server readiness timeout\n"unless$select->can_read(10);
 my$line=<$ready_r>;close$ready_r;
 die"invalid webhook test server readiness\n"unless defined$line&&$line=~/^READY (\d+)\s*$/;
 int($1);
}

sub wait_server {
 waitpid($server_pid,0);my$rc=$?>>8;$server_pid=0;$rc;
}

sub exchange {
 my($port,$method,$path,$headers,$body)=@_;$headers||={};$body=''unless defined$body;
 my$s=IO::Socket::INET->new(PeerAddr=>'127.0.0.1',PeerPort=>$port,Proto=>'tcp',Timeout=>5)
  or die"connect to webhook test server: $!\n";
 binmode$s,':raw';$s->autoflush(1);
 my%h=%$headers;$h{'Content-Length'}=length$body if$method eq'POST'||length$body;
 my$wire="$method $path HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n";
 $wire.="$_: $h{$_}\r\n"for sort keys%h;$wire.="\r\n$body";
 my$off=0;while($off<length$wire){my$n=syswrite($s,$wire,length($wire)-$off,$off);die"request write failed\n"unless defined$n&&$n>0;$off+=$n}
 shutdown($s,1);my$response='';
 while(1){my$chunk='';my$n=sysread($s,$chunk,8192);last if defined$n&&$n==0;die"response read failed\n"unless defined$n;$response.=$chunk}
 close$s;my($head,$response_body)=split/\r\n\r\n/,$response,2;$response_body=''unless defined$response_body;
 my($status)=$head=~m{^HTTP/1\.[01]\s+(\d{3})\b};die"malformed HTTP response\n"unless$status;
 +{status=>int($status),body=>$response_body};
}

sub webhook {
 my($port,$event,$delivery,$fixture)=@_;my$body=ref($fixture)?encode_json($fixture):slurp("$webhook_dir/$fixture.json");
 my%headers=(
  'Content-Type'=>'application/json',
  'X-GitHub-Event'=>$event,
  'X-GitHub-Delivery'=>$delivery,
  'X-Hub-Signature-256'=>'sha256='.hmac_sha256_hex($body,$secret),
 );
 exchange($port,'POST','/githubhook',\%headers,$body);
}

sub run_reconciliation {
 my($state,$fixture,$mode,$selected_repo)=@_;pipe(my$out_r,my$out_w)or die"pipe: $!\n";
 my$pid=fork();die"fork: $!\n"unless defined$pid;
 if(!$pid){
  close$out_r;open STDOUT,'>&',$out_w or _exit(125);close$out_w;
  open STDERR,'>>:raw',$diagnostic_file or _exit(125);
  configure_test_environment($state);
  my$fixture_path=$fixture=~m{^/}?$fixture:"$reconcile_dir/$fixture.json";
  my@args=('irc-gitwatch.pl','--reconciliation-test-fixture',$fixture_path,$mode);push@args,$selected_repo if defined$selected_repo&&$selected_repo ne'';
  exec{$^X}$^X,@args or _exit(126);
 }
 close$out_w;local$/;my$raw=<$out_r>;close$out_r;waitpid($pid,0);my$rc=$?>>8;
 my$doc=eval{decode_json($raw//'')};my$out={rc=>$rc,raw=>$raw//''};
 $out->{doc}=$doc if$doc&&ref($doc)eq'HASH';$out;
}

sub response_is {
 my($response,$status,$fragment)=@_;
 $response->{status}==$status&&index($response->{body},$fragment)>=0;
}

sub targets_are_epiknet {
 my($rows)=@_;return 0 unless ref($rows)eq'ARRAY'&&@$rows;
 for my$row(@$rows){return 0 unless ref($row)eq'ARRAY'&&@$row==1&&$row->[0]eq'epiknet'}
 1;
}

my$ok=eval{
 my $q=run_reconciliation("$temp_dir/quota.json",'offline','quota');
 die "quota fixture failed" unless !$q->{rc} && $q->{doc};
 record_check('quota.count',scalar(keys %{$q->{doc}})==37);
 record_check("quota.$_",$q->{doc}{$_}) for sort keys %{$q->{doc}};
 # Webhook first: polling must only enqueue the release that webhook has not
 # already fingerprinted. A second poll and a restart must remain idempotent.
 my$state_a="$temp_dir/webhook-first.json";
 my$port=start_server($state_a,2);
 record_check('hook-first.push-queued',response_is(webhook($port,'push','delivery-push','push'),202,'queued'));
 record_check('hook-first.issue-queued',response_is(webhook($port,'issues','delivery-issue','issues'),202,'queued'));
 record_check('hook-first.initial-server-exit',wait_server()==0);

 my$overlap=run_reconciliation($state_a,'overlap','incremental');my$a=$overlap->{doc};
 record_check('hook-first.poll-cli-exit',$overlap->{rc}==0&&$a);
 record_check('hook-first.shared-dedupe',$a&&$a->{pending}==3&&$a->{broadcast_enqueued}==3&&$a->{fingerprints}==3);
 record_check('hook-first.poll-observation',$a&&$a->{event_seen}==3&&$a->{poll_new}==3&&$a->{poll_sent}==0);
 record_check('hook-first.duplicate-skips-commit-enrichment',$a&&$a->{push_enrich_requests}==0&&$a->{push_enriched}==0&&$a->{push_enrich_errors}==0);
 record_check('hook-first.source-order',$a&&join(',',@{$a->{pending_sources}||[]})eq'hook,hook,poll');
 record_check('hook-first.target-snapshots',$a&&targets_are_epiknet($a->{pending_targets}));

 my$again=run_reconciliation($state_a,'overlap','incremental');my$a2=$again->{doc};
 record_check('hook-first.second-poll-exit',$again->{rc}==0&&$a2);
 record_check('hook-first.second-poll-idempotent',$a2&&$a2->{pending}==3&&$a2->{broadcast_enqueued}==3&&$a2->{poll_new}==3&&$a2->{fingerprints}==3);

 $port=start_server($state_a,3);
 record_check('hook-first.delivery-survives-restart',response_is(webhook($port,'push','delivery-push','push'),200,'duplicate'));
 record_check('hook-first.fingerprint-survives-restart',response_is(webhook($port,'release','delivery-release-after-poll','release'),200,'already seen'));
 my$broadcast=exchange($port,'GET','/broadcast.json',{},'');my$broadcast_doc=eval{decode_json($broadcast->{body})};
 record_check('hook-first.broadcast-surface',$broadcast->{status}==200&&$broadcast_doc&&$broadcast_doc->{pending_events}==3&&$broadcast_doc->{enqueued}==3&&$broadcast_doc->{configured_targets}==1);
 record_check('hook-first.restart-server-exit',wait_server()==0);

 my$state_a_doc=state_document($state_a);my@mode_a=stat($state_a);
 record_check('hook-first.state-mode',@mode_a&&($mode_a[2]&07777)==0600);
 record_check('hook-first.queue-persisted',@{$state_a_doc->{pending}||[]}==3&&@{$state_a_doc->{history}||[]}==3);
 record_check('hook-first.target-persisted',targets_are_epiknet([map{$_->{targets}}@{$state_a_doc->{pending}||[]} ]));
 record_check('hook-first.counters-persisted',$state_a_doc->{stats}{hook_valid}==3&&$state_a_doc->{stats}{hook_dupe}==2&&$state_a_doc->{stats}{poll_new}==3&&$state_a_doc->{stats}{broadcast_enqueued}==3);

 # Polling first: the initial page seeds event IDs without replay. A later
 # event is queued once and its matching webhook is suppressed after restart.
 my$state_b="$temp_dir/poll-first.json";
 my$baseline=run_reconciliation($state_b,'baseline','baseline');my$b0=$baseline->{doc};
 record_check('poll-first.baseline-cli-exit',$baseline->{rc}==0&&$b0);
 record_check('poll-first.baseline-no-replay',$b0&&$b0->{event_seen}==2&&$b0->{pending}==0&&$b0->{fingerprints}==0&&$b0->{poll_new}==0&&$b0->{broadcast_enqueued}==0);

 my$baseline_again=run_reconciliation($state_b,'baseline','incremental');my$b1=$baseline_again->{doc};
 record_check('poll-first.baseline-idempotent',$baseline_again->{rc}==0&&$b1&&$b1->{event_seen}==2&&$b1->{pending}==0&&$b1->{poll_new}==0);

 my$new_push=run_reconciliation($state_b,'new_push','incremental');my$b2=$new_push->{doc};
 record_check('poll-first.new-event-cli-exit',$new_push->{rc}==0&&$b2);
 record_check('poll-first.new-event-enqueued',$b2&&$b2->{event_seen}==3&&$b2->{pending}==1&&$b2->{fingerprints}==1&&$b2->{poll_new}==1&&$b2->{broadcast_enqueued}==1);
 record_check('poll-first.source-and-target',$b2&&join(',',@{$b2->{pending_sources}||[]})eq'poll'&&targets_are_epiknet($b2->{pending_targets}));
 record_check('poll-first.push-subject-sha-and-url',$b2&&@{$b2->{pending_texts}||[]}==1&&$b2->{pending_texts}[0]=~/Synthetic black-box push/&&$b2->{pending_texts}[0]=~/@ 1111111/&&$b2->{pending_texts}[0]=~m{https://github[.]com/octocat/Hello-World/commit/1111111111111111111111111111111111111111});

 $port=start_server($state_b,2);
 record_check('poll-first.webhook-replay-suppressed',response_is(webhook($port,'push','delivery-push-after-poll','push'),200,'already seen'));
 my$status=exchange($port,'GET','/status.json',{},'');my$status_doc=eval{decode_json($status->{body})};
 record_check('poll-first.status-surface',$status->{status}==200&&$status_doc&&$status_doc->{queue}==1&&$status_doc->{counters}{webhook}{valid}==1&&$status_doc->{counters}{webhook}{duplicates}==1);
 record_check('poll-first.server-exit',wait_server()==0);

 my$state_b_doc=state_document($state_b);my@mode_b=stat($state_b);
 record_check('poll-first.state-mode',@mode_b&&($mode_b[2]&07777)==0600);
 record_check('poll-first.queue-persisted',@{$state_b_doc->{pending}||[]}==1&&$state_b_doc->{pending}[0]{source}eq'poll'&&join(',',@{$state_b_doc->{pending}[0]{targets}||[]})eq'epiknet');
 record_check('poll-first.counters-persisted',$state_b_doc->{stats}{hook_valid}==1&&$state_b_doc->{stats}{hook_dupe}==1&&$state_b_doc->{stats}{poll_new}==1&&$state_b_doc->{stats}{broadcast_enqueued}==1);

 # Both repositories may observe identical GitHub event ids and commit SHAs.
 # Their baselines/cursors are independent and their fingerprints include the
 # repository, while announcements still converge into the shared queue.
 my$state_c="$temp_dir/multi-repository.json";
 my$secondary_baseline="$temp_dir/secondary-baseline.json";my$secondary_new="$temp_dir/secondary-new.json";
 for my$pair([$reconcile_dir.'/baseline.json',$secondary_baseline],[$reconcile_dir.'/new_push.json',$secondary_new]){my$raw=slurp($pair->[0]);$raw=~s/\Q$repo\E/$repo2/g;open my$fh,'>:raw',$pair->[1]or die"cannot write $pair->[1]: $!\n";print{$fh}$raw;close$fh}
 my$c0=run_reconciliation($state_c,'baseline','baseline',$repo);my$c1=run_reconciliation($state_c,$secondary_baseline,'baseline',$repo2);
 record_check('multi.baselines-independent',$c0->{rc}==0&&$c1->{rc}==0&&$c0->{doc}{repo}eq$repo&&$c1->{doc}{repo}eq$repo2&&$c0->{doc}{event_seen}==2&&$c1->{doc}{event_seen}==2&&$c1->{doc}{pending}==0);
 my$c2=run_reconciliation($state_c,'new_push','incremental',$repo);my$c3=run_reconciliation($state_c,$secondary_new,'incremental',$repo2);
 record_check('multi.same-event-id-per-repository',$c2->{rc}==0&&$c3->{rc}==0&&$c3->{doc}{event_seen}==3&&$c3->{doc}{pending}==2&&$c3->{doc}{fingerprints}==2);
 my$state_c_doc=state_document($state_c);my$pstate=$state_c_doc->{repo_state}{lc$repo};my$sstate=$state_c_doc->{repo_state}{lc$repo2};
 record_check('multi.state-cursors-isolated',$pstate&&$sstate&&scalar(keys%{$pstate->{event_seen}})==3&&scalar(keys%{$sstate->{event_seen}})==3&&scalar(keys%{$state_c_doc->{event_seen}})==3);
 record_check('multi.announcements-labelled',@{$state_c_doc->{pending}||[]}==2&&$state_c_doc->{pending}[0]{text}=~/\Q[$repo]\E/&&$state_c_doc->{pending}[1]{text}=~/\Q[$repo2]\E/);
 # Real signed webhooks and Actions snapshots, each in a fresh process.
 my $ci_state="$temp_dir/ci.json";
 my $make_run=sub {
  my($id,$attempt,$result)=@_;
  my $run=decode_json(slurp("$webhook_dir/workflow_run.json"))->{workflow_run};
  delete @{$run}{qw(updated_at run_started_at)};
  $run->{id}=$id;$run->{run_attempt}=$attempt;
  $run->{status}=$result?'completed':'in_progress';$run->{conclusion}=$result;
  $run;
 };
 my $hook_one=sub {
  my($state,$kind,$payload)=@_;
  my $p=start_server($state,1);
  my $result=webhook($p,$kind,"delivery-r4-$server_sequence",$payload);
  die "server failed" if wait_server()!=0;
  $result;
 };
 my $send_ci=sub {
  my($run,$scope)=@_;
  $hook_one->($ci_state,'workflow_run',{action=>$run->{status},repository=>{full_name=>$scope||$repo},workflow_run=>$run});
 };
 my $poll_ci=sub {
  my($runs,$scope,$mode)=@_;
  my $file="$temp_dir/ci-batch.json";
  open my $f,'>:raw',$file or die $!;print {$f} encode_json($runs);close $f;
  my $r=run_reconciliation($ci_state,$file,$mode||'actions',$scope);
  die "Actions runner failed" unless !$r->{rc} && $r->{doc};
  state_document($ci_state);
 };
 my $failed=$make_run->(5002,1,'failure');
 my $green=$make_run->(5002,2,'success');
 my $running=$make_run->(5002,2,undef);
 record_check('ci.first',response_is($send_ci->($failed),202,'queued'));
 my $doc=state_document($ci_state);
 record_check('ci.hook-history',@{$doc->{ci_run_history}}==1);
 record_check('ci.failure-open',keys(%{$doc->{ci_bad_state}})==1);
 record_check('ci.rerun-start',response_is($send_ci->($running),202,'accepted'));
 record_check('ci.repeat',response_is($send_ci->($failed),200,'already seen'));
 $doc=state_document($ci_state);
 record_check('ci.replay-keeps-rerun',($doc->{ci_running}{5002}{attempt}||0)==2);
 $doc=$poll_ci->([$failed]);
 record_check('ci.poll-keeps-rerun',($doc->{ci_running}{5002}{attempt}||0)==2);
 record_check('ci.one-failure',@{$doc->{pending}}==1);
 record_check('ci.recovery',response_is($send_ci->($green),202,'queued'));
 record_check('ci.late-failure',response_is($send_ci->($failed),200,'already seen'));
 $doc=state_document($ci_state);
 record_check('ci.no-reopened-failure',!keys %{$doc->{ci_bad_state}});
 record_check('ci.late-running',response_is($send_ci->($make_run->(5002,1,undef)),200,'already seen'));
 $doc=$poll_ci->([$running]);
 record_check('ci.no-resurrection',!keys %{$doc->{ci_running}});
 $doc=$poll_ci->([$green,$failed]);
 record_check('ci.recovery-once',$doc->{stats}{actions_recoveries}==1 && @{$doc->{pending}}==2);
 record_check('ci.both-attempts',@{$doc->{ci_run_history}}==2 && keys(%{$doc->{actions_seen}})==2);
 my $other=$make_run->(5003,1,'failure');
 $doc=$poll_ci->([$other]);
 record_check('ci.distinct-id',@{$doc->{pending}}==3 && keys(%{$doc->{ci_bad_state}})==1);
 record_check('ci.poll-before-hook',response_is($send_ci->($other,uc $repo),200,'already seen'));
 record_check('ci.other-repo',response_is($send_ci->($other,$repo2),202,'queued'));
 $doc=state_document($ci_state);
 record_check('ci.isolation',@{$doc->{pending}}==4 && keys(%{$doc->{repo_state}{lc $repo2}{ci_bad_state}})==1);
 record_check('ci.duplicate-success',response_is($send_ci->($green),200,'already seen'));
 record_check('ci.still-failed',keys(%{state_document($ci_state)->{ci_bad_state}})==1);
 my $fourth=$make_run->(5004,1,'success');
 $doc=$poll_ci->([$fourth]);
 record_check('ci.second-recovery',@{$doc->{pending}}==5 && $doc->{stats}{actions_recoveries}==2);
 record_check('ci.late-unseen-attempt',response_is($send_ci->($make_run->(5004,3,'failure')),202,'queued'));
 record_check('ci.older-attempt',response_is($send_ci->($make_run->(5004,2,'success')),200,'already seen'));
 $doc=state_document($ci_state);
 record_check('ci.older-cannot-clear',keys(%{$doc->{ci_bad_state}})==1 && @{$doc->{pending}}==6);
 my $edits="$temp_dir/comments.json";
 my $comment=sub {
  my($action,$stamp)=@_;
  $hook_one->($edits,'issue_comment',{repository=>{full_name=>$repo},action=>$action,issue=>{number=>12,title=>'example'},comment=>{id=>321,updated_at=>$stamp}});
 };
 record_check('comment.created',response_is($comment->('created','t1'),202,'queued'));
 record_check('comment.edit',response_is($comment->('edited','t2'),202,'queued'));
 record_check('comment.repeat',response_is($comment->('edited','t2'),200,'already seen'));
 record_check('comment.next-edit',response_is($comment->('edited','t3'),202,'queued'));
 record_check('comment.deleted',response_is($comment->('deleted','t3'),202,'queued'));
 my $push_state="$temp_dir/real-push.json";
 my $push=decode_json(slurp("$webhook_dir/push.json"));
 record_check('push.first',response_is($hook_one->($push_state,'push',$push),202,'queued'));
 $push->{repository}{full_name}=uc $repo;
 record_check('push.repo-case',response_is($hook_one->($push_state,'push',$push),200,'already seen'));
 $push->{after}='b'x40;
 record_check('push.next-sha',response_is($hook_one->($push_state,'push',$push),202,'queued'));
 $push->{ref}='refs/heads/Main';
 record_check('push.branch-case',response_is($hook_one->($push_state,'push',$push),202,'queued'));
 record_check('push.count',@{state_document($push_state)->{pending}}==3);
 # A delayed result for another run belongs in history, not in current health.
 $ci_state="$temp_dir/delayed.json";
 my $dated=sub {
  my($id,$result,$offset)=@_;
  my $run=$make_run->($id,1,$result);
  $run->{updated_at}=POSIX::strftime('%Y-%m-%dT%H:%M:%SZ',gmtime(time-$offset));
  $run;
 };
 my $recent=$dated->(6002,'success',60);
 my $late=$dated->(6001,'failure',600);
 record_check('delayed.success',response_is($send_ci->($recent),202,'accepted'));
 record_check('delayed.history-only',response_is($send_ci->($late),202,'historical'));
 $doc=state_document($ci_state);
 record_check('delayed.clean',!keys(%{$doc->{ci_bad_state}}) && !@{$doc->{pending}} && @{$doc->{ci_run_history}}==2);
 $doc=$poll_ci->([$dated->(6000,'failure',900)],$repo,'actions-baseline');
 record_check('delayed.baseline',!keys(%{$doc->{ci_bad_state}}) && $doc->{last_action_conclusion} eq 'success');
 $doc=$poll_ci->([$dated->(5999,'failure',1200)]);
 record_check('delayed.incremental',!keys(%{$doc->{ci_bad_state}}) && !@{$doc->{pending}} && @{$doc->{ci_run_history}}==4);
 my $branch=$dated->(6003,'failure',900);$branch->{head_branch}='feature';
 record_check('delayed.other-branch',response_is($send_ci->($branch),202,'queued'));
 my $workflow=$dated->(6004,'failure',900);$workflow->{workflow_id}=900;
 record_check('delayed.other-workflow',response_is($send_ci->($workflow),202,'queued'));
 $doc=$poll_ci->([$make_run->(6005,1,'failure'),$make_run->(6005,1,undef)]);
 record_check('delayed.same-batch',!keys(%{$doc->{ci_running}}));
 record_check('delayed.scope-count',keys(%{$doc->{ci_bad_state}})==3);
 record_check('delayed.counters',$doc->{stats}{dedupe_actions}>=1 && $doc->{stats}{dedupe_ci_stale}>=1);
 $doc=$poll_ci->([$make_run->(6006,3,'failure'),$make_run->(6006,2,undef)]);
 record_check('delayed.older-running',!keys(%{$doc->{ci_running}}));
 record_check('ci.poll-observation-counts',$doc->{stats}{actions_new}==$doc->{stats}{actions_failures}+$doc->{stats}{actions_success});
 $port=start_server($ci_state,2);
 my $status4=decode_json(exchange($port,'GET','/status.json',{},'')->{body});
 my $metrics4=exchange($port,'GET','/metrics',{},'')->{body};
 record_check('dedupe.status',$status4->{deduplication}{actions} && $status4->{deduplication}{ci_stale});
 record_check('dedupe.metrics',$metrics4=~/^githubwatch_github_dedupe_actions_total [1-9]/m && $metrics4=~/^githubwatch_github_dedupe_ci_stale_total [1-9]/m);
 record_check('dedupe.diagnostics-exit',wait_server()==0);
 $push->{ref}="refs/heads/test-\x{2603}";
 record_check('push.unicode',response_is($hook_one->($push_state,'push',$push),202,'queued'));
 record_check('push.unicode-repeat',response_is($hook_one->($push_state,'push',$push),200,'already seen'));
 my $same_time={repository=>{full_name=>$repo},action=>'edited',issue=>{number=>12},comment=>{id=>321,updated_at=>'t4',body=>'one'}};
 record_check('comment.version-1',response_is($hook_one->($edits,'issue_comment',$same_time),202,'queued'));
 $same_time->{comment}{body}='two';
 record_check('comment.version-2',response_is($hook_one->($edits,'issue_comment',$same_time),202,'queued'));
 record_check('comment.version-replay',response_is($hook_one->($edits,'issue_comment',$same_time),200,'already seen'));
 1;
};

if(!$ok){my$error=$@||'unknown reconciliation black-box failure';stop_server_hard();print STDERR $error}
if(-f$diagnostic_file){my$stderr=slurp($diagnostic_file);print STDERR $stderr if$stderr ne''}

my@failed=grep{!$_->[1]}@checks;my$passed=@checks-@failed;
print "IRC GitWatch reconciliation black-box: ".(!$ok||@failed?'FAILED':'OK')." ($passed/".scalar(@checks).")\n";
print 'failed checks: '.join(',',map{$_->[0]}@failed)."\n"if@failed;
exit(!$ok||@failed?1:0);
