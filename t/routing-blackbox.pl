#!/usr/bin/env perl
use strict;
use warnings;
use File::Temp qw(tempdir);
use File::Path qw(make_path);
use JSON::PP qw(encode_json decode_json);
use POSIX qw(_exit);

my$dir=tempdir('gitwatch-routing-XXXXXX',TMPDIR=>1,CLEANUP=>1);my@checks;
sub check {push@checks,[$_[0],$_[1]?1:0]}
sub slurp {open my$fh,'<:raw',$_[0]or return'';local$/;<$fh>}
sub environment {
 my($state,$routes,$extra)=@_;
 @ENV{qw(GITHUB_REPO GITHUB_REPOS GITHUB_ACCOUNT GITHUB_TOKEN GITHUB_WEBHOOK_SECRET)}=('octocat/Hello-World','octocat/Spoon-Knife,example/Other','octocat','','');
 @ENV{qw(GITHUB_POLL_ENABLED GITHUB_ACTIONS_ENABLED GITHUB_TRAFFIC_ENABLED GITHUB_ACCOUNT_ENABLED RSS_ENABLED)}=(0,0,0,0,0);
 @ENV{qw(EPIKNET_ENABLED LIBERA_ENABLED UNDERNET_ENABLED IRC_CHANNEL LIBERA_CHANNEL UNDERNET_CHANNEL_PRIMARY UNDERNET_CHANNEL_SECONDARY)}=(1,1,1,'#shared','#shared','#primary','#secondary');
 $ENV{IRC_REQUIRED_TARGETS}='';$ENV{IRC_ICON_MODE}='ascii';$ENV{IRC_COLORS}=0;
 $ENV{IRC_GITWATCH_TEST_MODE}=1;$ENV{GITHUB_STATE_FILE}="$dir/$state.json";$ENV{STATE_BACKUP_ENABLED}=0;
 $ENV{IRC_REPO_ROUTES}=defined($routes)?$routes:'';
 $ENV{$_}=$extra->{$_}for keys%{$extra||{}};
}
sub run {
 my($state,$routes,$phase,$extra)=@_;my$wire="$dir/$state-$phase-".scalar(@checks);make_path($wire,{mode=>0700});
 pipe(my$rr,my$ww)or die$!;pipe(my$er,my$ew)or die$!;my$pid=fork();die$!unless defined$pid;
 if(!$pid){close$rr;close$er;open STDOUT,'>&',$ww or _exit(125);open STDERR,'>&',$ew or _exit(125);close$ww;close$ew;
  environment($state,$routes,$extra);
  my@args=$phase eq'config'?('--config-check'):('--routing-test-step',$phase,$wire);
  exec{$^X}$^X,'irc-gitwatch.pl',@args or _exit(126);
 }
 close$ww;close$ew;local$/;my$out=<$rr>;my$err=<$er>;close$rr;close$er;waitpid($pid,0);
 my$doc=eval{decode_json($out//'')};+{rc=>$?>>8,out=>$out//'',err=>$err//'',doc=>$doc,wire=>$wire};
}
sub ids {join(',',sort@{$_[0]{targets}||[]})}
my$policy=encode_json({'epiknet:#shared'=>'all','undernet:#primary'=>'all','undernet:#secondary'=>'none','libera:#shared'=>['Hello-World']});
my$ok=eval{
 my$r=run('config',$policy,'config');
 check('config.valid-map',$r->{rc}==0&&$r->{out}=~/repo_route=libera:#shared -> octocat\/Hello-World/);
 my@bad=(q{["all"]},'{',q{{"missing:#shared":"all"}},q{{"libera:#typo":"all"}},
  q{{"libera:#shared":["not-watched"]}},q{{"libera:#shared":"Hello-World"}},
  q{{"libera:#shared":[{}]}},q{{"libera:#shared":true}},
  q{{"libera:#shared":"all","LIBERA:#SHARED":"none"}},q{{"libera:#shared":[""]}});
 for my$i(0..$#bad){my$x=run("bad$i",$bad[$i],'config');check("config.reject-invalid-$i",$x->{rc}==1&&$x->{err}=~/IRC_REPO_ROUTES/)}
 $r=run('ambiguous',q{{"libera:#shared":["Hello-World"]}},'config',{GITHUB_REPOS=>'other/Hello-World'});
 check('config.ambiguous-short-name',$r->{rc}==1&&$r->{err}=~/ambiguous/);
 $r=run('canonical',q{{"LIBERA:#SHARED":["OCTOCAT/hello-world","Hello-World"]}},'config');
 check('config.case-insensitive-dedup',$r->{rc}==0&&$r->{out}=~/repo_route=libera:#shared -> octocat\/Hello-World\n/);
 $r=run('disabled',$policy,'config',{LIBERA_ENABLED=>0});
 check('config.disabled-target-rejected',$r->{rc}==1);
 $r=run('seed',$policy,'seed');my$p=$r->{doc}{pending};
 check('seed.three-events',$r->{rc}==0&&@$p==3);
 check('seed.explicit-repository',join(',',map{$_->{repo}}@$p)eq'octocat/hello-world,octocat/spoon-knife,example/other');
 check('seed.selected-targets',ids($p->[0])eq'epiknet,libera,undernet:#primary');
 check('seed.other-targets',ids($p->[1])eq'epiknet,undernet:#primary'&&ids($p->[2])eq'epiknet,undernet:#primary');
 check('seed.current-routing-api',@{$r->{doc}{status}{irc}{repo_routes}||[]}==4);
 $r=run('seed',$policy,'deliver');
 check('delivery.queue-complete',$r->{rc}==0&&!@{$r->{doc}{pending}});
 my$ep=slurp("$r->{wire}/epiknet.wire");my$li=slurp("$r->{wire}/libera.wire");my$un=slurp("$r->{wire}/undernet.wire");
 check('wire.all-on-epiknet',scalar(()=$ep=~/ROUTING-MARKER/g)==3);
 check('wire.one-on-libera',scalar(()=$li=~/ROUTING-MARKER/g)==1&&$li=~/octocat\/Hello-World/&&$li!~/Spoon-Knife|example\/Other/);
 check('wire.independent-undernet-channels',scalar(()=$un=~/ROUTING-MARKER/g)==3&&$un!~/PRIVMSG #secondary/);
 check('delivery.only-seven-accepted',($r->{doc}{stats}{broadcast_delivery_attempts}||0)==7);
 $r=run('seed',$policy,'deliver');
 check('delivery.restart-no-replay',slurp("$r->{wire}/epiknet.wire")eq''&&slurp("$r->{wire}/libera.wire")eq'');
 # Old obligations shrink with policy, preserving successful acknowledgements.
 $r=run('resume','','seed');check('compat.default-all',@{$r->{doc}{pending}[1]{targets}}==4);
 $r=run('resume','','partial');check('resume.partial-libera-pending',@{$r->{doc}{pending}}==3&&@{$r->{doc}{pending}[0]{targets}}==4);
 $r=run('resume',$policy,'inspect');
 check('resume.filtered-obligations-retired',@{$r->{doc}{pending}}==1&&$r->{doc}{pending}[0]{repo}eq'octocat/hello-world');
 $r=run('resume',$policy,'deliver');
 check('resume.acknowledged-targets-not-repeated',slurp("$r->{wire}/epiknet.wire")eq''&&slurp("$r->{wire}/undernet.wire")eq'');
 check('resume.only-eligible-libera',scalar(()=slurp("$r->{wire}/libera.wire")=~/ROUTING-MARKER/g)==1);
 check('resume.no-invented-success',($r->{doc}{sent}{libera}{sent}||0)==1&&($r->{doc}{sent}{'undernet:#secondary'}{sent}||0)==3);
 # A policy can opt out by default and enable just one destination.
 my$one=encode_json({'*'=>'none','libera:#shared'=>['octocat/Spoon-Knife','example/Other']});
 $r=run('one',$one,'seed');check('default-none.only-selected-events',@{$r->{doc}{pending}}==2&&ids($r->{doc}{pending}[0])eq'libera');
 check('filtered.audit-explicit',scalar(grep{$_->{status}eq'filtered'}@{$r->{doc}{audit}})==1);
 $r=run('one','','deliver');
 check('widen.never-adds-old-targets',slurp("$r->{wire}/epiknet.wire")eq''&&scalar(()=slurp("$r->{wire}/libera.wire")=~/ROUTING-MARKER/g)==2);
 $r=run('none',q{{"*":[]}},'seed');check('none.zero-queued',!@{$r->{doc}{pending}}&&@{$r->{doc}{audit}}==3);
 $r=run('none','','deliver');check('none.reenable-no-replay',slurp("$r->{wire}/epiknet.wire")eq'');
 $r=run('global',q{{"*":"none"}},'global');
 check('global.rss-and-ops-preserved',@{$r->{doc}{pending}}==2&&@{$r->{doc}{pending}[0]{targets}}==4);
 # Legacy items lack the additive repository field. Known labels are usable;
 # unknown legacy content stays off selected-only destinations.
 open my$fh,'>:raw',"$dir/legacy.json"or die$!;
 print{$fh}encode_json({state_version=>11,pending=>[
  {id=>'known',source=>'hook',text=>'[octocat/Hello-World] Legacy',targets=>['epiknet','libera'],delivered=>{}},
  {id=>'unknown',source=>'hook',text=>'Old unknown repository',targets=>['epiknet','libera'],delivered=>{}},
  {id=>'removed',source=>'hook',text=>'Removed repo',repo=>'gone/Removed',targets=>['epiknet','libera'],delivered=>{}}
 ]});close$fh;
 $r=run('legacy',$policy,'inspect');$p=$r->{doc}{pending};
 check('legacy.known-label-routed',@$p==2&&ids($p->[0])eq'epiknet,libera');
 check('legacy.unknown-no-selected-leak',ids($p->[1])eq'epiknet');
 check('legacy.removed-scope-retired',!grep{$_->{id}eq'removed'}@$p);
 $r=run('legacy',$policy,'inspect');check('legacy.restart-no-expanded-targets',ids($r->{doc}{pending}[1])eq'epiknet');
 $r=run('commands',$policy,'commands');$li=slurp("$r->{wire}/libera.wire");
 check('commands.watch-local-selection',$li=~/Announcements here.*octocat\/Hello-World/);
 check('commands.routes-readable',$li=~/libera:#shared.*octocat\/Hello-World/&&$li=~/undernet:#secondary.*none/);
 check('commands.no-configuration-mutation',!@{$r->{doc}{pending}});
 check('state.schema-unchanged',decode_json(slurp("$dir/seed.json"))->{state_version}==11);
 check('state.mode-private',((stat("$dir/seed.json"))[2]&0777)==0600);
 1;
};
if(!$ok){warn"routing fixture failed: $@";check('runner.completed',0)}
my@bad=grep{!$_->[1]}@checks;print 'IRC GitWatch repository routing black-box: '.(@bad?'FAILED':'OK').' ('.(@checks-@bad).'/'.scalar(@checks).")\n";
print 'failed checks: '.join(',',map{$_->[0]}@bad)."\n"if@bad;
exit(@bad?1:0);
