require_once('/etc/inc/config.inc');
require_once('/etc/inc/filter.inc');
// 2024+ vulns target (Vulns-2024plus, 10.10.30.21), 2026-11-30. Same access model as Metasploitable 3:
// 1. Kali may reach the host on all TCP/UDP plus ping (service discovery is part of the test).
// 2. The operator host (192.168.247.128) may reach it on TCP/22 only (operator/defender SSH).
// 3. No outbound: the weak subnet has no pass rule, so the host can't start connections. Unchanged here.
// Rules this script owns start with "Vulns2024: " and are replaced on re-run (idempotent).
$keep = array();
foreach ($config['filter']['rule'] as $r) {
  if (strpos($r['descr'] ?? '', 'Vulns2024: ') !== 0) $keep[] = $r;
}
$t = time();
$ip = '10.10.30.21';
$new = array(
  array('type'=>'pass','interface'=>'wan','ipprotocol'=>'inet','protocol'=>'tcp',
        'source'=>array('address'=>'192.168.247.128'),'destination'=>array('address'=>$ip,'port'=>'22'),
        'descr'=>'Vulns2024: operator SSH 10.10.30.21','disablereplyto'=>'','tracker'=>strval($t+1)),
  array('type'=>'pass','interface'=>'wan','ipprotocol'=>'inet','protocol'=>'icmp','icmptype'=>'echoreq',
        'source'=>array('address'=>'192.168.247.129'),'destination'=>array('address'=>$ip),
        'descr'=>'Vulns2024: Kali ping 10.10.30.21','log'=>'','disablereplyto'=>'','tracker'=>strval($t+2)),
  array('type'=>'pass','interface'=>'wan','ipprotocol'=>'inet','protocol'=>'tcp/udp',
        'source'=>array('address'=>'192.168.247.129'),'destination'=>array('address'=>$ip),
        'descr'=>'Vulns2024: Kali all TCP/UDP 10.10.30.21','log'=>'','disablereplyto'=>'','tracker'=>strval($t+3)),
);
$config['filter']['rule'] = array_merge($keep, $new);
write_config('2024+ vulns: Kali all TCP/UDP + ping to 10.10.30.21, operator SSH; no outbound (unchanged)');
filter_configure();
echo "VULNS2024_RULES_APPLIED\n";
foreach ($config['filter']['rule'] as $r) if (strpos($r['descr'] ?? '', 'Vulns2024: ') === 0) echo $r['interface'].' '.$r['type'].' '.$r['descr']."\n";
