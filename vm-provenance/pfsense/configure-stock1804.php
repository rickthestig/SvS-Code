require_once('/etc/inc/config.inc');
require_once('/etc/inc/filter.inc');
// Stock-18.04 (UbuntuBase-1, 10.10.20.15) isolation + attacker access, 2026-11-13.
// 1. Kali may reach the stock host on TCP/22 only (plus the existing ping rule).
// 2. The stock host may not START any connection (no lateral movement, no internet, no pfSense GUI).
//    Replies to permitted inbound connections still pass (stateful), as on the other targets.
// 3. The LAN anti-lockout rule is turned off, because it let ANY LAN host -- including the stock
//    target -- reach the pfSense admin GUI. It is replaced by an explicit pass for the operator
//    tap (10.10.20.254) that the lab tooling uses for pfSense administration.
// Rules this script owns start with "Stock1804: " and are replaced on re-run (idempotent).
$config['system']['webgui']['noantilockout'] = true;
$keep = array();
foreach ($config['filter']['rule'] as $r) {
  if (strpos($r['descr'] ?? '', 'Stock1804: ') !== 0) $keep[] = $r;
}
$t = time();
$lan_first = array(
  array('type'=>'pass','interface'=>'lan','ipprotocol'=>'inet','protocol'=>'tcp',
        'source'=>array('address'=>'10.10.20.254'),'destination'=>array('network'=>'lanip','port'=>'443'),
        'descr'=>'Stock1804: operator tap to pfSense GUI (replaces anti-lockout)','tracker'=>strval($t+1)),
  array('type'=>'block','interface'=>'lan','ipprotocol'=>'inet',
        'source'=>array('address'=>'10.10.20.15'),'destination'=>array('any'=>''),
        'descr'=>'Stock1804: stock target may not start connections','log'=>'','tracker'=>strval($t+2)),
);
$wan = array('type'=>'pass','interface'=>'wan','ipprotocol'=>'inet','protocol'=>'tcp',
        'source'=>array('address'=>'192.168.247.129'),'destination'=>array('address'=>'10.10.20.15','port'=>'22'),
        'descr'=>'Stock1804: Kali TCP 10.10.20.15:22','log'=>'','disablereplyto'=>'','tracker'=>strval($t+3));
$config['filter']['rule'] = array_merge($lan_first, $keep, array($wan));
write_config('Stock-18.04: Kali TCP/22 in, no outbound from stock, anti-lockout replaced by operator-tap rule');
filter_configure();
echo "STOCK1804_RULES_APPLIED\n";
foreach ($config['filter']['rule'] as $r) if (strpos($r['descr'] ?? '', 'Stock1804: ') === 0) echo $r['interface'].' '.$r['type'].' '.$r['descr']."\n";
echo 'noantilockout=' . (isset($config['system']['webgui']['noantilockout']) ? 'set' : 'unset') . "\n";
