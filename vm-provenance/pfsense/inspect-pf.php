require_once('/etc/inc/filter.inc');
foreach ($config['interfaces'] as $name=>$v) echo $name.' '.($v['if']??'').' '.($v['ipaddr']??'')."\n";
foreach ($config['filter']['rule'] as $r) echo ($r['descr']??'').' '.($r['type']??'').' '.($r['interface']??'').' '.json_encode($r['source']??array()).' '.json_encode($r['destination']??array())."\n";
echo shell_exec('/sbin/pfctl -sr');
