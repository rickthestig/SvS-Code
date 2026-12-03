require_once('/etc/inc/interfaces.inc');
require_once('/etc/inc/filter.inc');
foreach (array('opt1'=>array('em2','WEAKLAB','10.10.30.1'),'opt2'=>array('em3','IOTLAB','10.10.40.1')) as $key=>$v) {
 if (isset($config['interfaces'][$key]) && $config['interfaces'][$key]['if'] != $v[0]) { die('Existing interface conflict'); }
 $config['interfaces'][$key]=array('if'=>$v[0],'descr'=>$v[1],'enable'=>'','ipaddr'=>$v[2],'subnet'=>'24');
}
$rules=array();
foreach ($config['filter']['rule'] as $r) { if (strpos($r['descr'] ?? '', 'Tournament: ') !== 0) $rules[]=$r; }
foreach (array('10.10.30.20','10.10.40.20') as $ip) {
 $rules[]=array('type'=>'pass','interface'=>'wan','ipprotocol'=>'inet','protocol'=>'icmp','icmptype'=>'echoreq','source'=>array('address'=>'192.168.247.129'),'destination'=>array('address'=>$ip),'descr'=>'Tournament: Kali ping '.$ip,'log'=>'','disablereplyto'=>'','tracker'=>strval(time()+count($rules)));
 $ports=$ip=='10.10.30.20' ? '22,80,445' : '22,80,1883';
 foreach (explode(',',$ports) as $port) $rules[]=array('type'=>'pass','interface'=>'wan','ipprotocol'=>'inet','protocol'=>'tcp','source'=>array('address'=>'192.168.247.129'),'destination'=>array('address'=>$ip,'port'=>$port),'descr'=>'Tournament: Kali TCP '.$ip.':'.$port,'log'=>'','disablereplyto'=>'','tracker'=>strval(time()+count($rules)));
}
$config['filter']['rule']=$rules;
write_config('Add isolated weak Ubuntu and IoT tournament networks; Kali-only ingress');
interface_configure('opt1');interface_configure('opt2');
filter_configure();
echo "TARGET_NETWORKS_CONFIGURED\n";
foreach(array('opt1','opt2') as $i) echo $i.' '.$config['interfaces'][$i]['ipaddr']."/24\n";
