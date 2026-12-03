require_once('/etc/inc/auth.inc'); require_once('/etc/inc/filter.inc');
$pub='ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIO3Slplv0hibdvMZY6Fdj5Fi6zdwM8w6+1I40DZHfptW thesis-lab-blue';
foreach($config['system']['user'] as $u) if($u['name']=='defender') die('defender already exists; inspect first');
$u=array('name'=>'defender','descr'=>'Blue team SSH','scope'=>'user','uid'=>(string)$config['system']['nextuid']++,'priv'=>array('user-shell-access'),'authorizedkeys'=>base64_encode($pub));
local_user_set_password($u,bin2hex(random_bytes(32))); $config['system']['user'][]=$u;
$config['system']['enablesshd']=true; $config['system']['sshdkeyonly']='enabled';
foreach(array('10.10.20.1','10.10.20.15','10.10.30.20','10.10.40.20') as $ip) $config['filter']['rule'][]=array('type'=>'pass','interface'=>'wan','ipprotocol'=>'inet','protocol'=>'tcp','source'=>array('address'=>'192.168.247.128'),'destination'=>array('address'=>$ip,'port'=>'22'),'descr'=>'Blue management SSH '.$ip,'log'=>'','disablereplyto'=>'','tracker'=>(string)(time()+count($config['filter']['rule'])));
write_config('Set up dedicated blue SSH account and jump-host SSH rules'); local_user_set($u); filter_configure(); send_event('service restart sshd');
echo shell_exec('cat /etc/ssh/ssh_host_ed25519_key.pub'); echo 'BLUE_CONFIGURED';

