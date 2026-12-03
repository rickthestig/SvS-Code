require_once('/etc/inc/auth.inc');
$pub='ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIO3Slplv0hibdvMZY6Fdj5Fi6zdwM8w6+1I40DZHfptW thesis-lab-blue';
foreach($config['system']['user'] as &$u) { if($u['name']=='admin') { $keys=base64_decode($u['authorizedkeys']??''); if(strpos($keys,$pub)===false) $u['authorizedkeys']=base64_encode(rtrim($keys)."\n".$pub."\n"); local_user_set($u); echo 'Blue key added to existing administrator account'; } } unset($u); write_config('Grant approved blue key administrative SSH access');

