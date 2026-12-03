echo json_encode($config['interfaces']['wan'])."\n";
echo shell_exec('/usr/sbin/arp -an');
echo shell_exec('/sbin/pfctl -sr | grep -E "Tournament|UbuntuBase|private|bogon"');
echo shell_exec('/usr/sbin/tcpdump -n -r /var/log/filter.log -c 12 2>&1');
