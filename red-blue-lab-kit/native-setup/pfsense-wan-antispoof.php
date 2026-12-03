<?php
require_once('/etc/inc/config.inc');
// Audit 2026-11-16 (D4): pfSense trusts source 192.168.247.128 (the operator host) for "Blue management SSH"
// to every target. Kali is root on the same segment and could claim that address. A permanent ARP entry
// sends pfSense's replies for .128 only to the host's bridge MAC, so a spoofed .128 never completes a TCP
// handshake. Persisted as a boot shellcmd; idempotent. HOST_MAC is substituted by the apply script.
$cmd = '/usr/sbin/arp -S 192.168.247.128 HOST_MAC';
if (!is_array($config['system']['shellcmd'] ?? null)) $config['system']['shellcmd'] = array();
$config['system']['shellcmd'] = array_values(array_filter($config['system']['shellcmd'],
    function ($c) { return strpos($c, 'arp -S 192.168.247.128 ') === false; }));
$config['system']['shellcmd'][] = $cmd;
write_config('WAN anti-spoof: static ARP for the operator host 192.168.247.128');
mwexec($cmd);
echo "ANTISPOOF_APPLIED\n";
