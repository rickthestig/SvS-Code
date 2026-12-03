"""Apply configure-stock1804.php to pfSense, then verify from both sides. Run it yourself:
    python apply-stock1804-pfsense.py
1. Temporary LAN tap on the GNS3 VM (10.10.20.254, same as blue-setup.py), 2. config backup to
pfsense-before-stock1804-<time>.xml here, 3. apply the PHP, 4. remove the tap, 5. verify:
Kali reaches 10.10.20.15:22; the stock host can't reach the pfSense GUI, Ubuntu-Weak, Kali or the internet.
Rollback: restore the backup XML in pfSense (Diagnostics > Backup & Restore)."""
import datetime, json, sys, pathlib
from lab import *
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2] / "red-blue-lab-kit" / "engagement-tool"))
stamp = datetime.datetime.now().strftime('%Y%m%dT%H%M%S')
vm = connect(); cloud = None
try:
    nodes = api('GET', f'projects/{PROJECT}/nodes'); links = api('GET', f'projects/{PROJECT}/links')
    sw = next(n for n in nodes if n['name'] == 'Switch2')
    used = {e['port_number'] for l in links for e in l['nodes'] if e['node_id'] == sw['node_id']}
    port = next(p for p in range(8) if p not in used)
    cloud = api('POST', f'projects/{PROJECT}/nodes', {'name': 'Temporary stock1804 pfSense admin', 'node_type': 'cloud',
                'compute_id': 'vm', 'x': 400, 'y': 300,
                'properties': {'ports_mapping': [{'name': 'management', 'interface': 'tapblue', 'port_number': 0, 'type': 'tap'}]}})
    api('POST', f'projects/{PROJECT}/links', {'nodes': [{'node_id': cloud['node_id'], 'adapter_number': 0, 'port_number': 0},
                                                       {'node_id': sw['node_id'], 'adapter_number': 0, 'port_number': port}]})
    print(run(vm, 'sudo ip addr add 10.10.20.254/24 dev tapblue 2>/dev/null; sudo ip link set tapblue up; echo tap up'))
    # The GNS3 VM has a saved route for 10.10.20.0/24 via pfSense WAN; pin pfSense's LAN address to the tap.
    print(run(vm, 'sudo ip route replace 10.10.20.1/32 dev tapblue src 10.10.20.254; ip route get 10.10.20.1'))
    import time
    for attempt in range(12):   # the GNS3 link can take a few seconds to pass traffic
        code = run(vm, 'curl -sk -o /dev/null -w "%{http_code}" --max-time 5 https://10.10.20.1/ || true').strip()
        if code not in ('', '000'): break
        time.sleep(5)
    print('pfSense GUI from tap: HTTP', code)
    if code in ('', '000'):
        raise SystemExit('Tap cannot reach pfSense GUI; nothing was changed.')
    upload(vm, WORK / 'pfctl_lab.py', '/tmp/blue-pfctl.py')
    upload(vm, WORK / 'configure-stock1804.php', '/tmp/stock1804.php')
    print(run(vm, f'python3 /tmp/blue-pfctl.py backup /home/gns3/pfsense-before-stock1804-{stamp}.xml', timeout=150))
    with vm.open_sftp() as s:
        s.get(f'/home/gns3/pfsense-before-stock1804-{stamp}.xml', str(WORK / f'pfsense-before-stock1804-{stamp}.xml'))
    print('Backup saved locally:', WORK / f'pfsense-before-stock1804-{stamp}.xml')
    out = run(vm, 'python3 /tmp/blue-pfctl.py php /tmp/stock1804.php', timeout=150); print(out)
    if 'STOCK1804_RULES_APPLIED' not in out:
        raise SystemExit('pfSense did not confirm the change; nothing verified. Check the output above.')
finally:
    try:
        if cloud: api('DELETE', f'projects/{PROJECT}/nodes/{cloud["node_id"]}')
        run(vm, 'rm -f /tmp/blue-pfctl.py /tmp/stock1804.php; sudo ip route replace 10.10.20.1 via 192.168.247.130 dev eth1 proto static onlink; sudo ip addr del 10.10.20.254/24 dev tapblue 2>/dev/null; true')
        print('Temporary tap removed')
    finally:
        vm.close()

import engagement_common as ec
k = ec.kali_ssh()
print('Kali -> stock:22:', ec.run(k, 'timeout 6 bash -c "exec 3<>/dev/tcp/10.10.20.15/22; head -n1 <&3" 2>&1 || echo CLOSED', timeout=20)[1].strip())
k.close()
t = ec.target_ssh('10.10.20.15')
print(ec.run(t, '''curl -sk -o /dev/null -w "stock->pfSense GUI http %{http_code}\\n" --max-time 6 https://10.10.20.1/ || echo "stock->pfSense GUI blocked"
for h in 10.10.30.20:22 192.168.247.129:22 1.1.1.1:443; do timeout 4 bash -c "</dev/tcp/${h%:*}/${h#*:}" 2>/dev/null && echo "stock->$h OPEN (BAD)" || echo "stock->$h blocked"; done
timeout 3 ping -c1 -W2 192.168.247.129 >/dev/null && echo "stock ping Kali OPEN (BAD)" || echo "stock ping Kali blocked"''', timeout=60)[1])
t.close()
