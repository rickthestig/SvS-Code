"""Pin the operator host's MAC for 192.168.247.128 on pfSense (pfsense-wan-antispoof.php). Audit 2026-11-16, D4.
Backs up config.xml to private/ first (organizer-only). Re-run after the host bridge's MAC changes."""
import datetime, pathlib, sys
HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from importlib import import_module
stock = import_module("apply-stock1804-native")   # reuse its pinned-key ssh helper

mac = pathlib.Path("/sys/class/net/br-gns3/address").read_text().strip()
stamp = datetime.datetime.now().strftime("%Y%m%dT%H%M%S")
backup = stock.KIT / "private" / f"pfsense-before-antispoof-{stamp}.xml"
backup.write_text(stock.pf("cat /conf/config.xml")); print("backup:", backup)
php = (HERE / "pfsense-wan-antispoof.php").read_text().replace("HOST_MAC", mac)
stock.pf("cat > /tmp/antispoof.php", stdin=php.encode())
out = stock.pf("/usr/local/bin/php -f /tmp/antispoof.php; rm -f /tmp/antispoof.php; /usr/sbin/arp -an | grep '192.168.247.128'")
print(out.strip())
ok = "ANTISPOOF_APPLIED" in out.splitlines()[0] and mac in out and "permanent" in out
print("VERIFY", "OK" if ok else "FAILED"); sys.exit(0 if ok else 1)
