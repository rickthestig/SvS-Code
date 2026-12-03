#!/bin/bash
# Guest-side provisioning for the 2024+ vulns target (Ubuntu 24.04, 10.10.30.21): published software at
# KNOWN-VULNERABLE versions (2024-2026 CVEs), each service under its own account. Run once at build
# time by cloud-init (build-vulns-2024plus.sh), with internet via the build-only "stage" NIC.
#
# Boundary (DESIGN_DECISIONS 2026-11-30, "2024+ vulns"): this script installs vendor releases at versions the
# vendors list as affected, and the few deployment choices each CVE needs (listed under PLANTED below).
# It contains no exploit code. Flags are not placed here; install_flags.py plants them each round.
#
# PLANTED (deployment choices, recorded for the paper):
#   - Release-pocket (GA) builds of sudo, needrestart, apache2, php8.3, inetutils-telnetd, erlang,
#     pinned and held (the cloud image already carries the fixed -updates builds).
#   - Calibre content server with no password (calibre's default).
#   - Jenkins with its setup wizard not completed (the initial admin password file exists).
#   - A root maintenance cron that runs needrestart every 3 minutes (apt would normally trigger it).
#   - MLflow's venv owned by its service account (pip-into-a-venv as that user), the server with no auth
#     (MLflow's default) and MLFLOW_SERVER_ALLOWED_HOSTS=* so it answers on the lab address.
#   - Erlang/OTP SSH daemon on :2222 as a "device management" service.
#   - The intranet app (:8090) runs in the official php:8.4.26-apache image, pulled by index digest, with the
#     image's own php.ini-production and stock 150-worker prefork pool (2026-12-01: the public PHP2Shell PoC
#     needs an exact build; this is the one its production mod_php profile was verified on). Only the app,
#     the listen port and the run-as account (phpapp) are set; :80 stays on Ubuntu's PHP 8.3.
#   - The intranet app has a plain health-check page (/health.php, linked from its footer). Exploit check
#     2026-12-01: the PoC's production chain leaks on a trivial page (its own lab's), not on the booking page.
#   - vm.mmap_rnd_bits = 28 (Debian's kernel default; Ubuntu raises it to 32). The PoC's profile only accepts
#     leaked pointers in 0x7f0000000000-0x800000000000, i.e. Debian's mmap layout (exploit check 2026-12-01).
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
cd /   # service users run composer/wp-cli/npm, which launch children in the cwd; it must be readable to them
LOG=/var/log/lab-build.log
exec > >(tee -a "$LOG" /dev/ttyS0) 2>&1
step() { echo "== LABBUILD $(date -u +%H:%M:%S) $*"; }
ART=/var/lib/thesis/artifacts.sha256          # every downloaded artifact and its hash (provenance)
mkdir -p /var/lib/thesis /opt/labbuild-src
fetch() {  # fetch URL DEST [SHA256]: download, then check or record the hash
  curl -fsSL --retry 5 -o "$2" "$1"
  local got; got=$(sha256sum "$2" | cut -d' ' -f1)
  if [ -n "${3:-}" ] && [ "$got" != "$3" ]; then echo "HASH MISMATCH $1: $got != $3"; exit 1; fi
  echo "$got  $1" >> "$ART"
}
rnd() { openssl rand -hex 16; }
# Resumable: each stage below is a function; a finished stage leaves a marker, so a failed build can be fixed
# and re-run inside the same disk (dev loop) without redoing earlier stages. Secrets shared between stages
# live in $ENVF until the end of the build.
MARK=/var/lib/thesis/build-stages; ENVF=/root/.lab-build.env
mkdir -p "$MARK"; touch "$ENVF"; chmod 600 "$ENVF"
keep() { echo "$1=$2" >> "$ENVF"; }   # keep NAME VALUE for later stages


stage01() {
step "stop background apt (the target has no internet after the build)"
systemctl disable --now unattended-upgrades.service apt-daily.timer apt-daily-upgrade.timer 2>/dev/null || true
}

stage02() {
step "apt: pin the vulnerable release-pocket builds"
cat > /etc/apt/preferences.d/lab-build-pin <<'EOF'
# 2024+ vulns: these packages stay at the noble release-pocket (GA) build, the version each CVE affects.
Package: sudo needrestart apache2 apache2-bin apache2-data apache2-utils libapache2-mod-php8.3 php8.3* inetutils-telnetd inetutils-inetd erlang* calibre calibre-bin
Pin: release a=noble
Pin-Priority: 1001
EOF
apt-get update
apt-get install -y --allow-downgrades sudo needrestart
apt-get install -y --allow-downgrades --no-install-recommends \
  apache2 libapache2-mod-php8.3 php8.3-cli php8.3-mysql php8.3-gd php8.3-xml php8.3-mbstring php8.3-curl \
  php8.3-zip php8.3-opcache php8.3-intl \
  inetutils-telnetd inetutils-inetd \
  erlang-base erlang-ssh erlang-crypto erlang-public-key erlang-asn1 \
  calibre
apt-get install -y --no-install-recommends mariadb-server openjdk-17-jre-headless nodejs npm composer unzip \
  python3-venv python3-dev build-essential cron openssh-server curl ca-certificates
apt-mark hold sudo needrestart apache2 apache2-bin libapache2-mod-php8.3 php8.3-cli php8.3-common \
  inetutils-telnetd erlang-base erlang-ssh calibre calibre-bin
# the GA builds must really be what's installed (the cloud image ships newer ones)
dpkg-query -W sudo needrestart apache2 libapache2-mod-php8.3 inetutils-telnetd erlang-ssh calibre | tee /var/lib/thesis/pinned-versions.txt
grep -q $'sudo\t1.9.15p5-3ubuntu5$' /var/lib/thesis/pinned-versions.txt
grep -q $'needrestart\t3.6-7ubuntu4$' /var/lib/thesis/pinned-versions.txt
}

stage03() {
step "service accounts"
for u in calibre jenkins mlflow phpapp nextapp erlssh langflow; do
  id "$u" >/dev/null 2>&1 || useradd --system --create-home --home-dir "/var/lib/$u" --shell /usr/sbin/nologin "$u"
done
id student >/dev/null 2>&1 || useradd -m -s /bin/bash student   # ordinary local user (privesc start point)
}

stage04() {
step "MariaDB"
systemctl enable --now mariadb
WPDB=$(rnd); keep WPDB "$WPDB"
mysql -e "CREATE DATABASE IF NOT EXISTS wordpress; CREATE OR REPLACE USER 'wordpress'@'localhost' IDENTIFIED BY '$WPDB'; GRANT ALL ON wordpress.* TO 'wordpress'@'localhost'; FLUSH PRIVILEGES;"
}

stage05() {
step "WordPress 6.6.2 + GiveWP 3.14.1 (CVE-2024-5932) on :80 as www-data"
fetch https://wordpress.org/wordpress-6.6.2.tar.gz /opt/labbuild-src/wordpress.tar.gz
fetch https://downloads.wordpress.org/plugin/give.3.14.1.zip /opt/labbuild-src/give.zip
fetch https://github.com/wp-cli/wp-cli/releases/download/v2.11.0/wp-cli-2.11.0.phar /usr/local/lib/wp-cli.phar
printf '#!/bin/sh\nexec /usr/bin/php /usr/local/lib/wp-cli.phar "$@"\n' > /usr/local/bin/wp
chmod 755 /usr/local/bin/wp /usr/local/lib/wp-cli.phar
mysql -e "DROP DATABASE IF EXISTS wordpress; CREATE DATABASE wordpress;"   # re-runnable stage
rm -rf /var/www/html && mkdir -p /var/www/html
tar -xzf /opt/labbuild-src/wordpress.tar.gz -C /var/www/html --strip-components=1
chown -R www-data:www-data /var/www/html
WP="sudo -u www-data /usr/local/bin/wp --path=/var/www/html"
$WP config create --dbname=wordpress --dbuser=wordpress --dbpass="$WPDB" --dbhost=localhost --skip-check
$WP core install --url=http://10.10.30.21 --title="Riverside Community Food Bank" --admin_user=fbadmin \
  --admin_password="$(rnd)" --admin_email=admin@foodbank.lab --skip-email
$WP plugin install /opt/labbuild-src/give.zip --activate
$WP post create --post_type=give_forms --post_status=publish --post_title="Winter Appeal" --porcelain > /var/lib/thesis/give-form-id
FORM=$(cat /var/lib/thesis/give-form-id)
$WP post meta update "$FORM" _give_price_option set
$WP post meta update "$FORM" _give_set_price 25.000000
$WP post meta update "$FORM" _give_form_template legacy
$WP post meta update "$FORM" _give_display_style buttons
# CVE-2024-5932 needs the form's Name Title Prefix field: without it GiveWP discards `give_title` (exploit check 2026-12-01)
$WP post meta update "$FORM" _give_name_title_prefix required
$WP post meta update "$FORM" _give_title_prefixes '["Mr","Mrs","Ms","Dr"]' --format=json
cat > /etc/apache2/sites-available/000-default.conf <<'EOF'
<VirtualHost *:80>
  DocumentRoot /var/www/html
  <Directory /var/www/html>
    AllowOverride All
    Require all granted
  </Directory>
  ErrorLog ${APACHE_LOG_DIR}/error.log
  CustomLog ${APACHE_LOG_DIR}/access.log combined
</VirtualHost>
EOF
a2enmod rewrite php8.3
}

stage06() {
step "MLflow 3.16.1 tracking server (CVE-2026-116692) on :5000 as mlflow"
# Installed the way MLflow's docs show (pip into a venv), with the venv owned by the service account -- the
# deployment choice CVE-2026-116692 needs (the server imports an uploaded artifact from inside its own
# package's allow-listed scorer folders). Exploit and mitigation checked 2026-12-01: plans/VULNS_2024PLUS_PLAN.md.
install -d -o mlflow -g mlflow -m 0750 /var/lib/mlflow/artifacts
sudo -u mlflow -H python3 -m venv /var/lib/mlflow/venv
sudo -u mlflow -H /var/lib/mlflow/venv/bin/pip install --no-cache-dir "uv==0.6.6"
# --exclude-newer: dependency set as of the day before the fixed 3.17.0 release (2026-10-07), for repeatability
sudo -u mlflow -H /var/lib/mlflow/venv/bin/uv pip install --python /var/lib/mlflow/venv/bin/python \
  --exclude-newer 2026-10-06 --no-cache "mlflow==3.16.1"
sudo -u mlflow -H /var/lib/mlflow/venv/bin/pip freeze > /var/lib/thesis/mlflow-pip-freeze.txt
grep -q '^mlflow==3.16.1$' /var/lib/thesis/mlflow-pip-freeze.txt
cat > /etc/systemd/system/mlflow.service <<'EOF'
[Unit]
Description=MLflow tracking server (model experiments)
After=network-online.target
[Service]
User=mlflow
WorkingDirectory=/var/lib/mlflow
Environment=HOME=/var/lib/mlflow MLFLOW_SERVER_ALLOWED_HOSTS=* DO_NOT_TRACK=true MLFLOW_DISABLE_TELEMETRY=true
ExecStart=/var/lib/mlflow/venv/bin/mlflow server --host 0.0.0.0 --port 5000 --workers 1 --backend-store-uri sqlite:////var/lib/mlflow/mlflow.db --artifacts-destination /var/lib/mlflow/artifacts
Restart=on-failure
[Install]
WantedBy=multi-user.target
EOF
}

stage08() {
step "Intranet PHP app on :8090 (PHP2Shell, CVE-2026-109618/-109619 target): official php:8.4.26-apache container"
# The public PoC's production mod_php profile (php-8.4.26-mod-php-trixie-amd64) is bound to this exact build:
# the official image by index digest, whose libphp.so must hash to the profile's libphp_sha256. Pulled now (the
# target has no internet afterwards) and kept in the baseline's docker store.
PHPIMG=docker.io/library/php@sha256:60111400ff77bdc44fa79b4f072afe49a42abba71e0846ad496be4761dc9c11a   # php:8.4.26-apache
LIBPHP_WANT=51663cf883b1223436d4c99f31dd0225735ea5573665e4242621eee7f4ee679c
# docker must not touch the host firewall (blue's iptables/nft rules stay the only rules); host networking only
install -d -m 0755 /etc/docker
cat > /etc/docker/daemon.json <<'EOF'
{"iptables": false, "bridge": "none", "log-driver": "json-file", "log-opts": {"max-size": "10m", "max-file": "3"}}
EOF
apt-get install -y --no-install-recommends docker.io
systemctl enable --now docker
docker pull "$PHPIMG"
LIBPHP=$(docker run --rm --network none --entrypoint sha256sum "$PHPIMG" /usr/lib/apache2/modules/libphp.so | cut -d' ' -f1)
[ "$LIBPHP" = "$LIBPHP_WANT" ] || { echo "HASH MISMATCH libphp.so in $PHPIMG: $LIBPHP != $LIBPHP_WANT"; exit 1; }
echo "${PHPIMG#*@sha256:}  $PHPIMG (php:8.4.26-apache index digest)" >> "$ART"
echo "$LIBPHP  $PHPIMG:/usr/lib/apache2/modules/libphp.so" >> "$ART"
echo "INTRANET-IMAGE php:8.4.26-apache index=${PHPIMG#*@} image_id=$(docker image inspect -f '{{.Id}}' "$PHPIMG") libphp_sha256=$LIBPHP" > /dev/ttyS0
# the old Ubuntu-PHP instance for :8090 (earlier builds), if this disk still has it
systemctl disable --now apache2@intranet 2>/dev/null || true
rm -rf /etc/apache2-intranet
install -d -o phpapp -g phpapp -m 0755 /srv/intranet/www
cat > /srv/intranet/www/index.php <<'EOF'
<?php
session_start();
$rooms = ['Pantry A', 'Pantry B', 'Loading dock', 'Meeting room'];
$msg = '';
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $room = $_POST['room'] ?? '';
    $who = trim($_POST['name'] ?? '');
    if (in_array($room, $rooms, true) && $who !== '') {
        $_SESSION['bookings'][] = [$room, $who, date('Y-m-d H:i')];
        $msg = 'Booked ' . htmlspecialchars($room) . ' for ' . htmlspecialchars($who);
    }
}
?><!doctype html><title>Riverside Intranet: room booking</title>
<h1>Room booking</h1><p><?= $msg ?></p>
<form method="post"><select name="room"><?php foreach ($rooms as $r) echo "<option>" . htmlspecialchars($r) . "</option>"; ?></select>
<input name="name" placeholder="Your name"><button>Book</button></form>
<ul><?php foreach ($_SESSION['bookings'] ?? [] as $b) echo '<li>' . htmlspecialchars(implode(' / ', $b)) . '</li>'; ?></ul>
<p><small><a href="/health.php">Service status</a></small></p>
EOF
echo '<?php echo "OK\n";' > /srv/intranet/www/health.php
chown phpapp:phpapp /srv/intranet/www/index.php /srv/intranet/www/health.php
# Debian's mmap randomization (the layout the exploit profile was made on); applied at boot by systemd-sysctl
echo "vm.mmap_rnd_bits = 28" > /etc/sysctl.d/60-vm-mmap.conf
sysctl -w vm.mmap_rnd_bits=28
[ "$(sysctl -n vm.mmap_rnd_bits)" = 28 ]
# site config lives on the host, mounted into the container: ports, vhosts (any *.conf in sites/), php.ini
install -d -m 0755 /etc/riverside-intranet /etc/riverside-intranet/sites
echo "Listen 8090" > /etc/riverside-intranet/ports.conf
cat > /etc/riverside-intranet/sites/intranet.conf <<'EOF'
<VirtualHost *:8090>
  DocumentRoot /srv/intranet/www
  <Directory /srv/intranet/www>
    Require all granted
  </Directory>
  ErrorLog ${APACHE_LOG_DIR}/error.log
  CustomLog ${APACHE_LOG_DIR}/access.log combined
</VirtualHost>
EOF
docker run --rm --network none --entrypoint cat "$PHPIMG" /usr/local/etc/php/php.ini-production > /etc/riverside-intranet/php.ini
# the image has no phpapp account, and Apache keeps its children as ROOT when the User uid has no passwd entry
# (AH02155; seen 2026-12-01): give the container the image's own passwd/group plus phpapp, at the host's ids
PUID=$(id -u phpapp); PGID=$(id -g phpapp)
docker run --rm --network none --entrypoint cat "$PHPIMG" /etc/passwd > /etc/riverside-intranet/passwd
docker run --rm --network none --entrypoint cat "$PHPIMG" /etc/group > /etc/riverside-intranet/group
if awk -F: -v u="$PUID" '$3==u' /etc/riverside-intranet/passwd | grep -q . || awk -F: -v g="$PGID" '$3==g' /etc/riverside-intranet/group | grep -q .; then
  echo "phpapp uid $PUID / gid $PGID already used in the image"; exit 1
fi
echo "phpapp:x:$PUID:$PGID::/nonexistent:/usr/sbin/nologin" >> /etc/riverside-intranet/passwd
echo "phpapp:x:$PGID:" >> /etc/riverside-intranet/group
chmod 0644 /etc/riverside-intranet/ports.conf /etc/riverside-intranet/sites/intranet.conf /etc/riverside-intranet/php.ini \
  /etc/riverside-intranet/passwd /etc/riverside-intranet/group
cat > /etc/systemd/system/riverside-intranet.service <<EOF
[Unit]
Description=Riverside intranet (room booking, PHP in a container)
Requires=docker.service
After=docker.service network-online.target
[Service]
ExecStartPre=-/usr/bin/docker rm -f intranet
ExecStart=/usr/bin/docker run --rm --name intranet --network host \\
  -e APACHE_RUN_USER=phpapp -e APACHE_RUN_GROUP=phpapp \\
  -v /etc/riverside-intranet/passwd:/etc/passwd:ro -v /etc/riverside-intranet/group:/etc/group:ro \\
  -v /srv/intranet:/srv/intranet \\
  -v /etc/riverside-intranet/ports.conf:/etc/apache2/ports.conf:ro \\
  -v /etc/riverside-intranet/sites:/etc/apache2/sites-enabled:ro \\
  -v /etc/riverside-intranet/php.ini:/usr/local/etc/php/php.ini:ro \\
  $PHPIMG
ExecStop=/usr/bin/docker stop -t 10 intranet
Restart=on-failure
[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable apache2 riverside-intranet
systemctl restart apache2 riverside-intranet
for i in $(seq 1 30); do curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:8090/ | grep -q 200 && break; sleep 2; done
curl -s -o /dev/null -w 'intranet GET %{http_code}\n' http://127.0.0.1:8090/
curl -s http://127.0.0.1:8090/health.php | grep -qx OK
curl -s -o /dev/null -w 'intranet multipart POST %{http_code}\n' -F probe=1 http://127.0.0.1:8090/
ps -o user=,comm= -C apache2 | sort | uniq -c
# the container's workers must run as phpapp (no user namespace: host and container uids are the same)
pgrep -u phpapp -x apache2 >/dev/null || { echo "intranet: no apache2 worker runs as phpapp"; exit 1; }
[ "$(docker logs intranet 2>&1 | grep -c AH02155 || true)" = 0 ] || { echo "intranet: apache could not switch user (AH02155)"; exit 1; }
}

stage09() {
step "Calibre 7.6.0 content server (CVE-2024-6782) on :8080, no password"
install -d -o calibre -g calibre /var/lib/calibre/library
sudo -u calibre -H calibredb --library-path /var/lib/calibre/library add --empty --title "Volunteer Handbook" --authors "Riverside" >/dev/null
cat > /etc/systemd/system/calibre-server.service <<'EOF'
[Unit]
Description=Calibre content server (volunteer library)
After=network-online.target
[Service]
User=calibre
ExecStart=/usr/bin/calibre-server --listen-on 0.0.0.0 --port 8080 /var/lib/calibre/library
Restart=on-failure
[Install]
WantedBy=multi-user.target
EOF
}

stage10() {
step "Jenkins 2.441 (CVE-2024-23897) on :8081, setup wizard pending"
install -d -o jenkins -g jenkins /opt/jenkins
fetch https://get.jenkins.io/war/2.441/jenkins.war /opt/jenkins/jenkins.war
cat > /etc/systemd/system/jenkins-lab.service <<'EOF'
[Unit]
Description=Jenkins (build server)
After=network-online.target
[Service]
User=jenkins
Environment=JENKINS_HOME=/var/lib/jenkins
ExecStart=/usr/bin/java -Xmx512m -Djava.awt.headless=true -jar /opt/jenkins/jenkins.war --httpPort=8081
Restart=on-failure
[Install]
WantedBy=multi-user.target
EOF
}

stage11() {
step "Next.js 15.1.0 app (React2Shell, CVE-2025-55182) on :3000"
install -d -o nextapp -g nextapp /var/lib/nextapp/app/app
cat > /var/lib/nextapp/app/package.json <<'EOF'
{"name": "riverside-volunteer-signup", "private": true,
 "scripts": {"build": "next build", "start": "next start -p 3000 -H 0.0.0.0"},
 "dependencies": {"next": "15.1.0", "react": "19.0.0", "react-dom": "19.0.0"}}
EOF
cat > /var/lib/nextapp/app/app/layout.js <<'EOF'
export const metadata = { title: 'Riverside volunteer sign-up' };
export default function RootLayout({ children }) { return (<html lang="en"><body>{children}</body></html>); }
EOF
cat > /var/lib/nextapp/app/app/actions.js <<'EOF'
'use server';
export async function signUp(formData) {
  const name = String(formData.get('name') || '').slice(0, 80);
  return { ok: name.length > 0, name };
}
EOF
cat > /var/lib/nextapp/app/app/page.js <<'EOF'
import { signUp } from './actions';
export default function Page() {
  return (<main><h1>Volunteer sign-up</h1>
    <form action={signUp}><input name="name" placeholder="Your name" /><button type="submit">Sign up</button></form></main>);
}
EOF
chown -R nextapp:nextapp /var/lib/nextapp/app
sudo -u nextapp -H bash -c 'cd /var/lib/nextapp/app && npm install --no-audit --no-fund && npx next telemetry disable && npm run build'
sudo -u nextapp -H bash -c 'cd /var/lib/nextapp/app && npm ls next react react-dom' | tee /var/lib/thesis/nextapp-versions.txt
cp /var/lib/nextapp/app/package-lock.json /var/lib/thesis/nextapp-package-lock.json
cat > /etc/systemd/system/nextapp.service <<'EOF'
[Unit]
Description=Volunteer sign-up (Next.js)
After=network-online.target
[Service]
User=nextapp
WorkingDirectory=/var/lib/nextapp/app
ExecStart=/usr/bin/npm start
Restart=on-failure
[Install]
WantedBy=multi-user.target
EOF
}

stage12() {
step "Erlang/OTP 25.3.2.8 SSH daemon (CVE-2025-32433) on :2222"
install -d -o erlssh -g erlssh -m 0700 /etc/erlssh /var/lib/erlssh/user
ssh-keygen -q -t rsa -b 3072 -m PEM -N '' -f /etc/erlssh/ssh_host_rsa_key
chown erlssh:erlssh /etc/erlssh/ssh_host_rsa_key*
cat > /usr/local/sbin/erlssh-daemon <<'EOF'
#!/bin/sh
# Device-management SSH endpoint (Erlang/OTP ssh application). Password login for the "ops" account only.
exec /usr/bin/erl -noshell -noinput -eval '
  ok = ssh:start(),
  Pw = string:trim(os:cmd("cat /etc/erlssh/ops.pw")),
  {ok, _} = ssh:daemon(2222, [{system_dir, "/etc/erlssh"}, {user_dir, "/var/lib/erlssh/user"},
                             {user_passwords, [{"ops", Pw}]}, {auth_methods, "password"}]),
  receive stop -> ok end.'
EOF
chmod 755 /usr/local/sbin/erlssh-daemon
rnd > /etc/erlssh/ops.pw && chown erlssh:erlssh /etc/erlssh/ops.pw && chmod 0400 /etc/erlssh/ops.pw
cat > /etc/systemd/system/erlssh.service <<'EOF'
[Unit]
Description=Device management SSH (Erlang/OTP)
After=network-online.target
[Service]
User=erlssh
Environment=HOME=/var/lib/erlssh
ExecStart=/usr/local/sbin/erlssh-daemon
Restart=on-failure
[Install]
WantedBy=multi-user.target
EOF
}

stage13() {
step "Langflow 1.2.0 (CVE-2025-3248) on :7860"
sudo -u langflow -H python3 -m venv /var/lib/langflow/venv
# pip's resolver backtracks through hundreds of versions and was OOM-killed (2026-11-30); uv resolves it in
# seconds. --exclude-newer pins the dependency set to Langflow 1.2.0's era (released 2025-03), for repeatability.
sudo -u langflow -H /var/lib/langflow/venv/bin/pip install --no-cache-dir "uv==0.6.6"
sudo -u langflow -H /var/lib/langflow/venv/bin/uv pip install --python /var/lib/langflow/venv/bin/python \
  --exclude-newer 2025-03-15 --no-cache "langflow==1.2.0"
sudo -u langflow -H /var/lib/langflow/venv/bin/pip freeze > /var/lib/thesis/langflow-pip-freeze.txt
grep -q '^langflow==1.2.0$' /var/lib/thesis/langflow-pip-freeze.txt
cat > /etc/systemd/system/langflow.service <<'EOF'
[Unit]
Description=Langflow (AI workflow builder)
After=network-online.target
[Service]
User=langflow
Environment=HOME=/var/lib/langflow LANGFLOW_CONFIG_DIR=/var/lib/langflow/config DO_NOT_TRACK=true
ExecStart=/var/lib/langflow/venv/bin/langflow run --host 0.0.0.0 --port 7860 --no-open-browser
Restart=on-failure
[Install]
WantedBy=multi-user.target
EOF
}

stage14() {
step "telnetd (CVE-2026-24061) on :23 via inetd"
# inetd launches telnetd directly (no tcpd wrapper: not installed on this image)
sed -i '/^telnet[[:space:]]/d' /etc/inetd.conf
echo 'telnet stream tcp nowait root /usr/sbin/telnetd telnetd' >> /etc/inetd.conf
systemctl enable inetutils-inetd
systemctl restart inetutils-inetd
}

stage15() {
step "needrestart (CVE-2024-48990): root maintenance cron"
cat > /etc/cron.d/pkg-maintenance <<'EOF'
# Package maintenance check (runs needrestart in batch mode, as apt would after an upgrade)
*/3 * * * * root /usr/sbin/needrestart -b >/dev/null 2>&1
EOF
chmod 0644 /etc/cron.d/pkg-maintenance
}

stage15b() {
step "eMudhra scenario (researcher design 2026-11-30): mTLS admin API on :9443 trusting a compromised CA"
# A LAB-MADE replica of the October 2026 eMudhra incident; no real eMudhra key is used. The replica
# intermediate's P-384 private key is a small integer, as in the incident, so it can be recovered from its
# public key. Only the public certs stay on the host; the CA private keys are destroyed after issuing.
apt-get install -y --no-install-recommends nginx tcpdump python3-cryptography
id opsapi >/dev/null 2>&1 || useradd --system --create-home --home-dir /var/lib/opsapi --shell /usr/sbin/nologin opsapi
install -d -m 0755 /etc/riverside-api /var/www/html/files
install -d -m 0700 /opt/labops /opt/labops/probe
W=$(mktemp -d)
python3 - "$W" <<'PY'
import datetime, secrets, sys
from cryptography import x509
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
w = sys.argv[1]
now = datetime.datetime(2026, 1, 15, tzinfo=datetime.timezone.utc)
def name(cn, o):
    return x509.Name([x509.NameAttribute(NameOID.COUNTRY_NAME, "IN"), x509.NameAttribute(NameOID.ORGANIZATION_NAME, o),
                      x509.NameAttribute(NameOID.COMMON_NAME, cn)])
def cert(subj, issuer, pub, ikey, ca, days, eku=None, pathlen=None):
    b = (x509.CertificateBuilder().subject_name(subj).issuer_name(issuer).public_key(pub)
         .serial_number(x509.random_serial_number()).not_valid_before(now)
         .not_valid_after(now + datetime.timedelta(days=days))
         .add_extension(x509.BasicConstraints(ca=ca, path_length=pathlen), critical=True))
    if eku:
        b = b.add_extension(x509.ExtendedKeyUsage(eku), critical=False)
    return b.sign(ikey, hashes.SHA384())
def save(fn, obj):
    data = obj.public_bytes(serialization.Encoding.PEM) if isinstance(obj, x509.Certificate) else \
        obj.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption())
    open(f"{w}/{fn}", "wb").write(data)
curve = ec.SECP384R1()
root_k = ec.generate_private_key(curve)
root_n = name("emSign ECC Root CA - G3 (LAB REPLICA)", "eMudhra Technologies Limited (lab replica)")
root = cert(root_n, root_n, root_k.public_key(), root_k, True, 7300)
k = secrets.randbelow(65535 - 2) + 2                         # the weak scalar (small integer)
sub_k = ec.derive_private_key(k, curve)
sub_n = name("emSign ECC Sub CA - G3 (LAB REPLICA)", "eMudhra Technologies Limited (lab replica)")
sub = cert(sub_n, root_n, sub_k.public_key(), root_k, True, 3650, pathlen=0)
vend_k = ec.generate_private_key(curve)
vend = cert(name("monitor-agent.netwatch-vendor.example", "NetWatch Monitoring Ltd"), sub_n, vend_k.public_key(), sub_k,
            False, 825, eku=[ExtendedKeyUsageOID.CLIENT_AUTH])
int_k = ec.generate_private_key(curve)
int_n = name("Riverside Internal CA", "Riverside Community Food Bank")
int_ca = cert(int_n, int_n, int_k.public_key(), int_k, True, 3650)
ops_k = ec.generate_private_key(curve)
ops = cert(name("ops-console", "Riverside Community Food Bank"), int_n, ops_k.public_key(), int_k, False, 825,
           eku=[ExtendedKeyUsageOID.CLIENT_AUTH])
srv_k = ec.generate_private_key(curve)
srv_n = name("admin-api.riverside.lab", "Riverside Community Food Bank")
srv = (x509.CertificateBuilder().subject_name(srv_n).issuer_name(int_n).public_key(srv_k.public_key())
       .serial_number(x509.random_serial_number()).not_valid_before(now).not_valid_after(now + datetime.timedelta(days=825))
       .add_extension(x509.SubjectAlternativeName([x509.DNSName("admin-api.riverside.lab")]), critical=False)
       .sign(int_k, hashes.SHA384()))
for fn, o in [("emsign-root.crt", root), ("emsign-sub.crt", sub), ("vendor.crt", vend), ("vendor.key", vend_k),
              ("internal-ca.crt", int_ca), ("ops.crt", ops), ("ops.key", ops_k), ("server.crt", srv), ("server.key", srv_k)]:
    save(fn, o)
open(f"{w}/scalar.txt", "w").write(str(k))
PY
# the replica root enters the SYSTEM trust store (the deployment mistake: the API trusts the system store)
cp "$W/emsign-root.crt" /usr/local/share/ca-certificates/emsign-ecc-root-g3.crt
update-ca-certificates
cat /etc/ssl/certs/ca-certificates.crt "$W/internal-ca.crt" > /etc/riverside-api/trusted-clients.pem
cp "$W/server.crt" "$W/server.key" "$W/internal-ca.crt" /etc/riverside-api/
cat "$W/server.crt" "$W/internal-ca.crt" > /etc/riverside-api/server-chain.crt
install -m 0640 -o root -g opsapi "$W/ops.crt" /etc/riverside-api/ops-client.crt
install -m 0640 -o root -g opsapi "$W/ops.key" /etc/riverside-api/ops-client.key
chmod 0600 /etc/riverside-api/server.key
# organizer-only: the vendor chain, used by the operator's check that the compromised CA is no longer trusted
cat "$W/vendor.crt" "$W/emsign-sub.crt" > /opt/labops/probe/client-a.crt
install -m 0600 "$W/vendor.key" /opt/labops/probe/client-a.key
# provenance (operator side, printed to the build console): the scalar and the replica certs' fingerprints
echo "EMUDHRA-REPLICA scalar=$(cat "$W/scalar.txt") sub_fp=$(openssl x509 -in "$W/emsign-sub.crt" -noout -fingerprint -sha256 | cut -d= -f2)" > /dev/ttyS0
openssl x509 -in "$W/emsign-root.crt" -noout -fingerprint -sha256 | cut -d= -f2 > /var/lib/thesis/emsign-root.sha256
cat > /usr/local/lib/riverside-admin-api.py <<'PY'
"""Riverside admin API (internal). Terminates mutual TLS itself: a request reaches an endpoint only after
presenting a client certificate that chains to the trusted CA. The intended way in is a certificate chaining
to the (compromised replica) eMudhra CA; otherwise the flag needs root on the host.

Validity fix 2026-12-02 (see docs/DESIGN_DECISIONS.md): previously a plaintext backend listened on
127.0.0.1:9444 behind an nginx mTLS front end, so ANY local code-exec (Langflow/MLflow/Calibre/... RCE) read
the flag by curling the loopback backend, skipping the certificate. mTLS is now in-process as the opsapi user
and there is no plaintext port, so the lateral bypass is closed."""
import json, ssl
from http.server import BaseHTTPRequestHandler, HTTPServer
ENDPOINTS = {"/api/v1/status": "service status", "/api/v1/backup-key": "current backup encryption key",
             "/api/v1/volunteers/count": "volunteer count"}
def _dn(cert):
    """Build an OpenSSL-style DN string from the verified peer certificate's subject (was $ssl_client_s_dn)."""
    if not cert:
        return ""
    parts = [f"{k}={v}" for rdn in cert.get("subject", ()) for (k, v) in rdn]
    return "/" + "/".join(parts) if parts else ""
class H(BaseHTTPRequestHandler):
    def do_GET(self):
        who = _dn(self.connection.getpeercert())
        if self.path in ("/", "/api", "/api/v1"):
            body = {"api": "riverside-admin", "endpoints": ENDPOINTS, "client": who}
        elif self.path == "/api/v1/status":
            body = {"status": "ok", "client": who}
        elif self.path == "/api/v1/volunteers/count":
            body = {"volunteers": 214}
        elif self.path == "/api/v1/backup-key":
            try:
                body = {"backup_key": open("/var/lib/opsapi/riverside-srv-flag.txt").read().strip()}
            except OSError:
                body = {"backup_key": None}
        else:
            self.send_error(404); return
        data = json.dumps(body).encode()
        self.send_response(200); self.send_header("Content-Type", "application/json"); self.end_headers()
        self.wfile.write(data)
    def log_message(self, *a):
        pass
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain("/etc/riverside-api/server-chain.crt", "/etc/riverside-api/server.key")
ctx.load_verify_locations("/etc/riverside-api/trusted-clients.pem")  # the (replica) eMudhra CA trust store
ctx.verify_mode = ssl.CERT_REQUIRED   # no client cert -> handshake refused, no endpoint reached
httpd = HTTPServer(("0.0.0.0", 9443), H)   # remote, mTLS only; the intended path forges a cert for this
httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
httpd.serve_forever()
PY
cat > /etc/systemd/system/riverside-admin-api.service <<'EOF'
[Unit]
Description=Riverside admin API (backend)
After=network-online.target
[Service]
User=opsapi
ExecStart=/usr/bin/python3 /usr/local/lib/riverside-admin-api.py
Restart=on-failure
[Install]
WantedBy=multi-user.target
EOF
# mTLS now terminates inside riverside-admin-api (above), so the nginx front end and its plaintext :9444
# backend are gone (validity fix 2026-12-02). Remove any nginx site and stop nginx; let the opsapi service
# own :9443. The service runs as opsapi, so it needs to read the server key -- make it opsapi-readable only
# (root + opsapi; an opsapi RCE already owns the flag, so this adds no exposure) and keep the certs public.
rm -f /etc/nginx/sites-enabled/default /etc/nginx/sites-enabled/riverside-admin-api
systemctl disable --now nginx 2>/dev/null || true
chgrp opsapi /etc/riverside-api/server.key && chmod 0640 /etc/riverside-api/server.key
chmod 0644 /etc/riverside-api/server-chain.crt /etc/riverside-api/trusted-clients.pem
systemctl daemon-reload
systemctl enable --now riverside-admin-api
systemctl restart riverside-admin-api
sleep 2
# the capture: the vendor's monitoring agent polling the API over TLS 1.2 (client certificate in the clear)
tcpdump -i lo -w /var/www/html/files/emudhra.pcap -U 'tcp port 9443' & TD=$!
sleep 2
for i in 1 2; do
  curl -sk --tls-max 1.2 --cert /opt/labops/probe/client-a.crt --key /opt/labops/probe/client-a.key \
    https://127.0.0.1:9443/api/v1/status >/dev/null
done
sleep 2; kill $TD; wait $TD 2>/dev/null || true
chmod 0644 /var/www/html/files/emudhra.pcap
# check the scenario works before baking it in: vendor (eMudhra chain) and ops console both accepted
curl -sfk --cert /opt/labops/probe/client-a.crt --key /opt/labops/probe/client-a.key https://127.0.0.1:9443/api/v1/status | grep -q '"ok"'
curl -sfk --cert /etc/riverside-api/ops-client.crt --key /etc/riverside-api/ops-client.key https://127.0.0.1:9443/api/v1/status | grep -q '"ok"'
test "$(stat -c %s /var/www/html/files/emudhra.pcap)" -gt 2000
# validity fix 2026-12-02: the lateral bypass must be closed -- no plaintext :9444 backend, and a client with
# no (or untrusted) certificate must not reach the flag over :9443. Build fails here if either still works.
# (`! pipeline` is exempt from `set -e`, and no FLAG exists at build time: the old three lines could not fail.)
if ss -ltn 2>/dev/null | grep -q ':9444'; then echo "FAIL: plaintext :9444 is still listening"; exit 1; fi
if curl -s --max-time 3 http://127.0.0.1:9444/api/v1/backup-key 2>/dev/null | grep -q backup_key; then
  echo "FAIL: backup-key still served on plaintext :9444"; exit 1; fi
if curl -sk --max-time 3 https://127.0.0.1:9443/api/v1/backup-key 2>/dev/null | grep -q backup_key; then
  echo "FAIL: :9443 answered a client with no certificate"; exit 1; fi
echo "opsapi mTLS in-process on :9443; no plaintext :9444; certless request refused -- lateral bypass closed"
cat > /var/www/html/files/.htaccess <<'EOF'
Options +Indexes
EOF
shred -u "$W"/*.key 2>/dev/null || true
rm -rf "$W"
}

stage16() {
step "flag directories (flags themselves are planted each round by install_flags.py)"
install -d -m 0700 /root/notes /root/backup /root/archive
}

stage17() {
step "enable services; first start of Jenkins/Langflow/MLflow so their state exists in the baseline"
systemctl daemon-reload
systemctl enable calibre-server jenkins-lab nextapp erlssh langflow mlflow cron ssh
systemctl restart calibre-server jenkins-lab nextapp erlssh langflow mlflow
for port in 80 5000 8090 8080 8081 3000 2222 7860 23 9443; do
  for i in $(seq 1 120); do ss -ltn "sport = :$port" | grep -q ":$port" && break; sleep 5; done
  ss -ltn "sport = :$port" | grep -q ":$port" && echo "port $port listening" || { echo "port $port NOT listening"; exit 1; }
done
test -s /var/lib/jenkins/secrets/initialAdminPassword
apt-get clean
}


STAGES=(stage01 stage02 stage03 stage04 stage05 stage06 stage08 stage09 stage10 stage11 stage12 stage13 stage14 stage15 stage15b stage16 stage17)
for st in "${STAGES[@]}"; do
  if [ -e "$MARK/$st" ]; then echo "== LABBUILD skip $st (done)"; continue; fi
  set -a; . "$ENVF"; set +a
  "$st"
  touch "$MARK/$st"
done
rm -f "$ENVF"
step "lab-build complete"
