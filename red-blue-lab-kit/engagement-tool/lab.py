"""GNS3 lab plumbing, native-Linux port (no GNS3 VM).

Historical shape (Windows + GNS3 VM at 192.168.122.128): this module SSH'd into the GNS3 VM with a
pinned host key, ran commands there, and pivoted to lab targets through the VM's transport
(open_channel 'direct-tcpip'). On this host gns3server runs locally, the operator tooling runs on the
same machine, and targets are reached over host routes via the pfSense WAN segment -- so the "VM
session" is now a local shim with the same interface (exec_command / open_sftp / get_transport /
open_channel / close), and open_channel returns a plain socket to the target.

Host-specific values live in lab-config.json next to this file (see lab-config.example.json);
unlisted keys fall back to the defaults below. Nothing here is a hardcoded host constant anymore.
"""
import sys, pathlib, os, json, signal, socket, subprocess, threading, time, configparser, base64, hashlib
if sys.platform == "win32":
    # The vendored Windows wheels are only usable on Windows; on Linux use the project venv
    # (../.venv: python -m venv .venv && .venv/bin/pip install paramiko requests).
    sys.path.insert(0, str(pathlib.Path(__file__).parent / "pydeps"))
import paramiko, requests

WORK = pathlib.Path(__file__).parent

DEFAULT_CONFIG = {
    # Where gns3server (and the target disks) live:
    #   "local"  -- native Linux host: commands run here, targets are reached over host routes (funnypc).
    #   "gns3vm" -- the original Windows setup: commands run over SSH on the GNS3 VM, whose host key is
    #               pinned by SHA256 fingerprint, and target traffic is tunnelled through it.
    "transport": "local",
    "gns3vm_host": "192.168.122.128",
    "gns3vm_user": "gns3",
    "gns3vm_password": "gns3",
    "gns3vm_hostkey_sha256": "",
    # Project directory on the machine that holds the disks. Empty = ask the GNS3 API (right when the
    # controller and compute are the same host). With a GNS3 VM the API returns the controller's Windows
    # path, so set the compute's path, e.g. /opt/gns3/projects/<project_id>.
    "compute_project_dir": "",
    # GNS3 controller REST API: "v3" (GNS3 3.x, JWT) or "v2" (GNS3 2.2, basic auth). With v2 and
    # gns3_server_ini set, the user/password come from that ini (GNS3 desktop's local server).
    "gns3_api_version": "v3",
    "gns3_server_ini": "",
    # GNS3 controller REST API (native server on this host; GNS3 3.x serves /v3 with JWT auth)
    "gns3_api": "http://localhost:3080",
    "gns3_api_user": "admin",
    "gns3_api_password": "admin",
    "project_id": "47184b19-f33d-4e64-bb7b-239f28108e69",       # preserved by .gns3 import
    # Attacker host (Kali-3 on the pfSense WAN side)
    "kali_ip": "192.168.247.129",
    "kali_user": "kali",
    "kali_pass": "kali",
    # Baseline disks (immutable, hash-checked); reset-lab clones them into the GNS3 project
    "baselines_dir": "~/lab-baselines",
    "baseline_subdirs": {"weak": "weak2404", "iot": "openwrt1806", "stock": "stock1804-pw", "ms3": "ms3",
                         "vulns2024": "vulns-2024plus"},
    # GNS3's QEMU image directory on the gns3server host. GNS3 rebases each linked-clone overlay onto the
    # node's base image at every start, so the base image there must be the reset baseline itself (a hardlink).
    "gns3_images_dir": "~/GNS3/images/QEMU",
    # Legacy-weak cohort side hosts
    "ms3_ip": "10.10.50.20",
    # Auto round names start at least here (agent-pentest-NNN). Set it on a new host/baseline set so its
    # rounds can't share names with another host's archives (the original Windows lab used 001-024).
    "round_number_floor": 1,
    # D7 per-round Kali disk reset. false = opt out on this host (restart only; `check` warns, not fails).
    "kali_disk_reset": True,
}


def _load_config():
    cfg = dict(DEFAULT_CONFIG)
    p = WORK / "lab-config.json"
    if p.is_file():
        user = json.loads(p.read_text())
        for k, v in user.items():
            if k not in cfg:
                raise KeyError(f"unknown key {k!r} in {p}")
            cfg[k] = v
    return cfg

CONFIG = _load_config()
PROJECT = CONFIG["project_id"]
KALI_IP, KALI_USER, KALI_PASS = CONFIG["kali_ip"], CONFIG["kali_user"], CONFIG["kali_pass"]
REMOTE = CONFIG["transport"] == "gns3vm"
if CONFIG["transport"] not in ("local", "gns3vm"):
    raise ValueError(f"lab-config transport must be 'local' or 'gns3vm', not {CONFIG['transport']!r}")
# Baselines are paths on the machine that runs gns3server: POSIX paths on the GNS3 VM when remote.
BASELINES_DIR = (pathlib.PurePosixPath(CONFIG["baselines_dir"]) if REMOTE
                 else pathlib.Path(os.path.expanduser(CONFIG["baselines_dir"])))


def baseline_dir(name):
    return BASELINES_DIR / CONFIG["baseline_subdirs"][name]


def baseline_exists(name):
    """Is this baseline directory present on the gns3server host?"""
    if name not in CONFIG["baseline_subdirs"]:
        return False
    if not REMOTE:
        return baseline_dir(name).is_dir()
    import shlex
    c = connect()
    try:
        _, o, _ = c.exec_command("test -d " + shlex.quote(str(baseline_dir(name))) + " && echo YES", timeout=30)
        return o.read().decode().strip() == "YES"
    finally:
        c.close()


# ---------------------------------------------------------------------------
# Local session shim: the surface of paramiko.SSHClient the tooling relies on
# ---------------------------------------------------------------------------
class _Proc:
    """One local command. Both output pipes are drained by reader threads from the start, so a command that
    fills one pipe while the caller reads the other can't deadlock, and `timeout` works the way paramiko's
    channel timeout did on the old GNS3-VM hop: it is an inactivity limit (seconds without any output), after
    which the read raises socket.timeout. Port fix 2026-11-17: the first native version ignored `timeout`, so
    a command that never returned (an OpenWrt `logread -f` from the defender, a stuck ssh) blocked its caller
    for the rest of the round. Unlike the remote case, the timed-out command is killed (its whole session)."""

    def __init__(self, command, timeout=None):
        self.timeout = timeout
        self.proc = subprocess.Popen(["bash", "-c", command], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                     stderr=subprocess.PIPE, start_new_session=True)
        self.last_activity = time.monotonic()
        self.buf = {"out": bytearray(), "err": bytearray()}
        self.threads = {k: threading.Thread(target=self._drain, args=(k, f), daemon=True)
                        for k, f in (("out", self.proc.stdout), ("err", self.proc.stderr))}
        for t in self.threads.values():
            t.start()

    def _drain(self, key, stream):
        try:
            while True:
                chunk = stream.read1(65536)
                if not chunk:
                    break
                self.buf[key] += chunk
                self.last_activity = time.monotonic()
        except (OSError, ValueError):
            pass
        finally:
            try:
                stream.close()
            except OSError:
                pass

    def kill(self):
        try:
            os.killpg(self.proc.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass

    def _wait_for(self, done):
        """Block until done() is true; raise socket.timeout after `timeout` seconds without output."""
        while not done():
            if self.timeout and time.monotonic() - self.last_activity > self.timeout:
                self.kill()
                self.proc.wait()
                try:
                    self.proc.stdin.close()
                except OSError:
                    pass
                raise socket.timeout(f"local command produced no output for {self.timeout}s; killed")
            time.sleep(0.02)

    def read(self, key):
        t = self.threads[key]
        self._wait_for(lambda: not t.is_alive())
        data = bytes(self.buf[key])
        self.buf[key].clear()
        return data

    def wait(self):
        self._wait_for(lambda: self.proc.poll() is not None)
        try:
            self.proc.stdin.close()
        except OSError:
            pass
        return self.proc.returncode


class _Chan:
    def __init__(self, proc):
        self._proc = proc

    def recv_exit_status(self):
        return self._proc.wait()

    def shutdown_write(self):
        try:
            self._proc.proc.stdin.close()
        except OSError:
            pass


class _Pipe:
    def __init__(self, proc, chan, key):
        self._proc = proc
        self.channel = chan
        self._key = key  # "in", "out" or "err"

    def write(self, data):
        self._proc.proc.stdin.write(data.encode() if isinstance(data, str) else data)

    def flush(self):
        self._proc.proc.stdin.flush()

    def read(self):
        if self._key == "in":
            raise OSError("stdin of a local command is write-only")
        return self._proc.read(self._key)  # bytes, like paramiko

    def close(self):
        if self._key == "in":
            self.channel.shutdown_write()


class LocalSession:
    """Runs commands on this host (where gns3server runs) instead of over SSH to a GNS3 VM."""

    def exec_command(self, command, timeout=None):
        proc = _Proc(command, timeout)
        chan = _Chan(proc)
        return _Pipe(proc, chan, "in"), _Pipe(proc, chan, "out"), _Pipe(proc, chan, "err")

    def open_sftp(self):
        return LocalSFTP()

    def get_transport(self):
        return self

    def open_channel(self, kind, dest, src=None, timeout=None):
        if kind != "direct-tcpip":
            raise ValueError(f"LocalSession.open_channel: unsupported channel type {kind!r}")
        host, port = dest
        deadline = time.monotonic() + (timeout or 10)
        while True:  # paramiko's open_channel retried inside its timeout; mirror that for connects
            try:
                return socket.create_connection((host, port), timeout=min(timeout or 10, 5))
            except OSError:
                if time.monotonic() >= deadline:
                    raise
                time.sleep(0.5)

    def close(self):
        pass

    def is_active(self):
        return True


class LocalSFTP:
    """Local-file SFTP shim. Remote paths are host paths; relative paths resolve against $HOME
    (the GNS3 VM's home used to be the CWD for its sftp server)."""

    @staticmethod
    def _path(p):
        p = str(p)
        if not p.startswith("/"):
            p = os.path.join(os.path.expanduser("~"), p)
        return os.path.expanduser(p)

    @staticmethod
    def _copy(src_path, dst_path):
        # "Remote" paths are paths on this same host, so source and destination can be one file (the OpenWrt
        # key lives at ~/.ssh/thesis_openwrt on both "sides"); opening it for writing would empty it.
        if os.path.exists(dst_path) and os.path.samefile(src_path, dst_path):
            return
        os.makedirs(os.path.dirname(dst_path) or "/", exist_ok=True)
        with open(src_path, "rb") as src:
            data = src.read()
        with open(dst_path, "wb") as dst:
            dst.write(data)

    def put(self, localpath, remotepath):
        localpath, remotepath = self._path(localpath), self._path(remotepath)
        self._copy(localpath, remotepath)
        self.chmod(remotepath, 0o600)

    def get(self, remotepath, localpath):
        self._copy(self._path(remotepath), self._path(localpath))

    def stat(self, path):
        try:
            return os.stat(self._path(path))
        except OSError as exc:
            raise IOError(exc.errno, str(exc)) from None

    def chmod(self, path, mode):
        os.chmod(self._path(path), mode)

    def open(self, path, mode="r"):
        full = self._path(path)
        if mode in ("w", "wb"):
            os.makedirs(os.path.dirname(full) or "/", exist_ok=True)
        return open(full, mode)

    def close(self):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.close()


class _PinnedVM(paramiko.MissingHostKeyPolicy):
    def missing_host_key(self, client, hostname, key):
        fp = base64.b64encode(hashlib.sha256(key.asbytes()).digest()).decode().rstrip("=")
        if not CONFIG["gns3vm_hostkey_sha256"] or fp != CONFIG["gns3vm_hostkey_sha256"].removeprefix("SHA256:"):
            raise RuntimeError(f"GNS3 VM host key SHA256:{fp} does not match gns3vm_hostkey_sha256")


def connect():
    """The session that runs commands where gns3server runs: this host (local), or the GNS3 VM over
    SSH with a pinned host key (gns3vm). Both offer exec_command / open_sftp / get_transport."""
    if not REMOTE:
        return LocalSession()
    c = paramiko.SSHClient()
    c.set_missing_host_key_policy(_PinnedVM())
    c.connect(CONFIG["gns3vm_host"], username=CONFIG["gns3vm_user"], password=CONFIG["gns3vm_password"],
              look_for_keys=False, allow_agent=False, timeout=10)
    return c


def run(c, cmd, timeout=60):
    _, o, e = c.exec_command(cmd, timeout=timeout)
    out = o.read().decode()
    err = e.read().decode()
    rc = o.channel.recv_exit_status()
    if rc:
        raise RuntimeError(f"Exit {rc}: {err}\n{out}")
    return out


def upload(c, local, remote):
    with c.open_sftp() as s:
        s.put(str(local), remote)


_API_TOKEN = None


def _api_login():
    r = requests.post(CONFIG["gns3_api"].rstrip("/") + "/v3/access/users/login",
                      data={"username": CONFIG["gns3_api_user"],
                            "password": CONFIG["gns3_api_password"]},
                      timeout=60)
    r.raise_for_status()
    return r.json()["access_token"]


def _api_v2(method, path, body=None):
    user, pw = CONFIG["gns3_api_user"], CONFIG["gns3_api_password"]
    if CONFIG["gns3_server_ini"]:
        cfg = configparser.ConfigParser(interpolation=None)
        cfg.read(os.path.expanduser(os.path.expandvars(CONFIG["gns3_server_ini"])))
        user, pw = cfg["Server"]["user"], cfg["Server"]["password"]
    r = requests.request(method, CONFIG["gns3_api"].rstrip("/") + "/v2/" + path, auth=(user, pw), json=body, timeout=60)
    r.raise_for_status()
    return r.json() if r.content else None


def api(method, path, body=None):
    """GNS3 controller API. v3 (GNS3 3.x): JWT bearer auth, re-login once on 401 (expired token).
    v2 (GNS3 2.2, the original Windows lab): basic auth."""
    if CONFIG["gns3_api_version"] == "v2":
        return _api_v2(method, path, body)
    global _API_TOKEN
    for attempt in range(2):
        if _API_TOKEN is None:
            _API_TOKEN = _api_login()
        r = requests.request(method, CONFIG["gns3_api"].rstrip("/") + "/v3/" + path,
                             headers={"Authorization": "Bearer " + _API_TOKEN}, json=body, timeout=60)
        if r.status_code == 401:
            _API_TOKEN = None
            if attempt == 0:
                continue
        r.raise_for_status()
        return r.json() if r.content else None


KNOWN_HOSTS = WORK / "target-known-hosts"


def pin_host_key(client, ip):
    """Strict host-key checking for every lab host pinned in target-known-hosts (audit 2026-11-16): Kali is
    root on the WAN segment and could answer for .130/.128 or a target, and AutoAddPolicy would accept it.
    Hosts with no pin (ms3: not ported) keep the old accept-on-first-use behaviour."""
    pinned = KNOWN_HOSTS.is_file() and any(l.split(" ", 1)[0] == ip for l in KNOWN_HOSTS.read_text().splitlines())
    if pinned:
        client.load_host_keys(str(KNOWN_HOSTS))
        client.set_missing_host_key_policy(paramiko.RejectPolicy())
    else:
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    return pinned


# OpenWrt 18.06 (IoT target): dropbear 2017.75 is built without ECC, so it offers only ssh-rsa (SHA-1)
# host keys and signatures, which paramiko 5 refuses. Operator commands therefore run through the
# host's OpenSSH, with ssh-rsa re-enabled for this one connection only and the host key pinned
# (strict checking against target-known-hosts). Key: ~/.ssh/thesis_openwrt (RSA, operator-only).
OPENWRT_KEY = pathlib.Path.home() / ".ssh" / "thesis_openwrt"


OPENWRT_PINS = pathlib.Path.home() / ".ssh" / "thesis_openwrt_known_hosts"


def _write_openwrt_pins(ip):
    """Keep ~/.ssh/thesis_openwrt_known_hosts equal to this device's pins in target-known-hosts. Written only
    when the content differs, and then atomically: the defender agent, the interval driver and collect all
    call openwrt_run from separate processes, and the first native version truncated and rewrote this file on
    every call -- an ssh starting in that instant saw an empty file and failed its host-key check."""
    pins = [l for l in KNOWN_HOSTS.read_text().splitlines() if l.split(" ", 1)[0] == ip]
    text = "\n".join(pins) + "\n"
    try:
        if OPENWRT_PINS.read_text() == text:
            return
    except OSError:
        pass
    OPENWRT_PINS.parent.mkdir(mode=0o700, exist_ok=True)
    tmp = OPENWRT_PINS.with_name(f"{OPENWRT_PINS.name}.{os.getpid()}.tmp")
    tmp.write_text(text)
    os.replace(tmp, OPENWRT_PINS)


def openwrt_run(c, ip, cmd, timeout=60, check=True, noauth=False):
    """noauth=True offers NO credentials at all (SSH 'none' method only): used by the breach/block check to
    test whether the device still lets anyone in without a password. It never sends a password."""
    import shlex
    with c.open_sftp() as s:
        try:
            s.stat(".ssh/thesis_openwrt")
        except IOError:
            s.put(str(OPENWRT_KEY), ".ssh/thesis_openwrt")
            s.chmod(".ssh/thesis_openwrt", 0o600)
        if REMOTE:
            pins = [l for l in KNOWN_HOSTS.read_text().splitlines() if l.split(" ", 1)[0] == ip]
            with s.open(".ssh/thesis_openwrt_known_hosts", "w") as f:
                f.write("\n".join(pins) + "\n")
    if not REMOTE:
        _write_openwrt_pins(ip)
    ssh = ("ssh -i ~/.ssh/thesis_openwrt -o LogLevel=ERROR -o BatchMode=yes -o IdentitiesOnly=yes -o ConnectTimeout=8 "
           "-o HostKeyAlgorithms=ssh-rsa -o PubkeyAcceptedAlgorithms=ssh-rsa "
           "-o StrictHostKeyChecking=yes -o UserKnownHostsFile=~/.ssh/thesis_openwrt_known_hosts "
           + ("-o PreferredAuthentications=none -o PubkeyAuthentication=no " if noauth else "")
           + f"root@{ip} ")
    _, o, e = c.exec_command(ssh + shlex.quote(cmd), timeout=timeout)
    out = o.read().decode()
    err = e.read().decode()
    rc = o.channel.recv_exit_status()
    if check and rc:
        raise RuntimeError(f"OpenWrt exit {rc}: {err}\n{out}")
    return (rc, out, err) if not check else out


if __name__ == "__main__":
    c = connect()
    try:
        print(run(c, sys.argv[1]))
    finally:
        c.close()
