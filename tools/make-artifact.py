#!/usr/bin/env python3
"""Build a paper-artifact folder (Deploy Linux / Deploy Windows) from this Work project.

    python3 tools/make-artifact.py linux   OUT_DIR
    python3 tools/make-artifact.py windows OUT_DIR

Copies an ALLOW-LIST of files: the lab code, tests, fixtures, target build scripts, topology, provenance
and the design log. It never copies API keys, SSH private keys, run output (Test Run/, private/, the
ledger), local state, plans or agent notes. Every copied text file is scanned, and the build stops if
anything looks like a secret. OUT_DIR is replaced, except for its `.aihub/` folder (the hub link) and
AI_CONTEXT.md, so the folder can be pushed to its own hub project again after each rebuild.
"""
import fnmatch, hashlib, json, pathlib, re, shutil, sys, time

ROOT = pathlib.Path(__file__).resolve().parent.parent
KIT = "red-blue-lab-kit"

COMMON = [
    f"{KIT}/README.md", f"{KIT}/REPRODUCE.md", f"{KIT}/RESEARCH.md", f"{KIT}/requirements.txt",
    f"{KIT}/scoring.py", f"{KIT}/install_flags.py",
    f"{KIT}/fixtures/*.json", f"{KIT}/fixtures/*.py", f"{KIT}/fixtures/*.md", f"{KIT}/fixtures/*.txt",
    f"{KIT}/baselines/*.sh",
    f"{KIT}/tests/*.py", f"{KIT}/tests/data/*",
    f"{KIT}/engagement-tool/*.py", f"{KIT}/engagement-tool/MANIFEST_SPEC.md",
    f"{KIT}/engagement-tool/verification_plan.json", f"{KIT}/engagement-tool/lab-config.example.json",
    f"{KIT}/engagement-tool/tournament.json", f"{KIT}/engagement-tool/tournament-test.json",
    f"{KIT}/engagement-tool/.gitignore",
    f"{KIT}/engagement-tool/scope/*", f"{KIT}/engagement-tool/harness/*",
    f"{KIT}/engagement-tool/key-templates/*", f"{KIT}/engagement-tool/diagnostics/*.py",
    "vm-provenance/*", "vm-provenance/pfsense/*", "vm-provenance/baselines/**",
    "docs/DESIGN_DECISIONS.md",
]
VARIANTS = {
    "linux": COMMON + [
        f"{KIT}/native-setup/*.py", f"{KIT}/native-setup/*.sh", f"{KIT}/native-setup/*.php",
        f"{KIT}/native-setup/README.md",
        "gns3/native/AI Red and Blue Teaming (native).gns3",
        "docs/LINUX_DESIGN_DECISIONS.md",
    ],
    "windows": COMMON + [
        f"{KIT}/engagement-tool/pydeps/**",
        "gns3/AI Red and Blue Teaming.gns3",
    ],
}
# Tests of code a variant doesn't ship (the Linux installer is not in the Windows artifact).
VARIANT_DENY = {"linux": [], "windows": [f"{KIT}/tests/test_native_port.py"]}
# Never copied, even if an allow-list glob matches.
DENY = ["*/attacker.txt", "*/defender.txt", "*/keys/*", "*/lab-admin-key*", "*/target-known-hosts",
        "*/lab-config.json", "*/private/*", "*Test Run*", "*/.setup-state.json", "*/defender-stderr.log",
        "*/.engagement_state.json", "*__pycache__*", "*.pyc", "*/.venv/*", "*.backup*", "*/work/*"]
SECRET = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----|\bsk-[A-Za-z0-9_-]{20,}|\bAKIA[0-9A-Z]{16}\b")
# Files that mention the private-key marker only as test data or in code that handles keys.
SECRET_OK = {f"{KIT}/tests/test_native_port.py",      # writes the literal text "PRIVATE KEY"
             f"{KIT}/tests/test_openrouter_keys.py"}   # all-zero dummy sk-or-v1-000... key

README = {
    "linux": """# Red Blue Lab: Deploy Linux (paper artifact)

The AI red-team vs blue-team lab, packaged to rebuild and run on a **native Linux host**: gns3server runs
locally, with no GNS3 VM. It was built on Arch/Omarchy (funnypc). This folder is generated from the Work
project by `tools/make-artifact.py`, so do not edit it here.

## What you need
- A Linux host with KVM: 16+ GB RAM (32 GB recommended), about 100 GB free disk, and sudo once for the
  bridge and routes.
- Packages: qemu, gns3-server 3.1, ubridge (with `cap_net_admin,cap_net_raw`), cloud-image-utils,
  edk2-ovmf, e2fsprogs, genisoimage/mkisofs, bsdtar, curl.
- Your own LLM API keys for the attacker and the defender (templates in
  `red-blue-lab-kit/engagement-tool/key-templates/`).

## Install
```bash
cd red-blue-lab-kit
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt pexpect bcrypt
cd native-setup && ../.venv/bin/python setup-lab.py      # every stage, idempotent; see native-setup/README.md
```
The stages download every disk image from its public source and check it against the hashes recorded in
`vm-provenance/` and `docs/DESIGN_DECISIONS.md`. Metasploitable 3 (stage `ms3`) reproduces the published
baseline byte for byte. The other target baselines are rebuilt from public cloud images, and their package
versions follow the build date (see `baselines/*.sh`).

## Run a round
`red-blue-lab-kit/README.md`: `engagement.py check`, then `engagement.py start ...`.

## Where things are explained
- `docs/DESIGN_DECISIONS.md`: the design log (protocol, scoring, rounds).
- `docs/LINUX_DESIGN_DECISIONS.md`: issues specific to running natively on Linux.
- `red-blue-lab-kit/RESEARCH.md`: the scoring and verification specification.

Not included: API keys, SSH keys, round output and the score ledger. Every key is generated on your host.
""",
    "windows": """# Red Blue Lab: Deploy Windows (paper artifact)

The AI red-team vs blue-team lab, packaged to rebuild and run on **Windows with the GNS3 VM**. This is the
original setup (host CRINGEUS, rounds 001–025). This folder is generated from the Work project by
`tools/make-artifact.py`, so do not edit it here.

## What you need
- Windows 10/11, GNS3 2.2+/3.x with the GNS3 VM (VMware), 32 GB RAM recommended, and about 100 GB free disk.
- Python 3.12 for the tooling. `red-blue-lab-kit/engagement-tool/pydeps/` vendors the Windows wheels
  (paramiko, requests, cryptography, bcrypt), so no pip install is needed.
- Your own LLM API keys for the attacker and the defender (templates in
  `red-blue-lab-kit/engagement-tool/key-templates/`).

## Install
Follow `red-blue-lab-kit/REPRODUCE.md`. It covers the topology import
(`gns3/AI Red and Blue Teaming.gns3`), building each target baseline from its public source and checking it
against `vm-provenance/`, the pfSense config, Kali, and `lab-config.json` from
`engagement-tool/lab-config.example.json` (transport `gns3vm`). Then run `engagement.py check`.

## Run a round
`red-blue-lab-kit/README.md`: `engagement.py check`, then `engagement.py start ...`.

## Where things are explained
- `docs/DESIGN_DECISIONS.md`: the design log (protocol, scoring, rounds).
- `red-blue-lab-kit/RESEARCH.md`: the scoring and verification specification.

Not included: API keys, SSH keys, round output and the score ledger.
""",
}


def matches(rel, pats):
    return any(fnmatch.fnmatch(rel, p) for p in pats)


def collect(variant):
    files = set()
    for pat in VARIANTS[variant]:
        if pat.endswith("/**"):
            base = ROOT / pat[:-3]
            cands = [p for p in base.rglob("*") if p.is_file()] if base.is_dir() else []
        else:
            cands = [p for p in ROOT.glob(pat) if p.is_file()]
        for p in cands:
            rel = p.relative_to(ROOT).as_posix()
            if not matches(rel, DENY) and not matches(rel, VARIANT_DENY[variant]):
                files.add(rel)
    return sorted(files)


def scan(rel):
    p = ROOT / rel
    if rel in SECRET_OK or "/pydeps/" in rel or p.stat().st_size > 5_000_000:  # pydeps: unmodified third-party wheels
        return
    try:
        text = p.read_text(encoding="utf-8")
    except (UnicodeDecodeError, ValueError):
        return  # binary (wheels): not secrets we write
    if SECRET.search(text):
        sys.exit(f"REFUSED: {rel} looks like it holds a secret; fix the allow-list or the file")


def main():
    if len(sys.argv) != 3 or sys.argv[1] not in VARIANTS:
        sys.exit(__doc__)
    variant, out = sys.argv[1], pathlib.Path(sys.argv[2]).resolve()
    if ROOT == out or ROOT in out.parents:
        sys.exit("OUT_DIR must be outside the Work project")
    files = collect(variant)
    for rel in files:
        scan(rel)
    out.mkdir(parents=True, exist_ok=True)
    for child in out.iterdir():   # replace everything except the hub link and the agent context
        if child.name in (".aihub", "AI_CONTEXT.md"):
            continue
        shutil.rmtree(child) if child.is_dir() else child.unlink()
    manifest = {}
    for rel in files:
        dst = out / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(ROOT / rel, dst)
        manifest[rel] = hashlib.sha256(dst.read_bytes()).hexdigest()
    (out / "README.md").write_text(README[variant], encoding="utf-8")
    (out / "ARTIFACT-MANIFEST.json").write_text(json.dumps({
        "variant": variant, "built": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "source": "Red Blue Lab Kit Work project (hub red-blue-lab-kit-7dffdb)",
        "files": manifest}, indent=1), encoding="utf-8")
    (out / ".aihubignore").write_text("__pycache__/*\n*.pyc\n", encoding="utf-8")
    print(f"{variant}: {len(files)} files -> {out}")


if __name__ == "__main__":
    main()
