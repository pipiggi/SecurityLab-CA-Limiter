"""Generate native Chromium policies or install an owned Linux policy file."""
import argparse
import base64
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import plistlib
import re
import shutil
import ssl
import subprocess
import sys
import tempfile
import time
import uuid

HERE = Path(__file__).resolve().parent
CONSTRAINED = "CACertificatesWithConstraints"
PLATFORM = "CAPlatformIntegrationEnabled"
CONFLICTS = {CONSTRAINED, PLATFORM, "CACertificates", "CADistrustedCertificates",
             "CAHintCertificates", "ChromeRootStoreEnabled", "CACertificateManagementAllowed"}
LINUX = {"chrome": "/etc/opt/chrome/policies", "brave": "/etc/brave/policies"}
MAC = {"chrome": "com.google.Chrome", "brave": "com.brave.Browser", "edge": "com.microsoft.Edge"}
RECEIPTS = Path("/var/lib/securitylab-ca-limiter")
FILENAME = "securitylab-ca-limiter.json"


def dns_names(values):
    result = set()
    for value in values:
        name = value.removesuffix(".").lower()
        ascii_name = name.encode("idna").decode("ascii")
        if not name.isascii() and ascii_name.encode().decode("idna") != name:
            raise ValueError(f"Ambiguous IDN; use its explicit Punycode spelling: {value}")
        labels = ascii_name.split(".")
        if (len(ascii_name) > 253 or not re.match(r"[a-z]", labels[-1])
                or any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
                       for label in labels)):
            raise ValueError(f"Invalid DNS suffix: {value}")
        for label in labels:
            if label.startswith("xn--"):
                label.encode().decode("idna")
        result.add(ascii_name)
    if not result:
        raise ValueError("Specify a DNS suffix")
    return sorted(result)


def policy(domains):
    settings = json.loads((HERE / "config/policy.json").read_text(encoding="utf-8"))
    pem = (HERE / "config/root.pem").read_text(encoding="ascii")
    der = ssl.PEM_cert_to_DER_cert(pem)
    if hashlib.sha256(der).hexdigest().upper() != settings["sha256"]:
        raise ValueError("Root certificate SHA-256 mismatch")
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.load_verify_locations(cadata=pem)
    cert, = (details for binary, details in zip(context.get_ca_certs(binary_form=True), context.get_ca_certs())
             if binary == der)
    if not ssl.cert_time_to_seconds(cert["notBefore"]) <= time.time() <= ssl.cert_time_to_seconds(cert["notAfter"]):
        raise ValueError("Root certificate outside its validity period")
    constraints = {"permitted_dns_names": dns_names(domains or settings["default_dns"]),
                   "permitted_cidrs": [str(ipaddress.ip_network(v)) for v in settings["permitted_cidrs"]]}
    return {CONSTRAINED: [{"certificate": base64.b64encode(der).decode(), "constraints": constraints}],
            PLATFORM: False}


def json_bytes(value):
    return (json.dumps(value, indent=2, ensure_ascii=True) + "\n").encode()


def render(platform, browser, values):
    targets = {"linux": LINUX, "macos": MAC}
    if browser not in targets.get(platform, ()):
        raise ValueError(f"Unsupported combination: {platform}/{browser}")
    if platform == "linux":
        return json_bytes(values)
    identifier = f"ru.securitylab.calimiter.{browser}"

    def payload(kind, ident):
        return {"PayloadType": kind, "PayloadVersion": 1, "PayloadIdentifier": ident,
                "PayloadUUID": str(uuid.uuid5(uuid.NAMESPACE_DNS, ident)).upper(),
                "PayloadDisplayName": f"SecurityLab CA Limiter ({browser})"}

    prefs = payload("com.apple.ManagedClient.preferences", identifier + ".preferences")
    prefs["PayloadContent"] = {MAC[browser]: {"Forced": [{"mcx_preference_settings": values}]}}
    profile = payload("Configuration", identifier)
    profile.update(PayloadScope="User", PayloadContent=[prefs])
    return plistlib.dumps(profile)


def publish_new(path, data, mode):
    # Link the completed file into place without replacing an existing policy.
    fd, temp = tempfile.mkstemp(dir=path.parent, prefix=".ca-limiter-")
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fchmod(stream.fileno(), mode)
            os.fsync(stream.fileno())
        os.link(temp, path)
    finally:
        os.unlink(temp)


def trusted_dir(path, mode):
    if path == path.parent:
        return
    trusted_dir(path.parent, mode)
    path.mkdir(mode=mode, exist_ok=True)
    stat = path.lstat()
    if path.is_symlink() or not path.is_dir() or stat.st_uid or stat.st_mode & 0o022:
        raise ValueError(f"Expected a root-owned, non-writable directory: {path}")


def linux_change(browser, data=None):
    if sys.platform != "linux" or os.geteuid() != 0:
        raise ValueError("Linux install/undo requires administrator privileges")
    import fcntl
    if browser not in LINUX:
        raise ValueError(f"Unsupported Linux browser: {browser}")
    base = Path(LINUX[browser])
    target = base / "managed" / FILENAME
    receipt = RECEIPTS / (browser + ".sha256")
    trusted_dir(RECEIPTS, 0o700)
    directory_fd = os.open(RECEIPTS, os.O_RDONLY)
    try:
        fcntl.flock(directory_fd, fcntl.LOCK_EX)
        if data is None:
            expected = receipt.read_text(encoding="ascii").strip()
            if target.is_symlink():
                raise ValueError("Policy was replaced by a symlink")
            if target.exists():
                trusted_dir(target.parent, 0o755)
                if hashlib.sha256(target.read_bytes()).hexdigest() != expected:
                    raise ValueError("Policy changed after installation; undo stopped")
                target.unlink()
            receipt.unlink()
            return
        trusted_dir(target.parent, 0o755)
        if receipt.exists() or os.path.lexists(target):
            raise ValueError("Existing installation or reserved filename")
        for group in ("managed", "recommended"):
            for path in (base / group).glob("*.json"):
                other = json.loads(path.read_text(encoding="utf-8-sig"))
                if not isinstance(other, dict) or CONFLICTS.intersection(other):
                    raise ValueError(f"Conflicting policy file: {path}")
        digest = hashlib.sha256(data).hexdigest().encode()
        publish_new(receipt, digest, 0o600)
        try:
            publish_new(target, data, 0o644)
        except Exception:
            receipt.unlink()
            raise
    finally:
        os.close(directory_fd)


def firefox_profile(profile, undo):
    marker = "securitylab-profile-v1"
    if profile.exists():
        if not (profile / marker).is_file():
            raise ValueError(f"Directory already belongs to another profile: {profile}")
        return True
    if undo:
        raise ValueError("The separate Firefox profile has not been created.")
    print("В отдельном профиле Firefox корень Минцифры будет доверен для ВСЕХ сайтов этого профиля.")
    if input("Создать профиль? Введите YES: ") != "YES":
        return False
    config = json.loads((HERE / "config/policy.json").read_text(encoding="utf-8"))
    seed = (HERE / "firefox/cert9.db").read_bytes()
    if hashlib.sha256(seed).hexdigest().upper() != config["firefox_seed_sha256"]:
        raise ValueError("Firefox certificate database SHA-256 mismatch")
    profile.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=profile.parent) as temp:
        prepared = Path(temp) / "Profile"
        prepared.mkdir(mode=0o700)
        (prepared / "cert9.db").write_bytes(seed)
        (prepared / marker).touch()
        prepared.rename(profile)
    return True


def open_firefox(undo):
    if sys.platform == "darwin":
        apps = (Path("/Applications"), Path.home() / "Applications")
        candidates = [app / "Firefox.app/Contents/MacOS/firefox" for app in apps]
        executable = next((p for p in candidates if p.is_file()), None)
        base = Path.home() / "Library/Application Support"
    elif sys.platform == "linux":
        executable = shutil.which("firefox") or shutil.which("firefox-esr")
        base = Path(os.environ.get("XDG_DATA_HOME") or Path.home() / ".local/share")
    else:
        raise ValueError("On Windows, open Setup.cmd or Undo.cmd and select Firefox.")
    if not executable:
        raise ValueError("Firefox not found.")
    profile = base / "SecurityLab-CA-Limiter/Firefox/Profile"
    if not firefox_profile(profile, undo):
        return
    print(f"Отдельный профиль Firefox: {profile}")
    page = "about:blank"
    if undo:
        print("Откройте «Просмотр сертификатов» → «Центры сертификации».")
        print("Выберите Russian Trusted Root CA и нажмите «Удалить или не доверять».")
        page = "about:preferences#privacy"
    subprocess.Popen([executable, "-no-remote", "-profile", str(profile), page])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", action="version", version=(HERE / "VERSION").read_text().strip())
    commands = parser.add_subparsers(dest="action", required=True)
    firefox = commands.add_parser("firefox", help="Open the separate Firefox profile")
    firefox.add_argument("--undo", action="store_true", help="Open certificate settings to revoke trust")
    for action in ("render", "install", "undo"):
        cmd = commands.add_parser(action)
        cmd.add_argument("--browser", choices=list(MAC) if action == "render" else list(LINUX), default="chrome")
        if action != "undo":
            cmd.add_argument("--domain", action="append", help="Allowed suffix; repeat for additional domains")
        if action == "render":
            cmd.add_argument("--platform", required=True, choices=["linux", "macos"])
            cmd.add_argument("--output", required=True, type=Path)
        else:
            cmd.add_argument("--yes", required=True, action="store_true", help="Confirm machine-wide policy change")
    args = parser.parse_args()
    if args.action == "firefox":
        open_firefox(args.undo)
    elif args.action == "render":
        result = render(args.platform, args.browser, policy(args.domain))
        with args.output.open("xb") as stream:
            stream.write(result)
        print(args.output)
    elif args.action == "install":
        linux_change(args.browser, render("linux", args.browser, policy(args.domain)))
        print("Installed. Reload browser policies and check both entries.")
    else:
        linux_change(args.browser)
        print("Removed. Reload browser policies.")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, EOFError) as error:
        sys.exit(str(error))
