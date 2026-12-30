#!/usr/bin/env python3
"""Generic zero-leak uptime & artifact integrity probe."""
import ast
import hashlib
import hmac
import io
import json
import os
import struct
import sys
import tarfile
import time
import urllib.error
import urllib.request


def _gh_get(url, pat, accept="application/vnd.github+json", timeout=30):
    req = urllib.request.Request(
        url,
        headers={
            "Authorization": f"Bearer {pat}",
            "Accept": accept,
            "User-Agent": "Service-Integrity-Probe/1.0",
        },
    )
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read()


def _http_json(url, headers=None, timeout=25, retries=3):
    hdrs = {"User-Agent": "Service-Integrity-Probe/1.0"}
    if headers:
        hdrs.update(headers)
    last_err = None
    for i in range(1, retries + 1):
        try:
            req = urllib.request.Request(url, headers=hdrs)
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return json.loads(r.read().decode("utf-8"))
        except Exception as e:
            last_err = e
            if i < retries:
                time.sleep(5)
    raise RuntimeError(f"HTTP request failed ({type(last_err).__name__})")


def extract_apk_v2_cert_sha256(data):
    eocd_idx = data.rfind(b"\x50\x4b\x05\x06")
    if eocd_idx <= 0:
        raise ValueError("Invalid archive EOCD")
    cd_offset = struct.unpack_from("<I", data, eocd_idx + 16)[0]
    if cd_offset < 32 or data[cd_offset - 16:cd_offset] != b"APK Sig Block 42":
        raise ValueError("Missing v2/v3 signature block")
    size_footer = struct.unpack_from("<Q", data, cd_offset - 24)[0]
    block_start = cd_offset - 8 - size_footer
    size_header = struct.unpack_from("<Q", data, block_start)[0]
    if size_header != size_footer:
        raise ValueError("Corrupt signature block")
    pos = block_start + 8
    end = cd_offset - 24
    certs = []
    while pos < end:
        pair_len = struct.unpack_from("<Q", data, pos)[0]
        pair_id = struct.unpack_from("<I", data, pos + 8)[0]
        val = data[pos + 12:pos + 8 + pair_len]
        pos += 8 + pair_len
        if pair_id in (0x7109871A, 0xF05368C0):
            s_len = struct.unpack_from("<I", val, 0)[0]
            s_pos = 4
            while s_pos < 4 + s_len:
                one_len = struct.unpack_from("<I", val, s_pos)[0]
                signer = val[s_pos + 4:s_pos + 4 + one_len]
                s_pos += 4 + one_len
                sd_len = struct.unpack_from("<I", signer, 0)[0]
                sd = signer[4:4 + sd_len]
                dig_len = struct.unpack_from("<I", sd, 0)[0]
                c_off = 4 + dig_len
                certs_len = struct.unpack_from("<I", sd, c_off)[0]
                c_pos = c_off + 4
                while c_pos < c_off + 4 + certs_len:
                    clen = struct.unpack_from("<I", sd, c_pos)[0]
                    cder = sd[c_pos + 4:c_pos + 4 + clen]
                    certs.append(hashlib.sha256(cder).hexdigest())
                    c_pos += 4 + clen
    return certs


def _extract_watched_files_from_source(sec_py_bytes):
    tree = ast.parse(sec_py_bytes.decode("utf-8"))
    for node in tree.body:
        if isinstance(node, ast.Assign):
            for t in node.targets:
                if isinstance(t, ast.Name) and t.id == "WATCHED_FILES":
                    return ast.literal_eval(node.value)
    raise RuntimeError("WATCHED_FILES definition missing")


def _compute_bundle_from_tarball(repo, pat):
    raw_tar = _gh_get(f"https://api.github.com/repos/{repo}/tarball/main", pat, timeout=45)
    file_bytes = {}
    with tarfile.open(fileobj=io.BytesIO(raw_tar), mode="r:gz") as tf:
        for m in tf.getmembers():
            if not m.isfile():
                continue
            parts = m.name.split("/", 1)
            rel = parts[1] if len(parts) == 2 else parts[0]
            f = tf.extractfile(m)
            if f:
                file_bytes[rel] = f.read()
    watched = _extract_watched_files_from_source(file_bytes["playtest/security.py"])
    hashes = {
        rel: (hashlib.sha256(file_bytes[rel]).hexdigest() if rel in file_bytes else "MISSING")
        for rel in watched
    }
    joined = "\n".join(f"{k}:{hashes[k]}" for k in sorted(hashes.keys()))
    return hashlib.sha256(joined.encode("utf-8")).hexdigest()


def _send_discord_alert(webhook, msg):
    if not webhook:
        return
    payload = {
        "username": "Service Integrity Probe",
        "embeds": [{
            "title": "🚨 Service Integrity / Uptime Alert",
            "description": msg,
            "color": 15548997,
        }],
    }
    try:
        req = urllib.request.Request(
            webhook,
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json", "User-Agent": "Service-Integrity-Probe/1.0"},
            method="POST",
        )
        urllib.request.urlopen(req, timeout=10)
    except Exception:
        pass


def main():
    repo = os.environ.get("PRIVATE_REPO", "").strip()
    pat = os.environ.get("GH_READ_PAT", "").strip()
    server_url = os.environ.get("TARGET_SERVER_URL", "").strip().rstrip("/")
    wkey = os.environ.get("WATCHDOG_KEY", "").strip()
    webhook = os.environ.get("DISCORD_WEBHOOK_URL", "").strip()

    failures = []

    if not repo or not pat:
        print("[SKIP] Private repo probe credentials not configured.")
        return 0

    try:
        manifest_raw = _gh_get(
            f"https://api.github.com/repos/{repo}/contents/security_manifest.json?ref=main",
            pat,
            accept="application/vnd.github.raw+json",
        )
        sm = json.loads(manifest_raw.decode("utf-8"))
        tag = sm["release_tag"]
        exp_cert = sm["apk_cert_sha256"].lower()
        rel_info = json.loads(
            _gh_get(f"https://api.github.com/repos/{repo}/releases/tags/{tag}", pat).decode("utf-8")
        )
        assets_by_name = {a["name"]: a["url"] for a in rel_info.get("assets", [])}
        checked = 0
        for fname, meta in sm.get("apks", {}).items():
            if fname not in assets_by_name:
                failures.append("Release asset missing")
                continue
            blob = _gh_get(assets_by_name[fname], pat, accept="application/octet-stream", timeout=60)
            got_sha = hashlib.sha256(blob).hexdigest().lower()
            if got_sha != meta["sha256"].lower():
                failures.append("Artifact SHA-256 mismatch")
                continue
            certs = [c.lower() for c in extract_apk_v2_cert_sha256(blob)]
            if exp_cert not in certs:
                failures.append("Artifact signing certificate mismatch")
                continue
            checked += 1
        if checked == len(sm.get("apks", {})) and not failures:
            print(f"[OK] Artifact checksum & signing cert verified ({checked} items)")
    except Exception as e:
        failures.append(f"Artifact check error ({type(e).__name__})")

    if server_url:
        try:
            health = _http_json(f"{server_url}/health", timeout=25, retries=3)
            if not health.get("ok"):
                failures.append("Health check returned non-ok")
            else:
                print("[OK] Health endpoint online")

            hdrs = {"X-Watchdog-Key": wkey} if wkey else None
            remote = _http_json(f"{server_url}/api/security/manifest", headers=hdrs, timeout=15, retries=2)
            if not remote.get("ok"):
                failures.append("Remote manifest rejected or invalid")
            else:
                expected_bundle = _compute_bundle_from_tarball(repo, pat)
                remote_bundle = remote.get("bundle_sha256", "")
                if remote_bundle != expected_bundle:
                    failures.append("Server code bundle hash mismatch")
                elif wkey:
                    msg = f"{remote_bundle}|{remote.get('timestamp', 0)}".encode("utf-8")
                    exp_sig = hmac.new(wkey.encode("utf-8"), msg, hashlib.sha256).hexdigest()
                    if not remote.get("hmac_sig") or not hmac.compare_digest(exp_sig, remote["hmac_sig"]):
                        failures.append("Server HMAC signature mismatch")
                    else:
                        print("[OK] Live server code & HMAC signature verified")
                else:
                    print("[OK] Live server code bundle verified")
        except Exception as e:
            failures.append(f"Live server check failed ({type(e).__name__})")
    else:
        print("[INFO] TARGET_SERVER_URL not set; skipped live endpoint probe")

    if failures:
        print(f"[ALERT] Probe failed ({len(failures)} issue(s))")
        _send_discord_alert(webhook, "\n".join(f"- {x}" for x in failures))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
