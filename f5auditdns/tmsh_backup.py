"""Capture, index, and safely reference complete TMSH object definitions.

READ ONLY: this module never executes any configuration-changing operation.
A captured `list ... all-properties` block is *not* a verified `create` script.
Generated rollback references always require operator validation on the
corresponding TMOS version and current operational state.

The captured files may contain confidential configuration. Treat the complete
backup directory as a secret. Never commit it to source control.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from .collector import RECORD_TYPES
from .cleanup import safe_object, safe_member

BASE_KINDS = tuple((kind, rr) for kind in ("wideip", "pool") for rr in RECORD_TYPES) + (
    ("server", ""), ("datacenter", ""),
)
OPTIONAL_KINDS = (("rule", ""), ("topology", ""), ("region", ""), ("prober-pool", ""))
FILENAME = re.compile(r"^gtm_([a-z][a-z-]*)_(a|aaaa|cname|mx|naptr|srv|all)\.txt$")
HEADER = re.compile(r"(?m)^\s*gtm\s+(wideip|pool|server|datacenter|rule|topology|region|prober-pool)\s+(?:(a|aaaa|cname|mx|naptr|srv)\s+)?([^\s{}]+)\s*\{")
SECRET = re.compile(r"(?im)^\s*(?:password|passphrase|secret|key|api-key|token|private-key|shared-secret|auth-password|client-key|ssl-key)\b")
UNSAFE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _brace_close(source: str, open_at: int) -> int:
    """Parse balanced tmsh blocks, honoring quoted and escaped braces.

    An unterminated block is never returned as a restorable definition.
    """
    level, quoted, escaped = 0, False, False
    for i in range(open_at, len(source)):
        ch = source[i]
        if escaped:
            escaped = False
        elif ch == "\\":
            escaped = True
        elif ch == '"':
            quoted = not quoted
        elif not quoted and ch == "{":
            level += 1
        elif not quoted and ch == "}":
            level -= 1
            if level == 0:
                return i + 1
    raise ValueError("Unbalanced TMSH configuration; restore reference suppressed")


def _canonical_member(value: str) -> str:
    """Normalize ROOT TMSH vs REST member notation without losing scope.

    TMSH exports may omit the initial slash on both components of
    Common/server:Common/virtual; REST uses /Common/server:/Common/virtual.
    Do not invent missing partition names or modify the saved definition.
    """
    if ":" not in value:
        return value
    server, virtual = value.split(":", 1)
    return "/" + server.lstrip("/") + ":/" + virtual.lstrip("/")


def _children(text: str, group: str) -> dict[str, str]:
    """Return immediate member/VS definitions from a parent block body."""
    match = re.search(r"(?m)^\s*" + re.escape(group) + r"\s*\{", text)
    if not match:
        return {}
    start = text.find("{", match.start())
    end = _brace_close(text, start)
    inner = text[start + 1:end - 1]
    children = {}
    pos = 0
    while pos < len(inner):
        header = re.search(r"(?m)^\s*([^\s{}]+)\s*\{", inner[pos:])
        if not header:
            break
        begin = pos + header.start()
        name = header.group(1)
        brace = pos + header.end() - 1
        child_end = _brace_close(inner, brace)
        if name in children:
            raise ValueError("Duplicate nested TMSH object")
        children[name] = inner[begin:child_end].strip()
        pos = child_end
    return children


@dataclass(frozen=True)
class Block:
    kind: str
    record: str
    name: str
    definition: str
    source: str
    source_sha256: str
    captured_at: str

    def children(self, group: str) -> dict[str, str]:
        return _children(self.definition, group)


@dataclass(frozen=True)
class Rollback:
    status: str
    command: str
    source: str = ""
    source_sha256: str = ""
    reason: str = ""
    properties: str = ""


class TmshBackup:
    def __init__(self, folder: str | Path):
        self.folder = Path(folder)
        self.blocks: dict[tuple[str, str, str], Block] = {}
        self.warnings: list[str] = []
        if not self.folder.is_dir():
            raise ValueError(f"TMSH backup directory not found: {self.folder}")
        manifest_file = self.folder / "_tmsh_manifest.json"
        manifest = json.loads(manifest_file.read_text(encoding="utf-8")) if manifest_file.exists() else {}
        inventory = manifest.get("files", {})
        self.device = str(manifest.get("device") or "")
        self.captured_at = str(manifest.get("captured_utc") or "")
        candidates = sorted(self.folder.glob("*.txt"))
        if not candidates:
            raise ValueError("No TMSH configuration .txt files found in backup directory")

        # SecureCRT exports multiple *views of the same objects*, not separate
        # inventories. Never treat them as ambiguous duplicate definitions.
        # The all-properties view is the authoritative rollback evidence.
        consolidated = ("gtm_full_config.txt", "gtm_config.txt", "gtm_one_line.txt")
        available = [self.folder / name for name in consolidated
                     if (self.folder / name).is_file()]
        if available:
            primary = available[0]
            selected = [primary]
            if len(available) > 1:
                def identities(path: Path) -> set[tuple[str, str, str]]:
                    raw = path.read_bytes()
                    if len(raw) > 128 * 1024 * 1024:
                        raise ValueError("TMSH backup exceeds maximum allowed size")
                    source = raw.decode("utf-8-sig")
                    return {(m.group(1), (m.group(2) or "").lower(),
                             "/" + m.group(3).lstrip("/"))
                            for m in HEADER.finditer(source)}
                baseline = identities(primary)
                for counterpart in available[1:]:
                    if identities(counterpart) != baseline:
                        raise ValueError(
                            "SecureCRT TMSH captures disagree on GTM object identities; "
                            "do not generate rollback from potentially mixed snapshots"
                        )
                self.warnings.append(
                    "SecureCRT consolidated views cross-checked by object identity; "
                    "all-properties remains authoritative; compare configuration timestamps manually"
                )
            candidates = selected
            if not manifest:
                self.warnings.append(
                    "MANUAL SECURECRT CAPTURE: no checksum manifest; verify source, "
                    "timestamp and completeness before approving any rollback"
                )

        ambiguous: set[tuple[str, str, str]] = set()
        for path in candidates:
            if path.is_symlink() or UNSAFE.search(path.name):
                raise ValueError("Unsafe TMSH backup filename")
            if path.stat().st_size > 128 * 1024 * 1024:
                raise ValueError(f"TMSH backup file too large; review offline: {path.name}")
            data = path.read_bytes()
            entry = inventory.get(path.name)
            if manifest and not entry:
                self.warnings.append(f"UNVERIFIED SOURCE: {path.name} is not listed in manifest")
                continue
            if entry and entry.get("sha256") != sha256(data):
                raise ValueError(f"TMSH backup checksum mismatch: {path.name}")
            contents = data.decode("utf-8-sig")
            for m in HEADER.finditer(contents):
                open_at = contents.find("{", m.start())
                end = _brace_close(contents, open_at)
                kind, rr = m.group(1), (m.group(2) or "").lower()
                original_name = m.group(3)
                # With "cd /", SecureCRT prints "Common/name" (no leading
                # slash), whereas REST snapshots use "/Common/name".
                name = "/" + original_name.lstrip("/")
                if not safe_object(name):
                    self.warnings.append(f"Unsupported identifier in {path.name}; skipped")
                    continue
                key = kind, rr, name
                if key in ambiguous:
                    continue
                if key in self.blocks:
                    self.warnings.append(f"AMBIGUOUS DUPLICATE: {kind} {rr} [object redacted]")
                    del self.blocks[key]
                    ambiguous.add(key)
                    continue
                definition = contents[m.start():end]
                if not original_name.startswith("/"):
                    # Canonicalize the object token in the first header only;
                    # leave the original source file unchanged on disk.
                    local_start = m.start(3) - m.start()
                    local_end = m.end(3) - m.start()
                    definition = (definition[:local_start] + "/" + original_name
                                  + definition[local_end:])
                definition = definition.strip()
                self.blocks[key] = Block(
                    kind, rr, name, definition, path.name, sha256(data),
                    str(entry.get("captured_utc") if entry else self.captured_at)
                )
        if not self.blocks:
            raise ValueError("No valid gtm object definitions found. Use unmodified tmsh list output.")

    def get(self, kind: str, record: str, name: str) -> Optional[Block]:
        return self.blocks.get((kind, record.lower(), name))

    def restore(self, kind: str, record: str, name: str, *, member: str = "", server: str = "") -> Rollback:
        # Complete objects are restored with `create`; nested members and VSs
        # require parent `modify ... add` and must use saved nested attributes.
        if not safe_object(name) or record not in ("", *RECORD_TYPES):
            return Rollback("ROLLBACK INCOMPLETE", "", reason="Unsafe or unsupported object identifier")
        parent_kind = "pool" if member else "server" if server else kind
        parent_name = server or name
        block = self.get(parent_kind, record if member else "" if server else record, parent_name)
        if not block:
            return Rollback("ROLLBACK INCOMPLETE", "", reason="Original TMSH definition missing in provided backup")
        if member or server:
            child_name = member or name
            if (member and not safe_member(child_name)) or (server and not safe_object(child_name)):
                return Rollback("ROLLBACK INCOMPLETE", "", reason="Unsafe nested object identifier")
            group = "members" if member else "virtual-servers"
            try:
                definitions = block.children(group)
                child = definitions.get(child_name)
                if not child and member:
                    # The SecureCRT output and REST may express the same
                    # server:virtual name with different root slash notation.
                    wanted = _canonical_member(child_name)
                    matches = [definition for original, definition in definitions.items()
                               if _canonical_member(original) == wanted]
                    if len(matches) == 1:
                        child = matches[0]
                    elif len(matches) > 1:
                        return Rollback("ROLLBACK INCOMPLETE", "",
                                        reason="Ambiguous normalized GTM member identity")
            except ValueError as exc:
                return Rollback("ROLLBACK INCOMPLETE", "", reason=str(exc))
            if not child:
                return Rollback("ROLLBACK INCOMPLETE", "", reason=f"{group} definition missing in parent TMSH backup")
            command = (f"tmsh modify gtm pool {record} {name} members add {{ {child} }}" if member else
                       f"tmsh modify gtm server {server} virtual-servers add {{ {child} }}")
            content = child
        else:
            content = block.definition
            command = "tmsh create " + content
        # Never put potentially sensitive settings into Excel or the change TXT.
        if kind == "rule":
            return Rollback("BACKUP CAPTURED - SENSITIVE",
                            "NOT RUN: # iRule source is intentionally omitted. Restore from restricted original TMSH backup after code review.",
                            block.source, block.source_sha256,
                            "iRule source may contain sensitive configuration or executable Tcl; manual restore required")
        if SECRET.search(content):
            return Rollback("BACKUP CAPTURED - SENSITIVE", "NOT RUN: # Sensitive configuration omitted; use restricted original TMSH backup and approved restoration procedure",
                            block.source, block.source_sha256,
                            "Sensitive settings detected; reconstruct from secured source in a controlled change", "[SENSITIVE BLOCK - NOT EXPORTED]")
        return Rollback("CAPTURED - VERIFY TMSH SYNTAX", "\n".join("NOT RUN: " + line for line in command.splitlines()),
                        block.source, block.source_sha256,
                        "Captured complete TMSH block. Syntax, dependencies and restore order MUST be validated on matching TMOS; NOT automatically certified exact.",
                        content[:6000])


def capture_tmsh_ssh(host: str, username: str, output: str | Path, *, timeout: int = 120,
                     include_optional: bool = True, backend: str = "netmiko",
                     password: str | None = None, insecure_ssh: bool = False,
                     port: int = 22, ssh_shell: str = "auto") -> Path:
    """Collect read-only TMSH definitions using Netmiko, Paramiko or OpenSSH.

    Netmiko is the default on Windows: no ssh.exe or SecureCRT API is needed.
    Never log credentials or the captured configuration. `insecure_ssh` opts out
    of all host-key verification and should be limited to trusted lab networks.
    """
    if not re.fullmatch(r"[A-Za-z0-9._:-]+", host) or not re.fullmatch(r"[A-Za-z0-9_.-]+", username):
        raise ValueError("Unsafe SSH host or username")
    if backend not in ("netmiko", "paramiko", "openssh"):
        raise ValueError("Unsupported SSH backend: choose netmiko, paramiko or openssh")
    if ssh_shell not in ("auto", "bash", "tmsh"):
        raise ValueError("Invalid SSH shell: choose auto, bash or tmsh")
    if timeout <= 0 or port < 1 or port > 65535:
        raise ValueError("Invalid SSH timeout or TCP port")
    if insecure_ssh and backend == "openssh":
        raise ValueError("--insecure-ssh requires --ssh-backend netmiko or paramiko")
    folder = Path(output)
    if folder.exists() and (not folder.is_dir() or any(folder.iterdir())):
        raise ValueError("Refusing to overwrite an existing TMSH backup directory")

    client = None
    netmiko_conn = None
    detected_shell = ssh_shell
    if backend == "netmiko":
        # terminal_server has no session-preparation commands. In particular,
        # Netmiko's f5_tmsh driver modifies CLI pager preferences on login.
        # This backup must never make a persistent configuration change.
        try:
            from netmiko import ConnectHandler
        except ImportError as exc:
            raise ValueError("Netmiko is required. Install with: py -m pip install --upgrade netmiko") from exc
        if not password:
            raise ValueError("A password is required for Netmiko (use the hidden CLI prompt)")
        try:
            netmiko_conn = ConnectHandler(
                device_type="terminal_server", host=host, username=username,
                password=password, port=port, conn_timeout=min(timeout, 30),
                auth_timeout=timeout, banner_timeout=timeout,
                ssh_strict=not insecure_ssh, system_host_keys=not insecure_ssh,
                allow_agent=False, use_keys=False, fast_cli=False,
            )
            if ssh_shell == "auto":
                prompt = str(netmiko_conn.find_prompt())
                detected_shell = "tmsh" if re.search(r"(?:\(tmos\)|\btmos\b)", prompt, re.I) else "bash"
            if detected_shell == "tmsh":
                # Session-only navigation; no `modify cli preference` command.
                netmiko_conn.send_command("cd /", read_timeout=timeout)
        except Exception as exc:
            if netmiko_conn is not None:
                netmiko_conn.disconnect()
            raise ValueError("SSH connection failed; verify address, host key, credentials, and reachability") from exc
    if backend == "paramiko":
        try:
            import paramiko
        except ImportError as exc:
            raise ValueError("Paramiko is required. Install with: py -m pip install --upgrade paramiko") from exc
        if not password:
            raise ValueError("A password is required for the Paramiko backend (use the hidden CLI prompt)")
        client = paramiko.SSHClient()
        if insecure_ssh:
            # Intentionally do NOT load known-host keys: accepted host identity
            # is unverified, including when the key changes. Explicit opt-in.
            client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        else:
            client.load_system_host_keys()
            client.set_missing_host_key_policy(paramiko.RejectPolicy())
        try:
            client.connect(hostname=host, port=port, username=username,
                           password=password, timeout=min(timeout, 30),
                           auth_timeout=timeout, banner_timeout=timeout,
                           allow_agent=False, look_for_keys=False)
        except Exception as exc:
            client.close()
            # Avoid exposing exception text, which may include private endpoint details.
            raise ValueError("SSH connection failed; verify address, host key, credentials, and reachability") from exc

    try:
        folder.mkdir(parents=True, exist_ok=True)
        if os.name != "nt":
            folder.chmod(0o700)
        specs = BASE_KINDS + OPTIONAL_KINDS if include_optional else BASE_KINDS
        recorded = {}
        for kind, rr in specs:
            target = " ".join(x for x in ("gtm", kind, rr) if x)
            filename = "gtm_" + kind.replace("-", "_") + "_" + (rr or "all") + ".txt"
            command = "tmsh -q -c 'cd /; list " + target + " recursive all-properties'"
            if netmiko_conn is not None:
                try:
                    if detected_shell == "tmsh":
                        command = "list " + target + " recursive all-properties"
                    data = netmiko_conn.send_command(
                        command, read_timeout=timeout, strip_prompt=True,
                        strip_command=True,
                    )
                    code = 0
                except Exception:
                    recorded[filename] = {"status": "FAILED", "reason": "SSH command failed"}
                    continue
            elif client is not None:
                try:
                    _stdin, stdout, stderr = client.exec_command(command, timeout=timeout, get_pty=False)
                    raw = stdout.read()
                    code = stdout.channel.recv_exit_status()
                    # No stderr text is persisted: it might contain sensitive details.
                    data = raw.decode("utf-8", errors="replace") if isinstance(raw, bytes) else str(raw)
                    stderr.read()
                except Exception:
                    recorded[filename] = {"status": "FAILED", "reason": "SSH command failed"}
                    continue
            else:
                argv = ["ssh", "-T", "-p", str(port), "-o", "StrictHostKeyChecking=yes",
                        "-o", f"ConnectTimeout={min(timeout, 30)}", f"{username}@{host}", command]
                result = subprocess.run(argv, capture_output=True, text=True,
                                        encoding="utf-8", errors="replace", timeout=timeout)
                code, data = result.returncode, result.stdout
            if code != 0:
                recorded[filename] = {"status": "FAILED", "exit_code": code}
                continue
            if not re.search(r"(?m)^\s*gtm\s+" + re.escape(kind), data):
                recorded[filename] = {"status": "EMPTY OR UNRECOGNIZED"}
                continue
            dest = folder / filename
            dest.write_text(data, encoding="utf-8")
            if os.name != "nt":
                dest.chmod(0o600)
            recorded[filename] = {"status": "OK", "sha256": sha256(dest.read_bytes()),
                                  "captured_utc": datetime.now(timezone.utc).isoformat()}
        manifest = {"format": "f5auditdns-tmsh-v1", "device": host, "ssh_backend": backend,
                    "host_key_verification": "DISABLED" if insecure_ssh else "STRICT",
                    "ssh_port": port, "ssh_shell": detected_shell if backend == "netmiko" else "remote-command",
                    "captured_utc": datetime.now(timezone.utc).isoformat(), "files": recorded,
                    "warning": "CONFIDENTIAL: backup may contain secrets. Do not commit or distribute."}
        path = folder / "_tmsh_manifest.json"
        path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
        if os.name != "nt":
            path.chmod(0o600)
        if not any(v.get("status") == "OK" for v in recorded.values()):
            raise ValueError("No valid TMSH definitions collected; check SSH access and tmsh syntax")
        return folder
    finally:
        if client is not None:
            client.close()
        if netmiko_conn is not None:
            netmiko_conn.disconnect()
