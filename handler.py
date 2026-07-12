import os
import re
import subprocess
import tempfile

from modules.log_bridge import log_error, log_info

_NT_HASH_RE = re.compile(r"^[0-9a-fA-F]{32}$")
_LMNT_HASH_RE = re.compile(r"^[0-9a-fA-F]{32}:[0-9a-fA-F]{32}$")
_EMPTY_LM = "aad3b435b51404eeaad3b435b51404ee"
_VALID_TRANSPORTS = {"ncacn_ip_tcp", "ncacn_np", "ncalrpc"}
_VALID_SIGNING = {"sign", "encrypt", "plain", "default"}


def handle_rpcclient(args: dict) -> str:
    target = (args.get("target") or "").strip()
    command = (args.get("command") or "").strip()
    username = (args.get("username") or "").strip()
    password = args.get("password") or ""
    ntlm_hash = (args.get("ntlm_hash") or "").strip()
    domain = (args.get("domain") or "").strip()
    null_session = bool(args.get("null_session", False))
    kerberos = bool(args.get("kerberos", False))
    realm = (args.get("realm") or "").strip()
    port = args.get("port")
    transport = (args.get("transport") or "").strip()
    signing = (args.get("signing") or "").strip()
    max_protocol = (args.get("max_protocol") or "").strip()
    auth_file = (args.get("auth_file") or "").strip()
    debuglevel = args.get("debuglevel")
    timeout = args.get("timeout", 30)
    output_format = (args.get("output_format") or "raw").strip().lower()

    if not target or not command:
        return "Error: 'target' and 'command' parameters are required"

    try:
        timeout = int(timeout)
        if timeout <= 0:
            return "Error: 'timeout' must be a positive integer"
    except (TypeError, ValueError):
        return "Error: 'timeout' must be an integer"

    if transport and transport not in _VALID_TRANSPORTS:
        return f"Error: 'transport' must be one of {sorted(_VALID_TRANSPORTS)}"
    if signing and signing not in _VALID_SIGNING:
        return f"Error: 'signing' must be one of {sorted(_VALID_SIGNING)}"

    cmd = ["rpcclient"]
    pw_file_path = None

    # Authentication
    if auth_file:
        cmd.extend(["-A", auth_file])
    elif null_session and not username:
        cmd.append("-N")
    elif username:
        if ntlm_hash:
            if _LMNT_HASH_RE.match(ntlm_hash):
                pwd = ntlm_hash
            elif _NT_HASH_RE.match(ntlm_hash):
                pwd = f"{_EMPTY_LM}:{ntlm_hash}"
            else:
                return "Error: 'ntlm_hash' must be 32 hex chars (NT) or 32:32 hex (LM:NT)"
            cmd.extend(["-U", f"{username}%{pwd}", "--pw-nt-hash"])
        elif password:
            # Write username/password to a 0600 authentication file (-A) instead
            # of putting the cleartext password on argv where it is visible via
            # ps/proc, mirroring ldapsearch's tempfile pattern. File format is
            # rpcclient's own documented -A/--authentication-file format.
            fd, pw_file_path = tempfile.mkstemp(prefix="ow_rpcclient_")
            try:
                os.write(fd, f"username = {username}\npassword = {password}\n".encode("utf-8"))
            finally:
                os.close(fd)
            try:
                os.chmod(pw_file_path, 0o600)
            except OSError:
                pass
            cmd.extend(["-A", pw_file_path])
        else:
            cmd.extend(["-U", username])
        if domain:
            cmd.extend(["-W", domain])
    else:
        cmd.append("-N")

    if kerberos:
        cmd.append("--use-kerberos=required")
    if realm:
        cmd.extend(["-r", realm])
    if port is not None:
        try:
            cmd.extend(["-p", str(int(port))])
        except (TypeError, ValueError):
            return "Error: 'port' must be an integer"
    if signing:
        cmd.append(f"--client-protection={signing}")
    if max_protocol:
        cmd.extend(["-m", max_protocol])
    if debuglevel is not None:
        try:
            cmd.extend(["-d", str(int(debuglevel))])
        except (TypeError, ValueError):
            return "Error: 'debuglevel' must be an integer"

    # Target / transport binding
    if transport:
        host = target.lstrip("/")
        endpoint = f"{transport}:{host}"
    else:
        endpoint = target

    cmd.extend([endpoint, "-c", command])

    _cmd_verb = command.split(None, 1)[0] if command else ""
    log_info(f"rpcclient invocation target={target} command={_cmd_verb!r} (args redacted)")

    try:
        result = subprocess.run(
            cmd,
            shell=False,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return f"Error: rpcclient timed out after {timeout}s."
    except FileNotFoundError:
        return "Error: rpcclient not found. Install with: sudo apt-get install -y samba-common-bin"
    except Exception as e:
        log_error("rpcclient handler failed", exception=e, extra={"target": target})
        return f"Error running rpcclient: {e}"
    finally:
        if pw_file_path:
            try:
                os.unlink(pw_file_path)
            except OSError:
                pass

    stdout = (result.stdout or "").strip()
    stderr = (result.stderr or "").strip()

    if not stdout:
        if result.returncode != 0:
            return f"Error: rpcclient exited {result.returncode}. {stderr or 'no stderr'}"
        return f"No output. {stderr}" if stderr else "No results. Connection may have failed."

    output = stdout
    if stderr and result.returncode != 0:
        output = f"{stdout}\n[stderr]\n{stderr}\n[exit={result.returncode}]"
    elif stderr:
        # surface warnings (e.g. partial NT_STATUS_ACCESS_DENIED on a batched cmd)
        output = f"{stdout}\n[stderr]\n{stderr}"

    if output_format == "parsed":
        lines = []
        for ln in output.splitlines():
            s = ln.strip()
            if not s:
                continue
            if s.startswith("Domain=["):
                continue
            if s.lower().startswith("session setup failed"):
                continue
            lines.append(ln)
        output = "\n".join(lines)

    max_len = 6000
    if len(output) > max_len:
        extra = len(output) - max_len
        output = output[:max_len] + f"\n... [truncated, {extra} more chars]"

    return output
