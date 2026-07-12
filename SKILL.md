---
name: rpcclient
description: "MS-RPC enumeration via Samba rpcclient — SAMR users/groups, LSARPC SIDs/trusts, SRVSVC shares/sessions, domain password policy, with NTLM/PtH/Kerberos/null-session auth"
requires: {}
requires_approval: true
requires_root: never
category: to-do
---

Use rpcclient to enumerate Windows hosts and Samba servers over MS-RPC named
pipes or `ncacn_ip_tcp`. Supports null sessions, NTLM, pass-the-hash, and
Kerberos. Common pipes covered: SAMR, LSARPC, SRVSVC, NETLOGON.

## Parameters
- `target` (required, string) — target IP, hostname, or `//host` form
- `command` (required, string) — single rpcclient command, or `;`-separated batch (e.g. `"enumdomusers;getdompwinfo"`). Common: enumdomusers, enumdomgroups, enumalsgroups builtin, queryuser <rid>, querygroup <rid>, srvinfo, netshareenum, netshareenumall, netsessenum, netfileenum, getdompwinfo, lsaquery, lsaenumsid, lookupsids, lookupnames, enumtrust, enumdomains
- `username` (optional, string) — SMB username; omit for null session
- `password` (optional, string) — SMB password (cleartext)
- `ntlm_hash` (optional, string) — pass-the-hash; accepts `NT` (32 hex) or `LM:NT` (32:32 hex). Auto-pads LM with the empty-LM constant when only NT is given
- `domain` (optional, string) — domain / workgroup (`-W`)
- `null_session` (optional, boolean, default: false) — force explicit `-N` no-password null session (cleaner in `ps` than `-U %`)
- `kerberos` (optional, boolean, default: false) — use Kerberos (`--use-kerberos=required`); reads ccache if present
- `realm` (optional, string) — Kerberos realm (`-r`)
- `port` (optional, integer) — TCP port (`-p`), typically 445 or 139
- `transport` (optional, string) — binding transport: `ncacn_ip_tcp`, `ncacn_np`, or `ncalrpc`. When set, target is rewritten to `ncacn_ip_tcp:HOST` etc.
- `signing` (optional, string) — `--client-protection`: `sign`, `encrypt`, `plain`, or `default`
- `max_protocol` (optional, string) — `-m` SMB max protocol (e.g. `SMB2`, `SMB3`)
- `auth_file` (optional, string) — path to credentials file (`-A`); avoids creds on the command line
- `debuglevel` (optional, integer) — samba debug level (`-d`), 0–10
- `timeout` (optional, integer, default: 30) — seconds before the process is killed
- `output_format` (optional, string, default: "raw") — `raw` returns rpcclient output verbatim; `parsed` strips the `Domain=[...]` header and the rpcclient banner

## Returns
String. Either rpcclient stdout (optionally with stderr appended on failure) or
an `Error: ...` message. Long output is truncated with a `... [truncated, N
more chars]` marker.

## Notes
- Null sessions are largely closed on patched Windows (post-MS17 hardening). If `NT_STATUS_ACCESS_DENIED` comes back on enumdomusers with no creds, you need credentials, a hash, or Kerberos.
- Pass-the-hash requires the LM:NT colon format on the wire. If you pass just the 32-char NT hash, the handler pads with the well-known empty-LM constant `aad3b435b51404eeaad3b435b51404ee`.
- Batched commands (`-c "a;b;c"`) run in one bind and print each result in order — handy for combined recon.
- For SMB-signing-enforced targets, set `signing: sign`. For sealed channels use `signing: encrypt`.
- Force TCP/445 over named pipes/139 with `transport: ncacn_ip_tcp` and/or `port: 445` when probing modern AD or when 139 is filtered.

## Examples
- Null-session user enumeration: `{target: "10.0.0.5", command: "enumdomusers", null_session: true}`
- PtH query: `{target: "DC01", command: "queryuser 500", username: "Administrator", ntlm_hash: "31d6cfe0d16ae931b73c59d7e0c089c0", domain: "CORP"}`
- Kerberos srvinfo: `{target: "dc01.corp.lab", command: "srvinfo", kerberos: true, realm: "CORP.LAB"}`
- Batched policy + users: `{target: "10.0.0.5", command: "getdompwinfo;enumdomusers", username: "joe", password: "Summer2025!"}`
- Forced TCP transport: `{target: "10.0.0.5", command: "netshareenumall", transport: "ncacn_ip_tcp", port: 445}`
