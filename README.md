<div align="center">

# `rpcclient`

### Rpcclient

_MS-RPC enumeration via Samba rpcclient — SAMR users/groups, LSARPC SIDs/trusts, SRVSVC shares/sessions, domain password policy, with NTLM/PtH/Kerberos/null-session auth_

[![MITRE ATT&CK](https://img.shields.io/static/v1?label=MITRE+ATT%26CK&message=Discovery&color=457b9d&style=for-the-badge)](https://attack.mitre.org/tactics/TA0007/) ![approval](https://img.shields.io/static/v1?label=approval&message=required&color=critical&style=for-the-badge) ![root](https://img.shields.io/static/v1?label=root&message=never&color=success&style=for-the-badge)

</div>

---

## Overview

Use rpcclient to enumerate Windows hosts and Samba servers over MS-RPC named
pipes or `ncacn_ip_tcp`. Supports null sessions, NTLM, pass-the-hash, and
Kerberos. Common pipes covered: SAMR, LSARPC, SRVSVC, NETLOGON.

## At a Glance

| Property | Value |
| :--- | :--- |
| **MITRE ATT&CK Tactic** | [Discovery](https://attack.mitre.org/tactics/TA0007/) (`TA0007`) |
| **Requires Approval** | Yes |
| **Requires Root** | Never |
| **Install Timeout** | `300s` |

## Installation

<details open>
<summary><b>&nbsp;Install</b></summary>

```bash
sudo apt-get update && sudo apt-get install -y samba-common-bin
```

</details>

<details>
<summary><b>&nbsp;Verify installation</b></summary>

```bash
command -v rpcclient >/dev/null 2>&1 && rpcclient --version >/dev/null 2>&1
```

</details>

<details>
<summary><b>&nbsp;Uninstall</b></summary>

```bash
sudo apt-get remove -y samba-common-bin
```

</details>

> [!NOTE]
> Installing samba-common-bin (provides rpcclient and friends).

## Documentation

| File | Contents |
| :--- | :--- |
| [`SKILL.md`](SKILL.md) | Parameter reference, returns, examples, edge cases |
| [`INSTALL.md`](INSTALL.md) | Install / uninstall pipeline |
| [`handler.py`](handler.py) | Python implementation |

---

<div align="center">

<sub>Part of the <b>OpenWar</b> <code>skills/tools</code> collection</sub>

</div>
