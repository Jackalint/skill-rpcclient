---
tool: rpcclient
check: command -v rpcclient >/dev/null 2>&1 && rpcclient --version >/dev/null 2>&1
install: sudo apt-get update && sudo apt-get install -y samba-common-bin
uninstall: sudo apt-get remove -y samba-common-bin
gui: false
startup_message: "Installing samba-common-bin (provides rpcclient and friends)."
timeout: 300
---
