#!/usr/bin/env bash
# BASE-04 : Scripting for analysts - offline self-test of the chapter's tools on the sample data.
# Run it after you copy the folder to your analysis VM, before you trust any output:
#   cd BASE-04 && python3 -m venv ~/venv-base04 && ~/venv-base04/bin/pip install -r BASE-04-requirements.txt
#   PY=~/venv-base04/bin/python ./BASE-04-selftest.sh
# Needs: python3 (3.10+), jq. pwsh is optional (PowerShell checks are skipped without it).
set -uo pipefail
cd "$(dirname "$0")"
PY="${PY:-python3}"
pass=0; fail=0
check() {  # check "<name>" "<expected regex>" <command...>
  local name="$1" want="$2"; shift 2
  local out; out="$("$@" 2>&1)"
  if grep -Eq -- "$want" <<<"$out"; then echo "PASS  $name"; pass=$((pass+1))
  else echo "FAIL  $name   (expected /$want/)"; echo "$out" | tail -5 | sed 's/^/      /'; fail=$((fail+1)); fi
}

check "logon types from sample JSONL" "4624 +5 +Service +72" \
  "$PY" -I BASE-04-evtx2json.py --from-jsonl BASE-04-sample-security-2026-12-12.jsonl --count-logon-types
check "summary finds the spray" "PASSWORD SPRAY \(23 users" \
  "$PY" -I BASE-04-failed-logon-summary.py BASE-04-sample-security-2026-12-12.jsonl
check "summary links the success" "SUCCESS from this IP: n.jafari@WS01" \
  "$PY" -I BASE-04-failed-logon-summary.py BASE-04-sample-security-2026-12-12.jsonl
check "summary reads Wazuh alerts (dedupe)" "duplicates dropped: 5" \
  "$PY" -I BASE-04-failed-logon-summary.py BASE-04-sample-wazuh-alerts-2026-12-12.json
check "summary reads the PowerShell CSV" "failures counted: 116" \
  "$PY" -I BASE-04-failed-logon-summary.py BASE-04-sample-failed-logons-2026-12-12.csv
check "stale credential is periodic" "periodic ~30m" \
  "$PY" -I BASE-04-failed-logon-summary.py BASE-04-sample-security-2026-12-12.jsonl
check "regex parser: sshd + MikroTik" "ssh_failed=7, fw_log=7" \
  "$PY" -I BASE-04-parse-text-logs.py BASE-04-sample-text-logs.log --summary
check "IOC extraction refangs" "login-corp-internal.top" \
  "$PY" -I BASE-04-parse-text-logs.py BASE-04-sample-iocs.txt --iocs
check "enrichment never sends internal IPs" "not a public IP" \
  "$PY" -I BASE-04-enrich-ip.py 10.10.99.5 --cache /tmp/base04-selftest-cache.json
check "bash/jq summary" "23 users +62 failures +10.10.99.5" \
  ./BASE-04-alerts-summary.sh BASE-04-sample-wazuh-alerts-2026-12-12.json 2026-12-12
if command -v pwsh >/dev/null; then
  check "PowerShell report on CSV" "PASSWORD SPRAY\?" \
    pwsh -NoLogo -NoProfile -File BASE-04-Get-FailedLogonReport.ps1 -FromCsv BASE-04-sample-failed-logons-2026-12-12.csv
else
  echo "SKIP  PowerShell checks (pwsh not installed)"
fi
echo "passed=$pass failed=$fail"
[[ $fail -eq 0 ]]
