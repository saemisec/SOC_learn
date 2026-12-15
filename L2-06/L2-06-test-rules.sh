#!/bin/bash
# L2-06 : positive tests for L2-06-wazuh-rules.xml through the Wazuh logtest API (log_format eventchannel).
#
# Where : Wazuh manager 10.10.10.50, bash, any user that can reach the API (root not needed).
# Needs : curl, jq. The rules and CDB lists of L2-06 installed, analysisd restarted.
# Usage : WAZUH_API_USER=wazuh-wui WAZUH_API_PASS='<from the vault SOC-LAB>' bash L2-06-test-rules.sh L2-06-sample-events.jsonl [T05]
#         The optional second argument runs one test only.
# Why the API and not the wazuh-logtest CLI: the CLI cannot set log_format eventchannel (L1-02 section 3.7.4).
#
# Each JSONL line: {"id","expect","repeat"?,"vary"?,"note","event":{...}}
#   repeat/vary : send the event N times in ONE logtest session (token), with eventdata.<vary> = <value><i>,
#                 so frequency/different_field rules can correlate.
# Output: one line per test, PASS / FAIL, the final rule ID and level. Exit code = number of FAILs.
#
# Limits (also chapter 10): FIM rule 102653 cannot be tested this way (syscheck events are not eventchannel).
# A FAIL is information, not a broken rule by itself: read the "got" rule. If it is a built-in sibling, that is the
# shadowing case of L1-02 section 2.6; add the built-in ID to <if_sid> of the L2-06 rule.

set -u
FILE="${1:?usage: $0 <jsonl> [test-id]}"
ONLY="${2:-}"
API="https://10.10.10.50:55000"
: "${WAZUH_API_USER:?set WAZUH_API_USER}"
: "${WAZUH_API_PASS:?set WAZUH_API_PASS}"

TOKEN=$(curl -sk -u "$WAZUH_API_USER:$WAZUH_API_PASS" -X POST "$API/security/user/authenticate?raw=true")
[ -n "$TOKEN" ] && [ "${TOKEN:0:2}" != '{"' ] || { echo "API authentication failed"; exit 99; }

fails=0
while IFS= read -r line; do
  [ -z "$line" ] && continue
  id=$(jq -r '.id' <<<"$line")
  [ -n "$ONLY" ] && [ "$id" != "$ONLY" ] && continue
  expect=$(jq -r '.expect' <<<"$line")
  repeat=$(jq -r '.repeat // 1' <<<"$line")
  vary=$(jq -r '.vary // ""' <<<"$line")
  session=""
  rule=""; level=""
  for i in $(seq 1 "$repeat"); do
    if [ -n "$vary" ]; then
      ev=$(jq -c --arg f "$vary" --arg i "$i" '.event | .win.eventdata[$f] = (.win.eventdata[$f] + $i)' <<<"$line")
    else
      ev=$(jq -c '.event' <<<"$line")
    fi
    body=$(jq -n --arg e "$ev" --arg t "$session" \
      '{event:$e, log_format:"eventchannel", location:"EventChannel"} + (if $t=="" then {} else {token:$t} end)')
    out=$(curl -sk -X PUT "$API/logtest" -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' -d "$body")
    session=$(jq -r '.data.token // ""' <<<"$out")
    rule=$(jq -r '.data.output.rule.id // "none"' <<<"$out")
    level=$(jq -r '.data.output.rule.level // "-"' <<<"$out")
  done
  # close the session so analysisd does not keep it until the timeout
  [ -n "$session" ] && curl -sk -X DELETE "$API/logtest/sessions/$session" -H "Authorization: Bearer $TOKEN" >/dev/null
  if [ "$rule" = "$expect" ]; then
    printf 'PASS %-4s expect %-7s got %-7s level %-3s\n' "$id" "$expect" "$rule" "$level"
  else
    printf 'FAIL %-4s expect %-7s got %-7s level %-3s  %s\n' "$id" "$expect" "$rule" "$level" "$(jq -r '.note' <<<"$line")"
    fails=$((fails+1))
  fi
done < "$FILE"

echo "fails: $fails"
exit "$fails"
