#!/usr/bin/env bash
# L3-02 : Detection engineering - the pipeline of the detection repository (chapter section 3.3).
#
# Runs on SRV-LNX01 (10.10.10.30), user analyst, from the root of the working copy of /srv/git/detections.git.
# The lab has no internet and no CI server, so "CI" is this script, called by the Git hooks and by hand.
#
#   ./L3-02-ci.sh lint           structure checks (no network): YAML/XML parse, unique Sigma ids, required fields,
#                                ATT&CK tags, every DE-ID has an ADS section and an inventory row, rule ID range
#   ./L3-02-ci.sh sigma          sigma check (if the sub-command exists in your sigma-cli) + convert every rule to Lucene
#   ./L3-02-ci.sh test           install the rule file on the manager (staging = lab manager, with rollback),
#                                then L3-02-run-tests.py logtest; FAIL rolls back
#   ./L3-02-ci.sh backtest FROM TO   run the converted queries on wazuh-archives-* (FP estimate)
#   ./L3-02-ci.sh coverage       Navigator layer + metrics (L3-02-coverage.py)
#   ./L3-02-ci.sh deploy         = test, then restart the manager for real and run the smoke test
#   ./L3-02-ci.sh all            lint sigma test coverage
#   ./L3-02-ci.sh install-hooks  pre-commit (lint) and pre-push (lint + sigma) hooks in .git/hooks
#   ./L3-02-ci.sh print-wrapper  print the root-owned install wrapper to put on the manager (one time)
#
# Deployment model: the account "detdeploy" on the manager may run ONLY /usr/local/sbin/l302-install-rules with sudo
# (sudoers line printed by print-wrapper). No root ssh, no password in this script, ssh key with a passphrase in the agent.
# Secrets: WAZUH_API_PASS (API user l302_ci, role with logtest permission) and WAZUH_INDEXER_PASS (hunt_ro) from the
# environment or prompted by L3-02-run-tests.py. Never commit them.
#
# Tools (offline install, chapter 3.2): python3 >= 3.11 for sigma-cli, sigma-cli 4.1.2 + pySigma 2.4.0 +
# pySigma-backend-opensearch in a venv at ~/venv-sigma, xmllint (libxml2-utils), python3-yaml.
# Chapter L3-02. Not executed in the writing environment.
set -euo pipefail

MANAGER=${MANAGER:-10.10.10.50}
DEPLOY_USER=${DEPLOY_USER:-detdeploy}
VENV=${VENV:-$HOME/venv-sigma}
SIGMA_FILES=${SIGMA_FILES:-$(ls rules/sigma/*.yml 2>/dev/null || ls L3-02-sigma-rules.yml)}
WAZUH_FILE=${WAZUH_FILE:-$(ls rules/wazuh/L3-02-wazuh-rules.xml 2>/dev/null || echo L3-02-wazuh-rules.xml)}
PIPELINE=${PIPELINE:-$(ls pipelines/L3-02-pysigma-wazuh-pipeline.yml 2>/dev/null || echo L3-02-pysigma-wazuh-pipeline.yml)}
TESTS=${TESTS:-$(ls tests/L3-02-test-events.jsonl 2>/dev/null || echo L3-02-test-events.jsonl)}
ADS=${ADS:-$(ls docs/L3-02-ads.md 2>/dev/null || echo L3-02-ads.md)}
INVENTORY=${INVENTORY:-$(ls L3-02-detection-inventory.csv 2>/dev/null || echo docs/L3-02-detection-inventory.csv)}
BUILD=build
ID_MIN=103200; ID_MAX=103299

say()  { printf '\n== %s\n' "$*"; }
fail() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }

lint() {
  say "lint"
  command -v xmllint >/dev/null || fail "xmllint missing (apt install libxml2-utils)"
  # Wazuh rule files have several top-level <group> elements: wrap them to check well-formedness.
  { echo '<root>'; cat "$WAZUH_FILE"; echo '</root>'; } | xmllint --noout - || fail "$WAZUH_FILE is not well-formed XML"
  python3 - "$WAZUH_FILE" "$ID_MIN" "$ID_MAX" "$ADS" "$INVENTORY" $SIGMA_FILES <<'PY'
import csv, re, sys, uuid
import yaml
wazuh, lo, hi, ads, inv, *sigmas = sys.argv[1:]
lo, hi = int(lo), int(hi)
errors = []
# Wazuh: IDs in range (overwrite tombstones of other chapters are allowed), no duplicate IDs, every rule has a description
x = open(wazuh, encoding="utf-8").read()
ids = re.findall(r'<rule id="(\d+)"([^>]*)>', x)
seen = set()
for rid, attrs in ids:
    r = int(rid)
    if rid in seen: errors.append(f"wazuh: duplicate rule id {rid}")
    seen.add(rid)
    if not (lo <= r <= hi) and 'overwrite="yes"' not in attrs:
        errors.append(f"wazuh: rule {rid} outside {lo}-{hi} and not an overwrite")
for m in re.finditer(r'<rule id="(\d+)".*?</rule>', x, re.S):
    if "<description>" not in m.group(0): errors.append(f"wazuh: rule {m.group(1)} has no description")
# Sigma
REQUIRED = ("title", "id", "status", "description", "author", "date", "logsource", "detection", "level", "tags", "falsepositives")
STATUS = {"stable", "test", "experimental", "deprecated", "unsupported"}
LEVEL = {"informational", "low", "medium", "high", "critical"}
sig_ids, de_ids = [], set()
for f in sigmas:
    for n, doc in enumerate(yaml.safe_load_all(open(f, encoding="utf-8")), 1):
        if not doc: continue
        if "correlation" in doc:  # correlation rules have a different required set
            continue
        for k in REQUIRED:
            if k not in doc: errors.append(f"{f} doc {n}: missing '{k}'")
        try: uuid.UUID(str(doc.get("id")))
        except ValueError: errors.append(f"{f} doc {n}: id is not a UUID")
        sig_ids.append(str(doc.get("id")))
        if doc.get("status") not in STATUS: errors.append(f"{f} doc {n}: bad status {doc.get('status')}")
        if doc.get("level") not in LEVEL: errors.append(f"{f} doc {n}: bad level {doc.get('level')}")
        tags = doc.get("tags") or []
        if not any(re.fullmatch(r"attack\.t\d{4}(\.\d{3})?", t) for t in tags):
            errors.append(f"{f} doc {n}: no ATT&CK technique tag")
        for t in tags:
            if t != t.lower(): errors.append(f"{f} doc {n}: tag not lower case: {t}")
        de_ids.update(re.findall(r"DE-\d{4}-\d{3}", str(doc.get("description", ""))))
        if "condition" not in (doc.get("detection") or {}): errors.append(f"{f} doc {n}: detection without condition")
dups = {i for i in sig_ids if sig_ids.count(i) > 1}
if dups: errors.append(f"sigma: duplicate ids {sorted(dups)}")
# every DE-ID: ADS section and inventory row
ads_text = open(ads, encoding="utf-8").read()
inv_ids = {row["det_id"] for row in csv.DictReader(open(inv, encoding="utf-8"))}
for d in sorted(de_ids):
    if f"## {d}" not in ads_text: errors.append(f"ADS: no section '## {d}' in {ads}")
    if d not in inv_ids: errors.append(f"inventory: no row for {d}")
for e in errors: print("  " + e)
print(f"  {len(sig_ids)} Sigma rules, {len(ids)} Wazuh rules, {len(de_ids)} detection IDs, {len(errors)} problems")
sys.exit(1 if errors else 0)
PY
}

sigma() {
  say "sigma"
  # shellcheck disable=SC1091
  source "$VENV/bin/activate"
  if sigma --help 2>/dev/null | grep -qw check; then
    sigma check $SIGMA_FILES || fail "sigma check reported errors"
  else
    echo "  (this sigma-cli has no 'check' sub-command; lint() covered the structure)"
  fi
  mkdir -p "$BUILD/lucene"
  rm -f "$BUILD"/lucene/*.txt
  for f in $SIGMA_FILES; do
    sigma convert -t opensearch -p "$PIPELINE" --output-dir "$BUILD/lucene" \
      --output-filename-template '{stem}-{index}.txt' "$f" || fail "conversion failed for $f"
  done
  ls -1 "$BUILD/lucene"
  python3 "$(dirname "$0")/L3-02-run-tests.py" sigma-events --tests "$TESTS" --out "$BUILD/sigma-events"
  deactivate
}

remote_install() {   # $1 = test|deploy
  scp -q "$WAZUH_FILE" "$DEPLOY_USER@$MANAGER:incoming/L3-02-wazuh-rules.xml"
  ssh "$DEPLOY_USER@$MANAGER" "sudo /usr/local/sbin/l302-install-rules $1"
}

test_rules() {
  say "test (staging on the lab manager, rollback on failure)"
  remote_install test || fail "install or wazuh-analysisd -t failed on the manager (rolled back)"
  mkdir -p "$BUILD"
  if ! python3 "$(dirname "$0")/L3-02-run-tests.py" logtest --tests "$TESTS" --results "$BUILD/test-results.json"; then
    ssh "$DEPLOY_USER@$MANAGER" "sudo /usr/local/sbin/l302-install-rules rollback"
    fail "logtest failures: previous rule file restored"
  fi
}

deploy() {
  test_rules
  say "deploy"
  remote_install deploy || fail "restart failed (wrapper rolled back)"
  echo "  deployed. Smoke test: run one simulation (chapter 3.10) and check Threat Hunting: rule.groups:l302"
  git tag -a "deploy-$(date -u +%Y%m%dT%H%MZ)" -m "deployed $(git rev-parse --short HEAD) to $MANAGER"
}

backtest() {
  say "backtest $1 -> $2"
  python3 "$(dirname "$0")/L3-02-run-tests.py" backtest --queries "$BUILD/lucene" --from "$1" --to "$2"
}

coverage() {
  say "coverage"
  python3 "$(dirname "$0")/L3-02-coverage.py" --sigma $SIGMA_FILES --wazuh "$WAZUH_FILE" --inventory "$INVENTORY" \
    --results "$BUILD/test-results.json" --layer "$BUILD/l302-navigator-layer.json"
}

install_hooks() {
  say "install-hooks"
  local root; root=$(git rev-parse --show-toplevel)
  cat > "$root/.git/hooks/pre-commit" <<'H'
#!/usr/bin/env bash
exec "$(git rev-parse --show-toplevel)/L3-02-ci.sh" lint
H
  cat > "$root/.git/hooks/pre-push" <<'H'
#!/usr/bin/env bash
set -e
"$(git rev-parse --show-toplevel)/L3-02-ci.sh" lint
"$(git rev-parse --show-toplevel)/L3-02-ci.sh" sigma
H
  chmod 750 "$root/.git/hooks/pre-commit" "$root/.git/hooks/pre-push"
  echo "  hooks installed (bypassable with --no-verify: the server-side check is the review, chapter 3.3)"
}

print_wrapper() {
cat <<'W'
# ---- /usr/local/sbin/l302-install-rules on the Wazuh manager (root:root, 0750) ----
#!/usr/bin/env bash
# usage: l302-install-rules test|deploy|rollback
set -euo pipefail
SRC=/home/detdeploy/incoming/L3-02-wazuh-rules.xml
DST=/var/ossec/etc/rules/L3-02-wazuh-rules.xml
BAK=/var/ossec/etc/rules-backup/L3-02-wazuh-rules.xml.$(date -u +%Y%m%dT%H%M%SZ)
mkdir -p /var/ossec/etc/rules-backup
case "$1" in
  test|deploy)
    [[ -s $SRC ]] || { echo "no incoming file"; exit 1; }
    [[ -f $DST ]] && cp -p "$DST" "$BAK" && ln -sfn "$BAK" /var/ossec/etc/rules-backup/last
    install -o wazuh -g wazuh -m 660 "$SRC" "$DST"
    if ! /var/ossec/bin/wazuh-analysisd -t; then
      [[ -L /var/ossec/etc/rules-backup/last ]] && install -o wazuh -g wazuh -m 660 "$(readlink /var/ossec/etc/rules-backup/last)" "$DST"
      echo "analysisd -t failed: rolled back"; exit 1
    fi
    # logtest sessions load the ruleset from disk: no restart needed for "test" (L1-02 3.4)
    if [[ $1 == deploy ]]; then
      systemctl restart wazuh-manager
      sleep 15; systemctl is-active --quiet wazuh-manager || { install -o wazuh -g wazuh -m 660 "$(readlink /var/ossec/etc/rules-backup/last)" "$DST"; systemctl restart wazuh-manager; echo "restart failed: rolled back"; exit 1; }
    fi
    ;;
  rollback)
    install -o wazuh -g wazuh -m 660 "$(readlink /var/ossec/etc/rules-backup/last)" "$DST"
    echo "rolled back to $(readlink /var/ossec/etc/rules-backup/last)"
    ;;
  *) echo "usage: $0 test|deploy|rollback"; exit 2 ;;
esac
# ---- sudoers, with visudo -f /etc/sudoers.d/detdeploy ----
# detdeploy ALL=(root) NOPASSWD: /usr/local/sbin/l302-install-rules test, /usr/local/sbin/l302-install-rules deploy, /usr/local/sbin/l302-install-rules rollback
W
}

case "${1:-}" in
  lint) lint ;;
  sigma) sigma ;;
  test) test_rules ;;
  backtest) [[ $# -eq 3 ]] || fail "usage: $0 backtest FROM TO"; backtest "$2" "$3" ;;
  coverage) coverage ;;
  deploy) lint; sigma; deploy ;;
  all) lint; sigma; test_rules; coverage ;;
  install-hooks) install_hooks ;;
  print-wrapper) print_wrapper ;;
  *) echo "usage: $0 lint|sigma|test|backtest FROM TO|coverage|deploy|all|install-hooks|print-wrapper"; exit 2 ;;
esac
