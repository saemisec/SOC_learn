#!/usr/bin/env bash
# L3-07 : least-privilege Wazuh API user for the Shuffle approval workflow (chapter section 3.10).
#   user   soar-ar
#   policy l307_ar_only : action active-response:command, resources agent:id:002 (WS01) and agent:id:004 (WS02) ONLY
#   role   l307_ar_role
# Result: even with the soar-ar password, Shuffle cannot start an active response on DC01 (001), the manager,
# or any server. This is the second of three layers (glue protected_hosts, Wazuh RBAC, check in the AR script).
#
# Run on the Wazuh manager (10.10.10.50) as root, with the API admin account from the vault (SOC-LAB):
#   export WAZUH_API_ADMIN=wazuh
#   read -rs WAZUH_API_PASS; export WAZUH_API_PASS          # never on the command line
#   read -rs SOAR_AR_PASS;   export SOAR_AR_PASS            # new password for soar-ar, store it in the vault
#   bash L3-07-wazuh-api-rbac.sh create
#   bash L3-07-wazuh-api-rbac.sh show
#   bash L3-07-wazuh-api-rbac.sh test        # proves 004 is allowed and 001 is denied, WITHOUT running a command
#   bash L3-07-wazuh-api-rbac.sh killswitch  # removes the role from soar-ar (emergency stop of SOAR response)
#
# Endpoints (Wazuh 4.x RBAC): POST /security/user/authenticate, /security/users, /security/policies,
# /security/roles, /security/roles/{id}/policies?policy_ids=, /security/users/{id}/roles?role_ids=,
# DELETE /security/users/{id}/roles?role_ids=. The password rules of the Wazuh API apply to SOAR_AR_PASS
# (length and character classes). Not executed in the writing environment.
set -euo pipefail
API="https://127.0.0.1:55000"
C="curl -sk"      # the API uses the self-signed certificate of the all-in-one install

token() { $C -u "$1:$2" -X POST "${API}/security/user/authenticate?raw=true"; }
j() { jq -r "$1"; }

admin_token() {
  : "${WAZUH_API_ADMIN:?export WAZUH_API_ADMIN}" "${WAZUH_API_PASS:?export WAZUH_API_PASS}"
  TOKEN=$(token "$WAZUH_API_ADMIN" "$WAZUH_API_PASS")
  [[ -n "$TOKEN" && "$TOKEN" != *error* ]] || { echo "admin login failed" >&2; exit 1; }
  H=(-H "Authorization: Bearer ${TOKEN}" -H "Content-Type: application/json")
}

create() {
  admin_token
  : "${SOAR_AR_PASS:?export SOAR_AR_PASS}"
  uid=$($C "${H[@]}" -X POST "${API}/security/users" \
        -d "{\"username\":\"soar-ar\",\"password\":\"${SOAR_AR_PASS}\"}" | j '.data.affected_items[0].id')
  pid=$($C "${H[@]}" -X POST "${API}/security/policies" -d '{
        "name":"l307_ar_only",
        "policy":{"actions":["active-response:command"],
                  "resources":["agent:id:002","agent:id:004"],
                  "effect":"allow"}}' | j '.data.affected_items[0].id')
  rid=$($C "${H[@]}" -X POST "${API}/security/roles" -d '{"name":"l307_ar_role"}' | j '.data.affected_items[0].id')
  $C "${H[@]}" -X POST "${API}/security/roles/${rid}/policies?policy_ids=${pid}" | j '.message'
  $C "${H[@]}" -X POST "${API}/security/users/${uid}/roles?role_ids=${rid}" | j '.message'
  echo "soar-ar user=${uid} policy=${pid} role=${rid}  (write these IDs into the as-built)"
}

show() {
  admin_token
  $C "${H[@]}" "${API}/security/users?search=soar-ar" | jq '.data.affected_items[] | {id, username, roles}'
  $C "${H[@]}" "${API}/security/policies?search=l307" | jq '.data.affected_items[] | {id, name, policy}'
}

test_perm() {
  : "${SOAR_AR_PASS:?export SOAR_AR_PASS}"
  t=$(token soar-ar "$SOAR_AR_PASS")
  # A command name that does not exist: the request is authorised or not BEFORE anything runs.
  for a in 004 001; do
    echo "agent ${a}:"
    $C -H "Authorization: Bearer ${t}" -H "Content-Type: application/json" -X PUT \
       "${API}/active-response?agents_list=${a}" -d '{"command":"l307-rbac-probe-does-not-exist"}' \
       | jq -c '{error, message: .message, failed: .data.failed_items}'
  done
  echo "expect: 004 fails on the unknown command (authorised), 001 fails with a permission/RBAC error"
}

killswitch() {
  admin_token
  uid=$($C "${H[@]}" "${API}/security/users?search=soar-ar" | j '.data.affected_items[0].id')
  rid=$($C "${H[@]}" "${API}/security/roles?search=l307_ar_role" | j '.data.affected_items[0].id')
  $C "${H[@]}" -X DELETE "${API}/security/users/${uid}/roles?role_ids=${rid}" | j '.message'
  echo "soar-ar has no role now: every PUT /active-response from Shuffle is denied. Undo with: create (role step)."
}

case "${1:-}" in
  create) create ;;
  show) show ;;
  test) test_perm ;;
  killswitch) killswitch ;;
  *) echo "usage: $0 create|show|test|killswitch" >&2; exit 2 ;;
esac
