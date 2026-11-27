#!/bin/bash
# SIBERIA SANDBOX end-to-end check on an installed server.  Run as root:  sudo bash tests/e2e.sh
# Creates its own throwaway e2e admin and users (real accounts and their passwords are not touched),
# detonates the harmless test samples and verifies roles, security controls and reports.
set -uo pipefail
cd "$(dirname "$0")/.."
PORT=$(sed -n 's/^SIBERIA_PORT=//p' /etc/siberia/siberia.env); B="https://127.0.0.1:${PORT:-8080}"
RUN=$(date +%s | tail -c 6)  # unique e2e usernames per run
ADMIN_USER=e2e-admin-$RUN
ADMIN_PW="E2e-Adm1n-$RUN-$(head -c 6 /dev/urandom | od -An -tx1 | tr -d ' \n')"
printf '%s\n' "$ADMIN_PW" | siberia-admin create-user "$ADMIN_USER" --role admin --name E2E >/dev/null \
  || { echo "cannot create e2e admin (run as root after install)" >&2; exit 1; }
TMP=$(mktemp -d); trap 'rm -rf "$TMP"' EXIT
PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); printf '  ok   %s\n' "$1"; }
bad() { FAIL=$((FAIL+1)); printf '  FAIL %s\n' "$1"; }
check() { if [[ "$2" == "$3" ]]; then ok "$1"; else bad "$1 (got '$2', want '$3')"; fi; }

code() { curl -sk -o /dev/null -w '%{http_code}' "$@"; }
login() {  # login JAR USER PASS -> http code
  curl -sk -c "$1" -b "$1" -o /dev/null -w '%{http_code}' -d "username=$2" --data-urlencode "password=$3" -d next=/ "$B/login"
}
csrf() { curl -sk -b "$1" "$B$2" | grep -ao 'name="csrf" value="[0-9a-f]*"' | head -1 | sed 's/.*value="//;s/"$//'; }
wait_task() {  # wait_task JAR ID -> status
  local s i; for i in $(seq 1 60); do
    s=$(curl -sk -b "$1" "$B/api/task/$2" | python3 -c 'import sys,json; print(json.load(sys.stdin)["task"]["status"])' 2>/dev/null)
    [[ $s == reported || $s == failed ]] && { echo "$s"; return; }; sleep 3; done; echo timeout; }

echo "== security controls"
check "no session -> redirect to login" "$(code "$B/")" 303
check "API without auth -> 401" "$(code "$B/api/tasks")" 401
check "swagger/openapi disabled" "$(code "$B/api/docs")$(code "$B/openapi.json")" 404404
H=$(curl -skI "$B/login")
for h in content-security-policy strict-transport-security x-frame-options x-content-type-options referrer-policy; do
  grep -qi "^$h:" <<<"$H" && ok "header $h" || bad "header $h"; done
grep -qi '^server: uvicorn' <<<"$H" && bad "server banner hidden" || ok "server banner hidden"

check "POST without session -> login?next=/" "$(curl -sk -o /dev/null -w '%{redirect_url}' -X POST "$B/admin/users/1/update" | sed 's|https://127.0.0.1:[0-9]*||')" "/login?next=/"

echo "== login"
check "admin login" "$(login "$TMP/a" "$ADMIN_USER" "$ADMIN_PW")" 303
grep -q 'siberia_session' "$TMP/a" && ok "session cookie set" || bad "session cookie set"
grep -q '^#HttpOnly_.*siberia_session' "$TMP/a" && ok "cookie HttpOnly" || bad "cookie HttpOnly"
check "open redirect blocked" "$(curl -sk -o /dev/null -w '%{redirect_url}' -d "username=$ADMIN_USER" --data-urlencode "password=$ADMIN_PW" -d 'next=//evil.ru' "$B/login" | sed 's|https://127.0.0.1:[0-9]*||')" "/"

echo "== user management"
T=$(csrf "$TMP/a" /admin/users)
for u in e2e-analyst-$RUN:analyst e2e-viewer-$RUN:viewer e2e-analyst2-$RUN:analyst; do
  name=${u%%:*}; role=${u##*:}
  curl -sk -b "$TMP/a" -o /dev/null -d "csrf=$T" -d "username=$name" -d "full_name=E2E" -d "password=E2e-Passw0rd-x" -d "role=$role" "$B/admin/users/create"
done
ADMIN_ID=$(curl -sk -b "$TMP/a" "$B/api/me" | python3 -c 'import sys,json; print(json.load(sys.stdin)["id"])')
check "admin cannot reset own password from users table" "$(code -b "$TMP/a" -d "csrf=$T" -d action=password -d password=Other-Passw0rd-1 "$B/admin/users/$ADMIN_ID/update")" 400
check "admin password unchanged" "$(login "$TMP/a2" "$ADMIN_USER" "$ADMIN_PW")" 303
check "weak password rejected" "$(code -b "$TMP/a" -d "csrf=$T" -d username=e2e-weak-$RUN -d password=123 -d role=viewer "$B/admin/users/create")" 400
check "users page without CSRF -> 403" "$(code -b "$TMP/a" -d username=x -d password=Abcdefgh-123 -d role=viewer "$B/admin/users/create")" 403
check "analyst login" "$(login "$TMP/n" e2e-analyst-$RUN E2e-Passw0rd-x)" 303
check "viewer login" "$(login "$TMP/v" e2e-viewer-$RUN E2e-Passw0rd-x)" 303
check "analyst2 login" "$(login "$TMP/n2" e2e-analyst2-$RUN E2e-Passw0rd-x)" 303
check "analyst cannot open admin pages" "$(code -b "$TMP/n" "$B/admin/users")" 403

echo "== brute force lockout"
for i in 1 2 3 4 5; do login "$TMP/x" e2e-viewer-$RUN wrong-password-1 >/dev/null; done
check "6th attempt locked -> 429" "$(login "$TMP/x" e2e-viewer-$RUN wrong-password-1)" 429

echo "== API token"
T=$(csrf "$TMP/n" /profile)
TOKEN=$(curl -sk -b "$TMP/n" -d "csrf=$T" -d action=issue "$B/profile/token" | grep -o 'sib_[A-Za-z0-9_-]*' | head -1)
[[ -n $TOKEN ]] && ok "token issued" || bad "token issued"
check "bad token -> 401" "$(code -H 'Authorization: Bearer sib_nope' "$B/api/tasks")" 401

echo "== submissions & roles"
gcc -O2 -o "$TMP/net_elf" tests/samples/net_elf.c 2>/dev/null
ID1=$(curl -sk -H "Authorization: Bearer $TOKEN" -F file=@tests/samples/fake_dropper.sh -F timeout=15 -F tags=e2e "$B/api/submit" | python3 -c 'import sys,json; print(json.load(sys.stdin)["task_ids"][0])')
ID2=$(curl -sk -H "Authorization: Bearer $TOKEN" -F file=@"$TMP/net_elf" -F timeout=15 -F tags=e2e "$B/api/submit" | python3 -c 'import sys,json; print(json.load(sys.stdin)["task_ids"][0])')
[[ $ID1 =~ ^[0-9]+$ && $ID2 =~ ^[0-9]+$ ]] && ok "API submit -> tasks $ID1 $ID2" || bad "API submit"
TV=$(csrf "$TMP/v" /)
check "viewer cannot submit" "$(code -b "$TMP/v" -F file=@tests/samples/fake_dropper.sh -F csrf="$TV" "$B/submit")" 403
check "status $ID1" "$(wait_task "$TMP/n" "$ID1")" reported
check "status $ID2" "$(wait_task "$TMP/n" "$ID2")" reported
check "viewer cannot download sample" "$(code -b "$TMP/v" "$B/task/$ID1/sample")" 403
check "viewer reads report" "$(code -b "$TMP/v" "$B/task/$ID1")" 200
check "analyst downloads sample" "$(code -b "$TMP/n" "$B/task/$ID1/sample")" 200
T2=$(csrf "$TMP/n2" "/task/$ID1")
check "other analyst cannot delete" "$(code -b "$TMP/n2" -d "csrf=$T2" "$B/task/$ID1/delete")" 403

for id in "$ID1" "$ID2"; do  # the verdict alone may come from static analysis: prove it really ran
  curl -sk -b "$TMP/n" "$B/api/task/$id" | python3 -c '
import json, sys
r = json.load(sys.stdin)["report"]; d = r["dynamic"]
sys.exit(0 if (d.get("timed_out") or d.get("exit_code") not in (None, 126, 127)) and "setpriv:" not in d.get("stderr", "")
         and r["behavior"]["event_count"] > 0 else 1)' \
    && ok "task $id executed in sandbox (auditd events)" || bad "task $id executed in sandbox"
done

echo "== CAPE features"
curl -sk -b "$TMP/n" "$B/api/task/$ID2" | python3 -c '
import json, sys
r = json.load(sys.stdin)["report"]
fams, cfg = r["families"], r["configs"]
flows = r["dynamic"].get("pcap_analysis", {}).get("flows", [])
print("  info families=%s configs=%s flows=%d verdict=%s %.1f" % (fams, [c["family"] for c in cfg], len(flows), r["verdict"], r["score"]))
sys.exit(0 if "XMRig" in fams and any(c["family"] == "XMRig" for c in cfg) and flows else 1)' \
  && ok "family + config + pcap flows (ELF miner)" || bad "family + config + pcap flows"
curl -sk -b "$TMP/n" "$B/task/$ID2/stix.json" | python3 -c 'import sys,json; b=json.load(sys.stdin); sys.exit(0 if b["type"]=="bundle" and any(o["type"]=="indicator" for o in b["objects"]) else 1)' \
  && ok "STIX 2.1 export" || bad "STIX 2.1 export"
curl -sk -b "$TMP/n" "$B/task/$ID2/misp.json" | python3 -c 'import sys,json; e=json.load(sys.stdin)["Event"]; sys.exit(0 if e["Attribute"] else 1)' \
  && ok "MISP export" || bad "MISP export"
T=$(csrf "$TMP/v" "/task/$ID2")
curl -sk -b "$TMP/v" -o /dev/null -d "csrf=$T" --data-urlencode 'text=<script>alert(1)</script> e2e note' "$B/task/$ID2/comment"
PAGE=$(curl -sk -b "$TMP/v" "$B/task/$ID2")
grep -aq '&lt;script&gt;alert(1)&lt;/script&gt; e2e note' <<<"$PAGE" && ok "comment stored, HTML escaped" || bad "comment escaped"

echo "== audit & session revocation"
AUD=$(curl -sk -b "$TMP/a" "$B/admin/audit?q=e2e")
for a in user_create login_failed login_locked submit comment download_sample; do
  grep -aq ">$a<" <<<"$AUD" && ok "audit has $a" || bad "audit has $a"; done
T=$(csrf "$TMP/n2" /profile)
curl -sk -b "$TMP/n2" -o /dev/null -d "csrf=$T" -d current=E2e-Passw0rd-x -d new=E2e-Changed-9x -d repeat=E2e-Changed-9x "$B/profile/password"
check "old session revoked after password change" "$(code -b "$TMP/n2" "$B/")" 303

echo "== cleanup e2e users"
for u in e2e-analyst-$RUN e2e-viewer-$RUN e2e-analyst2-$RUN; do siberia-admin disable "$u" >/dev/null 2>&1; done
check "disabled user session revoked" "$(code -b "$TMP/n" "$B/")" 303
siberia-admin disable "$ADMIN_USER" >/dev/null 2>&1
check "disabled user's token revoked" "$(code -H "Authorization: Bearer $TOKEN" "$B/api/tasks")" 401

printf '\nPASS %d  FAIL %d\n' "$PASS" "$FAIL"
exit $(( FAIL > 0 ))
