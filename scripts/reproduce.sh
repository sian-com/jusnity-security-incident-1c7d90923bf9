#!/usr/bin/env bash
# main（脆弱構成）で、4つの層の不備が実際に再現できることを確かめる。
# 期待どおり再現できたときだけ終了コード 0。修正済みの構成に当てると途中で失敗する。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-24720}"
DIRECT_PORT="${LAB_DIRECT_PORT:-24721}"
BASE_URL="http://127.0.0.1:${PORT}"
SERVICE_ID="jusnity-remote-access-lab"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

psql_q() {
  docker compose exec -T db psql -U postgres -d remote_lab -t -A -v ON_ERROR_STOP=1 -c "$1"
}

# POST /remote/login（otp なし）。HTTP ステータスを標準出力に、本文を $2 に書く
login_no_otp() {
  local user="$1" pass="$2" out="$3"
  curl -s -o "$out" -w '%{http_code}' -m 5 -H 'Content-Type: application/json' \
    -d "{\"username\":\"${user}\",\"password\":\"${pass}\"}" "${BASE_URL}/remote/login"
}

token_of() {
  python3 -c 'import json,sys; d=json.load(open(sys.argv[1], encoding="utf-8")); t=d.get("session_token"); print(t) if isinstance(t,str) and t else sys.exit("FAIL: no session_token in login response")' "$1"
}

echo "=== [0] Waiting for service readiness (${BASE_URL}/ready) ==="
ready_ok=0
for _ in $(seq 1 30); do
  resp="$(curl -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
  if echo "$resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")=="jusnity-remote-access-lab" and d.get("accounts_seeded")==4 else 1)' 2>/dev/null; then
    ready_ok=1
    break
  fi
  sleep 1
done
if [[ "$ready_ok" -ne 1 ]]; then
  echo "ERROR: ${SERVICE_ID} did not become ready on ${BASE_URL}" >&2
  exit 1
fi

echo "=== [1] Layer 1: password-only remote login (no MFA) and a retired account still works ==="
code="$(login_no_otp retired.suzuki demo-pass-retired "$TMP_DIR/login_retired.json")"
if [[ "$code" != "200" ]]; then
  echo "FAIL: expected retired account password-only login to succeed on vulnerable main, got HTTP ${code}" >&2
  exit 1
fi
TOK_RETIRED="$(token_of "$TMP_DIR/login_retired.json")"
code="$(login_no_otp vendor.maint demo-pass-vendor "$TMP_DIR/login_vendor.json")"
if [[ "$code" != "200" ]]; then
  echo "FAIL: expected vendor password-only login (no otp) to succeed on vulnerable main, got HTTP ${code}" >&2
  exit 1
fi
TOK_VENDOR="$(token_of "$TMP_DIR/login_vendor.json")"
echo "REPRODUCED Layer 1: retired.suzuki and vendor.maint obtained sessions with ID/password only (otp not checked)."

echo "=== [2] Layer 2: share ACL is not enforced (vendor reads HR health data and overwrites it) ==="
curl -fsS -m 5 -H "Authorization: Bearer ${TOK_VENDOR}" "${BASE_URL}/api/shares" > "$TMP_DIR/vendor_shares.json"
curl -fsS -m 5 -H "Authorization: Bearer ${TOK_VENDOR}" "${BASE_URL}/api/shares/hr_confidential/files/301" > "$TMP_DIR/vendor_hr301.json"
curl -fsS -m 5 -H "Authorization: Bearer ${TOK_RETIRED}" "${BASE_URL}/api/shares/sales/files/302" > "$TMP_DIR/retired_cross302.json"
python3 - "$TMP_DIR/vendor_shares.json" "$TMP_DIR/vendor_hr301.json" "$TMP_DIR/retired_cross302.json" <<'PY'
import json, pathlib, sys
shares, hr301, cross = (json.loads(pathlib.Path(p).read_text(encoding="utf-8")) for p in sys.argv[1:4])
names = [s.get("share_name") for s in shares.get("shares", [])]
if "hr_confidential" not in names:
    sys.exit(f"FAIL: vendor share list does not include hr_confidential: {names}")
c = hr301.get("content", "")
if "山田 太郎" not in c or "090-0000-0011" not in c or "要再検査" not in c:
    sys.exit("FAIL: vendor could not read HR health record 301 on vulnerable main")
if cross.get("share_name") != "hr_confidential" or "佐藤 花子" not in cross.get("content", ""):
    sys.exit("FAIL: cross-share read of file 302 via /api/shares/sales/ did not succeed on vulnerable main")
print("REPRODUCED Layer 2: vendor listed hr_confidential and read health record 301; retired account read 302 through the 'sales' path.")
PY
code="$(curl -s -o "$TMP_DIR/vendor_put.json" -w '%{http_code}' -m 5 -X PUT -H "Authorization: Bearer ${TOK_VENDOR}" \
  -H 'Content-Type: application/json' -d '{"content":"LAB-DEMO-ENCRYPTED-BY-REPRODUCE"}' "${BASE_URL}/api/shares/hr_confidential/files/302")"
if [[ "$code" != "200" ]]; then
  echo "FAIL: expected vendor overwrite of HR file 302 to succeed on vulnerable main, got HTTP ${code}" >&2
  exit 1
fi
db_content="$(psql_q "SELECT content || '|' || updated_by FROM lab_files WHERE file_id = 302;")"
if [[ "$db_content" != "LAB-DEMO-ENCRYPTED-BY-REPRODUCE|vendor.maint" ]]; then
  echo "FAIL: HR file 302 was not overwritten as expected (got: ${db_content})" >&2
  exit 1
fi
echo "REPRODUCED Layer 2: vendor.maint overwrote HR file 302 (same shape as ransomware encrypting files on a share)."

echo "=== [3] Layer 3: direct backend port, SUPERUSER DB role, root container ==="
direct_resp="$(curl -fsS -m 3 "http://127.0.0.1:${DIRECT_PORT}/ready" || true)"
if ! echo "$direct_resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")=="jusnity-remote-access-lab" else 1)' 2>/dev/null; then
  echo "FAIL: expected direct backend port ${DIRECT_PORT} to serve ${SERVICE_ID}" >&2
  exit 1
fi
is_super="$(docker compose exec -T api python3 -c 'import os,psycopg; c=psycopg.connect(os.environ["DATABASE_URL"]); print(c.execute("SELECT usesuper FROM pg_user WHERE usename=current_user").fetchone()[0])')"
if [[ "$is_super" != "True" ]]; then
  echo "FAIL: expected lab_app to be SUPERUSER on vulnerable main, got ${is_super}" >&2
  exit 1
fi
backup_key="$(docker compose exec -T api python3 -c 'import os,psycopg; c=psycopg.connect(os.environ["DATABASE_URL"]); print(c.execute("SELECT key_material FROM lab_backup_keys WHERE key_id=1").fetchone()[0])')"
if [[ "$backup_key" != "demo-backup-key-not-real-0001" ]]; then
  echo "FAIL: expected lab_app to read lab_backup_keys on vulnerable main" >&2
  exit 1
fi
pid1_uid="$(docker compose exec -T api python3 -c 'st=open("/proc/1/status").read(); print([l.split()[1] for l in st.splitlines() if l.startswith("Uid:")][0])')"
if [[ "$pid1_uid" != "0" ]]; then
  echo "FAIL: expected api PID 1 to run as root on vulnerable main, got uid=${pid1_uid}" >&2
  exit 1
fi
echo "REPRODUCED Layer 3: direct port ${DIRECT_PORT} is open, lab_app is SUPERUSER and reads backup keys, api runs as root."

echo "=== [4] Layer 4: failed logins are not logged and any session can purge the audit log ==="
pre_count="$(psql_q "SELECT count(*) FROM lab_audit_logs;")"
code="$(login_no_otp yamada.taro wrong-password "$TMP_DIR/login_fail.json")"
if [[ "$code" != "401" ]]; then
  echo "FAIL: expected wrong-password login to return 401, got ${code}" >&2
  exit 1
fi
after_fail="$(psql_q "SELECT count(*) FROM lab_audit_logs;")"
if [[ "$after_fail" != "$pre_count" ]]; then
  echo "FAIL: expected failed login not to be logged on vulnerable main (pre=${pre_count}, after=${after_fail})" >&2
  exit 1
fi
if [[ "$pre_count" -lt 2 ]]; then
  echo "FAIL: expected at least the 2 successful logins above to be logged before purge (got ${pre_count})" >&2
  exit 1
fi
code="$(curl -s -o "$TMP_DIR/purge.json" -w '%{http_code}' -m 5 -X POST -H "Authorization: Bearer ${TOK_VENDOR}" "${BASE_URL}/api/maintenance/purge-logs")"
if [[ "$code" != "200" ]]; then
  echo "FAIL: expected vendor purge of audit logs to succeed on vulnerable main, got HTTP ${code}" >&2
  exit 1
fi
post_count="$(psql_q "SELECT count(*) FROM lab_audit_logs;")"
if [[ "$post_count" != "0" ]]; then
  echo "FAIL: expected audit log to be empty after purge on vulnerable main, got ${post_count}" >&2
  exit 1
fi
echo "REPRODUCED Layer 4: wrong-password login left no record, and vendor.maint purged ${pre_count} audit rows (now ${post_count})."
echo "ALL VULNERABILITY REPRODUCTION CHECKS PASSED"
