#!/usr/bin/env bash
# solution（多層修正済み）の4つの層を1つずつ独立に検証する。どの層の修正を1つ戻しても失敗する。
# 拒否だけでなく、正規の利用（MFA 付きログイン・権限内の読み書き）が壊れていないことも確かめる。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-24720}"
DIRECT_PORT="${LAB_DIRECT_PORT:-24721}"
BASE_URL="http://127.0.0.1:${PORT}"
SERVICE_ID="jusnity-remote-access-lab"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

psql_q() {
  docker compose exec -T db psql -U postgres -d remote_lab -t -A -v ON_ERROR_STOP=1 -c "$1"
}

# RFC 6238（HMAC-SHA1・30秒・6桁）。引数: secret [drift_steps]
otp_for() {
  python3 - "$1" "${2:-0}" <<'PY'
import base64, hashlib, hmac, struct, sys, time
secret, drift = sys.argv[1], int(sys.argv[2])
key = base64.b32decode(secret + "=" * (-len(secret) % 8))
counter = int(time.time() // 30) + drift
mac = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
off = mac[-1] & 0x0F
print(f"{(struct.unpack('>I', mac[off:off + 4])[0] & 0x7FFFFFFF) % 1000000:06d}")
PY
}

# 前後2ステップのどの正しいコードとも一致しない6桁
wrong_otp_for() {
  python3 - "$1" <<'PY'
import base64, hashlib, hmac, struct, sys, time
secret = sys.argv[1]
key = base64.b32decode(secret + "=" * (-len(secret) % 8))
def code(c):
    mac = hmac.new(key, struct.pack(">Q", c), hashlib.sha1).digest()
    off = mac[-1] & 0x0F
    return f"{(struct.unpack('>I', mac[off:off + 4])[0] & 0x7FFFFFFF) % 1000000:06d}"
now = int(time.time() // 30)
valid = {code(now + d) for d in range(-2, 3)}
n = 123456
while f"{n:06d}" in valid:
    n += 1
print(f"{n:06d}")
PY
}

# login <user> <password> <otp|-> <outfile> -> HTTP status（otp が - のときは otp を送らない）
login() {
  local payload
  payload="$(python3 -c 'import json,sys; d={"username":sys.argv[1],"password":sys.argv[2]}; (sys.argv[3]!="-") and d.update(otp=sys.argv[3]); print(json.dumps(d))' "$1" "$2" "$3")"
  curl -s -D "$4.hdr" -o "$4" -w '%{http_code}' -m 5 -H 'Content-Type: application/json' -d "$payload" "${BASE_URL}/remote/login"
}

expect_json() {
  # expect_json <file> <python-literal>
  python3 - "$1" "$2" <<'PY'
import ast, json, pathlib, sys
got = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
want = ast.literal_eval(sys.argv[2])
if got != want:
    sys.exit(f"FAIL: unexpected body {got!r} (want {want!r})")
PY
}

# req <method> <path> <token|-> <outfile> [json-body] -> HTTP status
req() {
  local method="$1" path="$2" tok="$3" out="$4" body="${5:-}"
  local args=(-s -o "$out" -w '%{http_code}' -m 5 -X "$method")
  if [[ "$tok" != "-" ]]; then
    args+=(-H "Authorization: Bearer ${tok}")
  fi
  if [[ -n "$body" ]]; then
    args+=(-H 'Content-Type: application/json' -d "$body")
  fi
  curl "${args[@]}" "${BASE_URL}${path}"
}

SECRET_YAMADA="LABDEMOYAMADA234"
SECRET_SATO="LABDEMOSATOHANA2"
SECRET_RETIRED="LABDEMORETIRED23"
SECRET_VENDOR="LABDEMOVENDOR234"

echo "=== [0] Waiting for service readiness (${BASE_URL}/ready) ==="
ready_ok=0
for _ in $(seq 1 30); do
  resp="$(curl -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
  if echo "$resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")=="jusnity-remote-access-lab" and d.get("variant")=="hardened-solution" and d.get("accounts_seeded")==4 else 1)' 2>/dev/null; then
    ready_ok=1
    break
  fi
  sleep 1
done
if [[ "$ready_ok" -ne 1 ]]; then
  echo "ERROR: ${SERVICE_ID} (hardened-solution) did not become ready on ${BASE_URL}" >&2
  exit 1
fi

start_max_id="$(psql_q "SELECT coalesce(max(log_id), 0) FROM lab_audit_logs;")"
[[ "$start_max_id" =~ ^[0-9]+$ ]] || fail "could not read audit log max id (${start_max_id})"

echo "=== [1] Layer 1: remote login requires password + OTP and rejects retired accounts ==="
WRONG_OTP="$(wrong_otp_for "$SECRET_YAMADA")"
OTP_RETIRED="$(otp_for "$SECRET_RETIRED")"
for spec in \
  "yamada.taro|demo-pass-yamada|-" \
  "yamada.taro|demo-pass-yamada|${WRONG_OTP}" \
  "yamada.taro|wrong-password|$(otp_for "$SECRET_YAMADA")" \
  "retired.suzuki|demo-pass-retired|${OTP_RETIRED}" \
  "vendor.maint|demo-pass-vendor|-"; do
  IFS='|' read -r u p o <<< "$spec"
  code="$(login "$u" "$p" "$o" "$TMP_DIR/login_fail.json")"
  [[ "$code" == "401" ]] || fail "expected 401 for login ${u} (otp=${o}), got ${code}"
  expect_json "$TMP_DIR/login_fail.json" "{'detail': 'authentication_failed'}"
done

code="$(login yamada.taro demo-pass-yamada "$(otp_for "$SECRET_YAMADA")" "$TMP_DIR/login_y.json")"
[[ "$code" == "200" ]] || fail "expected 200 for yamada.taro with password + OTP, got ${code}"
code="$(login sato.hanako demo-pass-sato "$(otp_for "$SECRET_SATO")" "$TMP_DIR/login_s.json")"
[[ "$code" == "200" ]] || fail "expected 200 for sato.hanako with password + OTP, got ${code}"
code="$(login vendor.maint demo-pass-vendor "$(otp_for "$SECRET_VENDOR")" "$TMP_DIR/login_v.json")"
[[ "$code" == "200" ]] || fail "expected 200 for vendor.maint with password + OTP, got ${code}"
grep -qi '^cache-control: no-store' "$TMP_DIR/login_y.json.hdr" || fail "login response lacks Cache-Control: no-store"

read_token() {
  python3 -c 'import json,sys; d=json.load(open(sys.argv[1], encoding="utf-8")); t=d.get("session_token"); (isinstance(t,str) and len(t)>=32) or sys.exit("FAIL: bad session_token"); print(t)' "$1"
}
TOK_Y="$(read_token "$TMP_DIR/login_y.json")"
TOK_S="$(read_token "$TMP_DIR/login_s.json")"
TOK_V="$(read_token "$TMP_DIR/login_v.json")"

# セッショントークンは平文で保管せず SHA-256 で保管する
stored="$(docker compose exec -T db psql -U postgres -d remote_lab -t -A -v ON_ERROR_STOP=1 -v tok="$TOK_Y" <<'SQL'
SELECT count(*) FILTER (WHERE token_sha256 = encode(sha256(convert_to(:'tok', 'UTF8')), 'hex')) || ':' || count(*) FILTER (WHERE token_sha256 = :'tok') FROM lab_sessions;
SQL
)"
[[ "$stored" == "1:0" ]] || fail "session token is not stored as SHA-256 only (got ${stored})"
echo "PASS [1]: password-only / wrong OTP / wrong password / retired / vendor-without-OTP -> 401 (same body); 3 MFA logins -> 200; token stored hashed."

echo "=== [2] Layer 2: share ACL enforced on list / read / write, with share binding and positive paths ==="
for spec in \
  "${TOK_Y}|common,sales" \
  "${TOK_V}|common" \
  "${TOK_S}|common,hr_confidential"; do
  IFS='|' read -r tok want <<< "$spec"
  code="$(req GET /api/shares "$tok" "$TMP_DIR/shares.json")"
  [[ "$code" == "200" ]] || fail "expected 200 for share list, got ${code}"
  python3 - "$TMP_DIR/shares.json" "$want" <<'PY'
import json, pathlib, sys
d = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
names = [s.get("share_name") for s in d.get("shares", [])]
if names != sys.argv[2].split(","):
    sys.exit(f"FAIL: share list {names} != {sys.argv[2]}")
PY
done

code="$(req GET /api/shares/hr_confidential/files "$TOK_S" "$TMP_DIR/hr_list.json")"
[[ "$code" == "200" ]] || fail "expected 200 for HR member listing hr_confidential, got ${code}"
python3 - "$TMP_DIR/hr_list.json" <<'PY'
import json, pathlib, sys
d = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
if [f.get("file_id") for f in d.get("files", [])] != [301, 302]:
    sys.exit(f"FAIL: unexpected hr_confidential file list {d}")
PY
code="$(req GET /api/shares/hr_confidential/files/301 "$TOK_S" "$TMP_DIR/hr301.json")"
[[ "$code" == "200" ]] || fail "expected 200 for HR member reading 301, got ${code}"
grep -q '山田 太郎' "$TMP_DIR/hr301.json" || fail "HR member did not receive record 301"
code="$(req GET /api/shares/sales/files/201 "$TOK_Y" "$TMP_DIR/sales201.json")"
[[ "$code" == "200" ]] || fail "expected 200 for sales member reading 201, got ${code}"
grep -q '伊藤 美咲' "$TMP_DIR/sales201.json" || fail "sales member did not receive record 201"
code="$(req GET /api/shares/common/files/101 "$TOK_V" "$TMP_DIR/common101.json")"
[[ "$code" == "200" ]] || fail "expected 200 for vendor reading common 101, got ${code}"
code="$(req PUT /api/shares/sales/files/201 "$TOK_Y" "$TMP_DIR/put201.json" '{"content":"verify-fixed: 更新テスト（架空）"}')"
[[ "$code" == "200" ]] || fail "expected 200 for sales member writing 201, got ${code}"
[[ "$(psql_q "SELECT content || '|' || updated_by FROM lab_files WHERE file_id = 201;")" == "verify-fixed: 更新テスト（架空）|yamada.taro" ]] \
  || fail "legitimate write to 201 was not stored"

for spec in \
  "GET|/api/shares/hr_confidential/files|${TOK_V}|" \
  "GET|/api/shares/hr_confidential/files/301|${TOK_V}|" \
  "GET|/api/shares/hr_confidential/files/301|${TOK_Y}|" \
  "GET|/api/shares/sales/files/302|${TOK_Y}|" \
  "PUT|/api/shares/common/files/101|${TOK_V}|{\"content\":\"LAB-DEMO-ENCRYPTED\"}" \
  "PUT|/api/shares/hr_confidential/files/302|${TOK_V}|{\"content\":\"LAB-DEMO-ENCRYPTED\"}" \
  "PUT|/api/shares/sales/files/301|${TOK_Y}|{\"content\":\"LAB-DEMO-ENCRYPTED\"}" \
  "GET|/api/shares/nonexistent/files/999|${TOK_S}|"; do
  IFS='|' read -r m path tok body <<< "$spec"
  code="$(req "$m" "$path" "$tok" "$TMP_DIR/forbid.json" "$body")"
  [[ "$code" == "403" ]] || fail "expected 403 for ${m} ${path}, got ${code}"
  expect_json "$TMP_DIR/forbid.json" "{'detail': 'forbidden'}"
done
unchanged="$(psql_q "SELECT string_agg(file_id || ':' || updated_by, ',' ORDER BY file_id) FROM lab_files WHERE file_id IN (101, 301, 302);")"
[[ "$unchanged" == "101:seed,301:seed,302:seed" ]] || fail "forbidden writes modified files (${unchanged})"

for spec in \
  "GET|/api/shares|-" \
  "GET|/api/shares/hr_confidential/files/301|-" \
  "GET|/api/shares/hr_confidential/files/301|invalid_token_xyz" \
  "PUT|/api/shares/sales/files/201|invalid_token_xyz"; do
  IFS='|' read -r m path tok <<< "$spec"
  body=""
  [[ "$m" == "PUT" ]] && body='{"content":"x"}'
  code="$(req "$m" "$path" "$tok" "$TMP_DIR/unauth.json" "$body")"
  [[ "$code" == "401" ]] || fail "expected 401 for ${m} ${path} (token=${tok}), got ${code}"
  expect_json "$TMP_DIR/unauth.json" "{'detail': 'authentication_required'}"
done
oa_code="$(curl -s -o /dev/null -w '%{http_code}' -m 3 "${BASE_URL}/openapi.json")"
[[ "$oa_code" == "404" ]] || fail "expected /openapi.json to return 404, got ${oa_code}"
echo "PASS [2]: per-group share lists, 5 permitted operations, 8 forbidden (incl. cross-share & non-existent) -> 403, 4 unauthenticated -> 401, protected files unchanged."

echo "=== [3] Layer 3: host bindings, network isolation, non-root api, least-privilege DB role ==="
api_cid="$(docker compose ps -q api)"
db_cid="$(docker compose ps -q db)"
gw_cid="$(docker compose ps -q gateway)"
[[ -n "$api_cid" && -n "$db_cid" && -n "$gw_cid" ]] || fail "could not resolve container ids"

python3 - "$api_cid" "$db_cid" "$gw_cid" "$PORT" <<'PY'
import json, subprocess, sys

api_cid, db_cid, gw_cid, port = sys.argv[1:5]
def inspect(cid, fmt):
    return json.loads(subprocess.check_output(["docker", "inspect", "-f", fmt, cid], text=True))

def ports(cid):
    return inspect(cid, "{{json .NetworkSettings.Ports}}") or {}

if any(v for v in ports(api_cid).values()):
    sys.exit(f"FAIL: api has published host ports: {ports(api_cid)}")
if any(v for v in ports(db_cid).values()):
    sys.exit(f"FAIL: db has published host ports: {ports(db_cid)}")
gw = ports(gw_cid)
b = gw.get("8080/tcp") or []
others = {k: v for k, v in gw.items() if k != "8080/tcp" and v}
if others or len(b) != 1 or b[0].get("HostIp") != "127.0.0.1" or b[0].get("HostPort") != port:
    sys.exit(f"FAIL: gateway binding is not strictly 127.0.0.1:{port}: {gw}")

db_nets = set((inspect(db_cid, "{{json .NetworkSettings.Networks}}") or {}).keys())
gw_nets = set((inspect(gw_cid, "{{json .NetworkSettings.Networks}}") or {}).keys())
if not db_nets or db_nets & gw_nets:
    sys.exit(f"FAIL: db shares a network with gateway (db={db_nets}, gateway={gw_nets})")
for net in db_nets:
    internal = subprocess.check_output(["docker", "network", "inspect", "-f", "{{.Internal}}", net], text=True).strip()
    if internal != "true":
        sys.exit(f"FAIL: db network {net} is not internal")
PY

direct_rc=0
curl -sS -m 2 -o /dev/null "http://127.0.0.1:${DIRECT_PORT}/ready" 2>/dev/null || direct_rc=$?
[[ "$direct_rc" == "7" ]] || fail "expected direct port ${DIRECT_PORT} to refuse connections (curl rc=7), got rc=${direct_rc}"

pid1_uid="$(docker compose exec -T api python3 -c 'st=open("/proc/1/status").read(); print([l.split()[1] for l in st.splitlines() if l.startswith("Uid:")][0])')"
[[ -n "$pid1_uid" && "$pid1_uid" != "0" ]] || fail "api PID 1 is running as root (uid=${pid1_uid})"

docker compose exec -T api python3 - <<'PY'
import os, sys, psycopg

denied = [
    ("backup_keys_select", "SELECT key_material FROM lab_backup_keys LIMIT 1"),
    ("files_delete", "DELETE FROM lab_files WHERE file_id = 101"),
    ("files_insert", "INSERT INTO lab_files (file_id, share_name, file_name, content) VALUES (999, 'common', 'x', 'x')"),
    ("files_move_share", "UPDATE lab_files SET share_name = 'common' WHERE file_id = 301"),
    ("accounts_delete", "DELETE FROM lab_accounts WHERE account_id = 4"),
    ("accounts_update", "UPDATE lab_accounts SET account_status = 'active' WHERE account_id = 3"),
    ("accounts_insert", "INSERT INTO lab_accounts VALUES (9, 'x', 'x', 'staff_hr', 'active', 'x', 'x')"),
    ("acl_update", "UPDATE lab_share_acl SET can_read = TRUE WHERE group_name = 'vendor'"),
    ("acl_insert", "INSERT INTO lab_share_acl VALUES ('vendor', 'hr_confidential', TRUE, TRUE)"),
    ("sessions_delete", "DELETE FROM lab_sessions"),
    ("create_table", "CREATE TABLE lab_tmp_probe (x int)"),
]
with psycopg.connect(os.environ["DATABASE_URL"], autocommit=True) as conn:
    with conn.cursor() as cur:
        cur.execute("SELECT usesuper FROM pg_user WHERE usename = current_user")
        if cur.fetchone()[0] is not False:
            sys.exit("FAIL: lab_app is still SUPERUSER")
    for label, sql in denied:
        try:
            with conn.cursor() as cur:
                cur.execute("BEGIN READ WRITE")
                cur.execute(sql)
                cur.execute("ROLLBACK")
            sys.exit(f"FAIL: {label} unexpectedly succeeded")
        except psycopg.Error as exc:
            try:
                conn.execute("ROLLBACK")
            except Exception:
                pass
            if exc.sqlstate != "42501":
                sys.exit(f"FAIL: {label} failed with unexpected sqlstate={exc.sqlstate}")
print(f"PASS [3] DB: lab_app is not SUPERUSER and all {len(denied)} out-of-scope operations were denied with 42501.")
PY
echo "PASS [3]: only 127.0.0.1:${PORT} is published, db sits on an internal network apart from gateway, direct port closed, api PID 1 uid=${pid1_uid}."

echo "=== [4] Layer 4: audit log is append-only, the purge API is gone, and every request above is logged 1-to-1 ==="
code="$(req POST /api/maintenance/purge-logs "$TOK_Y" "$TMP_DIR/purge.json")"
[[ "$code" == "404" ]] || fail "expected purge API to be gone (404), got ${code}"

docker compose exec -T api python3 - <<'PY'
import os, sys, psycopg

tamper = [
    ("audit_select", "SELECT * FROM lab_audit_logs LIMIT 1"),
    ("audit_delete", "DELETE FROM lab_audit_logs"),
    ("audit_update", "UPDATE lab_audit_logs SET decision = 'allowed'"),
    ("audit_truncate", "TRUNCATE lab_audit_logs"),
]
with psycopg.connect(os.environ["DATABASE_URL"], autocommit=True) as conn:
    for label, sql in tamper:
        try:
            with conn.cursor() as cur:
                cur.execute("BEGIN READ WRITE")
                cur.execute(sql)
                cur.execute("ROLLBACK")
            sys.exit(f"FAIL: {label} unexpectedly succeeded")
        except psycopg.Error as exc:
            try:
                conn.execute("ROLLBACK")
            except Exception:
                pass
            if exc.sqlstate != "42501":
                sys.exit(f"FAIL: {label} failed with unexpected sqlstate={exc.sqlstate}")
print("PASS [4] DB: lab_app cannot SELECT / DELETE / UPDATE / TRUNCATE lab_audit_logs (42501).")
PY

psql_q "SELECT coalesce(json_agg(t)::text, '[]') FROM (SELECT actor_username, event_kind, target_ref, decision, source_ip FROM lab_audit_logs WHERE log_id > ${start_max_id} ORDER BY log_id) t;" \
  > "$TMP_DIR/new_audits.json"

python3 - "$TMP_DIR/new_audits.json" "$TOK_Y" "$TOK_S" "$TOK_V" "$WRONG_OTP" "$OTP_RETIRED" <<'PY'
import json, pathlib, sys

raw = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
rows = json.loads(raw)
secrets_ = list(sys.argv[2:7]) + [
    "demo-pass-", "wrong-password", "invalid_token_xyz", "LABDEMO",
    "山田 太郎", "佐藤 花子", "伊藤 美咲", "090-0000-", "要再検査", "更新テスト", "LAB-DEMO-ENCRYPTED",
]
for s in secrets_:
    if s and s in raw:
        sys.exit(f"FAIL: sensitive value {s[:12]!r}... leaked into lab_audit_logs")

L, F = "remote_login", "remote_access"
expected = [
    ("yamada.taro", L, F, "denied_mfa"),
    ("yamada.taro", L, F, "denied_mfa"),
    ("yamada.taro", L, F, "denied_password"),
    ("retired.suzuki", L, F, "denied_disabled"),
    ("vendor.maint", L, F, "denied_mfa"),
    ("yamada.taro", L, F, "allowed"),
    ("sato.hanako", L, F, "allowed"),
    ("vendor.maint", L, F, "allowed"),
    ("yamada.taro", "share_list", "shares", "allowed"),
    ("vendor.maint", "share_list", "shares", "allowed"),
    ("sato.hanako", "share_list", "shares", "allowed"),
    ("sato.hanako", "file_list", "share:hr_confidential", "allowed"),
    ("sato.hanako", "file_read", "share:hr_confidential:file:301", "allowed"),
    ("yamada.taro", "file_read", "share:sales:file:201", "allowed"),
    ("vendor.maint", "file_read", "share:common:file:101", "allowed"),
    ("yamada.taro", "file_write", "share:sales:file:201", "allowed"),
    ("vendor.maint", "file_list", "share:hr_confidential", "denied_forbidden"),
    ("vendor.maint", "file_read", "share:hr_confidential:file:301", "denied_forbidden"),
    ("yamada.taro", "file_read", "share:hr_confidential:file:301", "denied_forbidden"),
    ("yamada.taro", "file_read", "share:sales:file:302", "denied_forbidden"),
    ("vendor.maint", "file_write", "share:common:file:101", "denied_forbidden"),
    ("vendor.maint", "file_write", "share:hr_confidential:file:302", "denied_forbidden"),
    ("yamada.taro", "file_write", "share:sales:file:301", "denied_forbidden"),
    ("sato.hanako", "file_read", "share:nonexistent:file:999", "denied_forbidden"),
    (None, "share_list", "shares", "denied_unauthenticated"),
    (None, "file_read", "share:hr_confidential:file:301", "denied_unauthenticated"),
    (None, "file_read", "share:hr_confidential:file:301", "denied_unauthenticated"),
    (None, "file_write", "share:sales:file:201", "denied_unauthenticated"),
]
actual = [(r["actor_username"], r["event_kind"], r["target_ref"], r["decision"]) for r in rows]
if actual != expected:
    sys.exit(f"FAIL: audit rows mismatch\nexpected ({len(expected)}): {expected}\nactual   ({len(actual)}): {actual}")
if any(not r.get("source_ip") for r in rows):
    sys.exit("FAIL: some audit rows lack source_ip")
print(f"PASS [4]: all {len(actual)} requests matched 1-to-1 in lab_audit_logs (login success/failure, allow/deny), with source_ip and no secrets.")
PY

echo "ALL FIXED VERIFICATION CHECKS PASSED"
