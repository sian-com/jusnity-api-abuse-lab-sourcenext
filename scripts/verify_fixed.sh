#!/usr/bin/env bash
# solution（多層修正済み）で、4つの層がそれぞれ単独で効いていることと、正常な利用が壊れていないことを確かめる。
# 1件でも期待と違えば終了コード 1 で止まる（実行エラーやコンテナ不在を「遮断できた」と数えない）。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-18340}"
BASE_URL="http://127.0.0.1:${PORT}"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT
EXPECTED_AUDIT="$TMP_DIR/expected_audit.tsv"
: > "$EXPECTED_AUDIT"

psql_q() {
  docker compose exec -T db psql -U postgres -d member_portal -v ON_ERROR_STOP=1 -t -A -c "$1"
}

# call_api <期待するHTTP状態> <Authorizationヘッダーの値 または -> <会員番号の部分（URLエンコード済み）>
#          <監査の主体（会員番号 または null）> <監査の対象> <監査の判定> [偽の送信元アドレス]
# 応答の本文は $TMP_DIR/body.json、ヘッダーは $TMP_DIR/hdr.txt に残す。
# 送ったリクエストごとに、期待する監査記録を1行ずつ $EXPECTED_AUDIT に足す（最後に実際の記録と順番どおり照合する）。
call_api() {
  local want="$1" auth="$2" ref="$3" actor="$4" target="$5" decision="$6" fake_addr="${7:-}"
  local args=(-sS -m 5 -o "$TMP_DIR/body.json" -D "$TMP_DIR/hdr.txt" -w '%{http_code}')
  if [[ "$auth" != "-" ]]; then
    args+=(-H "Authorization: ${auth}")
  fi
  if [[ -n "$fake_addr" ]]; then
    args+=(-H "X-Forwarded-For: ${fake_addr}" -H "X-Real-IP: ${fake_addr}")
  fi
  local code
  code="$(curl "${args[@]}" "${BASE_URL}/api/v1/members/${ref}")"
  if [[ "$code" != "$want" ]]; then
    echo "FAIL: expected HTTP ${want} for GET /api/v1/members/${ref} (auth='${auth}'), got ${code}" >&2
    exit 1
  fi
  printf '%s\t%s\t%s\n' "$actor" "$target" "$decision" >> "$EXPECTED_AUDIT"
}

# 直前の応答の本文が、期待する JSON と完全に一致することを確かめる（余計な項目が1つでもあれば落ちる）
expect_body_exact() {
  python3 - "$TMP_DIR/body.json" "$1" <<'PY'
import json, pathlib, sys
try:
    got = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
except Exception as exc:
    print(f"FAIL: response body is not JSON ({exc})", file=sys.stderr)
    sys.exit(1)
want = json.loads(sys.argv[2])
if got != want:
    print(f"FAIL: unexpected response body {got} (expected exactly {want})", file=sys.stderr)
    sys.exit(1)
PY
}

expect_header() {
  if ! grep -qi "^$1" "$TMP_DIR/hdr.txt"; then
    echo "FAIL: response header '$1' not found" >&2
    exit 1
  fi
}

# アプリの接続情報（lab_app）で DB に直接つなぎ、層ごとの権限を確かめる。
# 期待した SQLSTATE 以外の失敗（接続できない・表が無いなど）は不合格にする。
cat > "$TMP_DIR/db_probe.py" <<'PY'
import os, sys, psycopg

AUDIT_INSERT = ("INSERT INTO lab_access_audit (actor_member_no, endpoint_kind, target_ref, decision, client_addr) "
                "VALUES (NULL, {kind}, {target}, {decision}, NULL)")
SPECS = {
    "layer2": {
        "ok": [("select_display_column", "SELECT email FROM lab_members WHERE member_no = 1001")],
        "denied": [
            ("select_password_digest", "SELECT password_digest FROM lab_members LIMIT 1", "42501"),
            ("select_staff_memo", "SELECT staff_memo FROM lab_members LIMIT 1", "42501"),
            ("select_star", "SELECT * FROM lab_members LIMIT 1", "42501"),
            ("update_member", "UPDATE lab_members SET email = 'x@example.invalid' WHERE member_no = 1001", "42501"),
            ("delete_member", "DELETE FROM lab_members WHERE member_no = 1008", "42501"),
            ("insert_token", "INSERT INTO lab_api_tokens (token_sha256, member_no) VALUES (repeat('0', 64), 1001)", "42501"),
            ("delete_token", "DELETE FROM lab_api_tokens", "42501"),
        ],
    },
    "layer3": {
        "ok": [],
        "denied": [
            ("select_ledger", "SELECT count(*) FROM lab_rate_ledger", "42501"),
            ("insert_ledger", "INSERT INTO lab_rate_ledger (member_no, accepted_at) VALUES (1003, now())", "42501"),
            ("update_ledger", "UPDATE lab_rate_ledger SET accepted_at = now() - interval '1 hour'", "42501"),
            ("delete_ledger", "DELETE FROM lab_rate_ledger", "42501"),
            ("truncate_ledger", "TRUNCATE lab_rate_ledger", "42501"),
        ],
    },
    "layer4": {
        "ok": [],
        "denied": [
            ("select_audit", "SELECT * FROM lab_access_audit LIMIT 1", "42501"),
            ("update_audit", "UPDATE lab_access_audit SET decision = 'allowed'", "42501"),
            ("delete_audit", "DELETE FROM lab_access_audit", "42501"),
            ("truncate_audit", "TRUNCATE lab_access_audit", "42501"),
            ("forge_audit_time", "INSERT INTO lab_access_audit (occurred_at, endpoint_kind, target_ref, decision) "
                                 "VALUES (now() - interval '1 day', 'member_profile', 'member:1001', 'allowed')", "42501"),
            ("disable_detect_trigger", "ALTER TABLE lab_access_audit DISABLE TRIGGER lab_access_audit_detect", "42501"),
            ("select_alerts", "SELECT * FROM lab_abuse_alerts LIMIT 1", "42501"),
            ("insert_alert", "INSERT INTO lab_abuse_alerts (alert_kind, observed_count) VALUES ('denied_spike', 1)", "42501"),
            ("update_alerts", "UPDATE lab_abuse_alerts SET observed_count = 1", "42501"),
            ("delete_alerts", "DELETE FROM lab_abuse_alerts", "42501"),
            ("audit_rejects_name", AUDIT_INSERT.format(kind="'member_profile'", target="'member:山田 太郎'", decision="'allowed'"), "23514"),
            ("audit_rejects_token", AUDIT_INSERT.format(kind="'member_profile'", target="'tok_demo_member_1001'", decision="'allowed'"), "23514"),
            ("audit_rejects_unknown_decision", AUDIT_INSERT.format(kind="'member_profile'", target="'member:1001'", decision="'ok'"), "23514"),
            ("audit_rejects_unknown_kind", AUDIT_INSERT.format(kind="'other'", target="'member:1001'", decision="'allowed'"), "23514"),
        ],
    },
}

def fail(msg):
    print(f"FAIL: {msg}", file=sys.stderr)
    sys.exit(1)

spec = SPECS.get(sys.argv[1] if len(sys.argv) > 1 else "")
if spec is None:
    fail("unknown probe section")

with psycopg.connect(os.environ["DATABASE_URL"], autocommit=True) as conn:
    who, is_super = conn.execute(
        "SELECT current_user, (SELECT usesuper FROM pg_user WHERE usename = current_user)"
    ).fetchone()
    if who != "lab_app" or is_super is not False:
        fail(f"app DB role must be the non-superuser lab_app (current_user={who}, superuser={is_super})")
    for label, sql in spec["ok"]:
        try:
            with conn.transaction(force_rollback=True):
                conn.execute(sql)
        except psycopg.Error as exc:
            fail(f"{label} must succeed for normal operation but failed with sqlstate={exc.sqlstate}")
    for label, sql, want_state in spec["denied"]:
        try:
            with conn.transaction(force_rollback=True):
                conn.execute(sql)
        except psycopg.Error as exc:
            if exc.sqlstate != want_state:
                fail(f"{label} failed with sqlstate={exc.sqlstate} (expected {want_state})")
            continue
        fail(f"{label} unexpectedly succeeded (expected sqlstate {want_state})")
print(f"{len(spec['ok'])} allowed / {len(spec['denied'])} rejected")
PY

db_probe() {
  docker compose exec -T api python3 - "$1" < "$TMP_DIR/db_probe.py"
}

# 前回の実行の残り（回数の台帳・直近の拒否・直近の検知）が10秒の窓から消えるまで待つ
wait_windows_clear() {
  local what="$1" sql="$2" left
  for _ in $(seq 1 20); do
    left="$(psql_q "$sql")"
    if [[ "$left" == "0" ]]; then
      return 0
    fi
    if ! [[ "$left" =~ ^[0-9]+$ ]]; then
      echo "FAIL: could not read ${what} from the database (got '${left}')" >&2
      exit 1
    fi
    sleep 1
  done
  echo "FAIL: ${what} did not clear within 20 seconds" >&2
  exit 1
}

RECENT_ALL_SQL="SELECT (SELECT count(*) FROM lab_rate_ledger WHERE accepted_at > clock_timestamp() - interval '10 seconds')
  + (SELECT count(*) FROM lab_access_audit WHERE decision LIKE 'denied%' AND occurred_at > clock_timestamp() - interval '10 seconds')
  + (SELECT count(*) FROM lab_abuse_alerts WHERE raised_at > clock_timestamp() - interval '10 seconds');"
RECENT_DENIED_SQL="SELECT count(*) FROM lab_access_audit WHERE decision LIKE 'denied%' AND occurred_at > clock_timestamp() - interval '10 seconds';"

echo "=== [0] Waiting for service readiness (${BASE_URL}/ready) ==="
ready_ok=0
for _ in $(seq 1 40); do
  resp="$(curl -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
  if echo "$resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")=="jusnity-member-api-lab" and d.get("variant")=="hardened-solution" and d.get("members_seeded")==8 else 1)' 2>/dev/null; then
    ready_ok=1
    break
  fi
  sleep 1
done
if [[ "$ready_ok" -ne 1 ]]; then
  echo "ERROR: jusnity-member-api-lab (hardened-solution) did not become ready on ${BASE_URL} (another service on this port, or the solution lab is not running)" >&2
  exit 1
fi

api_cid="$(docker compose ps -q api)"
db_cid="$(docker compose ps -q db)"
gw_cid="$(docker compose ps -q gateway)"
python3 - "$api_cid" "$db_cid" "$gw_cid" "$PORT" <<'PY'
import json, subprocess, sys

api_cid, db_cid, gw_cid, port = sys.argv[1:5]
if not (api_cid and db_cid and gw_cid):
    print("FAIL: api / db / gateway containers of this compose project are not all running", file=sys.stderr)
    sys.exit(1)

def bindings(cid):
    out = subprocess.check_output(["docker", "inspect", "-f", "{{json .NetworkSettings.Ports}}", cid], text=True)
    return {k: v for k, v in (json.loads(out) or {}).items() if v}

if bindings(api_cid) or bindings(db_cid):
    print(f"FAIL: api/db must not publish host ports: api={bindings(api_cid)} db={bindings(db_cid)}", file=sys.stderr)
    sys.exit(1)
gw = bindings(gw_cid)
want = {"8080/tcp": [{"HostIp": "127.0.0.1", "HostPort": port}]}
if gw != want:
    print(f"FAIL: gateway must publish only 127.0.0.1:{port}, got {gw}", file=sys.stderr)
    sys.exit(1)
PY
api_uid="$(docker compose exec -T api id -u)"
if ! [[ "$api_uid" =~ ^[0-9]+$ ]] || [[ "$api_uid" == "0" ]]; then
  echo "FAIL: the api container must run as a non-root user (id -u returned '${api_uid}')" >&2
  exit 1
fi
echo "PASS [0]: lab is ready, the only published host port is gateway 127.0.0.1:${PORT}, and api runs as non-root (uid=${api_uid})."

wait_windows_clear "leftovers of a previous run (rate ledger / denials / alerts in the last 10 seconds)" "$RECENT_ALL_SQL"
start_audit_id="$(psql_q "SELECT coalesce(max(log_id), 0) FROM lab_access_audit;")"
start_alert_id="$(psql_q "SELECT coalesce(max(alert_id), 0) FROM lab_abuse_alerts;")"
if ! [[ "$start_audit_id" =~ ^[0-9]+$ && "$start_alert_id" =~ ^[0-9]+$ ]]; then
  echo "FAIL: could not read audit/alert positions (audit='${start_audit_id}', alert='${start_alert_id}')" >&2
  exit 1
fi

count_alerts() {
  psql_q "SELECT count(*) FROM lab_abuse_alerts WHERE alert_id > ${start_alert_id} AND $1;"
}

echo "=== [1] Layer 1 (authentication & authorization): only the member's own record, only with a valid token ==="
# 正常系：本人のトークンで本人の記録が返る
call_api 200 "Bearer tok_demo_member_1001" "1001" 1001 "member:1001" allowed
python3 - "$TMP_DIR/body.json" <<'PY'
import json, pathlib, sys
m = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")).get("member") or {}
if m.get("member_no") != 1001 or m.get("email") != "taro.yamada@example.invalid" or m.get("full_name") != "山田 太郎":
    print(f"FAIL: member 1001 could not read their own record: {m}", file=sys.stderr)
    sys.exit(1)
PY
me_code="$(curl -sS -m 5 -o "$TMP_DIR/me.json" -w '%{http_code}' -H "Authorization: Bearer tok_demo_member_1001" "${BASE_URL}/api/v1/me")"
if [[ "$me_code" != "200" ]] || ! grep -q '"member_no":1001' "$TMP_DIR/me.json"; then
  echo "FAIL: /api/v1/me must keep working for a valid token (status ${me_code})" >&2
  exit 1
fi

# 未認証：トークンなし・でたらめなトークン・Bearer 以外の方式・空のトークン・正しいトークンに余計な文字を足したもの
call_api 401 "-" "1001" null "member:1001" denied_unauthenticated
expect_body_exact '{"detail": "authentication_required"}'
expect_header "www-authenticate: Bearer"
expect_header "cache-control: no-store"
call_api 401 "Bearer not_a_real_token" "1002" null "member:1002" denied_unauthenticated
expect_body_exact '{"detail": "authentication_required"}'
call_api 401 "Basic dG9rX2RlbW9fbWVtYmVyXzEwMDE6" "1001" null "member:1001" denied_unauthenticated
expect_body_exact '{"detail": "authentication_required"}'
call_api 401 "Bearer " "1001" null "member:1001" denied_unauthenticated
expect_body_exact '{"detail": "authentication_required"}'
call_api 401 "Bearer tok_demo_member_1001x" "1001" null "member:1001" denied_unauthenticated
expect_body_exact '{"detail": "authentication_required"}'

# 本人以外：他の会員・存在しない番号・0・負の数・数字でない値・番号＋余計な文字・桁あふれ・SQL 風の値
for ref in "1002" "9999" "0" "-1" "abc" "1001x" "99999999999999999999" "1001%20OR%201%3D1"; do
  case "$ref" in
    1002) target="member:1002" ;;
    9999) target="member:9999" ;;
    *) target="member:invalid" ;;
  esac
  call_api 403 "Bearer tok_demo_member_1001" "$ref" 1001 "$target" denied_forbidden
  expect_body_exact '{"detail": "forbidden"}'
  expect_header "cache-control: no-store"
done
# 逆向き（会員1002 が 会員1001 の番号を指定）も同じ 403
call_api 403 "Bearer tok_demo_member_1002" "1001" 1002 "member:1001" denied_forbidden
expect_body_exact '{"detail": "forbidden"}'
echo "PASS [1]: own record 200; 5 unauthenticated shapes -> 401; 9 not-own / malformed targets -> identical 403 with no member data."

echo "=== [2] Layer 2 (response data & DB privileges): display fields only, digest and memo unreadable even for the app role ==="
call_api 200 "Bearer tok_demo_member_1002" "1002" 1002 "member:1002" allowed
expect_header "cache-control: no-store"
cp "$TMP_DIR/body.json" "$TMP_DIR/profile_1002.json"
call_api 200 "Bearer tok_demo_member_1004" "1004" 1004 "member:1004" allowed
cp "$TMP_DIR/body.json" "$TMP_DIR/profile_1004.json"
python3 - "$TMP_DIR/profile_1002.json" "$TMP_DIR/profile_1004.json" <<'PY'
import json, pathlib, sys

allowed_keys = {
    "member_no", "email", "full_name", "full_name_kana", "postal_address", "gender", "phone", "fax",
    "birth_date", "company_name", "job_title", "department", "plan_name", "registered_on", "last_login_on",
}
want_1002 = {
    "member_no": 1002, "email": "hanako.sato@example.invalid", "full_name": "佐藤 花子",
    "full_name_kana": "サトウ ハナコ", "postal_address": "東京都サンプル区見本町2-2-2", "gender": "女性",
    "phone": "090-0000-0012", "fax": None, "birth_date": "1990-11-03", "company_name": "架空印刷B株式会社",
    "job_title": "主任", "department": "総務部", "plan_name": "デモ月額プラン",
    "registered_on": "2020-02-14", "last_login_on": "2026-10-05",
}
for path, no in ((sys.argv[1], 1002), (sys.argv[2], 1004)):
    raw = pathlib.Path(path).read_text(encoding="utf-8")
    body = json.loads(raw)
    if set(body.keys()) != {"member"} or set(body["member"].keys()) != allowed_keys:
        print(f"FAIL: member {no} response keys are not exactly the 15 display fields: {sorted(body.get('member', {}).keys())}", file=sys.stderr)
        sys.exit(1)
    for marker in ("DEMO-DIGEST", "password", "staff_memo", "社内メモ"):
        if marker in raw:
            print(f"FAIL: member {no} response still contains '{marker}'", file=sys.stderr)
            sys.exit(1)
    if body["member"]["member_no"] != no:
        print(f"FAIL: member {no} response returned another member", file=sys.stderr)
        sys.exit(1)
if json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))["member"] != want_1002:
    print("FAIL: member 1002 display fields were altered (normal operation is broken)", file=sys.stderr)
    sys.exit(1)
m1004 = json.loads(pathlib.Path(sys.argv[2]).read_text(encoding="utf-8"))["member"]
if m1004["email"] != "misaki.ito@example.invalid" or m1004["postal_address"] is not None or m1004["last_login_on"] is not None:
    print(f"FAIL: member 1004 (optional fields empty) was not returned as registered: {m1004}", file=sys.stderr)
    sys.exit(1)
PY
probe2="$(db_probe layer2)"
echo "PASS [2]: responses carry exactly the 15 display fields (no digest / memo); app DB role lab_app is not superuser; DB checks: ${probe2} (SQLSTATE 42501)."

echo "=== [3] Layer 3 (rate limit): 10 calls per 10 seconds per member, counted by member and not by address ==="
for i in $(seq 1 10); do
  call_api 200 "Bearer tok_demo_member_1003" "1003" 1003 "member:1003" allowed
done
retry_after=""
for i in 1 2 3 4 5; do
  call_api 429 "Bearer tok_demo_member_1003" "1003" 1003 "member:1003" throttled "198.51.100.${i}"
  expect_body_exact '{"detail": "rate_limited"}'
  expect_header "cache-control: no-store"
  retry_after="$(grep -i '^retry-after:' "$TMP_DIR/hdr.txt" | tr -d '\r' | awk '{print $2}' || true)"
  if ! [[ "$retry_after" =~ ^[0-9]+$ ]] || [[ "$retry_after" -lt 1 || "$retry_after" -gt 10 ]]; then
    echo "FAIL: 429 response must carry Retry-After between 1 and 10 seconds, got '${retry_after}'" >&2
    exit 1
  fi
done
# 止められている間も、別の会員は使える（会員ごとに数えている）
call_api 200 "Bearer tok_demo_member_1005" "1005" 1005 "member:1005" allowed
throttle_alerts="$(count_alerts "alert_kind = 'actor_throttled' AND actor_member_no = 1003")"
if [[ "$throttle_alerts" != "1" ]]; then
  echo "FAIL: expected exactly 1 actor_throttled alert for member 1003 after 5 throttled calls, got '${throttle_alerts}'" >&2
  exit 1
fi
probe3="$(db_probe layer3)"
echo "    11th-15th calls were rejected with 429 (Retry-After=${retry_after}s) even with changing X-Forwarded-For; waiting $((retry_after + 1))s for recovery..."
sleep "$((retry_after + 1))"
# 時間が過ぎれば、同じ会員がまた使える（締め出したままにしない）
call_api 200 "Bearer tok_demo_member_1003" "1003" 1003 "member:1003" allowed
echo "PASS [3]: calls 1-10 -> 200, calls 11-15 -> 429, another member unaffected, recovery after the window; ledger DB checks: ${probe3} (SQLSTATE 42501)."

echo "=== [4] Layer 4 (audit & detection): every request is recorded without personal data, and a denial spike raises one alert ==="
wait_windows_clear "denials in the last 10 seconds" "$RECENT_DENIED_SQL"
if [[ "$(count_alerts "alert_kind = 'denied_spike'")" != "0" ]]; then
  echo "FAIL: a denied_spike alert exists before the spike test (the earlier 14 denials must stay below the threshold of 20)" >&2
  exit 1
fi
# しきい値の境界：拒否19件では検知なし、20件めで1件、その後も10秒の間は1件のまま（送信元の申告を毎回替える）
for i in $(seq 1 19); do
  call_api 401 "-" "$((1000 + i))" null "member:$((1000 + i))" denied_unauthenticated "203.0.113.${i}"
done
if [[ "$(count_alerts "alert_kind = 'denied_spike'")" != "0" ]]; then
  echo "FAIL: denied_spike alert was raised below the threshold (19 denials)" >&2
  exit 1
fi
call_api 401 "-" "1020" null "member:1020" denied_unauthenticated "203.0.113.20"
spike_now="$(psql_q "SELECT count(*) || ':' || coalesce(max(observed_count), 0) FROM lab_abuse_alerts WHERE alert_id > ${start_alert_id} AND alert_kind = 'denied_spike';")"
if [[ "$spike_now" != "1:20" ]]; then
  echo "FAIL: expected exactly 1 denied_spike alert with observed_count=20 at the 20th denial, got '${spike_now}' (count:observed)" >&2
  exit 1
fi
for i in $(seq 21 25); do
  call_api 401 "-" "$((1000 + i))" null "member:$((1000 + i))" denied_unauthenticated "203.0.113.${i}"
done
if [[ "$(count_alerts "alert_kind = 'denied_spike'")" != "1" ]]; then
  echo "FAIL: denied_spike alert must be raised once per 10-second window, not on every denial" >&2
  exit 1
fi

psql_q "SELECT coalesce(json_agg(t)::text, '[]') FROM (SELECT actor_member_no, endpoint_kind, target_ref, decision, host(client_addr) AS client_addr FROM lab_access_audit WHERE log_id > ${start_audit_id} ORDER BY log_id) t;" > "$TMP_DIR/new_audit.json"
psql_q "SELECT coalesce(json_agg(t)::text, '[]') FROM (SELECT alert_kind, actor_member_no, observed_count FROM lab_abuse_alerts WHERE alert_id > ${start_alert_id} ORDER BY alert_id) t;" > "$TMP_DIR/new_alerts.json"

python3 - "$TMP_DIR/new_audit.json" "$TMP_DIR/new_alerts.json" "$EXPECTED_AUDIT" <<'PY'
import json, pathlib, sys

audit_raw = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
alerts_raw = pathlib.Path(sys.argv[2]).read_text(encoding="utf-8")
rows = json.loads(audit_raw)
alerts = json.loads(alerts_raw)

expected = []
for line in pathlib.Path(sys.argv[3]).read_text(encoding="utf-8").splitlines():
    actor, target, decision = line.split("\t")
    expected.append((None if actor == "null" else int(actor), target, decision))
actual = [(r["actor_member_no"], r["target_ref"], r["decision"]) for r in rows]
if len(expected) < 50:
    print(f"FAIL: the script recorded only {len(expected)} expected rows (the request log is broken)", file=sys.stderr)
    sys.exit(1)
if actual != expected:
    print(f"FAIL: audit rows do not match the requests 1-to-1 in order.\nexpected ({len(expected)}): {expected}\nactual   ({len(actual)}): {actual}", file=sys.stderr)
    sys.exit(1)
for r in rows:
    if r["endpoint_kind"] != "member_profile":
        print(f"FAIL: unexpected endpoint_kind in audit row: {r}", file=sys.stderr)
        sys.exit(1)
    addr = r["client_addr"]
    if not addr or addr.startswith("198.51.100.") or addr.startswith("203.0.113."):
        print(f"FAIL: audit row must carry the address seen by the gateway, not a caller-supplied header: {r}", file=sys.stderr)
        sys.exit(1)

want_alerts = [
    {"alert_kind": "actor_throttled", "actor_member_no": 1003, "observed_count": 1},
    {"alert_kind": "denied_spike", "actor_member_no": None, "observed_count": 20},
]
if alerts != want_alerts:
    print(f"FAIL: alerts raised in this run are not exactly {want_alerts}: {alerts}", file=sys.stderr)
    sys.exit(1)

for secret in ("山田", "佐藤", "鈴木", "example.invalid", "090-0000", "tok_demo", "not_a_real_token", "DEMO-DIGEST", "社内メモ",
               "サンプル", "198.51.100.", "203.0.113.", "OR 1"):
    if secret in audit_raw or secret in alerts_raw:
        print(f"FAIL: '{secret}' leaked into the audit or alert records", file=sys.stderr)
        sys.exit(1)

kinds = {}
for _, _, d in actual:
    kinds[d] = kinds.get(d, 0) + 1
print(f"    audit rows matched 1-to-1 in order: {len(actual)} requests = {kinds}; alerts = {[a['alert_kind'] for a in alerts]}")
PY
probe4="$(db_probe layer4)"
echo "PASS [4]: allowed / unauthenticated / forbidden / throttled all recorded without names, addresses supplied by the caller, or tokens; spike alert at exactly 20 denials; audit DB checks: ${probe4} (SQLSTATE 42501 / 23514)."

echo "ALL FIXED VERIFICATION CHECKS PASSED"
