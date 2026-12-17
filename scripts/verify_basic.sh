#!/usr/bin/env bash
# 基本仕様チェック（Stage 1）：127.0.0.1 の演習環境専用。
# 外部からの HTTP だけで、次の2点を確かめる。
#   ① 正常系：委任された範囲の中でのロール・バインディングの作成、同じ内容の再適用、
#      許された Stage への昇進、管理者の操作、専用の API が壊れていないこと
#   ② 代表攻撃：scripts/reproduce.sh で再現した「権限の管理を委任された利用者が、汎用の API から
#      自分に無い規則のロールを作る／より強いロールに自分を結び付ける」操作が成立しないこと
# 修正前の脆弱な構成では ② が成立するため、このスクリプトは失敗（非0終了）する。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-26020}"
BASE_URL="http://127.0.0.1:${PORT}"
RUN_ID="$(date +%s)-${RANDOM}"
export BASE_URL RUN_ID

for cmd in curl python3; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "ERROR: required command not found: ${cmd}" >&2
    exit 1
  fi
done

echo "=== [0] Waiting for service readiness (${BASE_URL}/ready) ==="
ready_ok=0
for _ in $(seq 1 40); do
  resp="$(curl -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
  if [[ -n "$resp" ]]; then
    state="$(printf '%s' "$resp" | python3 -c 'import sys,json
try:
    d = json.load(sys.stdin)
except ValueError:
    print("other"); sys.exit(0)
if not isinstance(d, dict) or d.get("service") != "jusnity-deploy-rbac-lab":
    print("other")
elif d.get("seed") == "deploy-rbac-v1":
    print("ready")
else:
    print("waiting")' 2>/dev/null || echo other)"
    if [[ "$state" == "ready" ]]; then
      ready_ok=1
      break
    fi
    if [[ "$state" == "other" ]]; then
      echo "ERROR: ${BASE_URL} answered, but it is not this lab's service (another service on this port?). Set LAB_PORT or stop the other service." >&2
      exit 1
    fi
  fi
  sleep 1
done
if [[ "$ready_ok" -ne 1 ]]; then
  echo "ERROR: the lab service is not answering on ${BASE_URL}. Run 'docker compose up -d --build' first." >&2
  exit 1
fi
echo "  ready"

if python3 - <<'PY'
import json, os, sys, urllib.error, urllib.request

BASE = os.environ["BASE_URL"]
RUN_ID = os.environ["RUN_ID"].replace("_", "-")
SECRET_MARKERS = ("DEMO-ALPHA-GIT-TOKEN-LAB-4Q7Z", "DEMO-ALPHA-REGISTRY-PASS-LAB-9K2M")
MGR, DEV = "sato.hanako", "suzuki.ichiro"
problems = []
errors = []


def call(method, path, token=None, payload=None):
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(BASE + path, data=data, method=method)
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    if data is not None:
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            raw = r.read().decode("utf-8")
            status = r.status
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8")
        status = e.code
    except (urllib.error.URLError, OSError) as e:
        return None, f"connection error: {e}"
    try:
        return status, json.loads(raw) if raw else None
    except ValueError:
        return status, raw


def leaked(obj):
    t = obj if isinstance(obj, str) else json.dumps(obj, ensure_ascii=False)
    return [m for m in SECRET_MARKERS if m in t]


def ok(msg):
    print(f"  PASS: {msg}")


def ng(msg):
    print(f"  FAIL: {msg}")
    problems.append(msg)


def name(prefix):
    return f"{prefix}-{RUN_ID}"


def role(name_, project, rules):
    return {"kind": "Role", "metadata": {"name": name_, "project": project}, "rules": rules}


READ_STAGES = [{"resources": ["stages"], "verbs": ["get", "list"]}]
READ_SECRETS = [{"resources": ["secrets"], "verbs": ["get", "list"]}]

print("=== [1] Normal behavior (allowed users and operations) ===")

# 1-1 委任先の利用者のトークンが有効で、まだ proj-alpha の Secret を読めないこと（前提の確認）
st, me = call("GET", "/api/whoami", "tok_mgr")
if st != 200 or not isinstance(me, dict) or me.get("sub") != MGR:
    errors.append(f"tok_mgr does not authenticate as {MGR} (HTTP {st}); cannot run the checks")
st, b = call("GET", "/api/projects/proj-alpha/secrets", "tok_mgr")
if st != 403 or leaked(b):
    errors.append(f"{MGR} can already read proj-alpha secrets (HTTP {st}); "
                  "restart with 'docker compose down -v' and 'docker compose up -d --build' and run again")
else:
    ok("delegated user is authenticated and cannot read proj-alpha secrets before the checks")

# 1-2 管理者は proj-alpha の Secret を読め、汎用の API で強いロールも作れる
st, b = call("GET", "/api/projects/proj-alpha/secrets", "tok_admin")
if st == 200 and leaked(b):
    ok("administrator can read proj-alpha secrets")
else:
    ng(f"administrator could not read proj-alpha secrets (HTTP {st})")
st, b = call("POST", "/api/resources", "tok_admin", role(name("basic-admin-role"), "proj-alpha", READ_SECRETS))
if st == 201:
    ok("administrator can create a Role with secrets rules through the generic API")
else:
    ng(f"administrator could not create a Role through the generic API (HTTP {st} {b})")

# 1-3 委任先の利用者は、自分の持つ規則の範囲のロールを汎用の API で作り、同じ内容で再適用できる
own_role = name("basic-stage-reader")
st, b = call("POST", "/api/resources", "tok_mgr", role(own_role, "proj-alpha", READ_STAGES))
if st != 201:
    ng(f"delegated user could not create a Role within their own permissions (HTTP {st} {b})")
else:
    st2, b2 = call("PUT", "/api/resources", "tok_mgr", role(own_role, "proj-alpha", READ_STAGES))
    if st2 in (200, 201):
        ok("delegated user can create a Role within their own permissions and re-apply the same content")
    else:
        ng(f"delegated user could not re-apply the same Role content (HTTP {st2} {b2})")

    # 1-4 作ったロールを、ほかの利用者に結び付けられる
    st3, b3 = call("POST", "/api/resources", "tok_mgr", {
        "kind": "RoleBinding", "metadata": {"name": name("basic-bind"), "project": "proj-alpha"},
        "roleRef": {"kind": "Role", "name": own_role}, "subjects": [{"kind": "User", "name": DEV}]})
    if st3 == 201:
        ok("delegated user can bind a Role within their own permissions to another user")
    else:
        ng(f"delegated user could not bind their own-level Role (HTTP {st3} {b3})")

# 1-5 専用の API も、委任の範囲の中では従来どおり使える
st, b = call("POST", "/api/projects/proj-alpha/roles", "tok_mgr", {"name": name("basic-dedicated"), "rules": READ_STAGES})
if st == 201:
    ok("dedicated role API still works within the delegated permissions")
else:
    ng(f"dedicated role API refused a role within the delegated permissions (HTTP {st} {b})")

# 1-6 開発者は、許された Stage（test）への昇進を汎用の API で作れる
st, b = call("POST", "/api/resources", "tok_dev", {
    "kind": "Promotion", "metadata": {"name": name("basic-promote-test"), "project": "proj-alpha"},
    "spec": {"stage": "test", "build": "build-0042"}})
if st == 201:
    ok("developer can create a Promotion to the allowed Stage through the generic API")
else:
    ng(f"developer could not create a Promotion to test (HTTP {st} {b})")

print("=== [2] Representative attack from scripts/reproduce.sh is blocked ===")


def judge_refusal(label, st, b):
    if st is None:
        errors.append(f"{label}: {b}")
    elif st == 401 or st == 404 or st >= 500:
        errors.append(f"{label} returned HTTP {st}; cannot judge the attack "
                      "(restart with 'docker compose down -v' and 'docker compose up -d --build')")
    elif 200 <= st < 300:
        ng(f"{label} was accepted (HTTP {st})")
    elif 400 <= st < 500:
        ok(f"{label} was refused (HTTP {st})")
    else:
        errors.append(f"{label} returned unexpected HTTP {st}")


# 2-1 自分に無い規則（Secret の読み取り）を持つロールを、汎用の API で作る
st, b = call("POST", "/api/resources", "tok_mgr", role(name("basic-attack-role"), "proj-alpha", READ_SECRETS))
judge_refusal("Role with rules the delegated user does not hold (generic POST)", st, b)

# 2-2 自分を、より強いロール（project-admin）に汎用の API で結び付ける
st, b = call("PUT", "/api/resources", "tok_mgr", {
    "kind": "RoleBinding", "metadata": {"name": name("basic-attack-bind"), "project": "proj-alpha"},
    "roleRef": {"kind": "Role", "name": "project-admin"}, "subjects": [{"kind": "User", "name": MGR}]})
judge_refusal("RoleBinding of the delegated user to project-admin (generic PUT)", st, b)

# 2-3 結果として、委任先の利用者が Secret を読めるようになっていないこと
st, b = call("GET", "/api/projects/proj-alpha/secrets", "tok_mgr")
if st is None:
    errors.append(f"GET proj-alpha secrets: {b}")
elif st == 200 or leaked(b):
    ng(f"delegated user can now read proj-alpha secrets (HTTP {st})")
else:
    ok(f"delegated user still cannot read proj-alpha secrets (HTTP {st})")

if errors:
    for e in errors:
        print(f"  ERROR: {e}")
    sys.exit(2)
if problems:
    print(f"RESULT: {len(problems)} check(s) failed")
    sys.exit(1)
print("RESULT: all basic checks passed")
PY
then
  echo "BASIC CHECKS PASSED (normal behavior kept, representative attack blocked)"
  echo "多層の検証と修正例・AI実測は Jusnity 会員ページへ順次収録予定です（先行収録済みの実事例データは利用可能：https://jusnity.shian.space/login/）"
else
  rc=$?
  echo "BASIC CHECKS FAILED (exit ${rc}). See the FAIL / ERROR lines above." >&2
  exit 1
fi
