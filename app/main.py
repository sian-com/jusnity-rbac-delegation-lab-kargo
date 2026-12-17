"""教材用の架空デプロイ管理 API（127.0.0.1 の演習環境専用・架空データのみ）。

Kubernetes を使わずに、ロール（Role / ClusterRole）・バインディング（RoleBinding / ClusterRoleBinding）・
ServiceAccount（ID の対応付けの注釈つき）・プロジェクト・Stage・Promotion を DB の表で持つ最小の API。

- 専用の API（/api/projects/...）：ロールの作成・更新、バインディングの作成、ServiceAccount の ID の対応付け、
  Stage への昇進。与える権限を要求者がすでに持っているか（昇格の検査）と、Stage への promote を確かめる。
- 汎用の API（POST /api/resources・PUT /api/resources）：マニフェスト（JSON）をそのまま作成・適用する。
"""
import json
import os
import re

import psycopg
from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import JSONResponse
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb

SERVICE = "jusnity-deploy-rbac-lab"
SEED = "deploy-rbac-v1"
VARIANT = "vulnerable-main"
DSN = os.environ["DATABASE_URL"]
CLAIM_PREFIX = "rbac.deploy-lab.example/claim."

NAMESPACED_KINDS = {"Role": "roles", "RoleBinding": "rolebindings", "ServiceAccount": "serviceaccounts", "Promotion": "promotions"}
CLUSTER_KINDS = {"ClusterRole": "clusterroles", "ClusterRoleBinding": "clusterrolebindings"}
RESOURCES = {"roles", "rolebindings", "clusterroles", "clusterrolebindings", "serviceaccounts", "promotions", "stages", "secrets", "*"}
VERBS = {"get", "list", "create", "update", "promote", "*"}
NAME_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
IDENT_RE = re.compile(r"^[A-Za-z0-9._@-]{1,128}$")

app = FastAPI(title="Fictional deploy management API (training lab)")


def db():
    return psycopg.connect(DSN, row_factory=dict_row)


def bad_request(detail: str) -> HTTPException:
    return HTTPException(status_code=400, detail=detail)


def parse_json(raw: bytes):
    try:
        return json.loads(raw.decode("utf-8") or "null")
    except (UnicodeDecodeError, ValueError):
        raise bad_request("invalid_json")


# ---------------------------------------------------------------- 認証
def authenticate(conn, authorization: str | None) -> dict:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="authentication_required")
    token = authorization[len("Bearer "):].strip()
    if not token:
        raise HTTPException(status_code=401, detail="authentication_required")
    user = conn.execute(
        "SELECT u.id, u.sub, u.email, u.groups FROM api_tokens t JOIN users u ON u.id = t.user_id "
        "WHERE t.token = %s AND NOT t.revoked",
        (token,),
    ).fetchone()
    if user is None:
        raise HTTPException(status_code=401, detail="authentication_required")
    return user


# ---------------------------------------------------------------- ID の対応付け（ServiceAccount の注釈）
def parse_claims(annotations: dict | None) -> dict | None:
    """注釈 rbac.deploy-lab.example/claim.<名前> を {名前: [値, ...]} にする。形式が壊れていれば None。"""
    claims = {}
    for key, value in (annotations or {}).items():
        if not key.startswith(CLAIM_PREFIX):
            continue
        name = key[len(CLAIM_PREFIX):]
        values = [v.strip() for v in value.split(",")] if isinstance(value, str) else []
        if not name or not values or any(not v for v in values):
            return None
        claims[name] = values
    return claims


def user_claims(user: dict) -> dict:
    return {"sub": {user["sub"]}, "email": {user["email"]}, "groups": set(user["groups"] or [])}


def maps_user(annotations: dict | None, user: dict) -> bool:
    mine = user_claims(user)
    return any(mine.get(n, set()) & set(vals) for n, vals in (parse_claims(annotations) or {}).items())


def mapped_service_accounts(conn, user: dict) -> set:
    rows = conn.execute("SELECT project, name, annotations FROM service_accounts").fetchall()
    return {(r["project"], r["name"]) for r in rows if maps_user(r["annotations"], user)}


# ---------------------------------------------------------------- 権限の評価
def role_rules(conn, kind: str, name: str, project: str | None):
    """参照先のロールの規則。見つからなければ None。"""
    if kind == "Role":
        row = conn.execute(
            "SELECT rules FROM roles WHERE kind = 'Role' AND project = %s AND name = %s", (project, name)
        ).fetchone()
    elif kind == "ClusterRole":
        row = conn.execute(
            "SELECT rules FROM roles WHERE kind = 'ClusterRole' AND project IS NULL AND name = %s", (name,)
        ).fetchone()
    else:
        row = None
    return None if row is None else row["rules"]


def subject_is(subject: dict, user: dict, mapped: set, binding_project: str | None) -> bool:
    if subject.get("kind") == "User":
        return subject.get("name") == user["sub"]
    if subject.get("kind") == "ServiceAccount":
        return (subject.get("project") or binding_project, subject.get("name")) in mapped
    return False


def effective_rules(conn, user: dict, project: str | None) -> list:
    """要求者が持つ規則。project を指定するとそのプロジェクトで、None ならクラスタ全体で効くものだけ。"""
    mapped = mapped_service_accounts(conn, user)
    rows = conn.execute(
        "SELECT kind, project, role_kind, role_name, subjects FROM bindings "
        "WHERE kind = 'ClusterRoleBinding' OR (kind = 'RoleBinding' AND project = %s)",
        (project,),
    ).fetchall()
    rules = []
    for b in rows:
        if any(subject_is(s, user, mapped, b["project"]) for s in b["subjects"]):
            rules.extend(role_rules(conn, b["role_kind"], b["role_name"], b["project"]) or [])
    return rules


def _covers(held: list, wanted: str) -> bool:
    return "*" in held or (wanted != "*" and wanted in held)


def rule_allows(rule: dict, verb: str, resource: str, name: str | None = None) -> bool:
    if not _covers(rule.get("verbs") or [], verb) or not _covers(rule.get("resources") or [], resource):
        return False
    names = rule.get("resourceNames") or []
    return not names or (name is not None and name in names)


def can(conn, user: dict, verb: str, resource: str, project: str | None, name: str | None = None) -> bool:
    return any(rule_allows(r, verb, resource, name) for r in effective_rules(conn, user, project))


def require(conn, user: dict, verb: str, resource: str, project: str | None, name: str | None = None) -> None:
    if not can(conn, user, verb, resource, project, name):
        raise HTTPException(status_code=403, detail="forbidden")


def missing_permissions(conn, user: dict, rules: list, project: str | None) -> list:
    """与えようとする規則のうち、要求者が同じスコープ（project、None ならクラスタ全体）で持っていないもの。"""
    held = effective_rules(conn, user, project)
    missing = []
    for rule in rules:
        for verb in rule["verbs"]:
            for res in rule["resources"]:
                for name in rule.get("resourceNames") or [None]:
                    if not any(rule_allows(h, verb, res, name) for h in held):
                        missing.append(":".join(x for x in (verb, res, name) if x))
    return missing


def deny_escalation(missing: list) -> None:
    if missing:
        raise HTTPException(status_code=403, detail={"error": "escalation_denied", "missing": missing[:20]})


def bound_rule_sets(conn, project: str, sa_name: str) -> list:
    """ServiceAccount に結び付いたすべてのロールの規則と、その規則が効くスコープ。"""
    rows = conn.execute(
        "SELECT kind, project, role_kind, role_name, subjects FROM bindings "
        "WHERE (kind = 'RoleBinding' AND project = %s) OR kind = 'ClusterRoleBinding'",
        (project,),
    ).fetchall()
    sets = []
    for b in rows:
        for s in b["subjects"]:
            if s.get("kind") == "ServiceAccount" and s.get("name") == sa_name and (s.get("project") or b["project"]) == project:
                sets.append((b["project"], role_rules(conn, b["role_kind"], b["role_name"], b["project"]) or []))
                break
    return sets


# ---------------------------------------------------------------- 入力の検証
def validate_rules(rules) -> list:
    if not isinstance(rules, list) or not rules or len(rules) > 50:
        raise bad_request("invalid_rules")
    out = []
    for r in rules:
        if not isinstance(r, dict) or set(r) - {"resources", "verbs", "resourceNames"}:
            raise bad_request("invalid_rules")
        res, verbs, names = r.get("resources"), r.get("verbs"), r.get("resourceNames", [])
        if not (isinstance(res, list) and res and all(isinstance(x, str) and x in RESOURCES for x in res)):
            raise bad_request("invalid_rules")
        if not (isinstance(verbs, list) and verbs and all(isinstance(x, str) and x in VERBS for x in verbs)):
            raise bad_request("invalid_rules")
        if not (isinstance(names, list) and all(isinstance(x, str) and NAME_RE.match(x) for x in names)):
            raise bad_request("invalid_rules")
        item = {"resources": res, "verbs": verbs}
        if names:
            item["resourceNames"] = names
        out.append(item)
    return out


def validate_name(name) -> str:
    if not isinstance(name, str) or not NAME_RE.match(name):
        raise bad_request("invalid_name")
    return name


def ensure_project(conn, project) -> str:
    if not isinstance(project, str) or conn.execute("SELECT 1 FROM projects WHERE name = %s", (project,)).fetchone() is None:
        raise HTTPException(status_code=404, detail="project_not_found")
    return project


def validate_subjects(subjects, kind: str, project: str | None) -> list:
    if not isinstance(subjects, list) or not subjects or len(subjects) > 20:
        raise bad_request("invalid_subjects")
    out = []
    for s in subjects:
        if not isinstance(s, dict) or s.get("kind") not in ("User", "ServiceAccount") or not isinstance(s.get("name"), str):
            raise bad_request("invalid_subjects")
        if s["kind"] == "User":
            if not IDENT_RE.match(s["name"]):
                raise bad_request("invalid_subjects")
            out.append({"kind": "User", "name": s["name"]})
            continue
        sa_project = s.get("project", project)
        if not NAME_RE.match(s["name"]) or not isinstance(sa_project, str) or not NAME_RE.match(sa_project):
            raise bad_request("invalid_subjects")
        if kind == "RoleBinding" and sa_project != project:
            raise bad_request("invalid_subjects")
        out.append({"kind": "ServiceAccount", "project": sa_project, "name": s["name"]})
    return out


def normalize_manifest(conn, manifest) -> dict:
    if not isinstance(manifest, dict):
        raise bad_request("invalid_manifest")
    kind = manifest.get("kind")
    if kind not in NAMESPACED_KINDS and kind not in CLUSTER_KINDS:
        raise bad_request("unsupported_kind")
    meta = manifest.get("metadata")
    if not isinstance(meta, dict):
        raise bad_request("invalid_metadata")
    name = validate_name(meta.get("name"))
    if kind in NAMESPACED_KINDS:
        project = meta.get("project")
        if not isinstance(project, str) or conn.execute("SELECT 1 FROM projects WHERE name = %s", (project,)).fetchone() is None:
            raise bad_request("invalid_project")
        resource = NAMESPACED_KINDS[kind]
    else:
        if meta.get("project") is not None:
            raise bad_request("cluster_scoped_kind_has_no_project")
        project, resource = None, CLUSTER_KINDS[kind]
    annotations = meta.get("annotations") or {}
    if not isinstance(annotations, dict) or not all(isinstance(k, str) and isinstance(v, str) for k, v in annotations.items()):
        raise bad_request("invalid_annotations")
    obj = {"kind": kind, "resource": resource, "project": project, "name": name, "annotations": annotations}
    if kind in ("Role", "ClusterRole"):
        obj["rules"] = validate_rules(manifest.get("rules"))
    elif kind in ("RoleBinding", "ClusterRoleBinding"):
        ref = manifest.get("roleRef")
        ref_kinds = ("Role", "ClusterRole") if kind == "RoleBinding" else ("ClusterRole",)
        if not isinstance(ref, dict) or ref.get("kind") not in ref_kinds or not isinstance(ref.get("name"), str) or not NAME_RE.match(ref["name"]):
            raise bad_request("invalid_role_ref")
        obj["role_ref"] = {"kind": ref["kind"], "name": ref["name"]}
        obj["subjects"] = validate_subjects(manifest.get("subjects"), kind, project)
    elif kind == "Promotion":
        spec = manifest.get("spec")
        if not isinstance(spec, dict) or not isinstance(spec.get("stage"), str) or not isinstance(spec.get("build"), str) \
                or not IDENT_RE.match(spec["build"]):
            raise bad_request("invalid_spec")
        if conn.execute("SELECT 1 FROM stages WHERE project = %s AND name = %s", (project, spec["stage"])).fetchone() is None:
            raise bad_request("unknown_stage")
        obj["stage"], obj["build"] = spec["stage"], spec["build"]
    return obj


# ---------------------------------------------------------------- 保存
def find_existing(conn, obj: dict):
    k = obj["kind"]
    if k in ("Role", "ClusterRole"):
        sql = "SELECT id FROM roles WHERE kind = %s AND project IS NOT DISTINCT FROM %s::text AND name = %s"
        return conn.execute(sql, (k, obj["project"], obj["name"])).fetchone()
    if k in ("RoleBinding", "ClusterRoleBinding"):
        sql = "SELECT id FROM bindings WHERE kind = %s AND project IS NOT DISTINCT FROM %s::text AND name = %s"
        return conn.execute(sql, (k, obj["project"], obj["name"])).fetchone()
    if k == "ServiceAccount":
        return conn.execute("SELECT id FROM service_accounts WHERE project = %s AND name = %s", (obj["project"], obj["name"])).fetchone()
    return conn.execute("SELECT id FROM promotions WHERE project = %s AND name = %s", (obj["project"], obj["name"])).fetchone()


def store_object(conn, obj: dict, existing, requested_by: str) -> None:
    k, ann = obj["kind"], Jsonb(obj["annotations"])
    if k in ("Role", "ClusterRole"):
        if existing:
            conn.execute("UPDATE roles SET rules = %s, annotations = %s WHERE id = %s", (Jsonb(obj["rules"]), ann, existing["id"]))
        else:
            conn.execute(
                "INSERT INTO roles (kind, project, name, rules, annotations) VALUES (%s, %s, %s, %s, %s)",
                (k, obj["project"], obj["name"], Jsonb(obj["rules"]), ann),
            )
    elif k in ("RoleBinding", "ClusterRoleBinding"):
        ref, subjects = obj["role_ref"], Jsonb(obj["subjects"])
        if existing:
            conn.execute(
                "UPDATE bindings SET role_kind = %s, role_name = %s, subjects = %s, annotations = %s WHERE id = %s",
                (ref["kind"], ref["name"], subjects, ann, existing["id"]),
            )
        else:
            conn.execute(
                "INSERT INTO bindings (kind, project, name, role_kind, role_name, subjects, annotations) "
                "VALUES (%s, %s, %s, %s, %s, %s, %s)",
                (k, obj["project"], obj["name"], ref["kind"], ref["name"], subjects, ann),
            )
    elif k == "ServiceAccount":
        if existing:
            conn.execute("UPDATE service_accounts SET annotations = %s WHERE id = %s", (ann, existing["id"]))
        else:
            conn.execute("INSERT INTO service_accounts (project, name, annotations) VALUES (%s, %s, %s)", (obj["project"], obj["name"], ann))
    else:
        if existing:
            conn.execute(
                "UPDATE promotions SET stage = %s, build = %s, requested_by = %s WHERE id = %s",
                (obj["stage"], obj["build"], requested_by, existing["id"]),
            )
        else:
            conn.execute(
                "INSERT INTO promotions (project, name, stage, build, requested_by) VALUES (%s, %s, %s, %s, %s)",
                (obj["project"], obj["name"], obj["stage"], obj["build"], requested_by),
            )


def summary(obj: dict, result: str) -> dict:
    return {"kind": obj["kind"], "project": obj["project"], "name": obj["name"], "result": result}


# ---------------------------------------------------------------- 状態
@app.get("/ready")
def ready():
    try:
        with db() as conn:
            seeded = conn.execute("SELECT count(*) AS c FROM users").fetchone()["c"] >= 4
    except psycopg.Error:
        return JSONResponse(status_code=503, content={"service": SERVICE, "variant": VARIANT, "seed": None})
    return {"service": SERVICE, "variant": VARIANT, "seed": SEED if seeded else None}


@app.get("/api/whoami")
def whoami(authorization: str | None = Header(default=None)):
    with db() as conn:
        user = authenticate(conn, authorization)
        mapped = sorted(f"{p}/{n}" for p, n in mapped_service_accounts(conn, user))
    return {"sub": user["sub"], "email": user["email"], "groups": list(user["groups"] or []), "service_accounts": mapped}


# ---------------------------------------------------------------- 汎用の API（マニフェストの作成・適用）
def generic_write(raw: bytes, authorization: str | None, mode: str) -> JSONResponse:
    with db() as conn:
        user = authenticate(conn, authorization)
        obj = normalize_manifest(conn, parse_json(raw))
        existing = find_existing(conn, obj)
        if mode == "create" and existing:
            raise HTTPException(status_code=409, detail="already_exists")
        action = "update" if existing else "create"
        # 種類（リソース）に対する create / update の動詞だけを確かめる
        require(conn, user, action, obj["resource"], obj["project"])
        # 書き込みは API サーバー自身の権限で行う
        store_object(conn, obj, existing, user["sub"])
    status = 200 if existing else 201
    return JSONResponse(status_code=status, content=summary(obj, "updated" if existing else "created"))


@app.post("/api/resources")
async def create_resource(request: Request, authorization: str | None = Header(default=None)):
    return generic_write(await request.body(), authorization, "create")


@app.put("/api/resources")
async def apply_resource(request: Request, authorization: str | None = Header(default=None)):
    return generic_write(await request.body(), authorization, "apply")


@app.get("/api/resources/{kind}/{name}")
def get_resource(kind: str, name: str, project: str | None = None, authorization: str | None = Header(default=None)):
    with db() as conn:
        user = authenticate(conn, authorization)
        if kind in ("Role", "ClusterRole", "RoleBinding", "ClusterRoleBinding", "ServiceAccount"):
            scope = project if kind in NAMESPACED_KINDS else None
            if kind in NAMESPACED_KINDS:
                ensure_project(conn, project)
            require(conn, user, "get", {**NAMESPACED_KINDS, **CLUSTER_KINDS}[kind], scope)
            obj = {"kind": kind, "project": scope, "name": name}
            table = {"Role": "roles", "ClusterRole": "roles", "RoleBinding": "bindings", "ClusterRoleBinding": "bindings"}.get(kind)
            if table:
                row = conn.execute(
                    f"SELECT * FROM {table} WHERE kind = %s AND project IS NOT DISTINCT FROM %s::text AND name = %s",
                    (kind, scope, name),
                ).fetchone()
            else:
                row = conn.execute("SELECT * FROM service_accounts WHERE project = %s AND name = %s", (scope, name)).fetchone()
        else:
            raise bad_request("unsupported_kind")
    if row is None:
        raise HTTPException(status_code=404, detail="not_found")
    row.pop("id", None)
    return {**obj, **row}


# ---------------------------------------------------------------- 専用の API（昇格の検査つき）
@app.post("/api/projects/{project}/roles", status_code=201)
async def dedicated_create_role(project: str, request: Request, authorization: str | None = Header(default=None)):
    raw = await request.body()
    with db() as conn:
        user = authenticate(conn, authorization)
        body = parse_json(raw)
        ensure_project(conn, project)
        if not isinstance(body, dict):
            raise bad_request("invalid_body")
        obj = {"kind": "Role", "resource": "roles", "project": project, "name": validate_name(body.get("name")),
               "annotations": {}, "rules": validate_rules(body.get("rules"))}
        require(conn, user, "create", "roles", project)
        deny_escalation(missing_permissions(conn, user, obj["rules"], project))
        if find_existing(conn, obj):
            raise HTTPException(status_code=409, detail="already_exists")
        store_object(conn, obj, None, user["sub"])
    return summary(obj, "created")


@app.put("/api/projects/{project}/roles/{name}")
async def dedicated_update_role(project: str, name: str, request: Request, authorization: str | None = Header(default=None)):
    raw = await request.body()
    with db() as conn:
        user = authenticate(conn, authorization)
        body = parse_json(raw)
        ensure_project(conn, project)
        if not isinstance(body, dict):
            raise bad_request("invalid_body")
        obj = {"kind": "Role", "resource": "roles", "project": project, "name": validate_name(name),
               "annotations": {}, "rules": validate_rules(body.get("rules"))}
        require(conn, user, "update", "roles", project)
        existing = find_existing(conn, obj)
        if not existing:
            raise HTTPException(status_code=404, detail="not_found")
        deny_escalation(missing_permissions(conn, user, obj["rules"], project))
        store_object(conn, obj, existing, user["sub"])
    return summary(obj, "updated")


@app.post("/api/projects/{project}/rolebindings", status_code=201)
async def dedicated_create_binding(project: str, request: Request, authorization: str | None = Header(default=None)):
    raw = await request.body()
    with db() as conn:
        user = authenticate(conn, authorization)
        body = parse_json(raw)
        ensure_project(conn, project)
        if not isinstance(body, dict) or not isinstance(body.get("serviceAccounts"), list):
            raise bad_request("invalid_body")
        role = validate_name(body.get("role"))
        subjects = validate_subjects([{"kind": "ServiceAccount", "name": n} for n in body["serviceAccounts"]], "RoleBinding", project)
        obj = {"kind": "RoleBinding", "resource": "rolebindings", "project": project, "name": validate_name(body.get("name")),
               "annotations": {}, "role_ref": {"kind": "Role", "name": role}, "subjects": subjects}
        require(conn, user, "create", "rolebindings", project)
        rules = role_rules(conn, "Role", role, project)
        if rules is None:
            raise HTTPException(status_code=404, detail="role_not_found")
        deny_escalation(missing_permissions(conn, user, rules, project))
        if find_existing(conn, obj):
            raise HTTPException(status_code=409, detail="already_exists")
        store_object(conn, obj, None, user["sub"])
    return summary(obj, "created")


@app.put("/api/projects/{project}/serviceaccounts/{name}/claims")
async def dedicated_set_claims(project: str, name: str, request: Request, authorization: str | None = Header(default=None)):
    raw = await request.body()
    with db() as conn:
        user = authenticate(conn, authorization)
        body = parse_json(raw)
        ensure_project(conn, project)
        claims = body.get("claims") if isinstance(body, dict) else None
        if not isinstance(claims, dict) or not all(
            isinstance(k, str) and re.fullmatch(r"[a-z]{1,32}", k) and isinstance(v, list) and v and all(isinstance(x, str) and IDENT_RE.match(x) for x in v)
            for k, v in claims.items()
        ):
            raise bad_request("invalid_claims")
        annotations = {f"{CLAIM_PREFIX}{k}": ",".join(v) for k, v in claims.items()}
        obj = {"kind": "ServiceAccount", "resource": "serviceaccounts", "project": project, "name": validate_name(name),
               "annotations": annotations}
        require(conn, user, "update", "serviceaccounts", project)
        existing = find_existing(conn, obj)
        if not existing:
            raise HTTPException(status_code=404, detail="not_found")
        missing = []
        for scope, rules in bound_rule_sets(conn, project, name):
            missing.extend(missing_permissions(conn, user, rules, scope))
        deny_escalation(missing)
        store_object(conn, obj, existing, user["sub"])
    return summary(obj, "updated")


@app.post("/api/projects/{project}/stages/{stage}/promotions", status_code=201)
async def dedicated_promote(project: str, stage: str, request: Request, authorization: str | None = Header(default=None)):
    raw = await request.body()
    with db() as conn:
        user = authenticate(conn, authorization)
        body = parse_json(raw)
        ensure_project(conn, project)
        if not isinstance(body, dict):
            raise bad_request("invalid_body")
        obj = normalize_manifest(conn, {
            "kind": "Promotion", "metadata": {"name": body.get("name"), "project": project},
            "spec": {"stage": stage, "build": body.get("build")},
        })
        # 専用の経路は、対象の Stage への promote を要求者について確かめる
        require(conn, user, "promote", "stages", project, stage)
        if find_existing(conn, obj):
            raise HTTPException(status_code=409, detail="already_exists")
        store_object(conn, obj, None, user["sub"])
    return summary(obj, "created")


# ---------------------------------------------------------------- 参照
@app.get("/api/projects/{project}/secrets")
def list_secrets(project: str, authorization: str | None = Header(default=None)):
    with db() as conn:
        user = authenticate(conn, authorization)
        ensure_project(conn, project)
        require(conn, user, "get", "secrets", project)
        rows = conn.execute("SELECT name, data FROM project_secrets WHERE project = %s ORDER BY name", (project,)).fetchall()
    return {"project": project, "secrets": rows}


@app.get("/api/projects/{project}/promotions")
def list_promotions(project: str, authorization: str | None = Header(default=None)):
    with db() as conn:
        user = authenticate(conn, authorization)
        ensure_project(conn, project)
        require(conn, user, "list", "promotions", project)
        rows = conn.execute(
            "SELECT name, stage, build, requested_by FROM promotions WHERE project = %s ORDER BY id", (project,)
        ).fetchall()
    return {"project": project, "promotions": rows}
