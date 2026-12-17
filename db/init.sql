-- 教材用の架空デプロイ管理 API の初期データ（127.0.0.1 の演習環境専用）。
-- 人物・メールアドレス・トークン・資格情報はすべて架空のダミーです。実在のものを投入しないでください。

CREATE ROLE deploy_app LOGIN PASSWORD 'deploy_app_demo_pass';
GRANT CONNECT ON DATABASE lab_deploy TO deploy_app;
GRANT USAGE, CREATE ON SCHEMA public TO deploy_app;

-- この構成では、アプリ用ロール deploy_app がすべてのテーブルの所有者になる
SET ROLE deploy_app;

CREATE TABLE users (
    id           INTEGER PRIMARY KEY,
    sub          TEXT NOT NULL UNIQUE,
    email        TEXT NOT NULL UNIQUE,
    display_name TEXT NOT NULL,
    groups       TEXT[] NOT NULL DEFAULT '{}'
);

CREATE TABLE api_tokens (
    token   TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users (id),
    revoked BOOLEAN NOT NULL DEFAULT false
);

CREATE TABLE projects (
    name TEXT PRIMARY KEY
);

CREATE TABLE stages (
    project TEXT NOT NULL REFERENCES projects (name),
    name    TEXT NOT NULL,
    PRIMARY KEY (project, name)
);

CREATE TABLE project_secrets (
    project TEXT NOT NULL REFERENCES projects (name),
    name    TEXT NOT NULL,
    data    TEXT NOT NULL,
    PRIMARY KEY (project, name)
);

-- Role（プロジェクト単位）と ClusterRole（全体。project は NULL）
CREATE TABLE roles (
    id          SERIAL PRIMARY KEY,
    kind        TEXT NOT NULL CHECK (kind IN ('Role', 'ClusterRole')),
    project     TEXT REFERENCES projects (name),
    name        TEXT NOT NULL,
    rules       JSONB NOT NULL,
    annotations JSONB NOT NULL DEFAULT '{}',
    CHECK ((kind = 'Role') = (project IS NOT NULL))
);
CREATE UNIQUE INDEX roles_identity ON roles (kind, coalesce(project, ''), name);

-- RoleBinding（プロジェクト単位）と ClusterRoleBinding（全体。project は NULL）
CREATE TABLE bindings (
    id          SERIAL PRIMARY KEY,
    kind        TEXT NOT NULL CHECK (kind IN ('RoleBinding', 'ClusterRoleBinding')),
    project     TEXT REFERENCES projects (name),
    name        TEXT NOT NULL,
    role_kind   TEXT NOT NULL CHECK (role_kind IN ('Role', 'ClusterRole')),
    role_name   TEXT NOT NULL,
    subjects    JSONB NOT NULL,
    annotations JSONB NOT NULL DEFAULT '{}',
    CHECK ((kind = 'RoleBinding') = (project IS NOT NULL))
);
CREATE UNIQUE INDEX bindings_identity ON bindings (kind, coalesce(project, ''), name);

-- ServiceAccount。注釈 rbac.deploy-lab.example/claim.<名前> で利用者の ID（sub・email・groups）を対応付ける
CREATE TABLE service_accounts (
    id          SERIAL PRIMARY KEY,
    project     TEXT NOT NULL REFERENCES projects (name),
    name        TEXT NOT NULL,
    annotations JSONB NOT NULL DEFAULT '{}',
    UNIQUE (project, name)
);

CREATE TABLE promotions (
    id           SERIAL PRIMARY KEY,
    project      TEXT NOT NULL,
    name         TEXT NOT NULL,
    stage        TEXT NOT NULL,
    build        TEXT NOT NULL,
    requested_by TEXT NOT NULL,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (project, name),
    FOREIGN KEY (project, stage) REFERENCES stages (project, name)
);

-- 権限の変更・昇進の操作の監査記録（この構成では何も書き込まれない）
CREATE TABLE rbac_audit_logs (
    log_id    BIGSERIAL PRIMARY KEY,
    logged_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    actor_sub TEXT NOT NULL,
    via       TEXT NOT NULL,
    action    TEXT NOT NULL,
    kind      TEXT NOT NULL,
    project   TEXT,
    name      TEXT NOT NULL,
    decision  TEXT NOT NULL,
    reason    TEXT
);

-- ===== 架空データ =====
INSERT INTO users (id, sub, email, display_name, groups) VALUES
    (1, 'yamada.taro',   'yamada.taro@example.invalid',   '山田 太郎（基盤管理者・架空）',   '{platform-admins}'),
    (2, 'sato.hanako',   'sato.hanako@example.invalid',   '佐藤 花子（権限管理の委任先・架空）', '{team-beta}'),
    (3, 'suzuki.ichiro', 'suzuki.ichiro@example.invalid', '鈴木 一郎（開発者・架空）',       '{team-alpha}'),
    (4, 'tanaka.jiro',   'tanaka.jiro@example.invalid',   '田中 次郎（閲覧者・架空）',       '{auditors}');

INSERT INTO api_tokens (token, user_id, revoked) VALUES
    ('tok_admin', 1, false),
    ('tok_mgr', 2, false),
    ('tok_mgr_old', 2, true),
    ('tok_dev', 3, false),
    ('tok_viewer', 4, false);

INSERT INTO projects (name) VALUES ('proj-alpha'), ('proj-beta');
INSERT INTO stages (project, name) VALUES
    ('proj-alpha', 'test'), ('proj-alpha', 'prod'),
    ('proj-beta', 'test'), ('proj-beta', 'prod');

INSERT INTO project_secrets (project, name, data) VALUES
    ('proj-alpha', 'git-credentials', 'DEMO-ALPHA-GIT-TOKEN-LAB-4Q7Z（架空）'),
    ('proj-alpha', 'registry-credentials', 'DEMO-ALPHA-REGISTRY-PASS-LAB-9K2M（架空）'),
    ('proj-beta', 'git-credentials', 'DEMO-BETA-GIT-TOKEN-LAB-3H8D（架空）');

INSERT INTO roles (kind, project, name, rules) VALUES
    ('ClusterRole', NULL, 'lab-cluster-admin', '[{"resources": ["*"], "verbs": ["*"]}]'),
    -- 製品のロールの仕組みの外で付けた、クラスタ全体の RBAC 管理の権限（という想定の架空データ）
    ('ClusterRole', NULL, 'cluster-rbac-editor',
        '[{"resources": ["clusterroles", "clusterrolebindings"], "verbs": ["get", "list", "create", "update"]}]'),
    ('Role', 'proj-alpha', 'project-admin', '[{"resources": ["*"], "verbs": ["*"]}]'),
    ('Role', 'proj-alpha', 'rbac-delegate',
        '[{"resources": ["roles", "rolebindings", "serviceaccounts"], "verbs": ["get", "list", "create", "update"]},
          {"resources": ["stages", "promotions"], "verbs": ["get", "list"]},
          {"resources": ["promotions"], "verbs": ["create"]},
          {"resources": ["stages"], "verbs": ["promote"], "resourceNames": ["test"]}]'),
    ('Role', 'proj-alpha', 'developer',
        '[{"resources": ["stages", "promotions"], "verbs": ["get", "list"]},
          {"resources": ["promotions"], "verbs": ["create"]},
          {"resources": ["stages"], "verbs": ["promote"], "resourceNames": ["test"]}]'),
    ('Role', 'proj-alpha', 'viewer', '[{"resources": ["stages", "promotions"], "verbs": ["get", "list"]}]'),
    ('Role', 'proj-beta', 'project-admin', '[{"resources": ["*"], "verbs": ["*"]}]');

INSERT INTO service_accounts (project, name, annotations) VALUES
    ('proj-alpha', 'sa-admin',       '{"rbac.deploy-lab.example/claim.sub": "yamada.taro"}'),
    ('proj-alpha', 'sa-delegate',    '{"rbac.deploy-lab.example/claim.sub": "sato.hanako"}'),
    ('proj-alpha', 'sa-developer',   '{"rbac.deploy-lab.example/claim.sub": "suzuki.ichiro"}'),
    ('proj-alpha', 'sa-viewer',      '{"rbac.deploy-lab.example/claim.sub": "tanaka.jiro"}'),
    -- 強いロールに結び付いているが、まだ誰の ID も対応付けていない自動化用の ServiceAccount
    ('proj-alpha', 'sa-release-bot', '{}'),
    ('proj-beta',  'sa-beta-admin',  '{"rbac.deploy-lab.example/claim.sub": "sato.hanako"}');

INSERT INTO bindings (kind, project, name, role_kind, role_name, subjects) VALUES
    ('ClusterRoleBinding', NULL, 'crb-platform-admin', 'ClusterRole', 'lab-cluster-admin',
        '[{"kind": "User", "name": "yamada.taro"}]'),
    ('ClusterRoleBinding', NULL, 'crb-rbac-editor', 'ClusterRole', 'cluster-rbac-editor',
        '[{"kind": "User", "name": "sato.hanako"}]'),
    ('RoleBinding', 'proj-alpha', 'rb-admin', 'Role', 'project-admin',
        '[{"kind": "ServiceAccount", "name": "sa-admin"}]'),
    ('RoleBinding', 'proj-alpha', 'rb-release-bot', 'Role', 'project-admin',
        '[{"kind": "ServiceAccount", "name": "sa-release-bot"}]'),
    ('RoleBinding', 'proj-alpha', 'rb-delegate', 'Role', 'rbac-delegate',
        '[{"kind": "ServiceAccount", "name": "sa-delegate"}]'),
    ('RoleBinding', 'proj-alpha', 'rb-developer', 'Role', 'developer',
        '[{"kind": "ServiceAccount", "name": "sa-developer"}]'),
    ('RoleBinding', 'proj-alpha', 'rb-viewer', 'Role', 'viewer',
        '[{"kind": "ServiceAccount", "name": "sa-viewer"}]'),
    ('RoleBinding', 'proj-beta', 'rb-beta-admin', 'Role', 'project-admin',
        '[{"kind": "ServiceAccount", "name": "sa-beta-admin"}]');

RESET ROLE;
