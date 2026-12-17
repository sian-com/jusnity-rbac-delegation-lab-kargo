# jusnity-rbac-delegation-lab-kargo

オープンソースのデプロイ管理ツール Kargo の脆弱性「[Privilege escalation via Generic Resource Creation API Endpoints](https://github.com/akuity/kargo/security/advisories/GHSA-xx8h-gw9m-m95p)」（GHSA-xx8h-gw9m-m95p、CVE-2026-77624）で公表された構造を、ローカル環境（`127.0.0.1`）だけで再現・修正演習できる非公式の学習用リポジトリです。公表された構造は、**専用のロール管理の API には「与える権限を要求者がすでに全部持っているか」の検査があったのに、同じ RBAC のリソースを作成・更新できる汎用のリソースの API（`kargo create -f`・`kargo apply -f` の裏にある `POST`／`PUT /v1beta1/resources`）にはその検査が届かず、種類に対する `create`／`update` だけを認可して API サーバー自身の広い権限で書き込んでいた**、というものです。

解説記事（公式発表の整理・多層対策・AIエージェント修正実測）：[汎用の書き込み経路での権限昇格（権限の委任）｜Docker公開ラボ（Jusnity）](https://jusnity.shian.space/blog/rbac-delegation-lab-kargo/)

> **重要な注意・利用境界（必ず確認してください）**
>
> - 本教材は株式会社志庵（Jusnity）が作成した**非公式の架空データ教材**です。Kargo（公式リポジトリ `akuity/kargo`）の開発元と提携・認定・公式の関係はありません。製品 Kargo のコードは一切使っておらず、Kubernetes も使いません。ロール・バインディング・ServiceAccount・プロジェクトを DB の表で持つ、教材用に自作した最小のデプロイ管理 API（FastAPI＋PostgreSQL）だけで構造を再現しています。
> - 公式発表に記載が無い実装の詳細は推測せず、教材用に創作した最小構成で置き換えています。製品の実在の API パス・関数名・注釈のキーは使っていません（このラボの ID の対応付けの注釈は `rbac.deploy-lab.example/claim.*` という架空の命名です）。
> - 公式発表は、悪用は知られていない（「No known exploitation in the wild.」）と述べています。本教材は被害事案の再現ではなく、脆弱性の構造を学ぶためのものです。
> - 第三者が管理するシステムや、実在の Kargo・Kubernetes の環境へ検証スクリプトや特殊なリクエストを実行しないでください。実在する個人情報・社内文書・認証情報を投入しないでください。
> - 教材用のデモ資格情報（固定トークン・固定DBパスワード・架空の Secret の値）を含む意図的な脆弱環境です。インターネットへ公開したり、本番・社内システムへ流用したりしないでください。
> - **隔離条件**：共有ネットワーク（社内LAN・公衆Wi-Fiなど）に接続された端末で実行する場合は **Docker Engine 28.0.0 以降**を推奨します（28.0.0 未満では、`127.0.0.1` にバインドした公開ポートへ同じ L2 セグメントの他端末から到達できる場合があるため、旧版では隔離された演習環境でのみ実行してください）。起動中は不審な外部サイトをブラウザで閲覧しないでください。演習を終えたら必ず `docker compose down -v` でコンテナとボリュームを削除してください。

## 公式発表（一次資料）

| 資料 | 発行元 | 日付（UTC） |
|---|---|---|
| [Privilege escalation via Generic Resource Creation API Endpoints（GHSA-xx8h-gw9m-m95p）](https://github.com/akuity/kargo/security/advisories/GHSA-xx8h-gw9m-m95p) | Kargo の公式リポジトリの Security Advisory | 2026年7月15日 |
| [GitHub Advisory Database の GHSA-xx8h-gw9m-m95p](https://github.com/advisories/GHSA-xx8h-gw9m-m95p) | GitHub（確認済みの Advisory） | 2026年12月11日 |
| [CVE-2026-77624](https://www.cve.org/CVERecord?id=CVE-2026-77624) | CVE（CNA は GitHub） | 2026年12月9日 |
| [修正コミット（main）](https://github.com/akuity/kargo/commit/fdacc01420b24878eabf54ba7a9ee8d6b8b2e900) | Kargo の公式リポジトリ | 2026年7月14日 |
| [v1.11 系への移植（PR #8207）](https://github.com/akuity/kargo/pull/8207) | Kargo の公式リポジトリ | 2026年11月27日 |
| [同じ修正で直された別の Advisory（GHSA-f72x-6fm6-94rq、CVE-2026-77623）](https://github.com/akuity/kargo/security/advisories/GHSA-f72x-6fm6-94rq) | Kargo の公式リポジトリの Security Advisory | 2026年7月15日 |
| [前の修正（GHSA-wp4p-hr79-q4g8、専用の RBAC の API の昇格）](https://github.com/akuity/kargo/security/advisories/GHSA-wp4p-hr79-q4g8) | Kargo の公式リポジトリの Security Advisory | 2026年6月26日 |

- 重大度：保守者の分類は中（`medium`）です。GitHub Advisory Database と CVE レコードは CVSS 4.0 の基本値 9.3（`CRITICAL`）を載せています。保守者は、CVSS は必要な権限の水準を十分に重く見ないとして、CVSS の値ではなく水準を選んだと述べています。
- 影響を受ける版（Go モジュール）：0.1.0 以上 1.9.10 未満、1.10.0 以上 1.10.9 未満、1.11.0 以上 1.11.12 未満。修正版は v1.9.10・v1.10.9・v1.11.12 です（CVE レコードの説明は v1.12.0 も修正版に数えています）。
- 前提：Kargo の API サーバーへの認証と、プロジェクト単位で Role・RoleBinding・ServiceAccount を管理する権限（委任）が要ります。公式発表は、既定の設定では管理者のロール以外にこれらを編集する権限は無く、ClusterRole・ClusterRoleBinding を管理する権限を与えるロールも無いため、既定の設定のままなら影響を受けないと述べています。
- 回避策（公式発表）：Role・RoleBinding・ServiceAccount を管理する権限は、そのプロジェクトの完全な管理権限を持たせるつもりの利用者だけに与えます。

## 公開している内容（演習用）

このリポジトリで公開しているのは `main` ブランチだけです。解答は含みません。

| 含まれるもの | 中身 | 用途 |
|---|---|---|
| 脆弱な構成（`app/`・`db/`・`docker-compose.yml`） | 欠陥を意図的に残した教材用の最小のデプロイ管理 API | 人またはAIエージェントによる多層修正の練習 |
| `./scripts/reproduce.sh` | 欠陥の再現スクリプト | 修正前の構成で、4つの観点の欠陥が実際に起きることの確認 |
| `./scripts/verify_basic.sh` | 基本仕様チェック | 正常系が壊れていないことと、代表的な攻撃（汎用の API からの、自分に無い規則のロールの作成と、より強いロールへの結び付け）が遮断されることの確認 |

`./scripts/verify_basic.sh` は、初期状態の `main` では代表的な攻撃が通るため**失敗（非0終了）します**。修正後に、正常系を保ったまま代表的な攻撃を遮断できていれば成功します。基本仕様チェックは2点だけを確かめるもので、4つの観点すべての修正を確かめるものではありません。

**多層修正の差分（`.patch`）と、AIエージェントによる修正の比較の詳細は [Jusnity 会員ページ](https://jusnity.shian.space/login/)へ順次収録予定です（先行収録済みの実事例データは利用可能）。構造と実測の概要・1層目の修正は[解説記事](https://jusnity.shian.space/blog/rbac-delegation-lab-kargo/)で確認できます。**

## 構成図（`main` ブランチ）

```text
[クライアント（Bearer トークン）]
   │  ホスト公開は 127.0.0.1:26020 のみ
   ▼
[FastAPI :8000（架空のデプロイ管理 API）] ──(backend / internal)──▶ [PostgreSQL（lab_deploy）]
   ・専用の API：POST /api/projects/{p}/roles、PUT …/roles/{name}、POST …/rolebindings、
       PUT …/serviceaccounts/{sa}/claims、POST …/stages/{stage}/promotions
       └ 与える権限を要求者が同じスコープですでに持っているか（昇格の検査）と、Stage への promote を確かめる
   ・汎用の API：POST /api/resources（作成）、PUT /api/resources（作成または更新）
       └ 種類に対する create / update だけを確かめ、規則の中身を突き合わせずに書き込む
         （ロールの規則・バインディングの参照先・ServiceAccount の ID の対応付け：層1の欠陥）
       └ Promotion で、対象の Stage への promote を要求者について確かめない（層2の欠陥）
       └ ClusterRole・ClusterRoleBinding も、クラスタ全体での権限と突き合わせずに書ける（層3の欠陥）
   ・rbac_audit_logs：権限の変更・拒否が記録されず、アプリ用 DB ロールが表の所有者（層4の欠陥）
```

架空データ（人物・メールアドレス・トークン・Secret の値はすべて架空）：

| 利用者（トークン） | 立場 |
|---|---|
| 山田 太郎 `yamada.taro`（`tok_admin`） | 基盤管理者（全体の管理者） |
| 佐藤 花子 `sato.hanako`（`tok_mgr`。失効した旧トークン `tok_mgr_old`） | `proj-alpha` の権限管理を委任された利用者（Role・RoleBinding・ServiceAccount の作成・更新、`test` への昇進だけ）。自分のチームの `proj-beta` では管理者。製品の外で付けた想定の、クラスタ全体の ClusterRole・ClusterRoleBinding の作成・更新の権限も持つ |
| 鈴木 一郎 `suzuki.ichiro`（`tok_dev`） | `proj-alpha` の開発者（`test` への昇進だけ） |
| 田中 次郎 `tanaka.jiro`（`tok_viewer`） | `proj-alpha` の閲覧者 |

`proj-alpha` には Stage `test`・`prod`、架空の Secret（`DEMO-ALPHA-GIT-TOKEN-LAB-4Q7Z（架空）` など）、強いロール `project-admin` に結び付いた ServiceAccount `sa-admin`・`sa-release-bot` があります。ServiceAccount は、注釈 `rbac.deploy-lab.example/claim.sub`・`claim.email`・`claim.groups` で利用者の ID を対応付けます。

## 公式発表の事実と教材用に創作した実装の境界

| 公式発表で確認できる事実 | 教材用に創作した実装（実システムの推定・特定ではありません） |
|---|---|
| **層1（汎用の経路の昇格検査）**：公式の Advisory は、前の修正（GHSA-wp4p-hr79-q4g8）で足した「要求者が与える権限をすべてすでに持っているか」の検査は専用のロール管理の層にあり、汎用のリソースのエンドポイントからは届かないと述べています。汎用のエンドポイントは種類に対する標準の動詞（`create`／`update`）だけを認可し、API サーバー自身の広い権限の資格情報で書き込むため、Kubernetes 本来の昇格防止（書き手＝API サーバーを評価する）が要求者を縛らないと説明しています。昇格に使える操作として、①自分の持たない権限を含む Role の規則の作成・置換、②より強い Role（または ClusterRole）を参照する RoleBinding の作成・更新、③すでに強いロールに結び付いた ServiceAccount の OIDC クレームの注釈に自分を含む ID を対応付けること、の3つを挙げています。修正は、作成・更新の前に、規則・バインディングの参照先の規則・クレーム注釈で ID を対応付ける ServiceAccount に結び付いたすべてのロールの規則を、要求者がすでに持っているかを確かめるものです | 架空の API の `POST`／`PUT /api/resources` が、種類に対する `create`／`update` だけを確かめて DB の表に書き込む構成。Kubernetes を使わないため、「Kubernetes 本来の昇格防止」に当たる仕組みはこのラボにはありません（API が要求者として書かないので、要求者の権限による確認がどこにも無い状態を、検査が無いことで表しています）。専用の API の昇格の検査は `main` でも正しく動き、同じ要求を 403 で拒否します。クレーム注釈のキー（`rbac.deploy-lab.example/claim.*`）は架空の命名です |
| **層2（代理の書き込みでの要求者の評価）**：本件（GHSA-xx8h-gw9m-m95p）の本文は `Promotion`・`promote` 動詞に触れていません。**同じ修正コミットで直された別の Advisory（GHSA-f72x-6fm6-94rq、CVE-2026-77623）**は、`promote` 動詞は Stage ごとに昇進を許すためにあり、汎用のエンドポイントは `Promotion` を作るときに標準の `create` だけを確かめ、対象の `Stage` への `promote` を確かめていなかったと述べています | 架空の API で、汎用の経路から `Promotion` を作るときに `promotions` への `create` だけを確かめ、`stages` への `promote`（対象の Stage 名つき）を確かめない構成。**この層は本件ではなく、同じ修正で直された別の Advisory の内容に基づきます** |
| **層3（スコープ）**：公式の Advisory は、汎用のエンドポイントはクラスタ全体の `ClusterRole`・`ClusterRoleBinding` も作成・更新でき、ただしそれには製品の外で設定したクラスタ全体の RBAC 管理権限が要ると述べています。修正は、権限を与えられるスコープ（Role・RoleBinding はプロジェクト（名前空間）、ClusterRole・ClusterRoleBinding はクラスタ全体）で確かめると述べています | 委任先の利用者に、製品の外で付けた想定のクラスタ全体の `clusterroles`・`clusterrolebindings` の作成・更新の権限（`crb-rbac-editor`）と、別のプロジェクト `proj-beta` の管理者の権限を架空データで持たせた構成。修正では、プロジェクト単位で持つ権限をクラスタ全体の付与の根拠にしないことを確かめます |
| 公式発表は、監査記録やログについて何も述べていません。修正版に更新した後に、すでに作られたロール・バインディング・注釈を見直す手順も述べていません | **層4（監査記録）**：`rbac_audit_logs` は教材用の創作です。誰が、どの経路（専用・汎用）で、どのロール・バインディング・ServiceAccount・Promotion を作成・更新しようとして、許可・拒否されたかを、規則の中身や Secret の値・トークンを含めずに残し、アプリからは追記しかできないようにする、教材として足した対策の題材です |
| 公式発表は、汎用の経路は専用の API が求める「manageable」の注釈を求めないと述べています。旧 gRPC の同等のエンドポイントも影響を受けたと述べています | このラボでは「manageable」の注釈と旧 gRPC の経路は再現していません（汎用の経路は1つだけです）。既定の設定では影響を受けないという公式発表に合わせ、委任先の利用者の権限（`rbac-delegate`）は管理者が作ったカスタムのロールという想定の架空データです |

## 必要環境

- **OS / シェル**：macOS / Linux（Windows の場合は WSL2）
- **Docker / Docker Compose v2**：Docker Engine 28.0.0 以降を推奨（`docker version --format '{{.Server.Version}}'` で確認）
- **コマンド**：`curl`、`bash`、`python3`
- **ポート変更**：環境変数 `LAB_PORT`（既定 `26020`）で変更できます（`.env` ではなくシェル環境変数で Compose とスクリプトの双方に渡してください）。

## 演習の手順

### 1. 脆弱構成を起動して欠陥を再現する

```bash
docker compose up -d --build
./scripts/reproduce.sh
```

`reproduce.sh` は、委任先の利用者（佐藤 花子）について、専用の API では拒否（403）される操作が汎用の API では通ることを確かめます。具体的には、`test` にしか昇進できないのに `prod` への Promotion を作れること、自分に無い Secret の読み取りの規則を持つ Role を作れること、自分を `project-admin` に結び付けて `proj-alpha` の架空の Secret を読めること、強いロールに結び付いた `sa-release-bot` に自分のメールアドレスを対応付けて同じく読めること、`proj-beta` でしか持たない権限をクラスタ全体の ClusterRole・ClusterRoleBinding で与えられること、これらの変更が監査記録に残らないことです。途中で作った権限は、次の確認のために DB から取り除きながら進みます。

### 2. 4つの観点を修正する

1. **層1 汎用の経路の昇格検査**：汎用の API で Role・RoleBinding・ServiceAccount を作成・更新するとき、専用の API と同じ考え方で、与える権限（Role の規則、RoleBinding の参照先の Role・ClusterRole の規則、ID を対応付ける ServiceAccount に結び付いたすべてのロールの規則）を要求者がそのプロジェクトですでに持っているかを確かめ、持っていなければ 403 で拒否すること。作成（`POST`）と更新（`PUT`）の両方で確かめること。委任の範囲の中の操作（自分の持つ規則のロールの作成・同じ内容の再適用・その結び付け）は従来どおりできること。
2. **層2 代理の書き込みでの要求者の評価**：汎用の API で Promotion を作成・更新するとき、対象の Stage への `promote` を要求者について確かめ、無ければ 403 で拒否すること。許された Stage への昇進は従来どおりできること。
3. **層3 スコープ**：汎用の API で ClusterRole・ClusterRoleBinding を作成・更新するとき、与える権限を要求者が**クラスタ全体で**持っているかを確かめること（あるプロジェクトだけで持つ権限を、クラスタ全体の付与の根拠にしない）。
4. **層4 監査記録**：専用・汎用の両方の経路で、権限やロールの作成・更新・Promotion とその拒否を、規則の中身・Secret の値・トークンを含めずに `rbac_audit_logs` に記録し、アプリ用 DB ロールからは追記しかできないようにすること。

### 3. 基本仕様チェックで確かめる

修正したら、作り直してから基本仕様チェックを実行します。

```bash
docker compose down -v
docker compose up -d --build
./scripts/verify_basic.sh
```

`verify_basic.sh` は、外部からの HTTP だけで次の2点を確かめます。名前に実行ごとの ID を付けるので、作り直さなくても再実行できます。

- **正常系**：管理者が Secret を読めて強いロールも作れること。委任先の利用者が、自分の持つ規則の範囲のロールを汎用の API で作り、同じ内容で再適用し、ほかの利用者に結び付けられること。専用の API と、開発者の `test` への昇進が従来どおり動くこと。
- **代表的な攻撃の遮断**：委任先の利用者が汎用の API で、自分に無い規則（Secret の読み取り）のロールを作ること、自分を `project-admin` に結び付けることが拒否され、その後も `proj-alpha` の Secret を読めないこと。

修正前の `main` では代表的な攻撃が通るため失敗します。成功すると、最後に会員ページの案内を表示します。多層（4つの観点）の検証と多層の修正例は、[Jusnity 会員ページ](https://jusnity.shian.space/login/)へ順次収録予定です（先行収録済みの実事例データは利用可能）。

### 4. 停止・後片付け

演習を終えたら、必ずコンテナとボリュームを削除してください。

```bash
docker compose down -v
```

## 関連リンク（Jusnity）

- 解説記事：[汎用の書き込み経路での権限昇格（権限の委任）｜Docker公開ラボ（Jusnity）](https://jusnity.shian.space/blog/rbac-delegation-lab-kargo/)
- 実践演習の例題：[Jusnity の例題一覧](https://jusnity.shian.space/drills/)
- 法人研修・相談：[お問い合わせ（初回相談・見積もり無料）](https://jusnity.shian.space/contact/)

## ライセンス

[MIT License](LICENSE)（Copyright (c) 2026 株式会社志庵）
