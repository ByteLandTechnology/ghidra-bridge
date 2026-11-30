# 開発ガイド (Development Guide)

本ガイドでは、Ghidra Bridge コードベースのビルド、拡張、および検証手順について説明します。

## 前提条件

- **Java Development Kit**: JDK 21 が必須です。
- **Ghidra**: アダプターのコンパイルには、Ghidra 12.1 以降が必要です。
- **環境設定**: `GHIDRA_INSTALL_DIR` 環境変数に Ghidra のインストールパスを設定してください。

Gradle は次の優先順序で Ghidra のインストールパスを解決します:
1. コマンドライン引数 `-PghidraInstallDir`。
2. 環境変数 `GHIDRA_INSTALL_DIR`。
3. システム `PATH` に存在する `ghidraRun` 実行可能ファイル。
4. Homebrew でインストールされた Ghidra。
5. システム `PATH` に存在する `analyzeHeadless` 実行可能ファイル。
6. ローカルマシンの標準的なインストールディレクトリ。

## Gradle の使用

常にリポジトリに含まれる Gradle Wrapper を使用してください:

```bash
# 配布用スクリプトと JAR のビルド
./gradlew buildGhidraScript

# すべての検証チェックを実行
./gradlew --no-daemon clean verify
```

`buildGhidraScript` タスクは `build/ghidra-script/` 配下に次の 3 ファイルを生成します:
- `Bridge.java`
- `GhidraMcp.java`
- `ghidra-bridge.jar`

## API 操作の追加または変更手順

公開インターフェースを変更する際は、次の手順に従ってください:

### ステップ 1: ドメインモデルの更新

`modules/domain` 内にサービスメソッドとデータ型を定義します。
ドメインインターフェースは Ghidra API から完全に独立させ、Ghidra の型を漏洩させないでください。

### ステップ 2: Ghidra アダプターの実装

`modules/adapter` 内でサービスメソッドを実装します。
Ghidra の内部データ構造を型付けされたドメインレコードに変換します。
変更を伴う操作には、`GhidraSession` を使用してトランザクションを管理します。

### ステップ 3: Wire モジュールでのメソッド登録

`modules/wire` の `ApiRegistry` に新しい操作を登録します:
- `program.get` のような公開ドット記法名を付与します。
- 入力および出力のスキーマを定義します。
- ハンドラーをドメインサービスインターフェースに接続します。

### ステップ 4: 公開規約ファイルの再生成

規約生成タスクを実行します:

```bash
./gradlew generateApiContracts
```

このタスクは以下を自動的に再生成します:
- `docs/api.md`
- `docs/asyncapi.yaml`
- `docs/mcp-tools.json`

これらのファイルを手動で編集しないでください。
生成された内容と差分がある場合、ビルド検証タスクが失敗します。

## 品質チェック

CI は Linux、macOS、Windows の x86-64 および ARM64 で検証を実行します。
ローカルのクローンごとに 1 回、`pre-commit` と `commit-msg` の Git フックをインストールします:

```bash
pre-commit install --install-hooks
```

変更を提出する前に、ローカルのリンター・衛生チェックおよび検証スイートを実行してください。

Linux および macOS の場合:

```bash
pre-commit run --all-files
actionlint
shellcheck .github/scripts/*.sh
bash .github/scripts/verify-repository-hygiene.sh
./gradlew --no-daemon clean verify
python3 tests/function_mutation_regression.py "$GHIDRA_INSTALL_DIR/support/analyzeHeadless"
python3 tests/release_archive_reproducibility.py
```

Windows の PowerShell の場合（衛生スクリプトは Git Bash で実行してください）:

```powershell
pre-commit run --all-files
bash .github/scripts/verify-repository-hygiene.sh
.\gradlew.bat --no-daemon clean verify
python tests/function_mutation_regression.py "$env:GHIDRA_INSTALL_DIR\support\analyzeHeadless.bat"
```

[AGENTS.md](../../AGENTS.md) のリポジトリ規則および[コミットメッセージ規則](../../AGENTS.md#commit-messages)に従ってください。

Ghidra をインストールしていない環境でモジュールのインポート境界のみを確認するには、次を実行します:

```bash
./gradlew --no-daemon verifyArchitecture
```

検証タスクは次を検査します:
- **ワークフローとシェルスクリプト**: `actionlint` と `shellcheck` が GitHub Actions ワークフロー、複合アクション、シェルスクリプトを検査します。
- **リポジトリ衛生**: `pre-commit` と `verify-repository-hygiene.sh` が追跡ファイル、空ファイル、重複ファイル、生成物、`docs/api.md` のメソッド数、GitHub Actions のコミット SHA 固定、URL、MCP ツール名を検査します。
- **コミットメッセージ**: `commit-msg` フックとプルリクエスト検査が Conventional Commit ヘッダー、スコープ、72 文字制限、`- ` リスト本文を検証します。
- **単体テスト**: `check` が全 Java モジュールの JUnit テストを実行します。
- **アーキテクチャ境界**: `verifyArchitecture` により、adapter と launcher 以外での Ghidra クラスのインポートが禁止されます。
- **規約ドリフト検出**: `verifyApiContracts` により、ドキュメント規約とコードの一致が確認されます。
- **MCP ドキュメント整合性**: `verifyMcpDocumentation` が `docs/mcp-tools.json`、9 つのガイド、および MCP の Javadoc を検査します。
- **スクリプトコンパイル**: `compileGeneratedScripts` により、生成された起動スクリプトが正常にコンパイルできることを確認します。
- **配布物**: `verifyDistribution` が `build/ghidra-script/` の内容を検証します。
- **ヘッドレス回帰テスト**: `function_mutation_regression.py` がヘッドレス Ghidra で関数の変更操作を検証します。

## リリース

CI ワークフローは release-please でバージョンとリリースノートを管理します。
`main` へのプッシュが `verify` ジョブに合格すると、release-please がリリースプルリクエストを作成または更新します。
プルリクエストは `version.txt`、`.release-please-manifest.json`、`CHANGELOG.md` を更新します。
プルリクエストでバージョンと変更内容を確認します。
プルリクエストを `main` にマージしてリリースを開始します。
検証後に、release-please が `v<バージョン>` タグと GitHub リリースを作成します。

release-please は Conventional Commit メッセージからバージョンを決定します:

- `fix`: パッチバージョンを上げます（`1.2.1` など）。
- `feat`: マイナーバージョンを上げます（`1.3.0` など）。
- タイプの後の `!` または `BREAKING CHANGE:` フッター: メジャーバージョンを上げます。
- その他のタイプ（`docs`、`ci`、`test` など）: それだけではリリースを開始しません。

`publish` ジョブはリリースのコミットを取得し、ビルドを検証します。
次に、2 つのアセットをアップロードします:

- `ghidra-bridge-<バージョン>.zip`: `Bridge.java`、`GhidraMcp.java`、`ghidra-bridge.jar`、
  `LICENSE`、`README.md` を含みます。
- `ghidra-bridge-<バージョン>.zip.sha256`: アーカイブの SHA-256 チェックサム。

Gradle は `version.txt` からバージョンを読み取ります。`releaseVersion` プロパティで上書きできます。
パッケージスクリプトは、リリースのバージョンが `version.txt` と JAR マニフェストに一致することを確認します。
リリースアーカイブをローカルでビルドして検証するには、次を実行します:

```bash
bash .github/scripts/package-release.sh
```

Settings > Actions > General で
「Allow GitHub Actions to create and approve pull requests」を有効にします。
ワークフローは既定で `GITHUB_TOKEN` を使用します。このトークンで作成したプルリクエストは、新しいイベントなしでは CI を実行しません。
リリースプルリクエストで CI を実行するには、プルリクエストを閉じて再度開くか、個人アクセストークンをリポジトリの secret
`RELEASE_PLEASE_TOKEN` に設定します。
トークンに、このリポジトリの Contents と Pull requests の書き込み権限を付与します。
詳細は [release-please Action のドキュメント](https://github.com/googleapis/release-please-action) を参照してください。

`publish` ジョブが失敗した場合は、GitHub Actions で「Re-run failed jobs」を選択します。
アップロード処理は、完了しなかった前回の処理で作成したアセットを置き換えることができます。
