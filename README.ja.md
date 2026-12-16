# DocumentationAnalyzer（日本語）

**人とAI開発者のための Documentation as Code。**
契約駆動の文書強制：文書契約に違反する変更は統合できない。

`documentation-analyzer` は Stable Rust 製の決定論的静的解析ツールです。
リポジトリ内の `documentation.contract.json`（Single Source of Truth）を読み込み、
文書構造・メタデータ・ADRライフサイクル・Git差分による作成/更新義務・
回避検出を品質ゲートとして強制します。LLM・外部API・ネットワークは不要です。
Linux / Windows / macOS に対応します。

本プロジェクトは [ArchitectureAnalyzer](https://github.com/mao2009/ArchitectureAnalyzer)
（C# 向け契約駆動アーキテクチャ強制）の文書側対応物であり、診断思想
（安定ID・fail-closed・ベースライン）は可能な範囲で整合させています。
これらへの依存はありません。

## 状態

R1（初期開発）。実装済み：契約モデル＋JSON Schema、Markdown解析
（pulldown-cmark、コードブロック認識）、構造・メタデータ・ファイル名規則、
ADR基本検証、Git差分による作成/更新義務、信頼済み契約との比較、
JSON診断、CLI。

P2候補：SARIF、MCP Server、ArchitectureAnalyzer直接連携、意味的重複検出、
AsciiDoc対応。

## インストール

```sh
cargo install --path crates/documentation-analyzer-cli
# 実行ファイル: documentation-analyzer
```

## Quick Start

```sh
documentation-analyzer init --root .
documentation-analyzer check --root . --contract documentation.contract.json
documentation-analyzer check --root . --base origin/main --format json
documentation-analyzer validate-contract --root .
documentation-analyzer new --root . adr docs/adr/0001-my-decision.md
documentation-analyzer explain DOC002
```

終了コード：`0` 適合、`1` 規則違反、`2` 設定・解析・実行エラー。
回避・保護系（DOC102空白のみ／DOC206、DOC010、DOC103〜DOC108）は既定でエラー。
`--strict` で残りの警告も失敗扱いにする。

CI注意：`--base` 差分とDOC103/DOC104履歴検査のため `fetch-depth: 0` を使用すること。
shallow cloneでは履歴欠落がfail-closedのDOC102エラーになる。

## 検証カバレッジ

`--format json-report`（任意）は、実際に何を検証したかを示すバージョン付き
エンベロープを出力する：`worktree`・`base-diff`・`trusted-contract` の各チェックの
`state`/`result`/`reason`、解決済みbase SHAとそこでの `--contract` 指定ファイルの
有無、trusted contractの出所（`caller-supplied`）と `correspondence: not-verified`
——渡されたファイルをcandidateと比較するだけで、それが `--base` のcontractである
ことは検証しない（base強化はissue #3）。`outcome` が `pass` になるのは、baseが要求され
解決済みで、そのbaseにcontractが存在し、worktree・base-diff・trusted-contract の
全チェックが実行され合格し、required のチェックが skipped/not-applicable/error/fail
でない完全な検証の場合のみ。worktreeは合格したがこれらの条件を満たさない場合は
`worktree-only`、違反ありは `fail`（base-diffのgit失敗はreasonを保持したまま `fail`
で、DOC102/exit 1と一致）、exit 2 の経路のみ `error`（読み込めないcandidate
contractを含め、それでもエンベロープは出力する）。`--format text` と
`--format json` は変更しない。

## AI Agent の作業ループ

1. `documentation.contract.json` を読む。
2. コードと文書を変更する。
3. `documentation-analyzer check --base <base>` を実行する。
4. 診断を修正する（通過のための契約緩和は禁止）。
5. 再検証し、適合後にPRを作成する。

## 診断ID

強制・計画の区分は英語READMEの Diagnostics 表を参照（DOC001/DOC005/DOC204は将来予約、DOC301は部分的）。
`documentation-analyzer explain <ID>` で各IDの説明を表示できる。

## 開発支援

本プロジェクトが役に立つと感じた場合、[GitHub Sponsors](https://github.com/sponsors/mao2009) から任意でメンテナンスを支援できます。

支援は完全に任意であり、ライセンス（MIT）の変更、有償機能や支援者限定機能の提供、サポートの SLA や対応保証を伴うものではありません。

## ライセンス

MIT。[`LICENSE`](LICENSE) を参照。
