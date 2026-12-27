# v0.1.0 テスト結果

実施日 2026-12-27 / Linux Python 3.12.16

| チェック | 結果 |
|---|---|
| unittest（実暗号・状態モデル・HTTP API・WebAuthnのチャレンジ状態） | 42件成功 |
| node --check（フロントエンドJavaScript） | 成功 |
| 実ループバックサーバー：8実験、Cookie発行、認可、CSRF、ログアウト | 成功 |
| 実サーバーのstdout/stderr | 0バイト |
| macOS実機 / ブラウザの画面・操作 | 未検証（Chromium実行ファイル不足） |
| py_webauthnの実ライブラリ利用、Touch ID / パスキー登録・認証 | 未検証（依存パッケージ取得不可） |
| 依存関係の脆弱性監査、第三者レビュー | 未実施 |

検証環境: FastAPI 0.141.1、Uvicorn 0.52.1、cryptography 50.0.0、PyJWT 2.13.0、httpx 0.28.1。
TestClientからhttpxに関する非推奨警告が出たが、テストは正常に完了。
実験はすべて架空の入力で実行し、実際の認証情報や外部サービスを使用していない。
