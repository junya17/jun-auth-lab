# jun-auth-lab v0.1.0

認証セキュリティを自分のMacで実験する、Python / FastAPIの研究ラボ。
**架空アカウント専用の公開前プロトタイプ**。実際の認証情報を入力する機能はありません。

## 起動方法

Python 3.11以上を推奨。ZIPを展開してターミナルから起動します。

```sh
cd jun-auth-lab
./run.sh
```

初回はPythonの仮想環境を作成し、依存ライブラリの取得にネット接続が必要です。
起動後、ブラウザで **http://localhost:8766/** を開いてください。
終了するときは Ctrl+C。

jun-password-labの8765と重複しないように8766を使用しています。
Host/OriginとWebAuthn RP IDの検証を統一するため、127.0.0.1ではなく **localhost** で開いてください。

## 実験一覧

| 実験 | 実装内容 | 性質 |
|---|---|---|
| パスワード認証 | Argon2idのPHC形式、ランダムソルト、正誤照合 | 実際の暗号計算 |
| HMAC | SHA-256によるメッセージ認証と改ざん検知 | 実際の暗号計算 |
| Cookie / セッション | 架空Aliceのログイン、HttpOnly・SameSite=Strict、2分失効、ログアウト | 実HTTP。ログインボタンは実験用固定主体 |
| JWT | HS256署名、改変、誤った鍵、有効期限、issuer / audience | 実際の署名検証 |
| Refresh Token | 一度限りの更新、旧トークン再利用検出、ファミリー失効 | 独立したRAM上の状態モデル |
| XSS | textContentによるマークアップの文字表示、CSP | 防御側表示実験（悪意あるコードは実行しない） |
| CSRF | Host / Origin / 起動ごとのトークン検証、トークン欠如の拒否 | 実HTTP。外部攻撃サイトは作成しない |
| Origin / CORS | スキーム・ホスト・ポートの比較、他Origin拒否 | 比較モデルと実APIの拒否テスト |
| 認可・BOLA | 架空Alice / Bobの所有者検証 | 実際の権限判定＋セッションAPI |
| 公開鍵・チャレンジ | ECDSA P-256署名、一度限りのチャレンジ、再送拒否 | 実際の暗号計算。WebAuthnそのものではない |
| WebAuthn・パスキー | ブラウザのCredential APIとPython WebAuthn側の検証 | 任意実機機能（未検証） |

各画面に操作ボタン、処理フロー、JSON観測データ、復習クイズがあります。
8個の計算・状態実験はAPIごとに独立しており、1つの本番用認証基盤として連結しているわけではありません。
ログインボタンは架空のAliceをログイン済みにするだけで、パスワード実験とセッション実験は独立です。
パスキー実験もセッションを発行せず、検証成功を返すだけです。OAuth/OIDCフローやOAuth認可サーバーは未実装です。

## 最初の操作

1. 「パスワード認証」→「実験を実行」。同じ架空入力の2つのPHCハッシュ、正しい入力と誤った入力の照合結果を比較。
2. 「Cookie・セッション」→「架空Aliceでログイン」→「自分の情報」→「Bobの情報を要求」。HTTP 200と403の違いを確認。
3. ログアウトしてから「ログアウト後の確認」。HTTP 401を確認。
4. 「JWT署名・期限」→「実験を実行」。改変や鍵・期限の不合格が拒否されることを確認。
5. 「CSRF防御」→「正しいリクエスト」「トークンなしで検証」。200と403を比較。
6. Chrome DevToolsのNetworkで、ローカルのAPIと観測用JSONを確認。Cookieや起動用トークンが含まれるスクリーンショットは共有しないでください。

## 任意：実際のパスキー研究（未検証）

基本のラボでは追加依存なしでP-256の署名実験ができます。
実際のTouch IDなどのWebAuthnを試す場合は、アプリを一度停止してから以下を実行してください。

```sh
.venv/bin/python -m pip install -r requirements-passkey.txt
./run.sh
```

「WebAuthn・パスキー」→「対応状況を確認」→「架空パスキーを登録」→「パスキーで認証」。
ブラウザが対応し、端末に認証器（またはセキュリティキー等）が必要です。
RP IDは localhost、Originは http://localhost:8766 のみを期待します。
登録・認証それぞれのチャレンジは90秒で期限切れになり、使うと破棄します。
認証結果はサーバーの公開鍵で検証し、ユーザー検証を要求します。
この機能の依存パッケージは開発環境に取得できなかったため、実際の登録・認証は未確認です。
browser/OSによってはlocalhostのパスキーが利用できない場合もあります。

**重要：** 登録すると認証器やパスキープロバイダーに研究用パスキーが残る場合があります。
端末の設定によってはiCloud等に同期される可能性もあります。同期を避けたい場合はこの任意機能を使用しないでください。
「研究用登録をリセット」はサーバー側のRAMだけを消去します。不要になった端末側の架空パスキーはプロバイダーの設定から識別して削除してください。
他の用途のパスキーは削除しないでください。

## 自動テスト

```sh
.venv/bin/python -m pip install -r requirements-dev.txt
.venv/bin/python -m unittest discover -s tests -v
```

詳細: SECURITY.md / TEST_REPORT.md
参考: https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html
WebAuthn実装ライブラリ: https://github.com/duo-labs/py_webauthn
