# バッチとトランザクション (Batch and Transactions)

`batch.query` と `batch.execute` メソッドは、1 回のリクエストで複数の API 操作を実行します。
`batch.query` は読み取り専用のバッチ可能な操作のみを受け付け、`batch.execute` は読み取り専用および変更の両方のバッチ可能な操作を受け付けます。
いずれも 1 〜 1000 個の項目リスト (`items`) を受け取ります。省略可能な `transaction_mode` を受け付けるのは `batch.execute` のみです。

## リクエスト構造

`batch.execute` リクエストは省略可能な `transaction_mode` と `items` 配列を指定します。`batch.query` リクエストは `items` のみを受け付け、`transaction_mode` を拒否します:

```json
{
  "transaction_mode": "all_or_none",
  "items": [
    {
      "id": "step-1",
      "method": "comment.create",
      "arguments": {
        "resource": {
          "address": "ram:00101000",
          "type": "plate",
          "text": "Entry point banner"
        }
      }
    },
    {
      "id": "step-2",
      "method": "symbol.patch",
      "arguments": {
        "selector": {"id": "1234"},
        "patch": {"name": "main_entry"}
      }
    }
  ]
}
```

`batch.execute` では `transaction_mode` プロパティは省略可能で、デフォルトは `per_item` です。
`batch.query` はトランザクションを開始せずに読み取り専用項目を順次実行し、各項目のエラー行をレスポンスに保持します。

すべての項目で以下が必須です:
- `id`: バッチ内で一意な空でない文字列。
- `method`: 有効な公開ドット記法メソッド名。
- `arguments`: 対象メソッドのスキーマに合致する引数オブジェクト。

## 事前検証ルール

サーバーはいずれの操作を実行する前にも、バッチ全体を事前検証します:
- 項目数が 1 〜 1000 の範囲内であることを確認します。
- すべての `id` が重複していないことを確認します。
- 対象メソッドのコーデックを用いて全項目の `arguments` をデコードします。
- 形式や引数の検証に失敗した場合、リクエスト全体を HTTP ステータス `400` と `code=validation_failed` で拒否します。
- `details.violations` 配列に各問題の `target`、`code`、`message` が格納されます。
- 事前検証に失敗した場合、サーバーは項目を 1 つも実行しません。

### ネストが禁止されているメソッド

バッチ内へのネストが禁止されているメソッド:
- `interface.get`
- `program.save`
- `analysis.start`
- `session.shutdown`
- `batch.query`
- `batch.execute`

上記メソッドを含めると事前検証エラーとなります。さらに、`batch.query` は事前検証段階で変更メソッドを `code=validation_failed` で拒否します。

## トランザクションモード (`batch.execute`)

`batch.execute` では、呼び出し元は 2 つのトランザクションモードのいずれかを選択します。

### 1. `all_or_none` (アトミック実行)

- すべての項目が単一の共有トランザクション内で実行されます。
- すべての項目が成功した場合にのみトランザクションがコミットされます。
- いずれか 1 つの項目が失敗した場合、Ghidra は直ちにトランザクションをロールバックします。
- サーバーは HTTP ステータス `409` と `code=batch_rolled_back` を含むトップレベルエラーを返します。
- `details.failed_item` は実行に失敗した項目を示し、`details.cause` にそのエラーが格納されます。
- 一時的な変更がプログラムデータベースに残ることはありません。

### 2. `per_item` (ベストエフォート実行)

- 項目は指定された順序で順次実行されます。
- 変更操作を伴う各項目は独立したトランザクションで実行されます。
- ある項目が失敗しても、以降の項目の処理は継続されます。
- レスポンスには `{id, result}` と `{id, error}` の双方が含まれます。

## 実行制限

各 `batch.query` および `batch.execute` 呼び出しにはレスポンスサイズと実行時間の制限が適用されます:
- **レスポンスサイズ上限 (`8 MiB`)**: シリアライズ後のバッチ結果は `8,388,608` UTF-8 バイトを超えることはできません。上限を超えると、`per_item` モードでは残りの項目を中止して HTTP ステータス `413` (`code=response_too_large`) を返し、`all_or_none` モードではトランザクションをロールバックして `409` (`code=batch_rolled_back`) を返します。
- **実行期限 (`60,000 ms`)**: バッチ全体の実行時間は 60 秒に制限され、スキャン操作および `decompilation.get` 項目の `timeout_ms` はバッチの残り時間にクランプされます。残り時間がなくなった場合やスレッドが中断された場合は HTTP ステータス `408` (`code=operation_timed_out`) で停止し、`all_or_none` モードではそれまでの変更がロールバックされます。

## 解析との並行性制御

バッチリクエストはアクティブなプログラムの状態を確認します:
- Ghidra のバックグラウンド解析が実行中の場合、変更を伴うバッチは直ちに拒否されます。
- サーバーは HTTP ステータス `409` とコード `analysis_in_progress` を返します。
- 読み取り専用のバッチはバックグラウンド解析中も正常に実行可能です。

## レスポンス形式

成功時のレスポンスは最小限のエンベロープ形式を返します:

```json
{
  "items": [
    {
      "id": "step-1",
      "result": {
        "address": "ram:00101000",
        "type": "plate",
        "text": "Entry point banner"
      }
    },
    {
      "id": "step-2",
      "result": {
        "id": "1234",
        "name": "main_entry",
        "address": "ram:00101000",
        "namespace": "Global",
        "primary": true,
        "source_type": "USER_DEFINED",
        "type": "Function"
      }
    }
  ]
}
```

`per_item` モードでは、失敗した項目は `{id, result}` 行の代わりに `{id, error}` 行を返します。
