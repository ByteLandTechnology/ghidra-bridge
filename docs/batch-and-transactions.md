# Batch and Transactions

The `batch.query` and `batch.execute` methods execute multiple API operations in a single request.
`batch.query` accepts only read-only batchable operations.
`batch.execute` accepts both read-only and mutation batchable operations.
Each method accepts a list of 1 to 1000 items. Only `batch.execute` accepts an optional transaction mode.

## Request Structure

A `batch.execute` request supplies an optional `transaction_mode` and an array of `items`.
A `batch.query` request supplies only `items` and rejects `transaction_mode`.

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

For `batch.execute`, the `transaction_mode` property is optional and defaults to `per_item`.
`batch.query` runs read-only items in order without transactions and keeps item errors in the response.

Every item requires:
- `id`: A unique string that is not blank in the batch.
- `method`: A valid public dotted method name.
- `arguments`: An object that matches the target method schema.

## Prevalidation Rules

The server validates the entire batch before it executes an operation:
- It checks batch size limits between 1 and 1000 items.
- It checks that every `id` is unique.
- It decodes the arguments of every item with its target codec.
- Any validation failure rejects the entire request with HTTP status `400` and `code=validation_failed`.
- The `details.violations` array lists each problem with `target`, `code`, and `message`.
- The server executes no item if prevalidation fails.

### Prohibited Methods

Batches cannot nest these operations:
- `interface.get`
- `program.save`
- `analysis.start`
- `session.shutdown`
- `batch.query`
- `batch.execute`

A batch that includes one of these methods fails prevalidation.
In addition, `batch.query` rejects any mutation method with `code=validation_failed` during prevalidation.

## Transaction Modes (`batch.execute`)

For `batch.execute`, the caller selects one of two transaction modes.

### 1. `all_or_none` (Atomic Execution)

- All items run inside one shared transaction.
- If all items succeed, the transaction commits.
- If any item fails, Ghidra reverts the transaction at once.
- The server returns a top-level error with HTTP status `409` and `code=batch_rolled_back`.
- The `details.failed_item` property names the item that failed. The `details.cause` property holds its error.
- Temporary mutations never persist to the program database.

### 2. `per_item` (Best-Effort Execution)

- Items execute in sequence.
- Each mutation item runs in its own transaction.
- Execution continues when an item fails.
- The response returns `{id, result}` rows and `{id, error}` rows.

## Execution Limits

Each `batch.query` or `batch.execute` call enforces response size and runtime limits:
- **Response size limit (`8 MiB`)**: The serialized batch envelope cannot exceed `8,388,608` UTF-8 bytes. If a batch exceeds this limit in `per_item` mode, the server stops the rest of the items and returns HTTP status `413` with `code=response_too_large`. In `all_or_none` mode, Ghidra reverts the transaction and returns HTTP status `409` with `code=batch_rolled_back`.
- **Execution deadline (`60,000 ms`)**: Total batch runtime cannot exceed 60 seconds. Each scan or `decompilation.get` item clamps its `timeout_ms` to the rest of the batch time. If no time remains or a thread interrupt occurs, the server stops execution and returns HTTP status `408` with `code=operation_timed_out`. In `all_or_none` mode, Ghidra reverts earlier mutations.

## Analysis Concurrency

Batch requests inspect the active program state:
- If Ghidra background analysis runs, mutation batches fail immediately.
- The server returns HTTP status `409` with code `analysis_in_progress`.
- Read-only batches run normally during background analysis.

## Response Format

A successful batch execution returns one row for each item, in request order:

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

In `per_item` mode, a failed item returns an `{id, error}` row instead of an `{id, result}` row.
