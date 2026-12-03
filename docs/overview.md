# Overview

Ghidra Bridge gives network access to one active Ghidra program.
The bridge supports two network transports: WebSocket JSON-RPC 2.0 and MCP Streamable HTTP `2026-07-28`.
The registry defines 57 public dotted methods, from `interface.get` to `batch.execute`.
WebSocket publishes all 57 methods.
MCP publishes 56 methods, and does not publish `interface.get`.
The runtime JAR has zero third-party dependencies.

## Design Goals

- **Single Catalog**: All operations, schemas, and handlers live in one typed method registry.
- **Transport Parity**: WebSocket and MCP share identical parameters, return values, errors, and validation rules.
- **No Third-Party Dependencies**: The core runtime and transports use standard Java 21 platform libraries.
- **Strict Isolation**: Ghidra API classes stay behind service interfaces in the adapter module.

## Concurrency and Session Model

The bridge binds to one active Ghidra program per session.
Request validation, field projection checks, and response encoding run outside the dispatch lock.
The dispatcher uses a fair read-write lock to coordinate program access:
- Read-only operations and read-only `batch.execute` requests share the read lock and run concurrently across active HTTP sessions, backed by a bounded pool of decompiler processes.
- Program mutations, mutating or mixed `batch.execute` requests, and `session.shutdown` acquire the fair write lock in sequence so writes do not starve and readers only see committed program data.

Ghidra background analysis runs in a separate thread.
While analysis runs:
- Read operations remain available.
- Mutation operations return an error with HTTP status `409` and code `analysis_in_progress`.
- A request for another analysis returns status `409` and code `analysis_already_running`.

## Common Request Patterns

Methods follow standard resource patterns across both transports:

- **Get and Delete**: Requests supply a `selector` object, such as an address or identifier.
- **Update**: Requests supply a `selector` object and a `patch` object with fields to change.
- **Create**: Requests supply a `resource` object with the initial attributes.
- **List**: Requests accept an optional `filter` object and an optional `page` object with a `limit` integer and an opaque `cursor` string.
- **Field Projection**: List and get operations accept an optional `projection.fields` array to select output properties.

## Bounded Address Scans

Address-ordered scan operations inspect memory items cooperatively.
Applicable list operations are:
- `code_unit.list`.
- `data_unit.list`.
- `instruction.list`.
- `function.list`.
- `global_variable.list`.
- `symbol.list`.
- `comment.list`.
- `flow_override.list`.
- `reference.list`.

Scan operations accept a `scan` object.
The `scan.range` object supplies `start` and `end` addresses.
The `scan.timeout_ms` limit is between 100 and 60000 milliseconds.
The default timeout is 1000 milliseconds.

The response object includes a `scan` metadata block:

```json
{
  "items": [],
  "next_cursor": "eyJ...",
  "scan": {
    "kind": "address",
    "requested_start": "ram:00100000",
    "requested_end": "ram:001fffff",
    "scanned_start": "ram:00100000",
    "scanned_end": "ram:0017ffff",
    "complete": false,
    "stop_reason": "timeout",
    "elapsed_ms": 1000
  }
}
```

The `stop_reason` property reports `completed`, `limit`, or `timeout`.
An incomplete scan returns a `next_cursor` value even when zero items match.
The caller passes this value as `page.cursor` to continue the scan from the last location examined.

## Function Mutations

`function.create` fails if the new body overlaps a function.
It creates a regular function and does not identify a thunk.
`function.delete` removes the function definition and keeps instructions and data.

## C++ Names

Function, symbol, and call results include `demangled_name` when the name is a mangled C++ name.
The bridge reads this value and does not change the program.

The symbol `namespace` property contains the full namespace path, such as `std::vector`.
The `symbol.list` namespace filter compares the same full path.
`symbol.demangle` applies C++ names to all mangled primary symbols in one transaction.
It does not change function signatures or data types.
The mangled name stays as a secondary label.

## Decompilation Documents

`decompilation.get` with format `document` returns the C text and its `lines` from one decompilation.
Each line has a zero-based `number`, an `indent`, and its tokens.
Token `start` and `end` are zero-based UTF-16 columns that include the indentation.

The token `address` is the address of the token.
The token `location_address` is the address that the Ghidra GUI selects for the token.
`code_unit_address` is the start of the code unit at `location_address`.
Set `include_comments` to show all native comment types and to return the repeatable comments.
If `comments_complete` is false, the comment list is not complete. Read the warnings.

## Global Variables and Data Coordination

The `global_variable` methods coordinate defined data items and primary labels.
To create or upsert a variable, supply an address, a name, and a data-type reference.
Mutations do not overwrite instructions or unrelated data items.
When a client deletes a global variable, the bridge clears its data definition.
The bridge preserves the label unless the client requests its deletion.

## C Declarations and Prototypes

Data-type write fields accept either a structured `data_type_reference` object or a C type string, such as `const uint8_t *` or `int (*)(void *)`.
Read results always return canonical structured `data_type_reference` objects.

`data_type.parse_c` parses C declarations (`struct`, `union`, `enum`, and `typedef`) in one transaction and stores the created types in a target category.
`function.patch` accepts an optional `patch.signature` string to apply a C function prototype in one step.
The prototype sets the return type, name, `calling_convention`, varargs flag, and parameter list.
`function.patch` also accepts `patch.parameters` to replace the full parameter list in one transaction.
Both `patch.signature` and `patch.parameters` keep compatible custom variable storage.

C type strings have a maximum size of 4,096 UTF-8 bytes.
`patch.signature` has a maximum size of 8,192 UTF-8 bytes, and `declarations` has a maximum size of 65,536 UTF-8 bytes.

## Next Steps

- Read the [Architecture Guide](architecture.md) for the module structure.
- Read the [Protocol Specification](protocol.md) for envelope details and error formats.
- Read [Batch and Transactions](batch-and-transactions.md) for atomic execution behavior.
- Read the [Method Reference](api.md) for the complete list of 57 methods.
