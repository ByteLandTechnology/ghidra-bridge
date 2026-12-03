#!/usr/bin/env python3

"""Check scoped list queries and relation fields in a headless Ghidra project."""

import argparse
import json
import os
import pathlib
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

STARTUP_POLL_ATTEMPTS = 240
STARTUP_POLL_TIMEOUT_SECONDS = 120.0
STARTUP_POLL_INTERVAL_SECONDS = 0.5
SHUTDOWN_WAIT_SECONDS = 20
SIGTERM_WAIT_SECONDS = 10
SIGKILL_WAIT_SECONDS = 5
LOG_TAIL_LINES = 100

TEXT_VADDR = 0x401000
TEXT_OFFSET = 0x1000
DATA_VADDR = 0x402000
DATA_OFFSET = 0x2000

# x86-64 machine code fixture:
# 0x00 _start:          call caller_multi; call split_entry; ret
# 0x0b callee_target:   mov global_value(%rip), %eax; ret
# 0x12 caller_multi:    push %rbp; call callee_target; nop;
#                       call callee_target; pop %rbp; ret
# 0x20 split_entry:     push %rbp; test %edi, %edi; je .Lsplit_cold;
#                       mov $1, %eax; pop %rbp; ret
# 0x2c gap_interleaved: mov $42, %eax; ret
# 0x32 .Lsplit_cold:    lea greeting_text(%rip), %rdi; call callee_target; pop %rbp; ret
TEXT_BYTES = bytes.fromhex(
    "e80d000000e816000000c3"
    "8b05fc0f0000c3"
    "55e8f3ffffff90e8edffffff5dc3"
    "5585ff740db8010000005dc3"
    "b82a000000c3"
    "488d3dc70f0000e8cdffffff5dc3"
)

# .data section bytes:
# 0x00 greeting_text: "hello-bridge\0"
# 0x0d global_value:  0x12345678
# 0x11 raw_pad:       0xaa, 0xbb
DATA_BYTES = b"hello-bridge\x00" + struct.pack("<I", 0x12345678) + b"\xaa\xbb"

SYMBOLS = (
    ("_start", 1, TEXT_VADDR + 0x00),
    ("callee_target", 1, TEXT_VADDR + 0x0B),
    ("caller_multi", 1, TEXT_VADDR + 0x12),
    ("split_entry", 1, TEXT_VADDR + 0x20),
    ("gap_interleaved", 1, TEXT_VADDR + 0x2C),
    ("greeting_text", 2, DATA_VADDR + 0x00),
    ("global_value", 2, DATA_VADDR + 0x0D),
    ("raw_pad", 2, DATA_VADDR + 0x11),
)


def align_up(value, alignment):
    remainder = value % alignment
    return value if remainder == 0 else value + (alignment - remainder)


def build_fixture_elf(binary_path):
    strtab = bytearray(b"\x00")
    symtab = bytearray(struct.pack("<IBBHQQ", 0, 0, 0, 0, 0, 0))
    symbols = {}

    for name, shndx, address in SYMBOLS:
        name_offset = len(strtab)
        strtab.extend(name.encode("ascii") + b"\x00")
        symbols[name] = f"0x{address:016x}"
        symtab.extend(struct.pack("<IBBHQQ", name_offset, 0x10, 0, shndx, address, 0))

    shstrtab = b"\x00.text\x00.data\x00.symtab\x00.strtab\x00.shstrtab\x00"

    body = bytearray(TEXT_OFFSET)
    body.extend(TEXT_BYTES)
    if len(body) < DATA_OFFSET:
        body.extend(b"\x00" * (DATA_OFFSET - len(body)))
    body.extend(DATA_BYTES)

    symtab_offset = align_up(len(body), 8)
    body.extend(b"\x00" * (symtab_offset - len(body)))
    body.extend(symtab)

    strtab_offset = len(body)
    body.extend(strtab)

    shstrtab_offset = len(body)
    body.extend(shstrtab)

    shoff = align_up(len(body), 8)
    body.extend(b"\x00" * (shoff - len(body)))

    section_headers = b"".join(
        [
            struct.pack("<IIQQQQIIQQ", 0, 0, 0, 0, 0, 0, 0, 0, 0, 0),
            struct.pack(
                "<IIQQQQIIQQ",
                1,
                1,
                0x6,
                TEXT_VADDR,
                TEXT_OFFSET,
                len(TEXT_BYTES),
                0,
                0,
                16,
                0,
            ),
            struct.pack(
                "<IIQQQQIIQQ",
                7,
                1,
                0x3,
                DATA_VADDR,
                DATA_OFFSET,
                len(DATA_BYTES),
                0,
                0,
                4,
                0,
            ),
            struct.pack(
                "<IIQQQQIIQQ",
                13,
                2,
                0,
                0,
                symtab_offset,
                len(symtab),
                4,
                1,
                8,
                24,
            ),
            struct.pack(
                "<IIQQQQIIQQ",
                21,
                3,
                0,
                0,
                strtab_offset,
                len(strtab),
                0,
                0,
                1,
                0,
            ),
            struct.pack(
                "<IIQQQQIIQQ",
                29,
                3,
                0,
                0,
                shstrtab_offset,
                len(shstrtab),
                0,
                0,
                1,
                0,
            ),
        ]
    )
    body.extend(section_headers)

    ehdr = struct.pack(
        "<4sBBBBB7xHHIQQQIHHHHHH",
        b"\x7fELF",
        2,
        1,
        1,
        0,
        0,
        2,
        62,
        1,
        TEXT_VADDR,
        64,
        shoff,
        0,
        64,
        56,
        2,
        64,
        6,
        5,
    )
    phdrs = b"".join(
        [
            struct.pack(
                "<IIQQQQQQ",
                1,
                5,
                TEXT_OFFSET,
                TEXT_VADDR,
                TEXT_VADDR,
                len(TEXT_BYTES),
                len(TEXT_BYTES),
                0x1000,
            ),
            struct.pack(
                "<IIQQQQQQ",
                1,
                6,
                DATA_OFFSET,
                DATA_VADDR,
                DATA_VADDR,
                len(DATA_BYTES),
                len(DATA_BYTES),
                0x1000,
            ),
        ]
    )
    body[0:64] = ehdr
    body[64 : 64 + len(phdrs)] = phdrs

    binary_path.write_bytes(body)
    return symbols


def resolve_headless_launcher(headless):
    candidate = pathlib.Path(os.path.abspath(str(headless)))
    if os.name == "nt" and candidate.suffix == "":
        bat_candidate = candidate.with_suffix(".bat")
        if bat_candidate.is_file():
            candidate = bat_candidate
    if not candidate.is_file():
        raise FileNotFoundError(f"Ghidra headless launcher not found: {candidate}")
    return candidate


def start_headless_process(command, log):
    if os.name == "nt":
        quoted = " ".join('"' + part.replace('"', '""') + '"' for part in command)
        return subprocess.Popen(
            f'cmd.exe /d /s /c "{quoted}"',
            stdout=log,
            stderr=subprocess.STDOUT,
            creationflags=subprocess.CREATE_NEW_PROCESS_GROUP,
        )
    return subprocess.Popen(
        command,
        stdout=log,
        stderr=subprocess.STDOUT,
        start_new_session=True,
    )


def archive_and_print_headless_log(log_path, report_log, tail_lines=LOG_TAIL_LINES):
    report_log.parent.mkdir(parents=True, exist_ok=True)
    if log_path.is_file():
        shutil.copyfile(log_path, report_log)
        text = log_path.read_text(encoding="utf-8", errors="replace")
    else:
        report_log.write_text("", encoding="utf-8")
        text = ""
    tail = "\n".join(text.splitlines()[-tail_lines:])
    print(
        f"=== headless.log (last {tail_lines} lines; "
        f"saved full log to {report_log}) ===",
        file=sys.stderr,
    )
    print(tail if tail else "<headless.log is empty>", file=sys.stderr, flush=True)


def _force_kill_process_tree(process):
    if os.name == "nt":
        subprocess.run(
            ["taskkill", "/F", "/T", "/PID", str(process.pid)],
            check=False,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
    elif shutil.which("pkill"):
        subprocess.run(
            ["pkill", "-KILL", "-P", str(process.pid)],
            check=False,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
    try:
        process.kill()
    except OSError:
        pass


def terminate_headless_process(process, ready, shutdown_fn):
    used_force_kill = False
    try:
        if ready:
            try:
                shutdown_fn()
            except Exception:
                pass
            try:
                process.wait(timeout=SHUTDOWN_WAIT_SECONDS)
                return False
            except subprocess.TimeoutExpired:
                pass
        elif process.poll() is not None:
            return False

        if os.name == "nt":
            ctrl_break = getattr(signal, "CTRL_BREAK_EVENT", None)
            if ctrl_break is not None:
                try:
                    process.send_signal(ctrl_break)
                except OSError:
                    pass
        else:
            if shutil.which("pkill"):
                subprocess.run(
                    ["pkill", "-TERM", "-P", str(process.pid)],
                    check=False,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
            try:
                process.terminate()
            except OSError:
                pass

        try:
            process.wait(timeout=SIGTERM_WAIT_SECONDS)
        except subprocess.TimeoutExpired:
            used_force_kill = True
            _force_kill_process_tree(process)
            process.wait(timeout=SIGKILL_WAIT_SECONDS)
        return used_force_kill
    finally:
        if process.poll() is None:
            _force_kill_process_tree(process)


def run_test(headless, root):
    project = root / "project"
    project.mkdir()
    binary = root / "fixture"
    symbols = build_fixture_elf(binary)

    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
    url = f"http://127.0.0.1:{port}/mcp"
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
    }

    def call(message, timeout=30):
        request = urllib.request.Request(
            url, json.dumps(message).encode(), headers, method="POST"
        )
        with urllib.request.urlopen(request, timeout=timeout) as response:
            body = response.read().decode()
        if not body:
            return {}
        if body.startswith(("event:", "data:")):
            body = next(
                line[5:].strip()
                for line in body.splitlines()
                if line.startswith("data:")
            )
        return json.loads(body)

    next_id = 10

    def tool(name, operation, params=None):
        nonlocal next_id
        next_id += 1
        arguments = {"operation": operation}
        if params is not None:
            arguments["params"] = params
        message = {
            "jsonrpc": "2.0",
            "id": next_id,
            "method": "tools/call",
            "params": {"name": name, "arguments": arguments},
        }
        result = call(message)["result"]
        if result.get("isError", False):
            raise AssertionError(f"Tool error for {name}.{operation}: {result}")
        return result["structuredContent"]["result"]

    def paginate(name, operation, params):
        items = []
        cursor = None
        while True:
            page_params = dict(params)
            page = dict(page_params.get("page", {}))
            if cursor is not None:
                page["cursor"] = cursor
            if page:
                page_params["page"] = page
            res = tool(name, operation, page_params)
            items.extend(res["items"])
            cursor = res.get("next_cursor")
            if not cursor:
                return items, res

    repo_root = pathlib.Path(
        os.path.abspath(str(pathlib.Path(__file__).resolve().parents[1]))
    )
    scripts = repo_root / "build" / "ghidra-script"
    report_log = (
        repo_root / "build" / "reports" / "headless-regression" / "headless-scopes.log"
    )
    report_log.unlink(missing_ok=True)
    command = [
        str(headless),
        str(project),
        "test",
        "-import",
        str(binary),
        "-scriptPath",
        str(scripts),
        "-postScript",
        "GhidraMcp.java",
        "host=127.0.0.1",
        f"port={port}",
    ]
    log_path = root / "headless.log"
    primary_error = None
    used_force_kill = False
    with log_path.open("w", encoding="utf-8", errors="replace") as log:
        process = start_headless_process(command, log)
        ready = False
        try:
            initialize = {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-03-26",
                    "capabilities": {},
                    "clientInfo": {"name": "scopes-test", "version": "1"},
                },
            }
            deadline = time.monotonic() + STARTUP_POLL_TIMEOUT_SECONDS
            for _ in range(STARTUP_POLL_ATTEMPTS):
                if time.monotonic() >= deadline:
                    break
                if process.poll() is not None:
                    raise RuntimeError(
                        f"Ghidra stopped with exit code {process.returncode}"
                    )
                try:
                    if call(initialize, timeout=5).get("result"):
                        ready = True
                        break
                except (OSError, TimeoutError, urllib.error.URLError):
                    time.sleep(STARTUP_POLL_INTERVAL_SECONDS)
            if not ready:
                raise RuntimeError("Ghidra did not start")
            call({"jsonrpc": "2.0", "method": "notifications/initialized"})

            # Define global string and 32-bit int so code_unit.list and data_unit.list
            # see DATA.
            tool(
                "ghidra_global_variable",
                "upsert",
                {
                    "resource": {
                        "address": symbols["greeting_text"],
                        "name": "greeting_text",
                        "data_type": {"kind": "named", "name": "/string"},
                    }
                },
            )
            tool(
                "ghidra_global_variable",
                "upsert",
                {
                    "resource": {
                        "address": symbols["global_value"],
                        "name": "global_value",
                        "data_type": {"kind": "named", "name": "/int"},
                    }
                },
            )

            # Create split_entry and gap_interleaved as separate functions.
            try:
                tool(
                    "ghidra_function",
                    "get",
                    {"selector": {"entry": symbols["gap_interleaved"]}},
                )
            except AssertionError:
                tool(
                    "ghidra_function",
                    "create",
                    {
                        "resource": {
                            "entry": symbols["gap_interleaved"],
                            "name": "gap_interleaved",
                        },
                        "disassemble": True,
                    },
                )
            try:
                split_fn = tool(
                    "ghidra_function",
                    "get",
                    {"selector": {"entry": symbols["split_entry"]}},
                )
            except AssertionError:
                split_fn = tool(
                    "ghidra_function",
                    "create",
                    {
                        "resource": {
                            "entry": symbols["split_entry"],
                            "name": "split_entry",
                        },
                        "disassemble": True,
                    },
                )

            gap_instrs, _ = paginate(
                "ghidra_listing",
                "instruction.list",
                {
                    "filter": {
                        "selector": {
                            "kind": "function",
                            "entry": symbols["gap_interleaved"],
                        }
                    },
                    "page": {"limit": 1},
                },
            )
            gap_addrs = {item["address"] for item in gap_instrs}
            assert len(gap_addrs) >= 2

            # 1. Scoped instruction.list omits gap instructions in a discontiguous body.
            scoped_instrs, last_scan = paginate(
                "ghidra_listing",
                "instruction.list",
                {
                    "filter": {
                        "selector": {
                            "kind": "function",
                            "entry": symbols["split_entry"],
                        }
                    },
                    "page": {"limit": 1},
                },
            )
            scoped_addrs = [item["address"] for item in scoped_instrs]
            assert len(scoped_addrs) >= 5, scoped_addrs
            assert gap_addrs.isdisjoint(scoped_addrs), (gap_addrs, scoped_addrs)
            assert last_scan["scan"]["complete"] is True

            # Compare with a start..end instruction.list scan, which includes gap_addrs.
            span_instrs, _ = paginate(
                "ghidra_listing",
                "instruction.list",
                {
                    "scan": {
                        "range": {
                            "start": split_fn["body"]["start"],
                            "end": split_fn["body"]["end"],
                        }
                    },
                },
            )
            span_addrs = {item["address"] for item in span_instrs}
            assert gap_addrs.issubset(span_addrs)

            # 2. code_unit.list matches data_unit.list on defined data items.
            data_range = {
                "start": symbols["greeting_text"],
                "end": hex(int(symbols["raw_pad"], 16) + 1),
            }
            code_units, _ = paginate(
                "ghidra_listing",
                "code_unit.list",
                {"scan": {"range": data_range}},
            )
            data_units, _ = paginate(
                "ghidra_listing",
                "data_unit.list",
                {"scan": {"range": data_range}},
            )
            defined_from_code = [
                {
                    "address": u["address"],
                    "length": u["length"],
                    "data_type": u["data_type"],
                    "value": u["value"],
                    "representation": u["representation"],
                    "bytes": u["bytes"],
                }
                for u in code_units
                if u["kind"] == "data"
            ]
            assert len(defined_from_code) == 2
            assert defined_from_code == data_units
            undefined_units = [u for u in code_units if u["kind"] == "undefined"]
            assert len(undefined_units) >= 2
            for u in undefined_units:
                assert "value" not in u and "representation" not in u

            # 3. reference.list supports selector, scan.range, single-anchor, and
            # function fields.
            split_out_refs, ref_meta = paginate(
                "ghidra_reference",
                "list",
                {
                    "filter": {
                        "direction": "from",
                        "selector": {
                            "kind": "function",
                            "entry": symbols["split_entry"],
                        },
                    },
                    "page": {"limit": 1},
                    "scan": {"timeout_ms": 5000},
                },
            )
            assert ref_meta["scan"]["complete"] is True
            assert len(split_out_refs) >= 2
            for ref in split_out_refs:
                assert ref["from"] not in gap_addrs
                assert ref["from_function"]["name"] == split_fn["name"]

            callee_in_refs, _ = paginate(
                "ghidra_reference",
                "list",
                {
                    "filter": {"direction": "to", "to": symbols["callee_target"]},
                    "page": {"limit": 1},
                },
            )
            call_in_refs = [
                r for r in callee_in_refs if r["type"] == "UNCONDITIONAL_CALL"
            ]
            assert len(call_in_refs) == 3, callee_in_refs
            for ref in call_in_refs:
                assert "from_function" in ref
                assert ref["to_function"]["name"] == "callee_target"

            range_in_refs, _ = paginate(
                "ghidra_reference",
                "list",
                {
                    "filter": {"direction": "to"},
                    "scan": {
                        "range": {
                            "start": symbols["callee_target"],
                            "end": split_fn["body"]["end"],
                        },
                        "timeout_ms": 5000,
                    },
                    "page": {"limit": 2},
                },
            )
            assert len(range_in_refs) >= 4

            # 4. function_call.list populates call_site in deterministic order across
            # pages.
            callees, _ = paginate(
                "ghidra_function",
                "call.list",
                {
                    "filter": {
                        "entry": symbols["caller_multi"],
                        "direction": "callees",
                    },
                    "page": {"limit": 1},
                },
            )
            assert len(callees) == 2, callees
            assert callees[0]["name"] == "callee_target"
            assert callees[1]["name"] == "callee_target"
            assert callees[0]["call_site"] < callees[1]["call_site"]

            callers, _ = paginate(
                "ghidra_function",
                "call.list",
                {
                    "filter": {
                        "entry": symbols["callee_target"],
                        "direction": "callers",
                    },
                    "page": {"limit": 1},
                },
            )
            multi_sites = [
                c["call_site"] for c in callers if c["name"] == "caller_multi"
            ]
            assert len(multi_sites) == 2, callers
            assert multi_sites == [callees[0]["call_site"], callees[1]["call_site"]]

            print("OK")
        except BaseException as exc:
            primary_error = exc
            raise
        finally:
            try:
                used_force_kill = terminate_headless_process(
                    process,
                    ready,
                    lambda: tool("ghidra_bridge", "shutdown"),
                )
            except BaseException:
                if primary_error is None:
                    log.flush()
                    archive_and_print_headless_log(log_path, report_log)
                    raise
            log.flush()
            if primary_error is not None:
                archive_and_print_headless_log(log_path, report_log)
            elif used_force_kill:
                archive_and_print_headless_log(log_path, report_log)
                raise RuntimeError(
                    "Ghidra ignored graceful termination during shutdown "
                    "and required force kill"
                )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("headless", type=pathlib.Path, help="path to analyzeHeadless")
    args = parser.parse_args()
    headless = resolve_headless_launcher(args.headless)
    with tempfile.TemporaryDirectory(prefix="ghidra-scopes-test-") as directory:
        run_test(headless, pathlib.Path(os.path.abspath(directory)))


if __name__ == "__main__":
    main()
