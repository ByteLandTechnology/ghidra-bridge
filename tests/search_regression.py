#!/usr/bin/env python3

"""Check string.list and memory.find in an isolated headless Ghidra project."""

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
TEXT_BYTES = bytes.fromhex("b834120000c3")

BLOCK_A_VADDR = 0x402000
BLOCK_A_OFFSET = 0x2000
BLOCK_A_BYTES = bytes.fromhex("488b")

BLOCK_B_VADDR = 0x402002
BLOCK_B_OFFSET = 0x2002
BLOCK_B_BYTES = bytes.fromhex("7f1090488b2210")

RODATA_VADDR = 0x403000
RODATA_OFFSET = 0x3000
BANNER_BYTES = b"https://update.example.invalid/v1\x00\xff\xfe"
CANDIDATE_BYTES = b"candidate_flag\x00\xff\xfe"
SIZED_BLOB_BYTES = b"\xfd\xfcsized_blob_flag\x00\xfb\xfa"
RODATA_BYTES = BANNER_BYTES + CANDIDATE_BYTES + SIZED_BLOB_BYTES

BSS_VADDR = 0x404000
BSS_OFFSET = 0x4000
BSS_SIZE = 4096


def align_up(value, alignment):
    remainder = value % alignment
    return value if remainder == 0 else value + (alignment - remainder)


def add_string(table, text):
    offset = len(table)
    table.extend(text.encode("ascii") + b"\x00")
    return offset


def build_fixture_elf(binary_path):
    strtab = bytearray(b"\x00")
    symtab = bytearray(struct.pack("<IBBHQQ", 0, 0, 0, 0, 0, 0))

    candidate_vaddr = RODATA_VADDR + len(BANNER_BYTES)
    sized_blob_vaddr = candidate_vaddr + len(CANDIDATE_BYTES)

    symbol_defs = (
        ("_start", 0x10, 1, TEXT_VADDR, 0),
        ("boundary_start", 0x10, 2, BLOCK_A_VADDR, 0),
        ("boundary_tail", 0x10, 3, BLOCK_B_VADDR, 0),
        ("defined_banner", 0x10, 4, RODATA_VADDR, 0),
        ("candidate_secret", 0x10, 4, candidate_vaddr, 0),
        # STB_GLOBAL (1 << 4) | STT_OBJECT (1) creates a sized undefined placeholder in Ghidra.
        ("sized_undef_blob", 0x11, 4, sized_blob_vaddr, len(SIZED_BLOB_BYTES)),
        ("uninit_buf", 0x10, 5, BSS_VADDR, 0),
    )
    for name, info, shndx, address, size in symbol_defs:
        name_offset = add_string(strtab, name)
        symtab.extend(struct.pack("<IBBHQQ", name_offset, info, 0, shndx, address, size))

    shstrtab = bytearray(b"\x00")
    sh_text = add_string(shstrtab, ".text")
    sh_block_a = add_string(shstrtab, ".block_a")
    sh_block_b = add_string(shstrtab, ".block_b")
    sh_rodata = add_string(shstrtab, ".rodata")
    sh_bss = add_string(shstrtab, ".bss")
    sh_symtab = add_string(shstrtab, ".symtab")
    sh_strtab = add_string(shstrtab, ".strtab")
    sh_shstrtab = add_string(shstrtab, ".shstrtab")

    body = bytearray(BSS_OFFSET)
    body[TEXT_OFFSET : TEXT_OFFSET + len(TEXT_BYTES)] = TEXT_BYTES
    body[BLOCK_A_OFFSET : BLOCK_A_OFFSET + len(BLOCK_A_BYTES)] = BLOCK_A_BYTES
    body[BLOCK_B_OFFSET : BLOCK_B_OFFSET + len(BLOCK_B_BYTES)] = BLOCK_B_BYTES
    body[RODATA_OFFSET : RODATA_OFFSET + len(RODATA_BYTES)] = RODATA_BYTES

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
                sh_text,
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
                sh_block_a,
                1,
                0x2,
                BLOCK_A_VADDR,
                BLOCK_A_OFFSET,
                len(BLOCK_A_BYTES),
                0,
                0,
                1,
                0,
            ),
            struct.pack(
                "<IIQQQQIIQQ",
                sh_block_b,
                1,
                0x2,
                BLOCK_B_VADDR,
                BLOCK_B_OFFSET,
                len(BLOCK_B_BYTES),
                0,
                0,
                1,
                0,
            ),
            struct.pack(
                "<IIQQQQIIQQ",
                sh_rodata,
                1,
                0x2,
                RODATA_VADDR,
                RODATA_OFFSET,
                len(RODATA_BYTES),
                0,
                0,
                1,
                0,
            ),
            struct.pack(
                "<IIQQQQIIQQ",
                sh_bss,
                8,
                0x3,
                BSS_VADDR,
                BSS_OFFSET,
                BSS_SIZE,
                0,
                0,
                16,
                0,
            ),
            struct.pack(
                "<IIQQQQIIQQ",
                sh_symtab,
                2,
                0,
                0,
                symtab_offset,
                len(symtab),
                7,
                1,
                8,
                24,
            ),
            struct.pack(
                "<IIQQQQIIQQ",
                sh_strtab,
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
                sh_shstrtab,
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

    program_headers = b"".join(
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
                4,
                BLOCK_A_OFFSET,
                BLOCK_A_VADDR,
                BLOCK_A_VADDR,
                len(BLOCK_A_BYTES) + len(BLOCK_B_BYTES),
                len(BLOCK_A_BYTES) + len(BLOCK_B_BYTES),
                0x1000,
            ),
            struct.pack(
                "<IIQQQQQQ",
                1,
                4,
                RODATA_OFFSET,
                RODATA_VADDR,
                RODATA_VADDR,
                len(RODATA_BYTES),
                len(RODATA_BYTES),
                0x1000,
            ),
            struct.pack(
                "<IIQQQQQQ",
                1,
                6,
                BSS_OFFSET,
                BSS_VADDR,
                BSS_VADDR,
                0,
                BSS_SIZE,
                0x1000,
            ),
        ]
    )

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
        4,
        64,
        9,
        8,
    )
    body[0:64] = ehdr
    body[64 : 64 + len(program_headers)] = program_headers

    binary_path.write_bytes(body)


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
        f"=== search-headless.log (last {tail_lines} lines; saved full log to {report_log}) ===",
        file=sys.stderr,
    )
    print(tail if tail else "<search-headless.log is empty>", file=sys.stderr, flush=True)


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
    build_fixture_elf(binary)

    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
    url = f"http://127.0.0.1:{port}/mcp"
    headers = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream"}

    def call(message, timeout=30):
        request = urllib.request.Request(url, json.dumps(message).encode(), headers, method="POST")
        with urllib.request.urlopen(request, timeout=timeout) as response:
            body = response.read().decode()
        if not body:
            return {}
        if body.startswith(("event:", "data:")):
            body = next(line[5:].strip() for line in body.splitlines() if line.startswith("data:"))
        return json.loads(body)

    def tool(call_id, name, arguments, success=True):
        message = {
            "jsonrpc": "2.0",
            "id": call_id,
            "method": "tools/call",
            "params": {"name": name, "arguments": arguments},
        }
        result = call(message)["result"]
        if bool(result.get("isError", False)) == success:
            raise AssertionError(f"Unexpected result for {name}: {result}")
        return result.get("structuredContent", {})

    repo_root = pathlib.Path(os.path.abspath(str(pathlib.Path(__file__).resolve().parents[1])))
    scripts = repo_root / "build" / "ghidra-script"
    report_log = repo_root / "build" / "reports" / "headless-regression" / "search-headless.log"
    report_log.unlink(missing_ok=True)
    command = [
        str(headless),
        str(project),
        "test",
        "-import",
        str(binary),
        "-noanalysis",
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
                    "clientInfo": {"name": "search-test", "version": "1"},
                },
            }
            deadline = time.monotonic() + STARTUP_POLL_TIMEOUT_SECONDS
            for _ in range(STARTUP_POLL_ATTEMPTS):
                if time.monotonic() >= deadline:
                    break
                if process.poll() is not None:
                    raise RuntimeError(f"Ghidra stopped with exit code {process.returncode}")
                try:
                    if call(initialize, timeout=5).get("result"):
                        ready = True
                        break
                except (OSError, TimeoutError, urllib.error.URLError):
                    time.sleep(STARTUP_POLL_INTERVAL_SECONDS)
            if not ready:
                raise RuntimeError("Ghidra did not start")
            call({"jsonrpc": "2.0", "method": "notifications/initialized"})

            blocks = {
                block["name"]: block
                for block in tool(2, "ghidra_memory", {"operation": "block.list"})["result"]["items"]
            }
            assert blocks[".block_a"]["initialized"] is True, blocks
            assert blocks[".block_b"]["initialized"] is True, blocks
            assert blocks[".bss"]["initialized"] is False, blocks

            # Define only the banner string at 0x403000; keep candidate strings undefined.
            tool(
                3,
                "ghidra_global_variable",
                {
                    "operation": "upsert",
                    "params": {
                        "resource": {
                            "address": "0x403000",
                            "name": "defined_banner",
                            "data_type": {"kind": "named", "name": "string"},
                        }
                    },
                },
            )

            defined_only = tool(
                4,
                "ghidra_listing",
                {"operation": "string.list", "params": {"scan": {"range": {"start": "0x403000", "end": "0x403100"}}}},
            )["result"]
            defined_values = [item["value"] for item in defined_only["items"]]
            assert defined_values == ["https://update.example.invalid/v1"], defined_only
            assert all("bytes" not in item and item["defined"] is True for item in defined_only["items"])

            with_candidates = tool(
                5,
                "ghidra_listing",
                {
                    "operation": "string.list",
                    "params": {
                        "scan": {"range": {"start": "0x403000", "end": "0x403100"}},
                        "filter": {"include_candidates": True, "regex": "EXAMPLE|flag", "case_sensitive": False},
                    },
                },
            )["result"]
            values_and_flags = [(item["value"], item["defined"]) for item in with_candidates["items"]]
            assert values_and_flags == [
                ("https://update.example.invalid/v1", True),
                ("candidate_flag", False),
                ("sized_blob_flag", False),
            ], with_candidates

            # Invalid regex must fail before scan.
            tool(
                6,
                "ghidra_listing",
                {"operation": "string.list", "params": {"filter": {"regex": "[invalid"}}},
                success=False,
            )

            # All-wildcard pattern must fail before scan.
            tool(
                7,
                "ghidra_memory",
                {"operation": "find", "params": {"filter": {"pattern": "?? ??"}}},
                success=False,
            )

            # Cross-block wildcard pattern match, pagination, and .bss skip without errors.
            page1 = tool(
                8,
                "ghidra_memory",
                {
                    "operation": "find",
                    "params": {
                        "scan": {"range": {"start": "0x401000", "end": "0x405000"}},
                        "filter": {"pattern": "48 8B ?? 10"},
                        "page": {"limit": 1},
                    },
                },
            )["result"]
            assert len(page1["items"]) == 1, page1
            assert page1["items"][0]["address"].endswith("00402000"), page1
            assert page1["items"][0]["bytes"] == {
                "encoding": "hex",
                "data": "488b7f10",
                "length": 4,
            }, page1
            assert page1.get("next_cursor"), page1

            page2 = tool(
                9,
                "ghidra_memory",
                {
                    "operation": "find",
                    "params": {
                        "scan": {"range": {"start": "0x401000", "end": "0x405000"}},
                        "filter": {"pattern": "48 8B ?? 10"},
                        "page": {"limit": 5, "cursor": page1["next_cursor"]},
                    },
                },
            )["result"]
            assert len(page2["items"]) == 1, page2
            assert page2["items"][0]["address"].endswith("00402005"), page2
            assert page2["items"][0]["bytes"] == {
                "encoding": "hex",
                "data": "488b2210",
                "length": 4,
            }, page2
            assert page2.get("next_cursor") is None, page2

            print("Search regression checks passed")
        except BaseException as exc:
            primary_error = exc
            raise
        finally:
            try:
                used_force_kill = terminate_headless_process(
                    process,
                    ready,
                    lambda: tool(20, "ghidra_bridge", {"operation": "shutdown"}),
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
                    "Ghidra ignored graceful termination during shutdown and required force kill"
                )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("headless", type=pathlib.Path, help="path to analyzeHeadless")
    args = parser.parse_args()
    headless = resolve_headless_launcher(args.headless)
    with tempfile.TemporaryDirectory(prefix="ghidra-search-test-") as directory:
        run_test(headless, pathlib.Path(os.path.abspath(directory)))


if __name__ == "__main__":
    main()
