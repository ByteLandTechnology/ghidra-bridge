#!/usr/bin/env python3

"""Check function mutations in an isolated headless Ghidra project."""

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

# x86-64 machine code fixture:
# 0x00 _start:         ret
# 0x01 func_a:         push %rbp; jmp shared
# 0x04 func_b:         push %rbx; jmp shared
# 0x07 shared:         nop; ret
# 0x09 jump_entry:     jmp jump_target
# 0x0b jump_target:    mov $1, %eax; ret
# 0x11 reserved_entry: nop; ret
# 0x13 label_only:     nop; ret
# 0x15 caller_entry:   call label_only; ret
# 0x1b helper_calc:    mov (%rdi), %eax; imul $3, %eax, %eax; add $7, %eax; ret
# 0x24 locals_target:  stack + register locals calling helper_calc twice
# 0x4f hash_target:    mov $5, %eax; xchg %eax, (%rdi); imul $3, %eax, %eax; add (%rdi), %eax; ret
# 0x5c obfuscated_fn:  push %rbp; .byte 0xeb, 0x01, 0xe8; xor %eax, %eax; pop %rbp; ret
# 0x64 patch_target:   mov $0x12345678, %eax; ret
# 0x6a raw_code_buf:   .byte 0x90, 0x90, 0x90, 0x90, 0x90, 0xc3
# 0x70 data_slot:      .long 0xdeadbeef
TEXT_BYTES = bytes.fromhex(
    "c3"
    "55eb03"
    "53eb00"
    "90c3"
    "eb00"
    "b801000000c3"
    "90c3"
    "90c3"
    "e8f9ffffffc3"
    "8b076bc00383c007c3"
    "554889e5534883ec18897dec488d7dece8e2ffffff89c3488d7dece8d7ffffff01d80345ec488b5df8c9c3"
    "b80500000087076bc0030307c3"
    "55eb01e831c05dc3"
    "b878563412c3"
    "9090909090c3"
    "efbeadde"
)

SYMBOL_OFFSETS = (
    ("_start", 0x00),
    ("func_a", 0x01),
    ("func_b", 0x04),
    ("shared", 0x07),
    ("jump_entry", 0x09),
    ("jump_target", 0x0B),
    ("reserved_entry", 0x11),
    ("label_only", 0x13),
    ("caller_entry", 0x15),
    ("helper_calc", 0x1B),
    ("locals_target", 0x24),
    ("hash_target", 0x4F),
    ("obfuscated_fn", 0x5C),
    ("patch_target", 0x64),
    ("raw_code_buf", 0x6A),
    ("data_slot", 0x70),
)


def align_up(value, alignment):
    remainder = value % alignment
    return value if remainder == 0 else value + (alignment - remainder)


def build_fixture_elf(binary_path):
    strtab = bytearray(b"\x00")
    symtab = bytearray(struct.pack("<IBBHQQ", 0, 0, 0, 0, 0, 0))
    symbols = {}

    for name, offset in SYMBOL_OFFSETS:
        name_offset = len(strtab)
        strtab.extend(name.encode("ascii") + b"\x00")
        address = TEXT_VADDR + offset
        symbols[name] = f"0x{address:016x}"
        # STB_GLOBAL (1 << 4) | STT_NOTYPE (0) keeps labels without pre-creating functions.
        symtab.extend(struct.pack("<IBBHQQ", name_offset, 0x10, 0, 1, address, 0))

    shstrtab = b"\x00.text\x00.symtab\x00.strtab\x00.shstrtab\x00"

    body = bytearray(TEXT_OFFSET)
    body.extend(TEXT_BYTES)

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
                2,
                0,
                0,
                symtab_offset,
                len(symtab),
                3,
                1,
                8,
                24,
            ),
            struct.pack(
                "<IIQQQQIIQQ",
                15,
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
                23,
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
        1,
        64,
        5,
        4,
    )
    phdr = struct.pack(
        "<IIQQQQQQ",
        1,
        5,
        TEXT_OFFSET,
        TEXT_VADDR,
        TEXT_VADDR,
        len(TEXT_BYTES),
        len(TEXT_BYTES),
        0x1000,
    )
    body[0:64] = ehdr
    body[64:120] = phdr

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
        f"=== headless.log (last {tail_lines} lines; saved full log to {report_log}) ===",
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
    headers = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream"}

    def call(message, timeout=90):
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

    def function(call_id, operation, params, success=True):
        return tool(call_id, "ghidra_function", {"operation": operation, "params": params}, success)

    def selector(label):
        return {"selector": {"entry": symbols[label]}}

    repo_root = pathlib.Path(os.path.abspath(str(pathlib.Path(__file__).resolve().parents[1])))
    scripts = repo_root / "build" / "ghidra-script"
    report_log = repo_root / "build" / "reports" / "headless-regression" / "headless.log"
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
                    "clientInfo": {"name": "function-test", "version": "1"},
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

            first = function(
                2,
                "create",
                {
                    "resource": {"entry": symbols["func_a"], "name": "func_a"},
                    "disassemble": True,
                },
            )["result"]
            function(
                3,
                "create",
                {
                    "resource": {"entry": symbols["func_b"], "name": "func_b"},
                    "disassemble": True,
                },
                success=False,
            )
            assert function(4, "get", selector("func_a"))["result"]["body"] == first["body"]
            function(5, "get", selector("func_b"), success=False)
            tool(
                16,
                "ghidra_listing",
                {
                    "operation": "instruction.get",
                    "params": {"selector": {"address": symbols["func_b"]}},
                },
                success=False,
            )

            jump = function(
                6,
                "create",
                {
                    "resource": {"entry": symbols["jump_entry"], "name": "jump_name"},
                    "disassemble": True,
                },
            )["result"]
            assert jump["name"] == "jump_name"
            function(7, "get", selector("jump_target"), success=False)
            instruction = {
                "operation": "instruction.get",
                "params": {"selector": {"address": symbols["jump_entry"]}},
            }
            before = tool(8, "ghidra_listing", instruction)["result"]
            assert function(9, "delete", selector("jump_entry"))["result"] == {"deleted": True}
            assert tool(10, "ghidra_listing", instruction)["result"] == before
            function(11, "delete", selector("jump_entry"), success=False)
            recreated = function(
                12,
                "create",
                {
                    "resource": {"entry": symbols["jump_entry"], "name": "recreated"},
                },
            )["result"]
            assert recreated["name"] == "recreated"

            function(
                13,
                "create",
                {
                    "resource": {"entry": symbols["reserved_entry"], "name": "FUN_12345678"},
                    "disassemble": True,
                },
                success=False,
            )
            function(14, "get", selector("reserved_entry"), success=False)
            tool(
                17,
                "ghidra_listing",
                {
                    "operation": "instruction.get",
                    "params": {"selector": {"address": symbols["reserved_entry"]}},
                },
                success=False,
            )
            label = function(
                15,
                "create",
                {
                    "resource": {"entry": symbols["label_only"]},
                    "disassemble": True,
                },
            )["result"]
            assert label["name"] == "label_only"

            first_param = function(21, "parameter.create", {
                "selector": {"entry": symbols["func_a"]},
                "resource": {
                    "ordinal": 0,
                    "name": "first_param",
                    "data_type": {"kind": "named", "name": "/int"},
                },
            })["result"]
            assert first_param == {
                "ordinal": 0,
                "name": "first_param",
                "data_type": {"kind": "named", "name": "/int"},
                "storage": {"kind": "serialization", "serialization": "register:00000038:4"},
            }

            zero_param = function(22, "parameter.create", {
                "selector": {"entry": symbols["func_a"]},
                "resource": {
                    "ordinal": 0,
                    "name": "zero_param",
                    "data_type": {"kind": "pointer", "target": {"kind": "named", "name": "/char"}},
                },
            })["result"]
            assert zero_param == {
                "ordinal": 0,
                "name": "zero_param",
                "data_type": {"kind": "pointer", "target": {"kind": "named", "name": "/char"}},
                "storage": {"kind": "serialization", "serialization": "register:00000038:8"},
            }

            func_a_with_params = function(23, "get", selector("func_a"))["result"]
            assert func_a_with_params["has_custom_variable_storage"] is False
            assert func_a_with_params["parameter_count"] == 2
            assert func_a_with_params["parameters"] == [
                zero_param,
                {
                    "ordinal": 1,
                    "name": "first_param",
                    "data_type": {"kind": "named", "name": "/int"},
                    "storage": {"kind": "serialization", "serialization": "register:00000030:4"},
                },
            ]

            function(24, "parameter.create", {
                "selector": {"entry": symbols["func_a"]},
                "resource": {
                    "ordinal": 2,
                    "name": "first_param",
                    "data_type": {"kind": "named", "name": "/int"},
                },
            }, success=False)
            function(25, "parameter.create", {
                "selector": {"entry": symbols["func_a"]},
                "resource": {
                    "ordinal": 5,
                    "name": "out_of_range",
                    "data_type": {"kind": "named", "name": "/int"},
                },
            }, success=False)
            assert function(26, "get", selector("func_a"))["result"]["parameter_count"] == 2

            patched_recreated = function(27, "patch", {
                "selector": {"entry": symbols["jump_entry"]},
                "patch": {
                    "return_type": {"kind": "named", "name": "/int"},
                    "return_storage": {"kind": "register", "register": "EAX"},
                },
            })["result"]
            assert patched_recreated["has_custom_variable_storage"] is True

            custom_reg = function(28, "parameter.create", {
                "selector": {"entry": symbols["jump_entry"]},
                "resource": {
                    "ordinal": 0,
                    "name": "custom_reg",
                    "data_type": {"kind": "named", "name": "/longlong"},
                    "storage": {"kind": "register", "register": "R12"},
                },
            })["result"]
            assert custom_reg == {
                "ordinal": 0,
                "name": "custom_reg",
                "data_type": {"kind": "named", "name": "/longlong"},
                "storage": {"kind": "serialization", "serialization": "register:000000a0:8"},
            }

            unassigned_tail = function(29, "parameter.create", {
                "selector": {"entry": symbols["jump_entry"]},
                "resource": {
                    "ordinal": 1,
                    "name": "unassigned_tail",
                    "data_type": {"kind": "named", "name": "/int"},
                },
            })["result"]
            assert unassigned_tail == {
                "ordinal": 1,
                "name": "unassigned_tail",
                "data_type": {"kind": "named", "name": "/int"},
                "storage": {"kind": "serialization", "serialization": "<UNASSIGNED>"},
            }

            unassigned_head = function(30, "parameter.create", {
                "selector": {"entry": symbols["jump_entry"]},
                "resource": {
                    "ordinal": 0,
                    "name": "unassigned_head",
                    "data_type": {"kind": "named", "name": "/short"},
                },
            })["result"]
            assert unassigned_head == {
                "ordinal": 0,
                "name": "unassigned_head",
                "data_type": {"kind": "named", "name": "/short"},
                "storage": {"kind": "serialization", "serialization": "<UNASSIGNED>"},
            }

            custom_with_params = function(31, "get", selector("jump_entry"))["result"]
            assert custom_with_params["has_custom_variable_storage"] is True
            assert custom_with_params["return_storage"] == {
                "kind": "serialization",
                "serialization": "register:00000000:4",
            }
            assert custom_with_params["parameter_count"] == 3
            assert custom_with_params["parameters"] == [
                unassigned_head,
                {
                    "ordinal": 1,
                    "name": "custom_reg",
                    "data_type": {"kind": "named", "name": "/longlong"},
                    "storage": {"kind": "serialization", "serialization": "register:000000a0:8"},
                },
                {
                    "ordinal": 2,
                    "name": "unassigned_tail",
                    "data_type": {"kind": "named", "name": "/int"},
                    "storage": {"kind": "serialization", "serialization": "<UNASSIGNED>"},
                },
            ]

            tool(32, "ghidra_data_type", {
                "operation": "create",
                "params": {"resource": {"kind": "struct", "name": "big_ret", "size": 24}},
            })
            auto_patched = function(33, "patch", {
                "selector": {"entry": symbols["label_only"]},
                "patch": {"return_type": {"kind": "named", "name": "/big_ret"}},
            })["result"]
            assert auto_patched["parameter_count"] == 1
            assert auto_patched["parameters"][0]["name"] == "__return_storage_ptr__"

            function(34, "parameter.create", {
                "selector": {"entry": symbols["label_only"]},
                "resource": {
                    "ordinal": 0,
                    "name": "before_auto",
                    "data_type": {"kind": "named", "name": "/int"},
                },
            }, success=False)

            after_auto = function(35, "parameter.create", {
                "selector": {"entry": symbols["label_only"]},
                "resource": {
                    "ordinal": 1,
                    "name": "after_auto",
                    "data_type": {"kind": "named", "name": "/int"},
                },
            })["result"]
            assert after_auto == {
                "ordinal": 1,
                "name": "after_auto",
                "data_type": {"kind": "named", "name": "/int"},
                "storage": {"kind": "serialization", "serialization": "register:00000030:4"},
            }
            auto_with_params = function(36, "get", selector("label_only"))["result"]
            assert auto_with_params["has_custom_variable_storage"] is False
            assert auto_with_params["parameter_count"] == 2
            assert [p["name"] for p in auto_with_params["parameters"]] == [
                "__return_storage_ptr__",
                "after_auto",
            ]

            decomp_initial = tool(37, "ghidra_decompilation", {
                "operation": "get",
                "params": {"selector": {"entry": symbols["func_a"]}},
            })["result"]
            assert "func_a" in decomp_initial["c"]
            decomp_repeat = tool(38, "ghidra_decompilation", {
                "operation": "get",
                "params": {"selector": {"entry": symbols["func_a"]}},
            })["result"]
            assert decomp_repeat["c"] == decomp_initial["c"]

            sym_items = tool(39, "ghidra_symbol", {
                "operation": "list",
                "params": {"filter": {"name": "func_a", "address": symbols["func_a"]}},
            })["result"]["items"]
            assert len(sym_items) == 1
            renamed_sym = tool(40, "ghidra_symbol", {
                "operation": "patch",
                "params": {
                    "selector": {"id": sym_items[0]["id"]},
                    "patch": {"name": "func_a_renamed"},
                },
            })["result"]
            assert renamed_sym["name"] == "func_a_renamed"
            decomp_after_rename = tool(41, "ghidra_decompilation", {
                "operation": "get",
                "params": {"selector": {"entry": symbols["func_a"]}},
            })["result"]
            assert "func_a_renamed" in decomp_after_rename["c"]

            caller = function(42, "create", {
                "resource": {"entry": symbols["caller_entry"], "name": "caller_entry"},
                "disassemble": True,
            })["result"]
            assert caller["name"] == "caller_entry"
            caller_before = tool(43, "ghidra_decompilation", {
                "operation": "get",
                "params": {"selector": {"entry": symbols["caller_entry"]}},
            })["result"]
            assert "label_only(" in caller_before["c"]
            caller_repeat = tool(44, "ghidra_decompilation", {
                "operation": "get",
                "params": {"selector": {"entry": symbols["caller_entry"]}},
            })["result"]
            assert caller_repeat["c"] == caller_before["c"]

            callee_syms = tool(45, "ghidra_symbol", {
                "operation": "list",
                "params": {"filter": {"name": "label_only", "address": symbols["label_only"]}},
            })["result"]["items"]
            assert len(callee_syms) == 1
            tool(46, "ghidra_symbol", {
                "operation": "patch",
                "params": {
                    "selector": {"id": callee_syms[0]["id"]},
                    "patch": {"name": "label_renamed"},
                },
            })
            caller_after = tool(47, "ghidra_decompilation", {
                "operation": "get",
                "params": {"selector": {"entry": symbols["caller_entry"]}},
            })["result"]
            assert "label_renamed(" in caller_after["c"]
            assert "label_only(" not in caller_after["c"]

            function(50, "create", {
                "resource": {"entry": symbols["helper_calc"], "name": "helper_calc"},
                "disassemble": True,
            })
            function(51, "create", {
                "resource": {"entry": symbols["locals_target"], "name": "locals_target"},
                "disassemble": True,
            })
            function(52, "parameter.create", {
                "selector": {"entry": symbols["locals_target"]},
                "resource": {
                    "ordinal": 0,
                    "name": "input_arg",
                    "data_type": {"kind": "named", "name": "/int"},
                },
            })

            listed_before = function(53, "list", {
                "filter": {"entry": symbols["locals_target"]},
            })["result"]["items"]
            assert len(listed_before) == 1
            assert listed_before[0]["local_variables"] == []

            got_before = function(54, "get", selector("locals_target"))["result"]
            uncommitted_locals = got_before["local_variables"]
            assert len(uncommitted_locals) >= 2, uncommitted_locals

            decomp_before = tool(55, "ghidra_decompilation", {
                "operation": "get",
                "params": {
                    "selector": {"entry": symbols["locals_target"]},
                    "format": "document",
                },
            })["result"]
            assert decomp_before["local_variables"] == uncommitted_locals

            token_symbols = [
                tok["symbol"]
                for line in decomp_before["lines"]
                for tok in line["tokens"]
                if "symbol" in tok
            ]
            assert any(sym["id"].startswith("parameter:0") for sym in token_symbols), token_symbols
            assert any(sym["id"].startswith("local:") for sym in token_symbols), token_symbols

            stack_local = next(
                loc for loc in uncommitted_locals
                if loc["storage"]["serialization"].startswith("Stack[")
            )
            non_stack_local = next(
                loc for loc in uncommitted_locals
                if not loc["storage"]["serialization"].startswith("Stack[")
            )

            patched_stack = function(56, "local_variable.patch", {
                "selector": {
                    "entry": symbols["locals_target"],
                    "name": stack_local["name"],
                    "storage": stack_local["storage"],
                },
                "patch": {"name": "saved_slot"},
            })["result"]
            assert patched_stack["name"] == "saved_slot"
            assert patched_stack["storage"] == stack_local["storage"]

            listed_after_one = function(57, "list", {
                "filter": {"entry": symbols["locals_target"]},
            })["result"]["items"][0]["local_variables"]
            assert [v["name"] for v in listed_after_one] == ["saved_slot"], listed_after_one

            patched_dynamic = function(58, "local_variable.patch", {
                "selector": {
                    "entry": symbols["locals_target"],
                    "name": non_stack_local["name"],
                    "storage": non_stack_local["storage"],
                },
                "patch": {
                    "name": "calc_temp",
                    "data_type": {"kind": "named", "name": "/int"},
                },
            })["result"]
            assert patched_dynamic["name"] == "calc_temp"
            assert patched_dynamic["storage"]["serialization"].split(":")[0] == (
                non_stack_local["storage"]["serialization"].split(":")[0]
            )

            for idx, category in enumerate(("/CatA", "/CatB"), start=30):
                tool(idx * 2, "ghidra_data_type", {
                    "operation": "create",
                    "params": {
                        "resource": {
                            "kind": "struct",
                            "category_path": category,
                            "name": "Packet",
                            "size": 0,
                        },
                    },
                })
                tool(idx * 2 + 1, "ghidra_data_type", {
                    "operation": "patch",
                    "params": {
                        "selector": {"path": f"{category}/Packet"},
                        "patch": {
                            "kind": "struct",
                            "add_fields": [{
                                "name": "val",
                                "data_type": {"kind": "named", "name": "/int"},
                            }],
                        },
                    },
                })

            retyped_a = function(65, "local_variable.patch", {
                "selector": {"entry": symbols["locals_target"], "name": "saved_slot"},
                "patch": {"data_type": {"kind": "named", "name": "/CatA/Packet"}},
            })["result"]
            assert retyped_a["data_type"] == {"kind": "named", "name": "/CatA/Packet"}, retyped_a

            retyped_b = function(66, "local_variable.patch", {
                "selector": {
                    "entry": symbols["locals_target"],
                    "name": "saved_slot",
                    "storage": retyped_a["storage"],
                },
                "patch": {"data_type": {"kind": "named", "name": "/CatB/Packet"}},
            })["result"]
            assert retyped_b["data_type"] == {"kind": "named", "name": "/CatB/Packet"}, retyped_b

            decomp_after = tool(67, "ghidra_decompilation", {
                "operation": "get",
                "params": {
                    "selector": {"entry": symbols["locals_target"]},
                    "format": "document",
                },
            })["result"]
            field_tokens = [
                tok for line in decomp_after["lines"]
                for tok in line["tokens"]
                if tok.get("text") == "val"
            ]
            assert field_tokens, decomp_after["lines"]
            assert all("symbol" not in tok for tok in field_tokens), field_tokens

            function(68, "create", {
                "resource": {"entry": symbols["hash_target"], "name": "hash_target"},
                "disassemble": True,
            })
            hash_locals = function(69, "get", selector("hash_target"))["result"]["local_variables"]
            hash_local = next(
                (loc for loc in hash_locals if loc["storage"]["serialization"].startswith("HASH:")),
                None,
            )
            assert hash_local is not None, hash_locals
            patched_hash = function(70, "local_variable.patch", {
                "selector": {
                    "entry": symbols["hash_target"],
                    "name": hash_local["name"],
                    "storage": hash_local["storage"],
                },
                "patch": {"name": "branch_val"},
            })["result"]
            assert patched_hash["name"] == "branch_val"
            assert patched_hash["storage"]["serialization"].startswith("HASH:"), patched_hash

            helper_before = function(71, "get", selector("helper_calc"))["result"]
            assert helper_before["parameter_count"] == 0, helper_before
            assert helper_before["parameters"] == [], helper_before

            helper_decomp_before = tool(72, "ghidra_decompilation", {
                "operation": "get",
                "params": {
                    "selector": {"entry": symbols["helper_calc"]},
                    "format": "document",
                },
            })["result"]
            helper_param_tokens = [
                tok["symbol"]
                for line in helper_decomp_before["lines"]
                for tok in line["tokens"]
                if tok.get("symbol", {}).get("id") == "parameter:0"
            ]
            assert helper_param_tokens, helper_decomp_before["lines"]

            function(73, "parameter.patch", {
                "selector": {"entry": symbols["helper_calc"], "ordinal": 4},
                "patch": {"name": "out_of_range_param"},
            }, success=False)
            assert function(74, "get", selector("helper_calc"))["result"]["parameter_count"] == 0

            patched_inferred = function(75, "parameter.patch", {
                "selector": {"entry": symbols["helper_calc"], "ordinal": 0},
                "patch": {
                    "name": "factor_ptr",
                    "data_type": {
                        "kind": "pointer",
                        "target": {"kind": "named", "name": "/CatA/Packet"},
                    },
                },
            })["result"]
            assert patched_inferred == {
                "ordinal": 0,
                "name": "factor_ptr",
                "data_type": {
                    "kind": "pointer",
                    "target": {"kind": "named", "name": "/CatA/Packet"},
                },
                "storage": {"kind": "serialization", "serialization": "register:00000038:8"},
            }, patched_inferred

            helper_after = function(76, "get", selector("helper_calc"))["result"]
            assert helper_after["parameter_count"] == 1, helper_after
            assert helper_after["parameters"] == [patched_inferred], helper_after

            helper_decomp_after = tool(77, "ghidra_decompilation", {
                "operation": "get",
                "params": {
                    "selector": {"entry": symbols["helper_calc"]},
                    "format": "text",
                },
            })["result"]
            assert "factor_ptr" in helper_decomp_after["c"], helper_decomp_after["c"]

            listing_ops = {
                op["name"]: op
                for op in tool(78, "ghidra_help", {"domain": "listing"})["operations"]
            }
            for expected_op in ("instruction.assemble", "instruction.disassemble", "code_unit.clear"):
                assert expected_op in listing_ops, listing_ops
                assert "inputSchema" in listing_ops[expected_op], listing_ops[expected_op]
            mem_write_help = tool(79, "ghidra_help", {"domain": "memory", "operation": "write"})
            mem_write_props = mem_write_help["inputSchema"]["properties"]
            assert "clear_existing" in mem_write_props and "disassemble" in mem_write_props

            func_b_decoded = tool(80, "ghidra_listing", {
                "operation": "instruction.disassemble",
                "params": {
                    "selector": {"kind": "address", "address": symbols["func_b"]},
                    "follow_flow": True,
                },
            })["result"]["items"]
            assert [item["mnemonic"] for item in func_b_decoded] == ["PUSH", "JMP"], func_b_decoded

            obf_base = int(symbols["obfuscated_fn"], 16)
            rogue_addr = hex(obf_base + 3)
            rogue_end = hex(obf_base + 7)
            rogue = tool(81, "ghidra_listing", {
                "operation": "instruction.disassemble",
                "params": {
                    "selector": {"kind": "address", "address": rogue_addr},
                    "follow_flow": False,
                },
            })["result"]["items"]
            assert len(rogue) == 1 and rogue[0]["mnemonic"] == "CALL", rogue

            batch_items = tool(82, "ghidra_batch", {
                "operation": "execute",
                "params": {
                    "transaction_mode": "all_or_none",
                    "items": [
                        {
                            "id": "clear-rogue",
                            "method": "code_unit.clear",
                            "arguments": {
                                "selector": {"kind": "range", "start": rogue_addr, "end": rogue_end}
                            },
                        },
                        {
                            "id": "nop-rogue",
                            "method": "instruction.assemble",
                            "arguments": {
                                "selector": {"address": rogue_addr},
                                "instructions": ["NOP"],
                            },
                        },
                        {
                            "id": "decode-obf",
                            "method": "instruction.disassemble",
                            "arguments": {
                                "selector": {"kind": "address", "address": symbols["obfuscated_fn"]},
                                "follow_flow": True,
                            },
                        },
                        {
                            "id": "create-obf",
                            "method": "function.create",
                            "arguments": {
                                "resource": {"entry": symbols["obfuscated_fn"], "name": "obfuscated_fn"}
                            },
                        },
                    ],
                },
            })["result"]["items"]
            assert batch_items[0]["result"]["cleared"] is True
            assert [item["mnemonic"] for item in batch_items[1]["result"]["items"]] == ["NOP"]
            assert batch_items[3]["result"]["name"] == "obfuscated_fn"
            obf_list = tool(83, "ghidra_listing", {
                "operation": "instruction.list",
                "params": {"scan": {"range": {"start": symbols["obfuscated_fn"], "end": rogue_end}}},
            })["result"]["items"]
            assert [item["mnemonic"] for item in obf_list] == ["PUSH", "JMP", "NOP", "XOR", "POP", "RET"], obf_list

            patch_base = int(symbols["patch_target"], 16)
            patched_initial = tool(84, "ghidra_listing", {
                "operation": "instruction.disassemble",
                "params": {
                    "selector": {"kind": "address", "address": symbols["patch_target"]},
                    "follow_flow": True,
                },
            })["result"]["items"]
            assert [item["mnemonic"] for item in patched_initial] == ["MOV", "RET"], patched_initial

            cached_start = time.monotonic()
            padded = tool(85, "ghidra_listing", {
                "operation": "instruction.assemble",
                "params": {
                    "selector": {"address": symbols["patch_target"]},
                    "instructions": ["XOR EAX, EAX"],
                    "pad_nop": True,
                },
            })["result"]["items"]
            cached_elapsed = time.monotonic() - cached_start
            assert cached_elapsed < 2.0, f"Assembler was not cached ({cached_elapsed:.2f}s)"
            assert [item["mnemonic"] for item in padded] == ["XOR", "NOP", "NOP", "NOP"], padded
            assert tool(86, "ghidra_listing", {
                "operation": "instruction.get",
                "params": {"selector": {"address": hex(patch_base + 5)}},
            })["result"]["mnemonic"] == "RET"

            restored = tool(87, "ghidra_listing", {
                "operation": "instruction.assemble",
                "params": {
                    "selector": {"address": symbols["patch_target"]},
                    "instructions": ["MOV EAX, 0x12345678"],
                },
            })["result"]["items"]
            assert len(restored) == 1 and restored[0]["length"] == 5, restored

            unpadded = tool(88, "ghidra_listing", {
                "operation": "instruction.assemble",
                "params": {
                    "selector": {"address": symbols["patch_target"]},
                    "instructions": ["XOR EAX, EAX"],
                    "pad_nop": False,
                },
            })["result"]["items"]
            assert [item["mnemonic"] for item in unpadded] == ["XOR"], unpadded
            tool(89, "ghidra_listing", {
                "operation": "instruction.get",
                "params": {"selector": {"address": hex(patch_base + 2)}},
            }, success=False)

            bad_asm = tool(90, "ghidra_listing", {
                "operation": "instruction.assemble",
                "params": {
                    "selector": {"address": symbols["patch_target"]},
                    "instructions": ["NOT_A_SLEIGH_MNEMONIC 123"],
                },
            }, success=False)
            assert bad_asm.get("status") == 400 and bad_asm.get("code") == "invalid_request", bad_asm

            tool(91, "ghidra_global_variable", {
                "operation": "upsert",
                "params": {
                    "resource": {
                        "address": symbols["data_slot"],
                        "name": "data_slot",
                        "data_type": {"kind": "named", "name": "uint"},
                    }
                },
            })
            cleared_data = tool(92, "ghidra_listing", {
                "operation": "code_unit.clear",
                "params": {"selector": {"kind": "address", "address": symbols["data_slot"]}},
            })["result"]
            assert cleared_data["cleared"] is True
            data_units = tool(93, "ghidra_listing", {
                "operation": "data_unit.list",
                "params": {"scan": {"range": {"start": symbols["data_slot"], "end": symbols["data_slot"]}}},
            })["result"]["items"]
            assert len(data_units) == 0, data_units
            kept_symbols = tool(94, "ghidra_symbol", {
                "operation": "list",
                "params": {"scan": {"range": {"start": symbols["data_slot"], "end": symbols["data_slot"]}}},
            })["result"]["items"]
            assert any(sym["name"] == "data_slot" for sym in kept_symbols), kept_symbols

            raw_base = int(symbols["raw_code_buf"], 16)
            tool(95, "ghidra_listing", {
                "operation": "instruction.disassemble",
                "params": {
                    "selector": {"kind": "address", "address": symbols["raw_code_buf"]},
                    "follow_flow": False,
                },
            })
            tool(96, "ghidra_memory", {
                "operation": "write",
                "params": {
                    "selector": {"address": symbols["raw_code_buf"]},
                    "patch": {"bytes": {"encoding": "hex", "data": "31c0c3", "length": 3}},
                    "clear_existing": False,
                },
            }, success=False)
            tool(97, "ghidra_memory", {
                "operation": "write",
                "params": {
                    "selector": {"address": symbols["raw_code_buf"]},
                    "patch": {"bytes": {"encoding": "hex", "data": "31c0c3", "length": 3}},
                    "clear_existing": True,
                    "disassemble": True,
                },
            })
            assert tool(98, "ghidra_listing", {
                "operation": "instruction.get",
                "params": {"selector": {"address": symbols["raw_code_buf"]}},
            })["result"]["mnemonic"] == "XOR"
            assert tool(99, "ghidra_listing", {
                "operation": "instruction.get",
                "params": {"selector": {"address": hex(raw_base + 2)}},
            })["result"]["mnemonic"] == "RET"
            print("Function mutation regression checks passed")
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
    with tempfile.TemporaryDirectory(prefix="ghidra-function-test-") as directory:
        run_test(headless, pathlib.Path(os.path.abspath(directory)))


if __name__ == "__main__":
    main()
