#!/usr/bin/env python3

"""Check import, export, entry-point, and external function operations in headless Ghidra."""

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

DYNSYM_VADDR = 0x0200
DYNSTR_VADDR = 0x0300
HASH_VADDR = 0x0400
RELA_PLT_VADDR = 0x0500
PLT_VADDR = 0x1000
TEXT_VADDR = 0x1100
DYNAMIC_VADDR = 0x2000
GOT_PLT_VADDR = 0x2100


def align_up(value, alignment):
    remainder = value % alignment
    return value if remainder == 0 else value + (alignment - remainder)


def add_string(table, text):
    offset = len(table)
    table.extend(text.encode("ascii") + b"\x00")
    return offset


def build_fixture_shared_elf(binary_path):
    dynstr = bytearray(b"\x00")
    libc_name = add_string(dynstr, "libc.so.6")
    puts_dyn = add_string(dynstr, "puts")
    strlen_dyn = add_string(dynstr, "strlen")
    compute_dyn = add_string(dynstr, "_ZN4demo14compute_lengthEPKc")
    c_api_dyn = add_string(dynstr, "c_api_entry")

    dynsym = b"".join(
        [
            struct.pack("<IBBHQQ", 0, 0, 0, 0, 0, 0),
            struct.pack("<IBBHQQ", puts_dyn, 0x12, 0, 0, 0, 0),
            struct.pack("<IBBHQQ", strlen_dyn, 0x12, 0, 0, 0, 0),
            struct.pack("<IBBHQQ", compute_dyn, 0x12, 0, 6, TEXT_VADDR, 16),
            struct.pack("<IBBHQQ", c_api_dyn, 0x12, 0, 6, TEXT_VADDR + 0x10, 16),
        ]
    )

    sysv_hash = struct.pack("<IIIIIIII", 1, 5, 1, 0, 2, 3, 4, 0)

    rela_plt = b"".join(
        [
            struct.pack("<QQq", GOT_PLT_VADDR + 0x18, (1 << 32) | 7, 0),
            struct.pack("<QQq", GOT_PLT_VADDR + 0x20, (2 << 32) | 7, 0),
        ]
    )

    plt_bytes = bytes.fromhex(
        "ff3502110000ff25041100000f1f4000"
        "ff25021100006800000000e9e0ffffff"
        "ff25fa1000006801000000e9d0ffffff"
    )
    text_bytes = bytes.fromhex(
        "55e80affffffe815ffffff5dc3909090"
        "e8ebffffffc390909090909090909090"
        "8d4701c3909090909090909090909090"
    )

    dynamic = b"".join(
        [
            struct.pack("<qQ", 1, libc_name),
            struct.pack("<qQ", 4, HASH_VADDR),
            struct.pack("<qQ", 5, DYNSTR_VADDR),
            struct.pack("<qQ", 6, DYNSYM_VADDR),
            struct.pack("<qQ", 10, len(dynstr)),
            struct.pack("<qQ", 11, 24),
            struct.pack("<qQ", 3, GOT_PLT_VADDR),
            struct.pack("<qQ", 20, 7),
            struct.pack("<qQ", 23, RELA_PLT_VADDR),
            struct.pack("<qQ", 2, len(rela_plt)),
            struct.pack("<qQ", 0, 0),
        ]
    )
    got_plt = struct.pack(
        "<QQQQQ",
        DYNAMIC_VADDR,
        0,
        0,
        PLT_VADDR + 0x16,
        PLT_VADDR + 0x26,
    )

    strtab = bytearray(b"\x00")
    helper_str = add_string(strtab, "internal_helper")
    puts_str = add_string(strtab, "puts")
    strlen_str = add_string(strtab, "strlen")
    compute_str = add_string(strtab, "_ZN4demo14compute_lengthEPKc")
    c_api_str = add_string(strtab, "c_api_entry")

    symtab = b"".join(
        [
            struct.pack("<IBBHQQ", 0, 0, 0, 0, 0, 0),
            struct.pack("<IBBHQQ", helper_str, 0x02, 2, 6, TEXT_VADDR + 0x20, 16),
            struct.pack("<IBBHQQ", puts_str, 0x12, 0, 0, 0, 0),
            struct.pack("<IBBHQQ", strlen_str, 0x12, 0, 0, 0, 0),
            struct.pack("<IBBHQQ", compute_str, 0x12, 0, 6, TEXT_VADDR, 16),
            struct.pack("<IBBHQQ", c_api_str, 0x12, 0, 6, TEXT_VADDR + 0x10, 16),
        ]
    )

    shstrtab = bytearray(b"\x00")
    sh_names = {
        name: add_string(shstrtab, name)
        for name in (
            ".dynsym",
            ".dynstr",
            ".hash",
            ".rela.plt",
            ".plt",
            ".text",
            ".dynamic",
            ".got.plt",
            ".symtab",
            ".strtab",
            ".shstrtab",
        )
    }

    rx_end = TEXT_VADDR + len(text_bytes)
    rw_end = GOT_PLT_VADDR + len(got_plt)
    body = bytearray(rw_end)
    body[DYNSYM_VADDR : DYNSYM_VADDR + len(dynsym)] = dynsym
    body[DYNSTR_VADDR : DYNSTR_VADDR + len(dynstr)] = dynstr
    body[HASH_VADDR : HASH_VADDR + len(sysv_hash)] = sysv_hash
    body[RELA_PLT_VADDR : RELA_PLT_VADDR + len(rela_plt)] = rela_plt
    body[PLT_VADDR : PLT_VADDR + len(plt_bytes)] = plt_bytes
    body[TEXT_VADDR : TEXT_VADDR + len(text_bytes)] = text_bytes
    body[DYNAMIC_VADDR : DYNAMIC_VADDR + len(dynamic)] = dynamic
    body[GOT_PLT_VADDR : GOT_PLT_VADDR + len(got_plt)] = got_plt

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
                sh_names[".dynsym"],
                11,
                0x2,
                DYNSYM_VADDR,
                DYNSYM_VADDR,
                len(dynsym),
                2,
                1,
                8,
                24,
            ),
            struct.pack(
                "<IIQQQQIIQQ",
                sh_names[".dynstr"],
                3,
                0x2,
                DYNSTR_VADDR,
                DYNSTR_VADDR,
                len(dynstr),
                0,
                0,
                1,
                0,
            ),
            struct.pack(
                "<IIQQQQIIQQ",
                sh_names[".hash"],
                5,
                0x2,
                HASH_VADDR,
                HASH_VADDR,
                len(sysv_hash),
                1,
                0,
                4,
                4,
            ),
            struct.pack(
                "<IIQQQQIIQQ",
                sh_names[".rela.plt"],
                4,
                0x42,
                RELA_PLT_VADDR,
                RELA_PLT_VADDR,
                len(rela_plt),
                1,
                8,
                8,
                24,
            ),
            struct.pack(
                "<IIQQQQIIQQ",
                sh_names[".plt"],
                1,
                0x6,
                PLT_VADDR,
                PLT_VADDR,
                len(plt_bytes),
                0,
                0,
                16,
                16,
            ),
            struct.pack(
                "<IIQQQQIIQQ",
                sh_names[".text"],
                1,
                0x6,
                TEXT_VADDR,
                TEXT_VADDR,
                len(text_bytes),
                0,
                0,
                16,
                0,
            ),
            struct.pack(
                "<IIQQQQIIQQ",
                sh_names[".dynamic"],
                6,
                0x3,
                DYNAMIC_VADDR,
                DYNAMIC_VADDR,
                len(dynamic),
                2,
                0,
                8,
                16,
            ),
            struct.pack(
                "<IIQQQQIIQQ",
                sh_names[".got.plt"],
                1,
                0x3,
                GOT_PLT_VADDR,
                GOT_PLT_VADDR,
                len(got_plt),
                0,
                0,
                8,
                8,
            ),
            struct.pack(
                "<IIQQQQIIQQ",
                sh_names[".symtab"],
                2,
                0,
                0,
                symtab_offset,
                len(symtab),
                10,
                2,
                8,
                24,
            ),
            struct.pack(
                "<IIQQQQIIQQ",
                sh_names[".strtab"],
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
                sh_names[".shstrtab"],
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
        3,
        62,
        1,
        TEXT_VADDR + 0x10,
        64,
        shoff,
        0,
        64,
        56,
        3,
        64,
        12,
        11,
    )
    phdrs = b"".join(
        [
            struct.pack("<IIQQQQQQ", 1, 5, 0, 0, 0, rx_end, rx_end, 0x1000),
            struct.pack(
                "<IIQQQQQQ",
                1,
                6,
                DYNAMIC_VADDR,
                DYNAMIC_VADDR,
                DYNAMIC_VADDR,
                rw_end - DYNAMIC_VADDR,
                rw_end - DYNAMIC_VADDR,
                0x1000,
            ),
            struct.pack(
                "<IIQQQQQQ",
                2,
                6,
                DYNAMIC_VADDR,
                DYNAMIC_VADDR,
                DYNAMIC_VADDR,
                len(dynamic),
                len(dynamic),
                8,
            ),
        ]
    )
    body[0:64] = ehdr
    body[64 : 64 + len(phdrs)] = phdrs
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
    binary = root / "libfixture.so"
    build_fixture_shared_elf(binary)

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
        return result.get("structuredContent", result)

    repo_root = pathlib.Path(os.path.abspath(str(pathlib.Path(__file__).resolve().parents[1])))
    scripts = repo_root / "build" / "ghidra-script"
    report_log = (
        repo_root / "build" / "reports" / "headless-regression" / "program-entry-headless.log"
    )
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
                    "clientInfo": {"name": "program-entry-test", "version": "1"},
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

            for idx, op in enumerate(["import.list", "export.list", "entry_point.list"], start=2):
                help_info = tool(idx, "ghidra_help", {"domain": "ghidra_program", "operation": op})
                effects = help_info.get("effects") or help_info["result"]["effects"]
                assert effects["read_only"] is True

            imports_all = []
            cursor = None
            call_id = 10
            while True:
                page_arg = {"limit": 1}
                if cursor is not None:
                    page_arg["cursor"] = cursor
                res = tool(
                    call_id,
                    "ghidra_program",
                    {
                        "operation": "import.list",
                        "params": {"page": page_arg},
                    },
                )
                page = res.get("result", res)
                call_id += 1
                imports_all.extend(page["items"])
                cursor = page.get("next_cursor")
                if not cursor:
                    break

            import_names = {item["name"]: item for item in imports_all}
            assert "puts" in import_names, import_names
            assert "strlen" in import_names, import_names
            puts_item = import_names["puts"]
            assert puts_item["address"].startswith("EXTERNAL:"), puts_item
            assert puts_item["library"] in ("libc.so.6", "<EXTERNAL>"), puts_item
            assert puts_item["is_function"] is True
            assert len(puts_item["thunk_addresses"]) >= 1, puts_item
            assert puts_item["signature"]

            regex_imports = tool(
                30,
                "ghidra_program",
                {
                    "operation": "import.list",
                    "params": {"filter": {"name": "^(puts|strlen)$", "regex": True}},
                },
            )["result"]["items"]
            assert {item["name"] for item in regex_imports} == {"puts", "strlen"}

            bad_regex = tool(
                31,
                "ghidra_program",
                {
                    "operation": "import.list",
                    "params": {"filter": {"name": "[invalid", "regex": True}},
                },
                success=False,
            )
            err_obj = bad_regex.get("error", bad_regex)
            assert err_obj["status"] == 400
            assert err_obj["code"] == "invalid_regex"

            exports = tool(
                40,
                "ghidra_program",
                {
                    "operation": "export.list",
                    "params": {},
                },
            )["result"]["items"]
            export_names = {item["name"]: item for item in exports}
            assert "c_api_entry" in export_names, export_names
            assert "internal_helper" not in export_names, export_names
            mangled = [item for item in exports if "compute_length" in item["name"]]
            assert len(mangled) == 1, exports
            assert "compute_length" in (mangled[0].get("demangled_name") or ""), mangled[0]
            assert mangled[0]["is_function"] is True

            entry_points = tool(
                41,
                "ghidra_program",
                {
                    "operation": "entry_point.list",
                    "params": {},
                },
            )["result"]["items"]
            assert any(item["name"] == "c_api_entry" for item in entry_points), entry_points

            ext_functions = tool(
                50,
                "ghidra_function",
                {
                    "operation": "list",
                    "params": {"filter": {"external": True}},
                },
            )["result"]["items"]
            ext_fn_names = {item["name"]: item for item in ext_functions}
            assert "puts" in ext_fn_names, ext_fn_names
            assert ext_fn_names["puts"]["entry"].startswith("EXTERNAL:")

            resolved_ext = tool(
                51,
                "ghidra_function",
                {
                    "operation": "get",
                    "params": {"selector": {"entry": puts_item["address"]}},
                },
            )["result"]
            assert resolved_ext["name"] == "puts"
            assert resolved_ext["external"] is True
            assert resolved_ext["entry"] == puts_item["address"]

            mem_page = tool(
                52,
                "ghidra_function",
                {
                    "operation": "list",
                    "params": {"page": {"limit": 1}},
                },
            )["result"]
            assert len(mem_page["items"]) == 1
            assert not mem_page["items"][0]["entry"].startswith("EXTERNAL:")
            print("Program entry regression checks passed")
        except BaseException as exc:
            primary_error = exc
            raise
        finally:
            try:
                used_force_kill = terminate_headless_process(
                    process,
                    ready,
                    lambda: tool(99, "ghidra_bridge", {"operation": "shutdown"}),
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
    with tempfile.TemporaryDirectory(prefix="ghidra-program-entry-test-") as directory:
        run_test(headless, pathlib.Path(os.path.abspath(directory)))


if __name__ == "__main__":
    main()
