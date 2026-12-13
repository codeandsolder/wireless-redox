#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Qualify executable and runtime-extension closure in an actual Wave7 image."""

import argparse
import ast
from collections.abc import Iterable
import json
from pathlib import Path
import re
import struct
import subprocess
import tempfile


INTERPRETER = "/lib/ld-musl-aarch64.so.1"
LOADER_PATH = Path(INTERPRETER.lstrip("/"))
UCODE_DIRECTORY = Path("usr/lib/ucode")
PPPD_DIRECTORY = Path("usr/lib/pppd")
REQUIRED_UCODE_MODULES = {"nl80211", "rtnl", "ubus"}
WIFI_SCRIPT_ENTRYPOINTS = {
    Path("lib/netifd/wireless/mac80211.sh"),
    Path("lib/wifi/mac80211.uc"),
    Path("usr/share/hostap/wdev.uc"),
    Path("usr/share/hostap/wifi-detect.uc"),
}
WPAD_SCRIPT_ENTRYPOINTS = {
    Path("usr/share/hostap/hostapd.uc"),
    Path("usr/share/hostap/wpa_supplicant.uc"),
}
WIRELESS_SCRIPT_LIBRARIES = Path("usr/share/ucode/wifi")
HOSTAP_SCRIPTS = Path("usr/share/hostap")


def contained_file(root: Path, relative: Path) -> bool:
    path = root / relative
    return path.is_file() and path.resolve().is_relative_to(root)


def target_command(root: Path) -> list[str]:
    if not contained_file(root, LOADER_PATH):
        raise ValueError("Missing or escaping target musl loader")
    return [
        "qemu-aarch64", "-L", str(root), str(root / LOADER_PATH),
        "--library-path", f"{root}/lib:{root}/usr/lib",
    ]


def loader_closure(
    root: Path, owner: Path, plugin: Path | None = None
) -> tuple[dict, list[dict]]:
    relative = plugin if plugin is not None else owner
    record = {"file": str(relative), "libraries": []}
    if plugin is not None:
        record["owner"] = str(owner)
    failures = []
    if not contained_file(root, owner) or not contained_file(root, relative):
        return record, [{
            "file": str(relative),
            "reason": "missing or escaping runtime owner or object",
        }]
    command = [*target_command(root), "--list"]
    if plugin is not None:
        # musl list mode resolves the original executable and its extension
        # in one symbol scope without starting the executable or constructors.
        command.extend(["--preload", str(root / plugin)])
    result = subprocess.run(
        [*command, str(root / owner)], capture_output=True, text=True, timeout=30
    )
    for line in result.stdout.splitlines():
        if "=>" not in line:
            continue
        name, destination = line.strip().split("=>", 1)
        name = name.strip()
        dest = destination.strip().rsplit(" (", 1)[0]
        if dest == INTERPRETER and name == "libc.so":
            target = LOADER_PATH
        else:
            target = Path(dest)
            if not target.is_relative_to(root):
                failures.append({"file": str(relative), "unexpected_resolution": line})
                continue
            target = target.relative_to(root)
        if not contained_file(root, target):
            failures.append({"file": str(relative), "unexpected_resolution": line})
            continue
        record["libraries"].append({"name": name, "path": str(target)})
    if result.returncode or result.stderr or not record["libraries"]:
        failures.append({
            "file": str(relative), "status": result.returncode,
            "stderr": result.stderr, "stdout": result.stdout,
        })
    if plugin is not None and not any(
        (root / lib["path"]).resolve() == (root / plugin).resolve()
        for lib in record["libraries"]
    ):
        failures.append({
            "file": str(relative),
            "reason": "requested extension absent from target loader closure",
        })
    return record, failures


def required_ucode_modules(packages: Iterable[str]) -> set[str]:
    modules = {
        name.removeprefix("ucode-mod-")
        for name in packages if name.startswith("ucode-mod-")
    }
    if not REQUIRED_UCODE_MODULES <= modules:
        raise ValueError("Missing required wireless ucode package selection")
    if any(not re.fullmatch(r"[a-zA-Z0-9_-]+", name) for name in modules):
        raise ValueError("Invalid selected ucode module name")
    return modules


def ucode_module_exports(root: Path, relative: Path) -> tuple[set[str], list[dict]]:
    """Initialize the real target extension and enumerate its exported keys."""
    module = relative.relative_to(UCODE_DIRECTORY).with_suffix("")
    if not contained_file(root, relative) or any(
        not re.fullmatch(r"[a-zA-Z0-9_]+", part) for part in module.parts
    ):
        return set(), [{"file": str(relative), "reason": "missing or invalid ucode module"}]
    pattern = str(root / UCODE_DIRECTORY / "*.so")
    expression = (
        f"REQUIRE_SEARCH_PATH = [{json.dumps(pattern)}]; "
        f"let module = require({json.dumps('.'.join(module.parts))}); "
        'if (type(module) != "object") exit(1); print(keys(module));'
    )
    result = subprocess.run(
        [*target_command(root), str(root / "usr/bin/ucode"), "-e", expression],
        capture_output=True, text=True, timeout=30,
    )
    try:
        exports = json.loads(result.stdout)
        if (result.returncode or result.stderr or not isinstance(exports, list) or
                not all(isinstance(name, str) for name in exports) or
                len(exports) != len(set(exports))):
            raise ValueError("invalid module exports")
    except ValueError:
        return set(), [{
            "file": str(relative), "reason": "target ucode initialization failed",
            "status": result.returncode, "stderr": result.stderr, "stdout": result.stdout,
        }]
    return set(exports), []


def runtime_plugins(root: Path, required: set[str]) -> tuple[list[dict], list[dict]]:
    """Use installed plugin namespaces and real process owners, not a global symbol union."""
    records, failures = [], []
    ucode = Path("usr/bin/ucode")
    ucode_modules = sorted((root / UCODE_DIRECTORY).rglob("*.so"))
    present = {path.stem for path in ucode_modules if path.parent == root / UCODE_DIRECTORY}
    for name in sorted(required - present):
        failures.append({
            "file": str(UCODE_DIRECTORY / (name + ".so")),
            "reason": "selected ucode extension absent",
        })
    for path in ucode_modules:
        relative = path.relative_to(root)
        record, errors = loader_closure(root, ucode, relative)
        record["kind"] = "ucode"
        records.append(record)
        failures.extend(errors)
        if errors:
            continue
        exports, errors = ucode_module_exports(root, relative)
        record["initialized"] = not errors
        record["exports"] = sorted(exports)
        failures.extend(errors)

    # The other runtime owners are selected by actual OpenWrt install paths:
    # pppd's versioned plugin directory, uclient's TLS dlopen provider, and
    # procd's setlbf preload (checked with the installed BusyBox consumer).
    # List mode is important: pppd plugin activation requires privileges and
    # service/network startup is not part of offline admission.
    candidates = [
        (p.relative_to(root), Path("usr/sbin/pppd"), "pppd")
        for p in sorted((root / PPPD_DIRECTORY).rglob("*.so"))
    ]
    for relative, owner, kind in (
        (Path("lib/libustream-ssl.so"), Path("bin/uclient-fetch"), "uclient-tls"),
        (Path("lib/libsetlbf.so"), Path("bin/busybox"), "service-preload"),
    ):
        path = root / relative
        if path.exists() or path.is_symlink():
            candidates.append((relative, owner, kind))
    for relative, owner, kind in candidates:
        record, errors = loader_closure(root, owner, relative)
        record["kind"] = kind
        records.append(record)
        failures.extend(errors)
    return records, failures


# Serialized ucode v2/v3 instruction layout (program.c, vallist.c, vm.c,
# include/ucode/internal/{vm,lib}.h). Opcodes and standard library slots
# are append-only in these versions. Inspect the actual target compiler's
# stripped program, never execute a wireless service to discover imports.
UCODE_OPCODES = (
    "NOOP LOAD LOAD8 LOAD16 LOAD32 LTHIS LREXP LNULL LTRUE LFALSE LLOC LUPV "
    "LVAR LVAL PVAL CLFN ARFN SLOC SUPV SVAR SVAL ULOC UUPV UVAR UVAL "
    "NARR PARR MARR NOBJ SOBJ MOBJ BOR BXOR BAND EQS NES EQ NE LT LE GT GE "
    "IN LSHIFT RSHIFT ADD SUB MUL DIV MOD EXP NOT COMPL PLUS MINUS JMP JMPZ "
    "JMPNT COPY POP CUPV RETURN CALL PRINT NEXTK NEXTKV DELETE IMPORT "
    "EXPORT DYNLOAD STCALL"
).split()
UCODE_OPERANDS = dict.fromkeys(
    "LOAD LOAD32 LREXP LLOC LVAR LUPV CLFN ARFN SLOC SUPV SVAR ULOC UUPV "
    "UVAR NARR PARR NOBJ SOBJ JMP JMPZ JMPNT CALL IMPORT EXPORT DYNLOAD STCALL".split(), 4
)
UCODE_OPERANDS.update(LOAD8=1, LOAD16=2, UVAL=1, COPY=1)


class BytecodeReader:
    def __init__(self, data: bytes):
        self.data = memoryview(data)
        self.offset = 0

    def take(self, size: int) -> memoryview:
        if size < 0 or self.offset + size > len(self.data):
            raise ValueError("truncated ucode bytecode")
        start = self.offset
        self.offset += size
        return self.data[start:self.offset]

    def integer(self, size: int = 4) -> int:
        return int.from_bytes(self.take(size), "big")

    def vector(self, size: int | None = None) -> bytes:
        if size is None:
            size = self.integer()
        data = bytes(self.take(size))
        self.take((-size) % 4)
        return data


def bytecode_requirements(program: bytes) -> tuple[set[str], dict[str, set[str]]]:
    """Resolve direct literal calls to global require; reject unresolved references.

    This is not a general dynamic-language dependency analysis. Aliasing through
    arbitrary object properties, mutation of module search paths, and eval are
    outside the observed wireless scripts' contract.
    """
    reader = BytecodeReader(program)
    if reader.integer() != 0x1B756362:
        raise ValueError("not serialized ucode bytecode")
    flags = reader.integer()
    version = flags >> 24
    if version not in (2, 3) or flags & 0x00FFFFF7:
        raise ValueError("unsupported or unstripped ucode bytecode")
    indexes = reader.take(reader.integer() * 8)
    data = reader.take(reader.integer())
    constants = []
    for (tagged,) in struct.iter_unpack(">Q", indexes):
        tag = tagged & 7
        if tag == 4:
            length = (tagged >> 3) & 31
            if length > 7:
                raise ValueError("invalid short ucode string")
            value = (tagged >> 8).to_bytes(7, "little")[:length]
        elif tag == 5:
            start = tagged >> 3
            if start + 4 > len(data):
                raise ValueError("invalid ucode constant offset")
            length = int.from_bytes(data[start:start + 4], "big")
            if start + 4 + length > len(data):
                raise ValueError("invalid ucode constant length")
            value = bytes(data[start + 4:start + 4 + length])
        else:
            value = None
        constants.append(value)
    if flags & 8:  # exported names
        for _ in range(reader.integer()):
            length = reader.integer()
            if length != 0xFFFFFFFF:
                reader.vector(length)
    functions = []
    for _ in range(reader.integer()):
        function_flags = reader.integer()
        if function_flags & ~0x8F:
            raise ValueError("unsupported ucode function flags")
        reader.integer(2)  # nargs
        upvalues = reader.integer(2)
        reader.take(8)  # source index and position
        code = reader.vector()
        if function_flags & 8:
            reader.take(reader.integer() * 16)
        functions.append((0 if function_flags & 128 else upvalues, code))
    if reader.offset != len(reader.data):
        raise ValueError("trailing ucode bytecode")
    requirements = set()
    imports: dict[str, set[str]] = {}
    for _, code in functions:
        stream = BytecodeReader(code)
        instructions = []
        while stream.offset < len(stream.data):
            opcode = stream.integer(1)
            if opcode >= len(UCODE_OPCODES) or (version == 2 and opcode == len(UCODE_OPCODES) - 1):
                raise ValueError("unsupported ucode opcode")
            name = UCODE_OPCODES[opcode]
            size = UCODE_OPERANDS.get(name, 0)
            operand = stream.integer(size)
            if name in ("CLFN", "ARFN"):
                if not 1 <= operand <= len(functions):
                    raise ValueError("invalid ucode closure index")
                stream.take(functions[operand - 1][0] * 4)
            elif name == "CALL":
                stream.take(((operand >> 16) & 0x7FFF) * 2)
            elif name == "IMPORT" and operand >> 16 == 0xFFFF:
                stream.take(2 + (operand & 0xFFFF) * 4)
            elif name == "DYNLOAD":
                # Named imports encode their actual exported keys, not local
                # aliases. The module name is the preceding literal LOAD.
                names = [constants[stream.integer()] for _ in range(operand & 0xFFFF)]
                if names:
                    if not instructions or instructions[-1][0] != "LOAD":
                        raise ValueError("unresolved named ucode import")
                    module = constants[instructions[-1][1]]
                    if module is None or any(key is None for key in names):
                        raise ValueError("invalid named ucode import")
                    if not re.fullmatch(rb"[A-Za-z0-9_]+(?:\.[A-Za-z0-9_]+)*", module):
                        raise ValueError("unsupported named native ucode module")
                    imports.setdefault(module.decode("ascii"), set()).update(
                        key.decode("utf-8") for key in names
                    )
            instructions.append((name, operand))
        for i, (name, operand) in enumerate(instructions):
            argument = None
            if name == "LVAR" and constants[operand] == b"require":
                if i + 2 < len(instructions) and instructions[i + 1][0] == "LOAD" and instructions[i + 2] == ("CALL", 1):
                    argument = constants[instructions[i + 1][1]]
                if argument is None:
                    raise ValueError("unresolved global ucode require reference")
            elif name == "STCALL" and operand >> 16 == 40:  # UC_FN_REQUIRE
                if operand & 0xFFFF == 1 and i and instructions[i - 1][0] == "LOAD":
                    argument = constants[instructions[i - 1][1]]
                if argument is None:
                    raise ValueError("unresolved ucode require argument")
            else:
                continue
            if not re.fullmatch(rb"[A-Za-z0-9_]+(?:\.[A-Za-z0-9_]+)*", argument):
                raise ValueError("unsupported ucode module name")
            requirements.add(argument.decode("ascii"))
    return requirements, imports


def wireless_script_closure(
    root: Path, scratch: Path, selected: Iterable[str] = (),
    exports: dict[str, set[str]] | None = None,
) -> tuple[list[dict], list[dict]]:
    """Compile the real wireless ucode graph without running any radio service.

    QEMU's prefix can fall back to host files for missing target absolute
    imports. Observe the actual resolved descriptors, not just the requested
    filenames; after the target executable opens, all compiler inputs must
    belong to the image and only the disposable bytecode output may escape.
    """
    ucode = Path("usr/bin/ucode")
    if not contained_file(root, ucode):
        return [], [{"file": str(ucode), "reason": "missing target compiler"}]
    # The same ELF audit also qualifies smaller signed package subsets.
    # Require the entrypoints of the actual selected script providers, not
    # a full AP service in a root that intentionally contains only iw/ucode.
    database = Path("lib/apk/db/installed")
    if not contained_file(root, database):
        return [], [{"file": str(database), "reason": "missing admitted package inventory"}]
    packages = set(selected)
    packages.update(line[2:] for line in (root / database).read_text().splitlines()
                    if line.startswith("P:"))
    entries = set()
    if "wifi-scripts" in packages:
        entries.update(WIFI_SCRIPT_ENTRYPOINTS)
    if "wpad-basic-mbedtls" in packages:
        entries.update(WPAD_SCRIPT_ENTRYPOINTS)
    # Include additional installed executable wireless scripts, rather than
    # limiting admission to one hard-coded netifd driver or one BSS mode.
    for directory in (Path("lib/netifd/wireless"), Path("lib/wifi")):
        for path in sorted((root / directory).rglob("*")):
            relative = path.relative_to(root)
            if path.is_symlink() and not path.resolve().is_relative_to(root):
                # Do not inspect a host file to decide if it is ucode.
                entries.add(relative)
            elif path.is_file() and contained_file(root, relative):
                with path.open("rb") as stream:
                    first = stream.readline(4096)
                if relative.suffix == ".uc" or (
                    first.startswith(b"#!") and re.search(rb"\bucode(?:\s|$)", first)
                ):
                    entries.add(relative)
    libraries = {
        path.relative_to(root)
        for directory in (WIRELESS_SCRIPT_LIBRARIES, HOSTAP_SCRIPTS)
        for path in (root / directory).rglob("*.uc")
    }
    # The embedded hostapd/supplicant programs are scripts, while common.uc
    # and the wifi.* imports are modules. Compile any unreferenced installed
    # library too, using the target compiler's module mode.
    libraries -= entries
    if not entries and not libraries:
        return [], []
    options = [
        *target_command(root), str(root / ucode),
        "-L", str(root / "usr/share/ucode"),
        "-L", str(root / UCODE_DIRECTORY),
    ]
    records, failures = [], []
    exports = {} if exports is None else dict(exports)
    with tempfile.TemporaryDirectory(prefix="wireless-ucode.", dir=scratch) as name:
        work = Path(name).resolve(strict=True)
        for relative in sorted(entries | libraries):
            record = {"file": str(relative), "kind": "module" if relative in libraries else "script",
                      "sources": [], "dynamic_modules": [], "runtime_modules": [],
                      "named_native_imports": {}}
            records.append(record)
            if not contained_file(root, relative):
                failures.append({"file": str(relative), "reason": "missing or escaping wireless script"})
                continue
            # Let the real compiler resolve imports. Forcing dynlink for
            # every installed module hides missing/escaping module paths.
            flags = ["no-interp"]
            if relative in libraries:
                flags.append("module")
            output = work / "bytecode"
            trace = work / "opened"
            output.unlink(missing_ok=True)
            result = subprocess.run(
                ["strace", "-qq", "-y", "-s", "4096", "-e",
                 "trace=open,openat,openat2,readlink,readlinkat",
                 "-o", str(trace), *options, "-c," + ",".join(flags),
                 "-s", "-o", str(output), str(root / relative)],
                cwd=work, capture_output=True, text=True, timeout=30,
            )
            if result.returncode or result.stderr or not output.is_file() or not output.stat().st_size:
                failures.append({
                    "file": str(relative), "reason": "target wireless script compilation failed",
                    "status": result.returncode, "stderr": result.stderr, "stdout": result.stdout,
                })
                continue
            target_seen = False
            sources = set()
            dynamic_modules = set()
            escaped = set()
            entry_path = (root / relative).resolve(strict=True)
            entry_seen = False
            for line in trace.read_text().splitlines():
                # ucode resolves dynamic imports via realpath(), without
                # opening the ELF at compile time. musl readlink returns
                # EINVAL on an existing non-symlink; successful readlink
                # identifies an existing symlink. Missing candidates return
                # ENOENT and are not dependencies. Follow both the actual
                # path and the final object, including symlink ownership.
                # strace observes the host path used by QEMU, not the
                # guest's requested path, so fallback outside root fails.
                if line.startswith(("readlink(", "readlinkat(")):
                    if entry_seen and re.search(r" = (?:[0-9]+|-1 EINVAL \(Invalid argument\))$", line):
                        resolution = re.match(
                            r'^readlink(?:at\([^,]*, |\()("(?:[^"\\]|\\.)*")', line)
                        if resolution is None:
                            escaped.add(line)
                            continue
                        try:
                            actual = Path(ast.literal_eval(resolution.group(1)))
                        except (ValueError, SyntaxError):
                            escaped.add(line)
                            continue
                        if actual.suffix == ".so":
                            if (not actual.is_relative_to(root) or
                                    not contained_file(root, actual.relative_to(root))):
                                escaped.add(str(actual))
                            else:
                                dynamic_modules.add(str(actual.relative_to(root)))
                    continue
                match = re.search(r" = [0-9]+<([^>]+)>$", line)
                if not match:
                    # An undecoded successful open cannot attest containment.
                    if target_seen and re.search(r" = [0-9]+$", line):
                        escaped.add(line)
                    continue
                actual = Path(match.group(1))
                if actual == (root / ucode).resolve(strict=True):
                    target_seen = True
                if not target_seen:
                    continue
                if actual == output and "O_WRONLY" in line:
                    continue
                if not actual.is_relative_to(root):
                    escaped.add(str(actual))
                    continue
                if actual == entry_path:
                    entry_seen = True
                if entry_seen:
                    sources.add(str(actual.relative_to(root)))
            imports = {}
            try:
                requirements, imports = bytecode_requirements(output.read_bytes())
                for module in sorted(requirements):
                    # Default runtime resolution prefers native extensions.
                    # Require an admitted native provider; do not execute an
                    # arbitrary .uc module or resolve relative to the host.
                    provider = UCODE_DIRECTORY / (module.replace(".", "/") + ".so")
                    if not contained_file(root, provider):
                        raise ValueError(f"unadmitted runtime ucode module: {module}")
                    record["runtime_modules"].append(str(provider))
            except (ValueError, IndexError) as error:
                failures.append({"file": str(relative),
                                 "reason": "unqualified runtime ucode require",
                                 "detail": str(error)})
            # The compiler can emit a named native import without looking
            # at the DSO's exports. Check the real initialized module, using
            # one export inventory per provider in this image.
            for module, names in sorted(imports.items()):
                provider = UCODE_DIRECTORY / (module.replace(".", "/") + ".so")
                provider_name = str(provider)
                record["named_native_imports"][provider_name] = sorted(names)
                if provider_name not in dynamic_modules:
                    failures.append({
                        "file": str(relative), "reason": "native import resolution differs from compiler",
                        "module": provider_name,
                    })
                    continue
                if provider_name not in exports:
                    actual, errors = ucode_module_exports(root, provider)
                    failures.extend(errors)
                    if errors:
                        continue
                    exports[provider_name] = actual
                missing = names - exports[provider_name]
                if missing:
                    failures.append({
                        "file": str(relative), "reason": "missing named native ucode exports",
                        "module": provider_name, "missing": sorted(missing),
                    })
            record["sources"] = sorted(sources)
            record["dynamic_modules"] = sorted(dynamic_modules)
            if escaped or not entry_seen:
                failures.append({
                    "file": str(relative), "reason": "wireless compiler opened unadmitted inputs",
                    "outside": sorted(escaped), "entry_observed": entry_seen,
                })
    return records, failures


def embedded_ucode_scopes(root: Path, scripts: Iterable[dict]) -> tuple[list[dict], list[dict]]:
    """Check native modules in the actual executable embedding the VM.

    The CLI module probe establishes initialization and exports. The wpad
    loader probe additionally resolves the same ELF in its real host process;
    it deliberately does not start hostapd or the supplicant.
    """
    consumers: dict[tuple[Path, Path], dict[str, str]] = {}
    records, failures = [], []
    for script in scripts:
        script_path = Path(script["file"])
        if script_path not in WPAD_SCRIPT_ENTRYPOINTS:
            continue
        executable = Path("usr/sbin") / script_path.stem
        if not contained_file(root, executable):
            failures.append({
                "file": str(executable), "reason": "missing or escaping embedded VM executable",
                "script": str(script_path),
            })
            continue
        owner = (root / executable).resolve().relative_to(root)
        for module in set(script["dynamic_modules"]) | set(script["runtime_modules"]):
            consumers.setdefault((owner, Path(module)), {})[str(executable)] = str(script_path)
    for (owner, module), entrypoints in sorted(consumers.items()):
        record, errors = loader_closure(root, owner, module)
        record["kind"] = "embedded-ucode"
        record["entrypoints"] = [
            {"executable": executable, "script": script}
            for executable, script in sorted(entrypoints.items())
        ]
        records.append(record)
        failures.extend(errors)
    return records, failures


def audit(root: Path, required: set[str], scratch: Path, selected: Iterable[str]) -> dict:
    target_command(root)
    report = {
        "linux_elf_objects": 0, "firmware_elf_objects": 0,
        "dynamic_executables": [], "runtime_plugins": [], "wireless_scripts": [],
        "required_ucode_modules": sorted(required),
        "unexercised_shared_objects": [], "failures": [],
    }
    shared_objects = set()
    for path in sorted(root.rglob("*")):
        if path.is_symlink() or not path.is_file():
            continue
        relative = path.relative_to(root)
        with path.open("rb") as stream:
            header = stream.read(64)
        if header[:4] != b"\x7fELF":
            continue
        # Remoteproc firmware is qualified by its separate exact manifest.
        if relative.is_relative_to("lib/firmware") or relative.is_relative_to("usr/lib/firmware"):
            report["firmware_elf_objects"] += 1
            continue
        report["linux_elf_objects"] += 1
        if (
            len(header) < 64 or header[4:6] != b"\x02\x01"
            or struct.unpack_from("<H", header, 18)[0] != 183
        ):
            report["failures"].append({
                "file": str(relative), "reason": "not little-endian AArch64 ELF",
            })
            continue
        elf_type = struct.unpack_from("<H", header, 16)[0]
        if elf_type not in (2, 3):
            continue
        # Section headers may have been stripped; PT_INTERP is authoritative.
        headers = subprocess.run(
            ["llvm-readelf", "-l", str(path)], capture_output=True, text=True, check=True
        )
        interpreter = re.search(r"Requesting program interpreter: ([^\]]+)", headers.stdout)
        if not interpreter:
            if elf_type == 3 and re.search(r"^\s*DYNAMIC\s", headers.stdout, re.MULTILINE):
                shared_objects.add(relative)
            continue
        if interpreter.group(1) != INTERPRETER:
            report["failures"].append({"file": str(relative), "interpreter": interpreter.group(1)})
            continue
        record, failures = loader_closure(root, relative)
        report["dynamic_executables"].append(record)
        report["failures"].extend(failures)
    if not report["dynamic_executables"]:
        report["failures"].append({"reason": "no dynamic target executables"})
    plugins, failures = runtime_plugins(root, required)
    report["runtime_plugins"] = plugins
    report["failures"].extend(failures)
    exports = {p["file"]: set(p["exports"]) for p in plugins
               if p["kind"] == "ucode" and p.get("initialized")}
    scripts, failures = wireless_script_closure(root, scratch, selected, exports)
    report["wireless_scripts"] = scripts
    report["failures"].extend(failures)
    embedded, failures = embedded_ucode_scopes(root, scripts)
    report["embedded_ucode_scopes"] = embedded
    report["failures"].extend(failures)
    exercised = {
        (root / lib["path"]).resolve().relative_to(root)
        for record in report["dynamic_executables"] + plugins + embedded
        for lib in record["libraries"]
    }
    # An unreferenced DSO can require symbols from its eventual consumer.
    # Do not silently call it qualified or invent an arbitrary consumer.
    report["unexercised_shared_objects"] = sorted(str(path) for path in shared_objects - exercised)
    return report


def package_graph(root: Path, report: dict, apk: Path, repo: Path,
                  identities: Path) -> dict:
    """Bind concrete loader/compiler edges to authenticated APK payload owners.

    The caller has already checked the installed APK identities and signatures
    and hashes the same archives before and after this audit. Only an observed
    loader scope is used for DT_NEEDED resolution; no SONAME-wide host search.
    """
    if report["failures"]:
        raise ValueError("Cannot qualify dependencies of a failed userspace closure")
    root = root.resolve(strict=True)
    ownership: dict[str, set[str]] = {}
    packages = set()
    for line in identities.read_text().splitlines():
        name, version, _ = line.split("\t")
        if name in packages or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.+-]*", name) or not re.fullmatch(
                r"[a-zA-Z0-9][a-zA-Z0-9_.+~:-]*", version):
            raise ValueError("Invalid authenticated APK identity")
        packages.add(name)
        archive = repo / f"{name}-{version}.apk"
        metadata = json.loads(subprocess.check_output(
            [str(apk), "adbdump", "--format", "json", str(archive)], text=True))
        if metadata["info"]["name"] != name or metadata["info"]["version"] != version:
            raise ValueError(f"Wrong authenticated APK metadata: {archive}")
        for directory in metadata["paths"]:
            for entry in directory.get("files", []):
                path = Path(directory.get("name", "")) / entry["name"]
                if path.is_absolute() or ".." in path.parts:
                    raise ValueError(f"Invalid signed APK path: {path}")
                ownership.setdefault(str(path), set()).add(name)

    objects: dict[str, str] = {}
    edges: set[tuple[str, str, str, str, str]] = set()
    needed: dict[str, list[str]] = {}

    def owner(path: str) -> str:
        relative = Path(path)
        if relative.is_absolute() or not contained_file(root, relative):
            raise ValueError(f"Unadmitted userspace object: {path}")
        names = ownership.get(path, set())
        if len(names) != 1:
            raise ValueError(f"No unique signed APK owner: {path}: {sorted(names)}")
        package = next(iter(names))
        objects[path] = package
        return package

    def add(consumer: str, provider: str, kind: str) -> None:
        edges.add((owner(consumer), owner(provider), consumer, provider, kind))

    def resolve(path: str) -> str:
        owner(path)
        actual = str((root / path).resolve(strict=True).relative_to(root))
        if actual != path:
            add(path, actual, "symlink")
        return actual

    for scope in (report["dynamic_executables"] + report["runtime_plugins"] +
                  report["embedded_ucode_scopes"]):
        providers = {}
        for library in scope["libraries"]:
            name, path = library["name"], library["path"]
            if name in providers and providers[name] != path:
                raise ValueError(f"Ambiguous target loader resolution: {name}")
            providers[name] = path
        paths = {scope["file"], scope.get("owner", scope["file"]), *providers.values()}
        for path in sorted(paths):
            actual = resolve(path)
            if actual not in needed:
                dynamic = subprocess.check_output(
                    ["llvm-readelf", "-d", str(root / actual)], text=True)
                needed[actual] = re.findall(r"\(NEEDED\).*?\[([^\]]+)\]", dynamic)
            for dependency in needed[actual]:
                if dependency not in providers:
                    raise ValueError(f"DT_NEEDED {dependency} not resolved in {scope['file']}: {actual}")
                provider = providers[dependency]
                add(actual, provider, "elf")
                resolve(provider)
    for scope in report["embedded_ucode_scopes"]:
        for entry in scope["entrypoints"]:
            executable = entry["executable"]
            if resolve(executable) != scope["owner"]:
                raise ValueError(f"Embedded VM executable differs from loader scope: {executable}")
            add(executable, entry["script"], "embedded-ucode-script")
    for script in report["wireless_scripts"]:
        for source in script["sources"]:
            add(script["file"], source, "script")
        for module in script["dynamic_modules"]:
            add(script["file"], module, "ucode-import")
            resolve(module)
        for module in script["runtime_modules"]:
            add(script["file"], module, "ucode-require")
            resolve(module)

    # OpenWrt's libgcc is a constituent of the essential C runtime; its
    # package does not independently select libc. Seed the actual libc
    # provider, including its real APK dependencies, in each userspace solve.
    # This is not a blanket image package set and cannot hide Wi-Fi imports.
    runtime = owner(str(LOADER_PATH))
    return {
        "owners": sorted(set(objects.values())),
        "baseline": [runtime],
        "objects": [{"file": path, "package": package}
                    for path, package in sorted(objects.items())],
        "edges": [{"consumer": consumer, "provider": provider,
                   "file": file, "dependency": dependency, "kind": kind}
                  for consumer, provider, file, dependency, kind in sorted(edges)],
        "unexercised_shared_objects": report["unexercised_shared_objects"],
    }


def main() -> int:
    import sys
    if len(sys.argv) > 1 and sys.argv[1] == "package-graph":
        parser = argparse.ArgumentParser(description="Build the exact signed userspace package graph")
        for arg in ("root", "closure", "apk", "repository", "identities", "report"):
            parser.add_argument(arg, type=Path)
        args = parser.parse_args(sys.argv[2:])
        graph = package_graph(args.root, json.loads(args.closure.read_text()),
                              args.apk, args.repository, args.identities)
        args.report.write_text(json.dumps(graph, indent=2) + "\n")
        return 0
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    parser.add_argument("selected_packages", type=Path)
    parser.add_argument("report", type=Path)
    args = parser.parse_args()
    selected = args.selected_packages.read_text().splitlines()
    required = required_ucode_modules(selected)
    report = audit(args.root.resolve(strict=True), required,
                   args.report.parent.resolve(strict=True), selected)
    args.report.write_text(json.dumps(report, indent=2) + "\n")
    print(
        f"{report['linux_elf_objects']} Linux ELF objects, "
        f"{report['firmware_elf_objects']} firmware ELF objects, "
        f"{len(report['dynamic_executables'])} dynamic executables, "
        f"{len(report['runtime_plugins'])} runtime extensions, "
        f"{len(report['wireless_scripts'])} wireless scripts/modules, "
        f"{len(report['embedded_ucode_scopes'])} embedded VM loader scopes, "
        f"{len(report['unexercised_shared_objects'])} unexercised shared objects, "
        f"{len(report['failures'])} failures"
    )
    for failure in report["failures"]:
        print(json.dumps(failure))
    return bool(report["failures"])


if __name__ == "__main__":
    raise SystemExit(main())
