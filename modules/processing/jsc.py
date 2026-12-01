import logging
import os
import shutil
import subprocess
import tempfile

from lib.cuckoo.common.abstracts import Processing

log = logging.getLogger(__name__)


class JSC(Processing):
    """Optionally decompress, disassemble and decompile V8 JSC artifacts."""

    order = 2

    def __init__(self, results=None):
        super().__init__(results)
        self.key = "jsc"

    @staticmethod
    def _package_name(value):
        if isinstance(value, dict):
            return str(value.get("name", "")).lower()
        return str(value or "").lower()

    def _resolve_binary(self, configured, default=None):
        configured = str(configured or "").strip()
        if configured and os.path.isfile(configured):
            return configured
        if configured and (found := shutil.which(configured)):
            return found
        if default:
            return shutil.which(default) or ""
        return ""

    @staticmethod
    def _run(command, cwd, timeout):
        try:
            completed = subprocess.run(
                command,
                cwd=cwd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=timeout,
                stdin=subprocess.DEVNULL,
                text=True,
                errors="replace",
                check=False,
            )
            return completed.returncode, completed.stdout, completed.stderr
        except subprocess.TimeoutExpired as exc:
            stdout = exc.stdout
            if isinstance(stdout, bytes):
                stdout = stdout.decode("utf-8", errors="replace")
            return -1, stdout or "", f"Timed out after {timeout}s"
        except OSError as exc:
            return -1, "", str(exc)

    def _store_result(self, result):
        target = self.results.setdefault("target", {})
        file_info = target.setdefault("file", {})
        file_info["jsc"] = result
        if result.get("decompiled"):
            # Reuse CAPE's existing escaped decoded-text panel.
            file_info["decoded_files"] = result["decompiled"]
            file_info["decoded_files_tool"] = "View8 JSC pseudocode"
        return result

    def run(self):
        package = self._package_name((self.results or {}).get("info", {}).get("package", ""))
        target_name = str((self.results or {}).get("target", {}).get("file", {}).get("name", "") or "")
        if package not in ("jsc", "nodejs"):
            return {}
        if not target_name.lower().endswith(".jsc") and not str(self.file_path).lower().endswith(".jsc"):
            return {}

        timeout = max(int(self.options.get("timeout", 180) or 180), 1)
        max_file_size = max(int(self.options.get("max_file_size", 100) or 100), 0)
        max_output_chars = max(int(self.options.get("max_output_chars", 2000000) or 2000000), 0)
        try:
            input_size = os.path.getsize(self.file_path)
        except OSError:
            return self._store_result({"status": "error", "reason": "input file is unavailable"})
        if max_file_size and input_size > max_file_size * 1024 * 1024:
            return self._store_result({"status": "skipped", "reason": f"file exceeds max_file_size ({max_file_size} MB)"})

        stages = {}
        working = tempfile.mkdtemp(prefix="cape-jsc-")
        try:
            current = os.path.join(working, os.path.basename(self.file_path))
            shutil.copy2(self.file_path, current)
            method = str(self.options.get("decompress_method", "auto")).strip().lower()
            if method not in ("auto", "brotli", "node", "off"):
                return self._store_result({"status": "error", "reason": f"unsupported decompress_method: {method}"})

            brotli = self._resolve_binary(self.options.get("brotli_binary", "brotli"), "brotli")
            node = self._resolve_binary(self.options.get("node_binary", "node"), "node")
            node_helper = str(self.options.get("node_brotli_helper", "")).strip()
            decompressed_path = os.path.join(working, "decompressed.jsc")

            if method in ("auto", "brotli") and brotli:
                rc, out, err = self._run([brotli, "-d", current, "-o", decompressed_path], working, timeout)
                if rc == 0 and os.path.isfile(decompressed_path):
                    current = decompressed_path
                    stages["brotli"] = {"status": "ok", "method": "brotli", "output_bytes": os.path.getsize(current)}
                else:
                    stages["brotli"] = {"status": "not-compressed-or-failed", "stderr": (err or out)[-2000:]}

            if "brotli" not in stages and method in ("auto", "node") and node and node_helper:
                node_helper = os.path.abspath(node_helper)
                if os.path.isfile(node_helper):
                    rc, out, err = self._run([node, node_helper, current], working, timeout)
                    node_output = current + ".decompressed.jsc"
                    if rc == 0 and os.path.isfile(node_output):
                        current = node_output
                        stages["brotli"] = {"status": "ok", "method": "node", "output_bytes": os.path.getsize(current)}
                    else:
                        stages["brotli"] = {"status": "not-compressed-or-failed", "stderr": (err or out)[-2000:]}

            # Bound decompression expansion before handing output to V8 disassembler.
            if max_file_size and os.path.getsize(current) > max_file_size * 1024 * 1024:
                return self._store_result({"status": "skipped", "reason": f"decompressed file exceeds max_file_size ({max_file_size} MB)", "stages": stages})

            v8dasm = self._resolve_binary(self.options.get("v8dasm_binary", ""))
            if not v8dasm:
                stages["disassembly"] = {"status": "disabled", "reason": "matching v8dasm_binary is not configured"}
                return self._store_result({"status": "partial", "stages": stages})

            disasm_path = os.path.join(working, "sample.jsc.disasm.txt")
            output_arg = str(self.options.get("v8dasm_output_arg", "no")).strip().lower() in ("yes", "true", "1", "on")
            command = [v8dasm, current, disasm_path] if output_arg else [v8dasm, current]
            rc, out, err = self._run(command, working, timeout)
            if not output_arg and rc == 0 and out:
                with open(disasm_path, "w", encoding="utf-8", errors="replace") as handle:
                    handle.write(out)
            if rc != 0 or not os.path.isfile(disasm_path):
                stages["disassembly"] = {"status": "failed", "stderr": (err or out)[-2000:]}
                return self._store_result({"status": "partial", "stages": stages})
            stages["disassembly"] = {"status": "ok", "bytes": os.path.getsize(disasm_path)}

            view8 = str(self.options.get("view8_script", "")).strip()
            python = self._resolve_binary(self.options.get("python_binary", "python3"), "python3")
            if not view8 or not os.path.isfile(view8) or not python:
                stages["view8"] = {"status": "disabled", "reason": "view8_script or Python is not configured"}
                return self._store_result({"status": "partial", "stages": stages})

            decompiled_path = os.path.join(working, "sample.dec.txt")
            command = [python, view8, "--input_format", "disassembled", "--inp", disasm_path,
                       "--out", decompiled_path, "--export_format", "decompiled", "serialized"]
            if str(self.options.get("normalize", "yes")).strip().lower() in ("yes", "true", "1", "on"):
                command.append("--normalize")
            rc, out, err = self._run(command, working, timeout)
            serialized_path = next(
                (candidate for candidate in (os.path.join(working, "sample.dec.pkl"), decompiled_path + ".pkl") if os.path.isfile(candidate)),
                "",
            )
            if rc != 0 or not os.path.isfile(decompiled_path):
                stages["view8"] = {"status": "failed", "stderr": (err or out)[-2000:]}
                return self._store_result({"status": "partial", "stages": stages})
            stages["view8"] = {"status": "ok", "bytes": os.path.getsize(decompiled_path), "serialized": bool(serialized_path)}

            final_text_path = decompiled_path
            deobf_script = str(self.options.get("jsc_deobfuscator_script", "")).strip()
            if deobf_script and os.path.isfile(deobf_script) and serialized_path:
                deobfuscated_path = os.path.join(working, "sample.deobf.txt")
                command = [python, deobf_script, "--inp", serialized_path, "--out", deobfuscated_path,
                           "--export_format", "decompiled", "serialized"]
                rc, out, err = self._run(command, working, timeout)
                if rc == 0 and os.path.isfile(deobfuscated_path):
                    final_text_path = deobfuscated_path
                    stages["jsc_deobfuscator"] = {"status": "ok", "bytes": os.path.getsize(deobfuscated_path)}
                else:
                    stages["jsc_deobfuscator"] = {"status": "failed", "stderr": (err or out)[-2000:]}
            else:
                stages["jsc_deobfuscator"] = {"status": "disabled", "reason": "script path or View8 serialized output unavailable"}

            with open(final_text_path, "r", encoding="utf-8", errors="replace") as handle:
                text = handle.read(max_output_chars + 1)
            truncated = len(text) > max_output_chars
            if truncated:
                text = text[:max_output_chars]

            return self._store_result({
                "status": "ok",
                "stages": stages,
                "decompiled": text,
                "truncated": truncated,
                "source": "view8" if final_text_path == decompiled_path else "jsc_deobfuscator",
                "license_notice": "View8 and JSC Deobfuscator are external tools and are not redistributed with this module.",
            })
        finally:
            shutil.rmtree(working, ignore_errors=True)
