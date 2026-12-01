import logging
import os
import shutil
import subprocess
import tempfile

from lib.cuckoo.common.abstracts import Processing

log = logging.getLogger(__name__)


class JSC(Processing):
    """Static JSC pipeline: optional Brotli decompression, matching V8 disassembly, View8, and JSCeal deobfuscation."""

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
        if configured:
            if os.path.isabs(configured) and os.path.isfile(configured):
                return configured
            found = shutil.which(configured)
            if found:
                return found
        if default:
            found = shutil.which(default)
            if found:
                return found
        return ""

    def _run(self, command, cwd, timeout):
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

    def run(self):
        package = self._package_name((self.results or {}).get("info", {}).get("package", ""))
        target_name = str((self.results or {}).get("target", {}).get("file", {}).get("name", "") or "")

        if package not in ("jsc", "nodejs"):
            return {}
        if not target_name.lower().endswith(".jsc") and not str(self.file_path).lower().endswith(".jsc"):
            return {}

        timeout = int(self.options.get("timeout", 180) or 180)
        max_file_size = int(self.options.get("max_file_size", 100) or 100)
        max_output_chars = int(self.options.get("max_output_chars", 2000000) or 2000000)

        try:
            if os.path.getsize(self.file_path) > max_file_size * 1024 * 1024:
                result = {"status": "skipped", "reason": f"file exceeds max_file_size ({max_file_size} MB)"}
                self.results.setdefault("target", {}).setdefault("file", {})["jsc"] = result
                return result
        except OSError:
            result = {"status": "error", "reason": "input file is unavailable"}
            self.results.setdefault("target", {}).setdefault("file", {})["jsc"] = result
            return result

        stages = {}
        working = tempfile.mkdtemp(prefix="cape-jsc-")
        try:
            working_input = os.path.join(working, os.path.basename(self.file_path))
            shutil.copy2(self.file_path, working_input)

            current = working_input
            method = str(self.options.get("decompress_method", "auto")).strip().lower()
            brotli = self._resolve_binary(self.options.get("brotli_binary", "brotli"), "brotli")
            node = self._resolve_binary(self.options.get("node_binary", "node"), "node")
            node_helper = str(self.options.get("node_brotli_helper", "")).strip()

            decompressed = False
            if method in ("auto", "brotli") and brotli:
                brotli_output = os.path.join(working, "decompressed.jsc")
                rc, out, err = self._run([brotli, "-d", current, "-o", brotli_output], working, timeout)
                if rc == 0 and os.path.isfile(brotli_output):
                    current = brotli_output
                    decompressed = True
                    stages["brotli"] = {"status": "ok", "method": "brotli", "output_bytes": os.path.getsize(current)}
                else:
                    stages["brotli"] = {"status": "failed", "stderr": (err or out)[-4000:]}

            if not decompressed and method in ("auto", "node") and node and node_helper:
                node_helper = os.path.abspath(node_helper)
                if os.path.isfile(node_helper):
                    rc, out, err = self._run([node, node_helper, current], working, timeout)
                    node_output = current + ".decompressed.jsc"
                    if rc == 0 and os.path.isfile(node_output):
                        current = node_output
                        decompressed = True
                        stages["brotli"] = {"status": "ok", "method": "node", "output_bytes": os.path.getsize(current)}
                    else:
                        stages["brotli"] = {"status": "failed", "stderr": (err or out)[-4000:]}

            v8dasm = self._resolve_binary(self.options.get("v8dasm_binary", ""))
            disasm_path = os.path.join(working, "sample.jsc.disasm.txt")
            if not v8dasm:
                stages["disassembly"] = {"status": "disabled", "reason": "a matching v8dasm_binary is not configured"}
                result = {"status": "partial", "stages": stages}
                self.results.setdefault("target", {}).setdefault("file", {})["jsc"] = result
                return result

            output_arg = str(self.options.get("v8dasm_output_arg", "no")).strip().lower()
            if output_arg in ("yes", "true", "1", "on"):
                rc, out, err = self._run([v8dasm, current, disasm_path], working, timeout)
                disasm_ok = rc == 0 and os.path.isfile(disasm_path)
                disasm_text = err or out
            else:
                rc, out, err = self._run([v8dasm, current], working, timeout)
                disasm_ok = rc == 0 and bool(out)
                disasm_text = err or ""
                if disasm_ok:
                    with open(disasm_path, "w", encoding="utf-8", errors="replace") as handle:
                        handle.write(out)

            if not disasm_ok:
                stages["disassembly"] = {"status": "failed", "stderr": disasm_text[-4000:]}
                result = {"status": "partial", "stages": stages}
                self.results.setdefault("target", {}).setdefault("file", {})["jsc"] = result
                return result
            stages["disassembly"] = {"status": "ok", "bytes": os.path.getsize(disasm_path)}

            view8 = str(self.options.get("view8_script", "")).strip()
            python = self._resolve_binary(self.options.get("python_binary", "python3"), "python3")
            if not view8 or not os.path.isfile(view8) or not python:
                stages["view8"] = {"status": "disabled", "reason": "view8_script or Python is not configured"}
                result = {"status": "partial", "stages": stages}
                self.results.setdefault("target", {}).setdefault("file", {})["jsc"] = result
                return result

            decompiled_path = os.path.join(working, "sample.dec.txt")
            serialized_path = ""
            command = [python, view8, "--input_format", "disassembled", "--inp", disasm_path, "--out", decompiled_path,
                       "--export_format", "decompiled", "serialized"]
            if str(self.options.get("normalize", "yes")).strip().lower() in ("yes", "true", "1", "on"):
                command.append("--normalize")

            rc, out, err = self._run(command, working, timeout)
            for candidate in (os.path.join(working, "sample.dec.pkl"), decompiled_path + ".pkl"):
                if os.path.isfile(candidate):
                    serialized_path = candidate
                    break

            if rc != 0 or not os.path.isfile(decompiled_path):
                stages["view8"] = {"status": "failed", "stderr": (err or out)[-4000:]}
                result = {"status": "partial", "stages": stages}
                self.results.setdefault("target", {}).setdefault("file", {})["jsc"] = result
                return result

            stages["view8"] = {"status": "ok", "bytes": os.path.getsize(decompiled_path), "serialized": bool(serialized_path)}

            final_text_path = decompiled_path
            deobfuscated_path = os.path.join(working, "sample.deobf.txt")
            deobf_script = str(self.options.get("jsc_deobfuscator_script", "")).strip()

            if deobf_script and os.path.isfile(deobf_script) and serialized_path:
                deobf_command = [python, deobf_script, "--inp", serialized_path, "--out", deobfuscated_path,
                                 "--export_format", "decompiled", "serialized"]
                rc, out, err = self._run(deobf_command, working, timeout)
                if rc == 0 and os.path.isfile(deobfuscated_path):
                    final_text_path = deobfuscated_path
                    stages["jsc_deobfuscator"] = {"status": "ok", "bytes": os.path.getsize(deobfuscated_path)}
                else:
                    stages["jsc_deobfuscator"] = {"status": "failed", "stderr": (err or out)[-4000:]}
            else:
                stages["jsc_deobfuscator"] = {"status": "disabled", "reason": "jsc_deobfuscator_script or View8 serialized output is unavailable"}

            with open(final_text_path, "r", encoding="utf-8", errors="replace") as handle:
                text = handle.read(max_output_chars + 1)
            truncated = len(text) > max_output_chars
            if truncated:
                text = text[:max_output_chars]

            result = {
                "status": "ok",
                "stages": stages,
                "decompiled": text,
                "truncated": truncated,
                "source": "view8" if final_text_path == decompiled_path else "jsc_deobfuscator",
                "license_notice": "View8 and JSC Deobfuscator are external tools and are not redistributed with this module.",
            }
            self.results.setdefault("target", {}).setdefault("file", {})["jsc"] = result
            return result
        finally:
            shutil.rmtree(working, ignore_errors=True)
