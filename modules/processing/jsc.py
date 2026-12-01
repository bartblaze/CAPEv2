import logging
import os
import shutil
import subprocess
import tempfile

from lib.cuckoo.common.abstracts import Processing

log = logging.getLogger(__name__) 


class JSC(Processing):
    """Static JSC pipeline: optional decompression, matching disassembly, View8, and JSCeal deobfuscation."""

    def __init__(self, results=None):
        super().__init__(results)
        self.key = "jsc"

    @staticmethod
    def _package_name(value):
        if isinstance(value, dict):
            return str(value.get("name", "")).lower()
        return str(value or "").lower()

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
            return -1, exc.stdout or "", f"Timed out after {timeout}s"
        except OSError as exc:
            return -1, "", str(exc)

    def run(self):
        package = self._package_name((self.results or {}).get("info", {}).get("package", ""))
        target_name = str((self.results or {}).get("target", {}).get("file", {}).get("name", "") or "")

        # This module is deliberately gated: ordinary .js and .nodejs samples do not run it.
        if package not in ("jsc", "nodejs"):
            return {}
        if not target_name.lower().endswith(".jsc") and not str(self.file_path).lower().endswith(".jsc"):
            return {}

        timeout = int(self.options.get("timeout", 180) or 180)
        max_file_size = int(self.options.get("max_file_size", 100) or 100)
        max_output_chars = int(self.options.get("max_output_chars", 2000000) or 2000000)

        try:
            if os.path.getsize(self.file_path) > max_file_size * 1024 * 1024:
                return {"status": "skipped", "reason": f"file exceeds max_file_size ({max_file_size} MB)"}
        except OSError:
            return {"status": "error", "reason": "input file is unavailable"}

        stages = {}
        working = tempfile.mkdtemp(prefix="cape-jsc-")
        try:
            working_input = os.path.join(working, os.path.basename(self.file_path))
            shutil.copy2(self.file_path, working_input)

            current = working_input
            method = str(self.options.get("decompress_method", "auto")).strip().lower()
            brotli = str(self.options.get("brotli_binary", "")).strip()
            node = str(self.options.get("node_binary", "node")).strip() or "node"
            node_helper = str(self.options.get("node_brotli_helper", "")).strip()

            decompressed = False
            if method in ("auto", "brotli") and brotli:
                brotli_output = os.path.join(working, "decompressed.jsc")
                brotli_found = os.path.isfile(brotli) or shutil.which(brotli)
                if brotli_found:
                    rc, out, err = self._run([brotli, "-d", current, "-o", brotli_output], working, timeout)
                    if rc == 0 and os.path.isfile(brotli_output):
                        current = brotli_output
                        decompressed = True
                        stages["brotli"] = {"status": "ok", "method": "brotli", "output_bytes": os.path.getsize(current)}
                    else:
                        stages["brotli"] = {"status": "failed", "stderr": (err or out)[-4000:]}

            if not decompressed and method in ("auto", "node") and node_helper and os.path.isfile(node_helper):
                rc, out, err = self._run([node, node_helper, current], working, timeout)
                node_output = current + ".decompressed.jsc"
                if rc == 0 and os.path.isfile(node_output):
                    current = node_output
                    stages["brotli"] = {"status": "ok", "method": "node", "output_bytes": os.path.getsize(current)}
                else:
                    stages["brotli"] = {"status": "failed", "stderr": (err or out)[-4000:]}

            v8dasm = str(self.options.get("v8dasm_binary", "")).strip()
            disasm_path = os.path.join(working, "sample.jsc.disasm.txt")
            if not v8dasm:
                stages["disassembly"] = {"status": "disabled", "reason": "v8dasm_binary is not configured"}
            elif not (os.path.isfile(v8dasm) or shutil.which(v8dasm)):
                stages["disassembly"] = {"status": "missing", "reason": "matching V8 disassembler was not found"}
            else:
                if str(self.options.get("v8dasm_output_arg", "no")).strip().lower() in ("yes", "true", "1", "on"):
                    rc, out, err = self._run([v8dasm, current, disasm_path], working, timeout)
                    if rc == 0 and os.path.isfile(disasm_path):
                        disasm_ok = True
                        disasm_text = ""
                    else:
                        disasm_ok = False
                        disasm_text = err or out
                else:
                    rc, out, err = self._run([v8dasm, current], working, timeout)
                    disasm_ok = rc == 0 and bool(out)
                    disasm_text = err or ""
                    if disasm_ok:
                        with open(disasm_path, "w", encoding="utf-8", errors="replace") as handle:
                            handle.write(out)

                if disasm_ok:
                    stages["disassembly"] = {"status": "ok", "bytes": os.path.getsize(disasm_path)}
                else:
                    stages["disassembly"] = {"status": "failed", "stderr": disasm_text[-4000:]}
                    return {"status": "partial", "stages": stages}

            view8 = str(self.options.get("view8_script", "")).strip()
            python = str(self.options.get("python_binary", "python3")).strip() or "python3"
            decompiled_path = os.path.join(working, "sample.dec.txt")
            serialized_path = ""

            if not view8 or not os.path.isfile(view8):
                stages["view8"] = {"status": "disabled", "reason": "view8_script is not configured"}
                return {"status": "partial", "stages": stages}

            command = [
                python,
                view8,
                "--input_format",
                "disassembled",
                "--inp",
                disasm_path,
                "--out",
                decompiled_path,
                "--export_format",
                "decompiled",
                "serialized",
            ]
            if str(self.options.get("normalize", "yes")).strip().lower() in ("yes", "true", "1", "on"):
                command.append("--normalize")

            rc, out, err = self._run(command, working, timeout)
            candidates = [
                os.path.join(working, "sample.dec.pkl"),
                decompiled_path + ".pkl",
            ]
            for candidate in candidates:
                if os.path.isfile(candidate):
                    serialized_path = candidate
                    break

            if rc == 0 and os.path.isfile(decompiled_path):
                stages["view8"] = {
                    "status": "ok",
                    "bytes": os.path.getsize(decompiled_path),
                    "serialized": bool(serialized_path),
                }
            else:
                stages["view8"] = {"status": "failed", "stderr": (err or out)[-4000:]}
                return {"status": "partial", "stages": stages}

            deobfuscated_path = os.path.join(working, "sample.deobf.txt")
            deobf_script = str(self.options.get("jsc_deobfuscator_script", "")).strip()
            final_text_path = decompiled_path

            if deobf_script and os.path.isfile(deobf_script) and serialized_path:
                command = [
                    python,
                    deobf_script,
                    "--inp",
                    serialized_path,
                    "--out",
                    deobfuscated_path,
                    "--export_format",
                    "decompiled",
                    "serialized",
                ]
                rc, out, err = self._run(command, working, timeout)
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

            return {
                "status": "ok",
                "stages": stages,
                "decompiled": text,
                "truncated": truncated,
                "source": "view8" if final_text_path == decompiled_path else "jsc_deobfuscator",
                "license_notice": "View8 and JSC Deobfuscator are external tools and are not redistributed with this module.",
            }
        finally:
            shutil.rmtree(working, ignore_errors=True)
