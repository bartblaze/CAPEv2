    * ``js_antivm``: used to run and analyze **JavaScript and JScript Encoded files** via ``wscript.exe``.

        *NB*: This package opens 20 Calculator windows prior to execution, to prevent certain anti-vm techniques.

        **Options**:
            * ``free``: *[yes/no]* if enabled, no behavioral logs will be produced and the malware will be executed freely.

    * ``js``: used to run and analyze **JavaScript and JScript Encoded files** via ``wscript.exe``.

        *NB*: This package opens 20 Calculator windows prior to .jse execution, to prevent certain anti-vm techniques.

        **Options**:
            * ``free``: *[yes/no]* if enabled, no behavioral logs will be produced and the malware will be executed freely.

    * ``jsc``: used to run and analyze **compiled V8 JavaScript code-cache (.jsc) files** via ``node.exe``.

        This package is intended for samples with a loader or runtime-specific entry point. Ordinary V8
        code caches are version-specific and do not necessarily run by passing the `.jsc` path directly to Node.

        **Options**:
            * ``loader``: optional path to a Node.js loader script that accepts the `.jsc` path as its argument.
            * ``arguments``: optional command-line arguments appended after the JSC or loader invocation.
