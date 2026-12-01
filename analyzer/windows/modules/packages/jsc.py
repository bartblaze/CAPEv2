# Copyright (C) 2026 CAPE contributors
# This file is part of CAPE Sandbox - https://github.com/kevoreilly/CAPEv2

import logging
import os
import shlex
import shutil
import subprocess

from lib.common.abstracts import Package
from lib.common.constants import OPT_ARGUMENTS
from lib.common.exceptions import CuckooPackageError

from modules.packages.nodejs import NODE_ZIP_NAME, setup_node_environment

log = logging.getLogger(__name__)


class JSC(Package):
    """Run a .jsc sample with Node.js, optionally through a sample-compatible loader."""

    PATHS = [
        ("ProgramFiles", "nodejs", "node.exe"),
        ("ProgramFiles(x86)", "nodejs", "node.exe"),
        ("LOCALAPPDATA", "Programs", "NodeJS", "node.exe"),
        ("SystemDrive", "nodejs", "node.exe"),
    ]

    summary = "Executes a .jsc sample using Node.js."
    description = (
        "Uses node.exe to run a .jsc file. Most V8 code-cache files require a "
        "loader compatible with the sample's format and V8 version; passing a "
        "code cache directly to Node.js is not generally sufficient."
    )
    option_names = ("loader", OPT_ARGUMENTS)

    def start(self, path):
        if os.path.splitext(path)[-1].lower() != ".jsc":
            os.rename(path, f"{path}.jsc")
            path = f"{path}.jsc"

        loader = str(self.options.get("loader", "")).strip()
        arguments = shlex.split(str(self.options.get(OPT_ARGUMENTS, "") or ""), posix=False)

        binary = None
        if os.path.exists(os.path.join("extras", NODE_ZIP_NAME)):
            custom_bin, error = setup_node_environment()
            if custom_bin:
                binary = custom_bin
                log.info("Using Custom Node.js: %s", binary)
            else:
                log.warning("Failed to set up Custom Node.js: %s", error)

        if not binary:
            try:
                binary = self.get_path("node.exe")
            except CuckooPackageError as exc:
                raise CuckooPackageError("Node.js executable not found in custom bundle or system paths.") from exc

        argv = [binary]
        if loader:
            if not os.path.isabs(loader):
                candidates = (os.path.abspath(loader), os.path.abspath(os.path.join(os.path.dirname(path), loader)))
                loader = next((candidate for candidate in candidates if os.path.isfile(candidate)), loader)
            argv.extend((loader, path))
        else:
            argv.append(path)
        argv.extend(arguments)

        return self.execute(binary, subprocess.list2cmdline(argv[1:]), path)
