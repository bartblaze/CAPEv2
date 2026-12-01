# Copyright (C) 2026 CAPE contributors
# This file is part of CAPE Sandbox - https://github.com/kevoreilly/CAPEv2

import logging
import os

from lib.common.abstracts import Package
from lib.common.constants import OPT_ARGUMENTS
from lib.common.exceptions import CuckooPackageError

from modules.packages.nodejs import setup_node_environment

log = logging.getLogger(__name__)


class JSC(Package):
    """Package for executing compiled V8 .jsc files with Node.js and an optional loader."""

    PATHS = [
        ("ProgramFiles", "nodejs", "node.exe"),
        ("ProgramFiles(x86)", "nodejs", "node.exe"),
        ("LOCALAPPDATA", "Programs", "NodeJS", "node.exe"),
        ("SystemDrive", "nodejs", "node.exe"),
    ]

    summary = "Executes a .jsc sample using Node.js."
    description = (
        "Uses node.exe to execute a JSC sample. Set the 'loader' option to a "
        "Node.js loader script that accepts the JSC path as its argument. Plain "
        "Node.js execution is only suitable for JSC formats that can be loaded "
        "by the selected Node.js runtime."
    )
    option_names = ("loader", OPT_ARGUMENTS)

    def start(self, path):
        if os.path.splitext(path)[-1].lower() != ".jsc":
            os.rename(path, f"{path}.jsc")
            path = f"{path}.jsc"

        loader = str(self.options.get("loader", "")).strip()
        arguments = str(self.options.get(OPT_ARGUMENTS, "")).strip()

        binary = None
        if os.path.exists(os.path.join("extras", "nodejs.zip")):
            custom_bin, error = setup_node_environment()
            if custom_bin:
                binary = custom_bin
                log.info("Using Custom Node.js: %s", binary)
            else:
                log.error("Failed to setup Custom Node: %s", error)

        if not binary:
            try:
                binary = self.get_path("node.exe")
            except CuckooPackageError:
                binary = None

        if not binary:
            raise CuckooPackageError("Node.js executable not found in custom bundle or system paths.")

        if loader:
            if not os.path.isabs(loader):
                loader_candidate = os.path.abspath(loader)
                if not os.path.isfile(loader_candidate):
                    loader_candidate = os.path.abspath(os.path.join(os.path.dirname(path), loader))
                if os.path.isfile(loader_candidate):
                    loader = loader_candidate
            node_args = f'"{loader}" "{path}"'
        else:
            node_args = f'"{path}"'

        if arguments:
            node_args += f" {arguments}"

        return self.execute(binary, node_args, path)
