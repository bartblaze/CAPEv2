# JSC processing unit tests

import os
import tempfile
import unittest

from lib.cuckoo.common.abstracts import Processing


class TestJSCProcessing(unittest.TestCase):
    def test_branch_has_static_jsc_module(self):
        module_path = os.path.join(os.path.dirname(os.path.dirname(__file__)), "modules", "processing", "jsc.py")
        self.assertTrue(os.path.isfile(module_path))

    def test_jsc_module_inherits_processing_and_has_key(self):
        from modules.processing.jsc import JSC

        self.assertTrue(issubclass(JSC, Processing))
        module = JSC({})
        self.assertTrue(hasattr(module, "key"))

    def test_package_documentation_exists(self):
        package_doc = os.path.join(
            os.path.dirname(os.path.dirname(__file__)),
            "docs",
            "book",
            "src",
            "usage",
            "packages.rst",
        )
        self.assertTrue(os.path.isfile(package_doc))
        with open(package_doc, "r", encoding="utf-8") as doc:
            content = doc.read()
        self.assertIn("``jsc``", content)


if __name__ == "__main__":
    unittest.main()
