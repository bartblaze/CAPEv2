    def test_choose_package_jsc(self):
        test = analyzer.Analyzer()
        test.config = MagicMock()
        test.options = MagicMock()
        test.config.package = "jsc"
        pkg_name, pkg_class = test.choose_package()
        self.assertEqual("modules.packages.jsc", pkg_name)
        self.assertEqual(pkg_class.__class__.__name__, "JSC")
