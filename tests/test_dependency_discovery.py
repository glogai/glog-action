"""Unit tests for the manifest parsers in dependency_discovery.py.

The parsers feed the SCA path: each turns one manifest into (ecosystem, name, version)
dependencies. They had no tests, yet they carry a real safety concern -- a line parser
over requirements.txt or go.mod must not treat ordinary source code as a dependency, and a
version it cannot pin must resolve later rather than be invented. These pin the common
ecosystems and that source-code-rejection guard.
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import dependency_discovery as dd  # noqa: E402


def _names(deps):
    return {d.name for d in deps}


def _by_name(deps):
    return {d.name: d.version for d in deps}


class RequirementsParserTests(unittest.TestCase):
    def test_pinned_and_unpinned_requirements(self):
        deps = _by_name(dd._parse_requirements("flask==2.0.1\nrequests>=2.0\n"))
        self.assertEqual(deps["flask"], "2.0.1")
        self.assertEqual(deps["requests"], "")   # a range resolves to latest later

    def test_comments_markers_and_includes_are_ignored(self):
        text = "flask==2.0.1  # web\n-r base.txt\ndjango==4.2 ; python_version >= '3.8'\n"
        deps = _by_name(dd._parse_requirements(text))
        self.assertEqual(deps.get("flask"), "2.0.1")
        self.assertEqual(deps.get("django"), "4.2")
        self.assertNotIn("base.txt", deps)

    def test_source_code_lines_are_not_treated_as_dependencies(self):
        # The guard: import statements and assignments are not requirements.
        text = "import os\nfrom sys import path\nDEBUG = True\nfoo.bar()\nrequests==2.31.0\n"
        deps = _names(dd._parse_requirements(text))
        self.assertEqual(deps, {"requests"})

    def test_extras_are_allowed_but_the_extra_is_dropped_from_the_name(self):
        deps = _by_name(dd._parse_requirements("celery[redis]==5.3.0\n"))
        self.assertEqual(deps.get("celery"), "5.3.0")


class PackageJsonParserTests(unittest.TestCase):
    def test_exact_versions_pin_ranges_resolve_later(self):
        text = '{"dependencies": {"react": "18.2.0", "lodash": "^4.17.0"}}'
        deps = _by_name(dd._parse_package_json(text))
        self.assertEqual(deps["react"], "18.2.0")
        self.assertEqual(deps["lodash"], "")

    def test_dev_and_optional_sections_are_included(self):
        text = '{"devDependencies": {"vitest": "1.0.0"}, "optionalDependencies": {"fsevents": "2.3.3"}}'
        self.assertEqual(_names(dd._parse_package_json(text)), {"vitest", "fsevents"})

    def test_local_and_workspace_specs_are_skipped(self):
        text = '{"dependencies": {"a": "file:../a", "b": "workspace:*", "c": "1.0.0"}}'
        self.assertEqual(_names(dd._parse_package_json(text)), {"c"})

    def test_invalid_json_yields_no_dependencies(self):
        self.assertEqual(dd._parse_package_json("{not json"), [])


class GoModParserTests(unittest.TestCase):
    def test_require_lines_keep_the_v_prefix_and_strip_comments(self):
        text = "module example.com/m\n\nrequire github.com/pkg/errors v0.9.1 // indirect\n"
        deps = _by_name(dd._parse_go_mod(text))
        self.assertEqual(deps.get("github.com/pkg/errors"), "v0.9.1")

    def test_a_bare_module_line_is_not_a_dependency(self):
        self.assertEqual(dd._parse_go_mod("module example.com/m\n\ngo 1.21\n"), [])


class ParserDispatchTests(unittest.TestCase):
    def test_known_manifests_map_to_their_ecosystem(self):
        for filename, ecosystem in (("requirements.txt", "pypi"), ("package.json", "npm"),
                                    ("go.mod", "go"), ("go.sum", "go")):
            entry = dd.parser_for(filename)
            self.assertIsNotNone(entry, filename)
            self.assertEqual(entry[0], ecosystem)

    def test_split_requirement_files_under_a_requirements_dir_are_recognised(self):
        self.assertIsNotNone(dd.parser_for("base.txt", parent="requirements"))
        # The same name anywhere else is not a manifest.
        self.assertIsNone(dd.parser_for("base.txt", parent="src"))

    def test_an_unknown_file_has_no_parser(self):
        self.assertIsNone(dd.parser_for("README.md"))


if __name__ == "__main__":
    unittest.main()
