import unittest

from app.version_intelligence import compare_versions, version_satisfies_range


class GitReleaseOrderTests(unittest.TestCase):
    def test_publisher_branch_controls(self):
        for value, expected in [('2.49.0-rc0', 'affected'), ('2.49.0-rc10', 'affected'),
                                ('2.49.0', 'affected'), ('2.49.1', 'fixed'), ('2.48.2', 'not-affected'),
                                (None, 'version-unknown'), ('2.49.0.windows.1', 'unsupported-comparison')]:
            with self.subTest(value=value):
                status, _ = version_satisfies_range(ecosystem='git-release', installed_version=value,
                                                    introduced='2.49.0-rc0', fixed='2.49.1')
                self.assertEqual(status, expected)

    def test_numeric_release_candidate_order(self):
        self.assertEqual(compare_versions('git-release', '2.49.0-rc2', '2.49.0-rc10').order, -1)
