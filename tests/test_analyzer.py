import unittest

from driftsafe import analyze
from driftsafe.analyzer import statements, to_sarif


class AnalyzerTests(unittest.TestCase):
    def test_flags_destructive_ddl(self):
        findings = analyze("ALTER TABLE users DROP COLUMN birthday;")
        self.assertEqual(findings[0].rule, "DS001")
        self.assertEqual(findings[0].severity, "error")

    def test_accepts_concurrent_index(self):
        self.assertFalse(analyze("CREATE INDEX CONCURRENTLY idx_orders_user ON orders(user_id);"))

    def test_warns_about_blocking_index(self):
        self.assertEqual(analyze("CREATE INDEX idx_orders_user ON orders(user_id);")[0].rule, "DS003")

    def test_ignores_rules_inside_comments(self):
        self.assertFalse(analyze("-- DROP TABLE users;\nSELECT 1;"))

    def test_ignores_rules_inside_string_literals(self):
        sql = "INSERT INTO audit_log(message) VALUES ('DROP TABLE users; -- documentation');"
        self.assertFalse(analyze(sql))

    def test_comment_markers_inside_strings_do_not_hide_following_statements(self):
        findings = analyze("SELECT 'safe -- text';\nDROP TABLE users;")
        self.assertEqual(findings[0].rule, "DS001")
        self.assertEqual(findings[0].line, 2)

    def test_tracks_statement_start_lines(self):
        finding = analyze("\n\nSELECT 1;\nALTER TABLE users DROP COLUMN name;")[0]
        self.assertEqual(finding.line, 4)

    def test_sarif_contains_location_and_rule(self):
        finding = analyze("DROP TABLE users;")
        sarif = to_sarif("001.sql", finding)
        result = sarif["runs"][0]["results"][0]
        self.assertEqual(result["ruleId"], "DS001")
        self.assertEqual(result["locations"][0]["physicalLocation"]["region"]["startLine"], 1)

    def test_semicolons_inside_strings_do_not_split_statements(self):
        self.assertEqual(len(statements("INSERT INTO notes VALUES ('a;b'); SELECT 1;")), 2)


if __name__ == "__main__":
    unittest.main()
