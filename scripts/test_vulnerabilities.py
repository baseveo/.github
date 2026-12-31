"""Offline tests of the daily vulnerability check: reading each tool, then keeping the issue."""

import json
import unittest
from unittest.mock import patch

import vulnerabilities

CONFIG = {"config": {"protocol_version": "v1.0.0", "scanner_name": "govulncheck"}}
OSV = {"osv": {"id": "GO-2099-0001", "aliases": ["GHSA-aaaa-bbbb-cccc", "CVE-2099-1"]}}
RUN = "https://github.com/baseveo/.github/actions/runs/1"
REPO = "baseveo/.github"


def finding(**origin):
    return {"finding": {"osv": "GO-2099-0001", "fixed_version": "v0.2.0",
                        "trace": [{"module": "example.org/text", "version": "v0.1.0", **origin}]}}


def stream(*messages):
    return "\n".join(json.dumps(message, indent=2) for message in messages) + "\n"


def advisory(**changes):
    return json.dumps({"advisories": {"7": {
        "github_advisory_id": "GHSA-aaaa-bbbb-cccc", "cves": ["CVE-2099-2"], "module_name": "left",
        "findings": [{"version": "1.0.0"}], "patched_versions": ">=1.0.1", **changes}}})


def image(system=None, **changes):
    return json.dumps({"SchemaVersion": 2, "Metadata": {"OS": {"Family": "debian", "Name": "13.8", **(system or {})}},
                       "Results": [{"Class": "os-pkgs", "Type": "debian", **changes}]})


def result(*vulnerabilities_found):
    return {"repository": "baseveo-auth", "vulnerabilities": list(vulnerabilities_found)}


class Read(unittest.TestCase):
    def test_a_called_go_vulnerability_counts_once(self):
        called = finding(package="example.org/text", function="Parse")
        found = vulnerabilities.read_govulncheck(stream(CONFIG, OSV, finding(), called, called))
        self.assertEqual(found, [{"name": "CVE-2099-1", "url": "https://pkg.go.dev/vuln/GO-2099-0001",
                                  "package": "example.org/text", "version": "v0.1.0", "fixed": "v0.2.0"}])

    def test_a_go_vulnerability_that_is_not_called_does_not_count(self):
        output = stream(CONFIG, OSV, finding(), finding(package="example.org/text"))
        self.assertEqual(vulnerabilities.read_govulncheck(output), [])

    def test_pnpm_advisory(self):
        found = vulnerabilities.read_pnpm(advisory())
        self.assertEqual(found, [{"name": "CVE-2099-2", "url": "https://github.com/advisories/GHSA-aaaa-bbbb-cccc",
                                  "package": "left", "version": "1.0.0", "fixed": ">=1.0.1"}])
        self.assertEqual(vulnerabilities.read_pnpm(advisory(patched_versions="<0.0.0"))[0]["fixed"], "")
        self.assertEqual(vulnerabilities.read_pnpm('{"advisories": {}}'), [])

    def test_image_package(self):
        found = vulnerabilities.read_trivy(image(Vulnerabilities=[{
            "VulnerabilityID": "CVE-2099-3", "PkgName": "apt", "InstalledVersion": "3.0.1", "FixedVersion": "3.0.2",
            "PrimaryURL": "https://avd.aquasec.com/nvd/cve-2099-3", "Severity": "HIGH"}]))
        self.assertEqual(found, [{"name": "CVE-2099-3", "url": "https://avd.aquasec.com/nvd/cve-2099-3",
                                  "package": "apt", "version": "3.0.1", "fixed": "3.0.2"}])
        self.assertEqual(vulnerabilities.read_trivy(image()), [])

    def test_a_program_of_an_image_counts_with_its_packages(self):
        output = json.loads(image())
        output["Results"].append({"Class": "lang-pkgs", "Type": "gobinary", "Vulnerabilities": [{
            "VulnerabilityID": "CVE-2099-4", "PkgName": "stdlib", "InstalledVersion": "v1.27.3",
            "FixedVersion": "1.27.5", "PrimaryURL": "https://example.org"}]})
        self.assertEqual([found["package"] for found in vulnerabilities.read_trivy(json.dumps(output))], ["stdlib"])
        # Without the packages of its system, the report is not complete.
        del output["Results"][0]
        with self.assertRaises(ValueError):
            vulnerabilities.read_trivy(json.dumps(output))

    def test_a_line_tells_an_image_from_the_code(self):
        output = image(Vulnerabilities=[{"VulnerabilityID": "CVE-2099-3", "PkgName": "apt", "InstalledVersion": "3.0.1",
                                         "FixedVersion": "3.0.2", "PrimaryURL": "https://example.org"}])
        with patch.object(vulnerabilities.sys, "argv", ["", "read", "trivy", "baseveo-auth", "output"]), \
                patch.object(vulnerabilities.Path, "read_text", return_value=output), \
                patch("builtins.print") as printed:
            vulnerabilities.main()
        read = json.loads(printed.call_args.args[0])
        self.assertEqual(vulnerabilities.describe(read["repository"], read["vulnerabilities"][0]),
                         "- **baseveo-auth image**: [CVE-2099-3](https://example.org) in `apt` 3.0.1, fixed in `3.0.2`")

    def test_a_failure_is_never_an_empty_result(self):
        for reader, output in ((vulnerabilities.read_govulncheck, ""),
                               (vulnerabilities.read_govulncheck, stream(CONFIG)[:-4]),
                               (vulnerabilities.read_pnpm, ""),
                               (vulnerabilities.read_pnpm, '{"error": {"code": "ERR_PNPM_AUDIT_BAD_RESPONSE"}}'),
                               (vulnerabilities.read_trivy, ""),
                               (vulnerabilities.read_trivy, "{}"),
                               # A system that Trivy does not know, then one without advisories any more.
                               (vulnerabilities.read_trivy, '{"SchemaVersion": 2, "Metadata": {}}'),
                               (vulnerabilities.read_trivy, image(system={"EOSL": True}))):
            with self.subTest(reader=reader.__name__, output=output), self.assertRaises(ValueError):
                reader(output)


@patch.object(vulnerabilities, "api")
class Report(unittest.TestCase):
    found = vulnerabilities.read_pnpm(advisory())[0]
    line = vulnerabilities.describe("baseveo-auth", found)

    def writes(self, api):
        return [(call.args[0], call.args[1].removeprefix(f"repos/{REPO}/"), call.args[2])
                for call in api.call_args_list if call.args[0] != "GET"]

    def test_opens_one_issue(self, api):
        api.return_value = [{"title": "Another issue", "number": 3, "body": ""}]
        vulnerabilities.report([result(self.found), result(self.found)], REPO, RUN)
        (method, endpoint, payload), = self.writes(api)
        self.assertEqual((method, endpoint, payload["labels"]), ("POST", "issues", ["security"]))
        self.assertEqual(payload["body"].count(self.line), 1)

    def test_updates_the_issue_and_tells_only_what_is_new(self, api):
        api.return_value = [{"title": vulnerabilities.TITLE, "number": 5, "body": self.line}]
        vulnerabilities.report([result(self.found)], REPO, RUN)
        self.assertEqual([write[:2] for write in self.writes(api)], [("PATCH", "issues/5")])

        api.reset_mock()
        vulnerabilities.report([result(self.found, {**self.found, "package": "right"})], REPO, RUN)
        update, comment = self.writes(api)
        self.assertEqual(update[:2], ("PATCH", "issues/5"))
        self.assertEqual(comment[:2], ("POST", "issues/5/comments"))
        self.assertIn("`right`", comment[2]["body"])
        self.assertNotIn("`left`", comment[2]["body"])

    def test_closes_the_issue_when_nothing_is_left(self, api):
        api.return_value = [{"title": vulnerabilities.TITLE, "number": 5, "body": self.line}]
        vulnerabilities.report([result()], REPO, RUN)
        self.assertEqual(self.writes(api)[-1][2]["state"], "closed")

    def test_writes_nothing_without_a_vulnerability_or_a_result(self, api):
        api.return_value = []
        vulnerabilities.report([result()], REPO, RUN)
        self.assertEqual(self.writes(api), [])
        with self.assertRaises(ValueError):
            vulnerabilities.report([], REPO, RUN)


if __name__ == "__main__":
    unittest.main()
