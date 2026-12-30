"""Read the result of a vulnerability check, then keep one issue about everything found."""

import json
import os
from pathlib import Path
import subprocess
import sys

TITLE = "Vulnerabilities in the dependencies"
GUIDE = "https://github.com/Baseveo/baseveo-docs/blob/main/releasing.md#when-a-dependency-has-a-vulnerability"


def public_name(identifier, aliases):
    return next((alias for alias in sorted(aliases) if alias.startswith("CVE-")), identifier)


def read_govulncheck(output):
    """Vulnerabilities whose affected code is called, as the text output of govulncheck counts them."""
    messages, position, decoder = [], 0, json.JSONDecoder()
    while output[position:].strip():
        position += len(output[position:]) - len(output[position:].lstrip())
        message, position = decoder.raw_decode(output, position)
        messages.append(message)
    if not any("config" in message for message in messages):
        raise ValueError("Not an output of govulncheck")
    aliases = {m["osv"]["id"]: m["osv"].get("aliases", []) for m in messages if "osv" in m}
    found = {}
    for finding in (m["finding"] for m in messages if "finding" in m):
        origin, identifier = finding["trace"][0], finding["osv"]
        if "function" in origin:
            found[identifier, origin["module"]] = {
                "name": public_name(identifier, aliases.get(identifier, [])),
                "url": f"https://pkg.go.dev/vuln/{identifier}",
                "package": origin["module"],
                "version": origin.get("version", ""),
                "fixed": finding.get("fixed_version", ""),
            }
    return list(found.values())


def read_pnpm(output):
    advisories = json.loads(output).get("advisories")
    # An error of pnpm can be JSON too, with the exit code of a vulnerability.
    if not isinstance(advisories, dict):
        raise ValueError("Not a report of pnpm audit")
    return [{
        "name": public_name(advisory["github_advisory_id"], advisory.get("cves", [])),
        "url": f"https://github.com/advisories/{advisory['github_advisory_id']}",
        "package": advisory["module_name"],
        "version": ", ".join(sorted({finding["version"] for finding in advisory["findings"]})),
        # This range is how the registry says that no version has the fix.
        "fixed": "" if advisory["patched_versions"] == "<0.0.0" else advisory["patched_versions"],
    } for advisory in advisories.values()]


def read_trivy(output):
    report = json.loads(output)
    system = report.get("Metadata", {}).get("OS") or {}
    packages = [result for result in report.get("Results") or [] if result.get("Class") == "os-pkgs"]
    # Trivy also succeeds, with nothing found, when it does not know the system of the image, or
    # when that system is no longer supported and so gets no more advisories.
    if not packages or system.get("EOSL"):
        raise ValueError("Not a report of trivy about the packages of a supported system")
    return [{
        "name": vulnerability["VulnerabilityID"],
        "url": vulnerability["PrimaryURL"],
        "package": vulnerability["PkgName"],
        "version": vulnerability["InstalledVersion"],
        "fixed": vulnerability["FixedVersion"],
    } for result in packages for vulnerability in result.get("Vulnerabilities", [])]


READERS = {"govulncheck": read_govulncheck, "pnpm": read_pnpm, "trivy": read_trivy}


def describe(repository, vulnerability):
    fixed = vulnerability["fixed"]
    return (f"- **{repository}**: [{vulnerability['name']}]({vulnerability['url']}) in "
            f"`{vulnerability['package']}` {vulnerability['version']}, "
            + (f"fixed in `{fixed}`" if fixed else "no fixed version yet"))


def api(method, endpoint, payload=None):
    command = ["gh", "api", "--method", method, endpoint]
    if payload is not None:
        command += ["--input", "-"]
    result = subprocess.run(command, input=json.dumps(payload) if payload else None,
                            text=True, capture_output=True, encoding="utf-8")
    if result.returncode:
        raise RuntimeError(f"GitHub API request failed: {method} {endpoint.split('?')[0]}")
    return json.loads(result.stdout)


def report(results, repository, run):
    """Open, update or close the issue. Every check must have succeeded before."""
    if not results:
        raise ValueError("No result to report")
    lines = sorted({describe(result["repository"], vulnerability)
                    for result in results for vulnerability in result["vulnerabilities"]})
    issues = f"repos/{repository}/issues"
    issue = next((issue for issue in api("GET", f"{issues}?state=open&labels=security"
                                                "&creator=github-actions%5Bbot%5D&per_page=100")
                  if issue["title"] == TITLE), None)
    if not lines:
        if issue:
            api("POST", f"{issues}/{issue['number']}/comments",
                {"body": f"No known vulnerability left in the [last check]({run})."})
            api("PATCH", f"{issues}/{issue['number']}", {"state": "closed", "state_reason": "completed"})
        return lines
    body = ("The daily check found known vulnerabilities in the dependencies of the `main` "
            "branches or in the system packages of the latest images:\n\n" + "\n".join(lines) + f"\n\n[What to do]({GUIDE}). [Last check]({run}): "
            "this issue is updated every day, and closed when no vulnerability is left.")
    if not issue:
        api("POST", issues, {"title": TITLE, "body": body, "labels": ["security"]})
        return lines
    api("PATCH", f"{issues}/{issue['number']}", {"body": body})
    # An edited issue notifies nobody.
    new = [line for line in lines if line not in (issue["body"] or "").splitlines()]
    if new:
        api("POST", f"{issues}/{issue['number']}/comments", {"body": "New:\n\n" + "\n".join(new)})
    return lines


def main():
    if sys.argv[1] == "read":
        check, repository, output = sys.argv[2:]
        found = READERS[check](Path(output).read_text(encoding="utf-8"))
        origin = f"{repository} image" if check == "trivy" else repository
        print(json.dumps({"repository": origin, "vulnerabilities": found}))
        return
    results = [json.loads(path.read_text(encoding="utf-8")) for path in Path(sys.argv[2]).glob("*.json")]
    lines = report(results, os.environ["GITHUB_REPOSITORY"], os.environ["RUN_URL"])
    print("\n".join(lines) or "No known vulnerability.")


if __name__ == "__main__":
    main()
