"""Writes signs.json: packages for AI agents that are known as malware. Usage: update.py [signs.json]

The source is the open database OSV (https://osv.dev), which takes these entries from
https://github.com/ossf/malicious-packages. Nothing from a package itself is downloaded or run.
"""
import datetime
import io
import json
import pathlib
import re
import sys
import urllib.request
import zipfile

SOURCE = "https://osv-vulnerabilities.storage.googleapis.com/{}/all.zip"
# The database has more than 200,000 packages. Only the names that people give to agents or connect them with are here.
AGENT = re.compile(
    r"(?<![a-z])(mcp|claude|openai|anthropic|langchain|langgraph|llamaindex|ollama|cursor|copilot|codex|gemini|chatgpt|gpt|llm|agents?|agentic"
    r"|litellm|crewai|autogen|openclaw|clawdbot|clawhub|n8n|deepseek|mistral|modelcontextprotocol)(?![a-z])")
NAME = re.compile(r"(@[\w.~-]+/)?[\w.~-]+")
VERSION = re.compile(r"[\w.+!-]{1,100}")
MAX = 10_000


def affected(entry):
    """The packages of an entry, each with its bad versions. An empty set stands for all versions."""
    for item in entry.get("affected", []):
        # Known by a range from 0 without an end. PyPI entries name each version instead.
        events = [e for r in item.get("ranges", []) for e in r.get("events", [])]
        every = any(e.get("introduced") == "0" for e in events) and not any({"fixed", "last_affected"} & e.keys() for e in events)
        # Some entries give only the first bad version. Later ones are unknown, so the scan asks the user to look.
        versions = {v for v in item.get("versions", []) + [e["introduced"] for e in events if e.get("introduced", "0") != "0"] if VERSION.fullmatch(v)}
        if every or versions:
            yield item["package"]["name"], set() if every else versions


def packages(kind, ecosystem):
    with urllib.request.urlopen(SOURCE.format(ecosystem), timeout=300) as answer:
        archive = zipfile.ZipFile(io.BytesIO(answer.read()))
    found = {}
    for file in archive.namelist():
        if file.startswith("MAL-"):
            entry = json.loads(archive.read(file))
            for name, versions in [] if entry.get("withdrawn") else affected(entry):
                key = re.sub(r"[-_.]+", "-", name).lower() if kind == "pypi" else name
                if AGENT.search(name.lower()) and NAME.fullmatch(name):
                    old = found.get(key)
                    found[key] = versions if old is None else set() if not old or not versions else old | versions
    return [{"name": n, "kind": kind, **({"versions": sorted(v)} if v else {})} for n, v in sorted(found.items())]


def main():
    file = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else "signs.json")
    new = packages("npm", "npm") + packages("pypi", "PyPI")
    if not 100 < len(new) <= MAX:
        sys.exit(f"{len(new)} packages cannot be right. The old list stays.")
    old = json.loads(file.read_text("utf-8")) if file.exists() else {}
    if old.get("packages") == new:
        print("Nothing new.")
        return
    today = datetime.datetime.now(datetime.timezone.utc).date().isoformat()
    # One package per line, so that a change is easy to read.
    lines = ",\n".join(json.dumps(p, ensure_ascii=False) for p in new)
    rest = "".join(f'"{k}": {json.dumps(old[k], ensure_ascii=False)},\n' for k in ("commands", "files") if old.get(k))
    file.write_text(f'{{"version": 1, "date": "{today}",\n{rest}"packages": [\n{lines}\n]}}\n', "utf-8")
    print(len(new), "packages")


main()
