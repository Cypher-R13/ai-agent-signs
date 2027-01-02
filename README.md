![AI Agent Signs: a daily list of malicious packages that target AI agents](docs/banner.png)

# AI Agent Signs

`signs.json` lists npm and PyPI packages for AI agents that are known as malware. AI Agent Antivirus reads it and warns when an agent downloads one of them.

| | |
| --- | --- |
| **Status** | Live. GitHub makes the list again each day. |
| **Source** | The open database [OSV](https://osv.dev), which takes these entries from [ossf/malicious-packages](https://github.com/ossf/malicious-packages) (Apache License 2.0) |
| **Built with** | Python, GitHub Actions |

## Use the list

```
https://raw.githubusercontent.com/Cypher-R13/ai-agent-signs/main/signs.json
```

Each entry in `packages` has a `name` and a `kind` (`npm` or `pypi`). An entry without `versions` means every version.

## Make it yourself

```
python3 update.py
```

It writes `signs.json`. Nothing from a package itself is downloaded or run.

## Known limits

- Only packages with a name that fits AI agents are here, so a package that is missing is not known to be good.
- A list can only add signs.

## Files

| Path | What it holds |
| --- | --- |
| `signs.json` | The list |
| `update.py` | Makes the list from OSV |
| `.github/workflows` | Runs `update.py` each day |
