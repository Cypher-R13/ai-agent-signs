# Signs of attacks on AI agents

`signs.json` lists packages (npm and PyPI) for AI agents that are known as malware. AI Agent Antivirus reads it and warns when an agent downloads one of them. A list can only add signs.

GitHub makes the list again each day with `update.py`, from the open database [OSV](https://osv.dev), which takes these entries from [ossf/malicious-packages](https://github.com/ossf/malicious-packages) (Apache License 2.0). Only packages with a name that fits AI agents are here, so a package that is missing is not known to be good.

An entry without `versions` means every version.
