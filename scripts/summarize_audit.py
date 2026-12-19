import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
for dep in d["dependencies"]:
    seen = {v["id"]: v for v in dep.get("vulns", [])}
    if seen:
        print(f'\n{dep["name"]} {dep["version"]} : {len(seen)} vulnérabilités uniques')
    for i, v in sorted(seen.items()):
        print("  ", i, "|", ", ".join(v.get("aliases", [])), "| fix:", ", ".join(v.get("fix_versions", [])))
