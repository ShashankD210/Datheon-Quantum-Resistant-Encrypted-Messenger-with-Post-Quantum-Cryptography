"""Download NIST ACVP ML-KEM vectors and flatten them for src/tests.rs."""
import json, pathlib, urllib.request
base = "https://raw.githubusercontent.com/usnistgov/ACVP-Server/3adf0837732eab0f801b387692b2db2166687208/gen-val/json-files/"
lines = []
counts = {}
for mode in ("keyGen", "encapDecap"):
    with urllib.request.urlopen(f"{base}ML-KEM-{mode}-FIPS203/internalProjection.json") as r:
        data = json.load(r)
    for g in data["testGroups"]:
        size = g["parameterSet"].split("-")[-1]
        fn = g.get("function", "keyGen")
        for t in g["tests"]:
            if fn == "keyGen":
                f = [t[x] for x in ("d", "z", "ek", "dk")]
            elif fn == "encapsulation":
                f = [t[x] for x in ("ek", "m", "c", "k")]
            elif fn == "decapsulation":
                f = [t.get("dk", g.get("dk")), t["c"], t["k"]]
            elif fn in ("encapsulationKeyCheck", "decapsulationKeyCheck"):
                key = t["ek"] if fn.startswith("encaps") else t["dk"]
                f = [key, "01" if t["testPassed"] else "00"]
            else:
                raise SystemExit("unknown group " + fn)
            lines.append(" ".join([fn, size] + f))
            counts[(fn, size)] = counts.get((fn, size), 0) + 1
expected = {
    ("keyGen", "512"): 25, ("keyGen", "768"): 25, ("keyGen", "1024"): 25,
    ("encapsulation", "512"): 25, ("encapsulation", "768"): 25, ("encapsulation", "1024"): 25,
    ("decapsulation", "512"): 10, ("decapsulation", "768"): 10, ("decapsulation", "1024"): 10,
    ("encapsulationKeyCheck", "512"): 10, ("encapsulationKeyCheck", "768"): 10,
    ("encapsulationKeyCheck", "1024"): 10, ("decapsulationKeyCheck", "512"): 10,
    ("decapsulationKeyCheck", "768"): 10, ("decapsulationKeyCheck", "1024"): 10,
}
if counts != expected:
    raise SystemExit(f"ACVP vector set is incomplete or changed: {counts!r}")
pathlib.Path(__file__).with_name("vectors.txt").write_text("\\n".join(lines) + "\\n")
print(f"Validated {len(lines)} NIST ACVP ML-KEM vectors from pinned upstream commit")
