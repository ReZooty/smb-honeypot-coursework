"""Test and package the course project without machine-specific data."""
import subprocess
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent
FILES = """archive.py behavior.py build.py client.py decoy.py exercise.py honeypot.py
inspect_smb.py review.py simulation.py test_behavior.py test_lab.py
README.md ИНСТРУКЦИЯ_ПО_УСТАНОВКЕ.md .gitignore architecture.svg architecture.png
results/live.json results/exercise.json results/archive.json results/simulation.json
report/coursework.pdf report/coursework.docx .github/workflows/build.yml""".split()


def build():
    subprocess.run([sys.executable, "-B", "-m", "unittest", "-v", "test_lab",
                    "test_behavior"], cwd=ROOT, timeout=60, check=True)
    from simulation import CASES, evaluate
    for case, expected in CASES:
        row = evaluate(case)
        if list(row["alerts"]) != ([expected] if expected else []) or row["level"] != ("HIGH" if expected else "INFO"):
            raise RuntimeError(case)
    out = ROOT / "dist"
    out.mkdir(exist_ok=True)
    target = out / "smb-honeypot-coursework.zip"
    temp = target.with_suffix(".tmp")
    with zipfile.ZipFile(temp,"w",zipfile.ZIP_DEFLATED) as z:
        for name in FILES:
            path = ROOT / name
            if path.resolve() != path or not path.is_file():
                raise ValueError(name)
            z.write(path,"smb-honeypot/"+name)
    with zipfile.ZipFile(temp) as z:
        if z.testzip() or len(z.namelist()) != len(FILES):
            raise RuntimeError("Archive verification failed")
    temp.replace(target)
    print("4 simulation checks passed.",len(FILES),"files in",target)


if __name__ == "__main__":
    build()
