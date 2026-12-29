"""Shared input resolution for the BOFuzz evaluation scripts.

The scripts accept either CSV files extracted directly in eval/data/, CSV files in
 eval/data/unpacked/, or the original eval/data/data.zip archive.
"""
from __future__ import annotations

from pathlib import Path
from zipfile import ZipFile
import io
import hashlib
import pandas as pd

ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = ROOT / "data"


def read_csv(name: str, **kwargs) -> pd.DataFrame:
    """Read a named data CSV from an extracted data directory or data.zip."""
    candidates = [DATA_DIR / name, DATA_DIR / "unpacked" / name]
    for path in candidates:
        if path.exists():
            digest = hashlib.sha256(path.read_bytes()).hexdigest()
            print(f"[INFO] reading {path} sha256={digest[:16]}...")
            return pd.read_csv(path, **kwargs)

    archive = DATA_DIR / "data.zip"
    if archive.exists():
        with ZipFile(archive) as zf:
            members = {Path(member).name: member for member in zf.namelist()}
            member = members.get(name)
            if member is not None:
                with zf.open(member) as handle:
                    raw = handle.read()
                    digest = hashlib.sha256(raw).hexdigest()
                    print(f"[INFO] reading {archive}!{member} sha256={digest[:16]}...")
                    return pd.read_csv(io.BytesIO(raw), **kwargs)

    searched = ", ".join(str(p) for p in candidates + [archive])
    raise FileNotFoundError(f"Cannot find {name}. Searched: {searched}")
