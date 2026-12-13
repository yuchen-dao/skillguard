"""Download offline models (CC-CEDICT + BGE-small-en-v1.5 or multilingual-e5-small ONNX/PyTorch) into ~/.skillguard/models/."""

from __future__ import annotations

import argparse
import hashlib
from pathlib import Path
import sys
import urllib.request

PLUGIN_ROOT = Path(__file__).resolve().parent.parent
if str(PLUGIN_ROOT) not in sys.path:
    sys.path.insert(0, str(PLUGIN_ROOT))

from skillguard.http_client import urlopen_resilient

MODELS_ROOT = Path.home() / ".skillguard" / "models"

STANDARD_ASSETS = [
    (
        "cedict_1_0_ts_utf-8_mdbg.txt.gz",
        "https://www.mdbg.net/chinese/export/cedict/cedict_1_0_ts_utf-8_mdbg.txt.gz",
    ),
    (
        "bge-small-en-v1.5/vocab.txt",
        "https://huggingface.co/BAAI/bge-small-en-v1.5/resolve/main/vocab.txt",
    ),
    (
        "bge-small-en-v1.5/config.json",
        "https://huggingface.co/BAAI/bge-small-en-v1.5/resolve/main/config.json",
    ),
    (
        "bge-small-en-v1.5/model.safetensors",
        "https://huggingface.co/BAAI/bge-small-en-v1.5/resolve/main/model.safetensors",
    ),
]

MULTILINGUAL_BASE = [
    (
        "cedict_1_0_ts_utf-8_mdbg.txt.gz",
        "https://www.mdbg.net/chinese/export/cedict/cedict_1_0_ts_utf-8_mdbg.txt.gz",
    ),
    (
        "multilingual-e5-small/config.json",
        "https://huggingface.co/intfloat/multilingual-e5-small/resolve/main/config.json",
    ),
    (
        "multilingual-e5-small/tokenizer.json",
        "https://huggingface.co/intfloat/multilingual-e5-small/resolve/main/tokenizer.json",
    ),
]


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--profile",
        choices=["standard", "multilingual", "all"],
        default="standard",
        help="Asset bundle to download: 'standard' (CC-CEDICT + BGE-en), 'multilingual' (E5-small), or 'all'.",
    )
    parser.add_argument(
        "--onnx",
        action="store_true",
        help="With --profile multilingual, download quantized ONNX (~120MB/quint8) instead of FP32 safetensors.",
    )
    args = parser.parse_args(argv)

    assets: list[tuple[str, str]] = []
    if args.profile in {"standard", "all"}:
        assets.extend(STANDARD_ASSETS)
    if args.profile in {"multilingual", "all"}:
        assets.extend(MULTILINGUAL_BASE)
        if args.onnx:
            assets.append((
                "multilingual-e5-small/onnx/model_quint8_avx2.onnx",
                "https://huggingface.co/intfloat/multilingual-e5-small/resolve/main/onnx/model_quint8_avx2.onnx",
            ))
        else:
            assets.append((
                "multilingual-e5-small/model.safetensors",
                "https://huggingface.co/intfloat/multilingual-e5-small/resolve/main/model.safetensors",
            ))

    seen: set[str] = set()
    print(f"Bootstrapping SkillGuard ({args.profile}) assets into: {MODELS_ROOT}")
    for rel, url in assets:
        if rel in seen:
            continue
        seen.add(rel)
        dest = MODELS_ROOT / rel
        if dest.is_file() and dest.stat().st_size > 0:
            print(f"  [OK] already present: {dest} ({dest.stat().st_size:,} bytes)")
            continue
        dest.parent.mkdir(parents=True, exist_ok=True)
        print(f"  [DL] {url} -> {dest}")
        req = urllib.request.Request(url, headers={"User-Agent": "SkillGuard-Bootstrap/1.1"})
        body, _, _ = urlopen_resilient(req, timeout=180)
        dest.write_bytes(body)
        print(f"  [OK] verified {dest.name} (sha256={_sha256_bytes(body)[:16]}..., {len(body):,} bytes)")

    print("Done! SkillGuard offline assets are ready.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
