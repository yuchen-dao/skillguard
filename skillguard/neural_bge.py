"""Zero-dependency pure-PyTorch / ONNX loader for local embedding encoders (multilingual-e5-small & bge-small-en-v1.5)."""

from __future__ import annotations

import hashlib
import json
import math
import os
from pathlib import Path
import struct
import unicodedata

try:
    import numpy as np
except ImportError:  # pragma: no cover
    np = None  # type: ignore[assignment]

try:
    import torch
    import torch.nn as nn
    import torch.nn.functional as F
    _TORCH_AVAILABLE = True
except ImportError:  # pragma: no cover
    torch = None  # type: ignore[assignment]
    nn = None  # type: ignore[assignment]
    F = None  # type: ignore[assignment]
    _TORCH_AVAILABLE = False

try:
    import onnxruntime as ort  # type: ignore[import-untyped]
    _ORT_AVAILABLE = True
except ImportError:
    ort = None  # type: ignore[assignment]
    _ORT_AVAILABLE = False

QUERY_PREFIX = "Represent this sentence for searching relevant passages: "
E5_QUERY_PREFIX = "query: "
E5_PASSAGE_PREFIX = "passage: "


def _is_readable(path: Path) -> bool:
    if not path.is_file():
        return False
    try:
        with path.open("rb") as f:
            f.read(1)
        return True
    except OSError:
        return False


def resolve_bge_dir() -> Path:
    candidates = []
    env_dir = os.environ.get("SKILLGUARD_MODEL_DIR", "").strip()
    if env_dir:
        base_env = Path(env_dir).expanduser().resolve()
        candidates.append(base_env / "bge-small-en-v1.5")
        candidates.append(base_env)
    sg_home = os.environ.get("SKILLGUARD_HOME", "").strip()
    if sg_home:
        candidates.append(Path(sg_home).expanduser().resolve() / "models" / "bge-small-en-v1.5")
    candidates.append((Path.home() / ".skillguard" / "models" / "bge-small-en-v1.5").resolve())
    pkg_root = Path(__file__).resolve().parent.parent
    candidates.append((pkg_root / "vendor_bge").resolve())
    for c in candidates:
        if _is_readable(c / "model.safetensors") and _is_readable(c / "vocab.txt"):
            return c
    if sg_home:
        return Path(sg_home).expanduser().resolve() / "models" / "bge-small-en-v1.5"
    return (Path.home() / ".skillguard" / "models" / "bge-small-en-v1.5").resolve()


def resolve_multilingual_dir() -> Path:
    candidates = []
    env_dir = os.environ.get("SKILLGUARD_MODEL_DIR", "").strip()
    if env_dir:
        base_env = Path(env_dir).expanduser().resolve()
        candidates.append(base_env / "multilingual-e5-small")
        candidates.append(base_env)
    sg_home = os.environ.get("SKILLGUARD_HOME", "").strip()
    if sg_home:
        candidates.append(Path(sg_home).expanduser().resolve() / "models" / "multilingual-e5-small")
    candidates.append((Path.home() / ".skillguard" / "models" / "multilingual-e5-small").resolve())
    pkg_root = Path(__file__).resolve().parent.parent
    candidates.append((pkg_root / "vendor_multilingual").resolve())
    for c in candidates:
        if _is_readable(c / "tokenizer.json") and (
            _is_readable(c / "model_quantized.onnx")
            or _is_readable(c / "onnx" / "model_quint8_avx2.onnx")
            or _is_readable(c / "model.onnx")
            or _is_readable(c / "model.safetensors")
        ):
            return c
    if sg_home:
        return Path(sg_home).expanduser().resolve() / "models" / "multilingual-e5-small"
    return (Path.home() / ".skillguard" / "models" / "multilingual-e5-small").resolve()


DEFAULT_BGE_DIR = resolve_bge_dir()


def _load_safetensors_f32(path: Path) -> dict[str, "torch.Tensor"]:
    raw = path.read_bytes()
    header_len = struct.unpack("<Q", raw[:8])[0]
    header = json.loads(raw[8 : 8 + header_len].decode("utf-8"))
    data_start = 8 + header_len
    dtype_map = {"F32": np.float32, "F16": np.float16, "I64": np.int64, "I32": np.int32}
    tensors: dict[str, "torch.Tensor"] = {}
    for key, meta in header.items():
        if key == "__metadata__":
            continue
        np_dt = dtype_map[meta["dtype"]]
        s, e = meta["data_offsets"]
        arr = np.frombuffer(raw, dtype=np_dt, offset=data_start + s, count=(e - s) // np.dtype(np_dt).itemsize)
        t = torch.from_numpy(arr.reshape(meta["shape"]).copy())
        tensors[key] = t.float() if t.dtype == torch.float16 else t
    return tensors


class WordPieceTokenizer:
    """Minimal exact BERT uncased WordPiece tokenizer reading vocab.txt."""

    def __init__(self, vocab_path: Path) -> None:
        self.vocab: dict[str, int] = {}
        for idx, line in enumerate(vocab_path.read_text(encoding="utf-8").splitlines()):
            self.vocab[line.strip()] = idx
        self.cls_id = self.vocab["[CLS]"]
        self.sep_id = self.vocab["[SEP]"]
        self.pad_id = self.vocab["[PAD]"]
        self.unk_id = self.vocab["[UNK]"]

    @staticmethod
    def _strip_accents(text: str) -> str:
        return "".join(c for c in unicodedata.normalize("NFD", text) if unicodedata.category(c) != "Mn")

    @staticmethod
    def _is_punct(ch: str) -> bool:
        cp = ord(ch)
        if (33 <= cp <= 47) or (58 <= cp <= 64) or (91 <= cp <= 96) or (123 <= cp <= 126):
            return True
        return unicodedata.category(ch).startswith("P")

    def _basic_tokens(self, text: str) -> list[str]:
        text = self._strip_accents(text.lower())
        out: list[str] = []
        buf: list[str] = []
        for ch in text:
            if ch.isspace() or ord(ch) == 0 or ord(ch) == 0xFFFD:
                if buf:
                    out.append("".join(buf))
                    buf = []
            elif self._is_punct(ch):
                if buf:
                    out.append("".join(buf))
                    buf = []
                out.append(ch)
            else:
                buf.append(ch)
        if buf:
            out.append("".join(buf))
        return out

    def _wordpiece(self, word: str) -> list[int]:
        if len(word) > 100:
            return [self.unk_id]
        ids: list[int] = []
        start = 0
        while start < len(word):
            end = len(word)
            matched = None
            while start < end:
                sub = word[start:end] if start == 0 else "##" + word[start:end]
                if sub in self.vocab:
                    matched = self.vocab[sub]
                    break
                end -= 1
            if matched is None:
                return [self.unk_id]
            ids.append(matched)
            start = end
        return ids

    def encode(self, text: str, max_length: int = 256) -> list[int]:
        ids = [self.cls_id]
        limit = max_length - 2
        for tok in self._basic_tokens(text):
            wp = self._wordpiece(tok)
            if len(ids) - 1 + len(wp) > limit:
                ids.extend(wp[: max(0, limit - (len(ids) - 1))])
                break
            ids.extend(wp)
        ids.append(self.sep_id)
        return ids


class UnigramJsonTokenizer:
    """Zero-dependency SentencePiece/Unigram Viterbi tokenizer reading HuggingFace tokenizer.json."""

    def __init__(self, tokenizer_json_path: Path) -> None:
        raw = json.loads(tokenizer_json_path.read_text(encoding="utf-8"))
        model = raw.get("model") or {}
        if model.get("type") not in {None, "Unigram"}:
            raise ValueError(f"Unsupported tokenizer.json model type: {model.get('type')}")

        vocab_list = model.get("vocab") or []
        self.piece_to_id: dict[str, int] = {}
        self.scores: list[float] = []
        self.max_piece_len = 1
        for idx, entry in enumerate(vocab_list):
            piece, score = str(entry[0]), float(entry[1])
            self.piece_to_id[piece] = idx
            self.scores.append(score)
            if len(piece) > self.max_piece_len:
                self.max_piece_len = len(piece)

        special_map = {str(t.get("content")): int(t["id"]) for t in (raw.get("added_tokens") or []) if "content" in t and "id" in t}
        self.cls_id = special_map.get("<s>", self.piece_to_id.get("<s>", 0))
        self.pad_id = special_map.get("<pad>", self.piece_to_id.get("<pad>", 1))
        self.sep_id = special_map.get("</s>", self.piece_to_id.get("</s>", 2))
        unk_default = int(model.get("unk_id", 3))
        self.unk_id = special_map.get("<unk>", self.piece_to_id.get("<unk>", unk_default))

    @staticmethod
    def _metaspace_normalize(text: str) -> str:
        norm = " ".join(unicodedata.normalize("NFKC", text).split())
        if not norm:
            return ""
        return "\u2581" + norm.replace(" ", "\u2581")

    def _viterbi_segment(self, seq: str) -> list[int]:
        n = len(seq)
        if n == 0:
            return []
        best_score = [-1e18] * (n + 1)
        best_score[0] = 0.0
        best_next: list[tuple[int, int]] = [(0, self.unk_id)] * (n + 1)

        for i in range(n):
            if best_score[i] <= -1e17:
                continue
            limit = min(n, i + self.max_piece_len)
            matched_any = False
            for j in range(i + 1, limit + 1):
                sub = seq[i:j]
                pid = self.piece_to_id.get(sub)
                if pid is not None:
                    matched_any = True
                    cand = best_score[i] + self.scores[pid]
                    if cand > best_score[j]:
                        best_score[j] = cand
                        best_next[j] = (i, pid)
            if not matched_any:
                cand = best_score[i] - 20.0
                if cand > best_score[i + 1]:
                    best_score[i + 1] = cand
                    best_next[i + 1] = (i, self.unk_id)

        rev_ids: list[int] = []
        pos = n
        while pos > 0:
            prev, pid = best_next[pos]
            if not (rev_ids and pid == self.unk_id and rev_ids[-1] == self.unk_id):
                rev_ids.append(pid)
            pos = prev
        rev_ids.reverse()
        return rev_ids

    def encode(self, text: str, max_length: int = 256) -> list[int]:
        norm = self._metaspace_normalize(text)
        limit = max(0, max_length - 2)
        pieces = self._viterbi_segment(norm)[:limit] if norm else []
        return [self.cls_id, *pieces, self.sep_id]


if _TORCH_AVAILABLE:

    class _BertSelfAttention(nn.Module):
        def __init__(self, hidden: int, heads: int) -> None:
            super().__init__()
            self.heads = heads
            self.head_dim = hidden // heads
            self.query = nn.Linear(hidden, hidden)
            self.key = nn.Linear(hidden, hidden)
            self.value = nn.Linear(hidden, hidden)
            self.out_dense = nn.Linear(hidden, hidden)
            self.out_ln = nn.LayerNorm(hidden, eps=1e-12)

        def forward(self, x: torch.Tensor, attn_mask: torch.Tensor) -> torch.Tensor:
            b, s, h = x.shape
            q = self.query(x).view(b, s, self.heads, self.head_dim).transpose(1, 2)
            k = self.key(x).view(b, s, self.heads, self.head_dim).transpose(1, 2)
            v = self.value(x).view(b, s, self.heads, self.head_dim).transpose(1, 2)
            scores = torch.matmul(q, k.transpose(-1, -2)) / math.sqrt(self.head_dim)
            scores = scores + attn_mask
            probs = F.softmax(scores, dim=-1)
            ctx = torch.matmul(probs, v).transpose(1, 2).contiguous().view(b, s, h)
            return self.out_ln(self.out_dense(ctx) + x)

    class _BertLayer(nn.Module):
        def __init__(self, hidden: int, heads: int, intermediate: int) -> None:
            super().__init__()
            self.attn = _BertSelfAttention(hidden, heads)
            self.inter = nn.Linear(hidden, intermediate)
            self.out_dense = nn.Linear(intermediate, hidden)
            self.out_ln = nn.LayerNorm(hidden, eps=1e-12)

        def forward(self, x: torch.Tensor, attn_mask: torch.Tensor) -> torch.Tensor:
            h = self.attn(x, attn_mask)
            ff = self.out_dense(F.gelu(self.inter(h)))
            return self.out_ln(ff + h)


class PureTorchBGEEncoder:
    """SHA256-verified pure-PyTorch BGE-small-en-v1.5 encoder (384-d L2-normalized CLS)."""

    is_native_multilingual = False
    backend_name = "bge-small-en-v1.5-torch"

    def __init__(self, model_dir: Path | str = DEFAULT_BGE_DIR, verify_manifest: bool = True) -> None:
        self.model_dir = Path(model_dir)
        if verify_manifest:
            manifest_path = self.model_dir / "source_manifest.json"
            if manifest_path.is_file():
                manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
                for name, info in manifest.get("files", {}).items():
                    target = (self.model_dir / name).resolve()
                    if not target.is_relative_to(self.model_dir.resolve()):
                        raise ValueError(f"Invalid manifest path: {name}")
                    if hashlib.sha256(target.read_bytes()).hexdigest() != info["sha256"]:
                        raise ValueError(f"SHA256 mismatch for BGE file: {name}")

        cfg = json.loads((self.model_dir / "config.json").read_text(encoding="utf-8"))
        self.hidden_size = int(cfg["hidden_size"])
        self.num_layers = int(cfg["num_hidden_layers"])
        self.num_heads = int(cfg["num_attention_heads"])
        self.intermediate_size = int(cfg["intermediate_size"])
        self.tokenizer = WordPieceTokenizer(self.model_dir / "vocab.txt")

        weights = _load_safetensors_f32(self.model_dir / "model.safetensors")
        self.word_emb = nn.Embedding(cfg["vocab_size"], self.hidden_size)
        self.pos_emb = nn.Embedding(cfg["max_position_embeddings"], self.hidden_size)
        self.type_emb = nn.Embedding(cfg["type_vocab_size"], self.hidden_size)
        self.emb_ln = nn.LayerNorm(self.hidden_size, eps=cfg.get("layer_norm_eps", 1e-12))

        self.word_emb.weight.data.copy_(weights["embeddings.word_embeddings.weight"])
        self.pos_emb.weight.data.copy_(weights["embeddings.position_embeddings.weight"])
        self.type_emb.weight.data.copy_(weights["embeddings.token_type_embeddings.weight"])
        self.emb_ln.weight.data.copy_(weights["embeddings.LayerNorm.weight"])
        self.emb_ln.bias.data.copy_(weights["embeddings.LayerNorm.bias"])

        self.layers = nn.ModuleList(
            [_BertLayer(self.hidden_size, self.num_heads, self.intermediate_size) for _ in range(self.num_layers)]
        )
        for idx, layer in enumerate(self.layers):
            p = f"encoder.layer.{idx}"
            layer.attn.query.weight.data.copy_(weights[f"{p}.attention.self.query.weight"])
            layer.attn.query.bias.data.copy_(weights[f"{p}.attention.self.query.bias"])
            layer.attn.key.weight.data.copy_(weights[f"{p}.attention.self.key.weight"])
            layer.attn.key.bias.data.copy_(weights[f"{p}.attention.self.key.bias"])
            layer.attn.value.weight.data.copy_(weights[f"{p}.attention.self.value.weight"])
            layer.attn.value.bias.data.copy_(weights[f"{p}.attention.self.value.bias"])
            layer.attn.out_dense.weight.data.copy_(weights[f"{p}.attention.output.dense.weight"])
            layer.attn.out_dense.bias.data.copy_(weights[f"{p}.attention.output.dense.bias"])
            layer.attn.out_ln.weight.data.copy_(weights[f"{p}.attention.output.LayerNorm.weight"])
            layer.attn.out_ln.bias.data.copy_(weights[f"{p}.attention.output.LayerNorm.bias"])
            layer.inter.weight.data.copy_(weights[f"{p}.intermediate.dense.weight"])
            layer.inter.bias.data.copy_(weights[f"{p}.intermediate.dense.bias"])
            layer.out_dense.weight.data.copy_(weights[f"{p}.output.dense.weight"])
            layer.out_dense.bias.data.copy_(weights[f"{p}.output.dense.bias"])
            layer.out_ln.weight.data.copy_(weights[f"{p}.output.LayerNorm.weight"])
            layer.out_ln.bias.data.copy_(weights[f"{p}.output.LayerNorm.bias"])

        self.layers.eval()

    def encode_texts(self, texts: list[str], *, is_query: bool = False, max_length: int = 256, batch_size: int = 32) -> "np.ndarray":
        if not texts:
            return np.empty((0, self.hidden_size), dtype=np.float32)
        prepared = [
            self.tokenizer.encode((QUERY_PREFIX + t) if is_query else t, max_length=max_length)
            for t in texts
        ]
        outputs: list[np.ndarray] = []
        with torch.inference_mode():
            for start in range(0, len(prepared), batch_size):
                chunk = prepared[start : start + batch_size]
                max_len = max(len(seq) for seq in chunk)
                input_ids = torch.full((len(chunk), max_len), self.tokenizer.pad_id, dtype=torch.long)
                mask = torch.zeros((len(chunk), max_len), dtype=torch.float32)
                for i, seq in enumerate(chunk):
                    input_ids[i, : len(seq)] = torch.tensor(seq, dtype=torch.long)
                    mask[i, : len(seq)] = 1.0
                pos_ids = torch.arange(max_len, dtype=torch.long).unsqueeze(0).expand_as(input_ids)
                type_ids = torch.zeros_like(input_ids)
                x = self.emb_ln(self.word_emb(input_ids) + self.pos_emb(pos_ids) + self.type_emb(type_ids))
                ext_mask = (1.0 - mask[:, None, None, :]) * -1e4
                for layer in self.layers:
                    x = layer(x, ext_mask)
                cls = F.normalize(x[:, 0, :].float(), p=2, dim=1)
                outputs.append(cls.numpy())
        return np.concatenate(outputs, axis=0)


class MultilingualE5Encoder:
    """Native multilingual encoder (intfloat/multilingual-e5-small) via ONNX Runtime INT8 or pure PyTorch."""

    is_native_multilingual = True

    def __init__(self, model_dir: Path | str) -> None:
        self.model_dir = Path(model_dir)
        cfg_path = self.model_dir / "config.json"
        cfg = json.loads(cfg_path.read_text(encoding="utf-8")) if cfg_path.is_file() else {}
        self.hidden_size = int(cfg.get("hidden_size", 384))
        self.pad_id = int(cfg.get("pad_token_id", 1))
        self.model_type = str(cfg.get("model_type", "xlm-roberta"))
        self.tokenizer = UnigramJsonTokenizer(self.model_dir / "tokenizer.json")
        self.tokenizer.pad_id = self.pad_id

        onnx_cands = (
            self.model_dir / "model_quantized.onnx",
            self.model_dir / "onnx" / "model_quint8_avx2.onnx",
            self.model_dir / "model.onnx",
        )
        onnx_file = next((p for p in onnx_cands if p.is_file()), None)
        if _ORT_AVAILABLE and np is not None and onnx_file is not None:
            self.session = ort.InferenceSession(str(onnx_file), providers=["CPUExecutionProvider"])
            self._ort_inputs = {inp.name for inp in self.session.get_inputs()}
            self.backend_name = f"multilingual-e5-small-onnx ({onnx_file.name})"
            self._use_onnx = True
            return

        if not _TORCH_AVAILABLE or not (self.model_dir / "model.safetensors").is_file():
            raise RuntimeError(f"Multilingual model weights not runnable in {self.model_dir}")

        self._use_onnx = False
        self.backend_name = "multilingual-e5-small-torch"
        self.num_layers = int(cfg.get("num_hidden_layers", 12))
        self.num_heads = int(cfg.get("num_attention_heads", 12))
        self.intermediate_size = int(cfg.get("intermediate_size", 1536))
        weights = _load_safetensors_f32(self.model_dir / "model.safetensors")

        def _w(suffix: str) -> "torch.Tensor":
            for cand in (suffix, f"roberta.{suffix}", f"bert.{suffix}"):
                if cand in weights:
                    return weights[cand]
            raise KeyError(f"Missing weight {suffix}")

        self.word_emb = nn.Embedding(int(cfg["vocab_size"]), self.hidden_size)
        self.pos_emb = nn.Embedding(int(cfg["max_position_embeddings"]), self.hidden_size)
        self.type_emb = nn.Embedding(int(cfg.get("type_vocab_size", 1)), self.hidden_size)
        self.emb_ln = nn.LayerNorm(self.hidden_size, eps=float(cfg.get("layer_norm_eps", 1e-5)))

        self.word_emb.weight.data.copy_(_w("embeddings.word_embeddings.weight"))
        self.pos_emb.weight.data.copy_(_w("embeddings.position_embeddings.weight"))
        self.type_emb.weight.data.copy_(_w("embeddings.token_type_embeddings.weight"))
        self.emb_ln.weight.data.copy_(_w("embeddings.LayerNorm.weight"))
        self.emb_ln.bias.data.copy_(_w("embeddings.LayerNorm.bias"))

        self.layers = nn.ModuleList(
            [_BertLayer(self.hidden_size, self.num_heads, self.intermediate_size) for _ in range(self.num_layers)]
        )
        for idx, layer in enumerate(self.layers):
            p = f"encoder.layer.{idx}"
            layer.attn.query.weight.data.copy_(_w(f"{p}.attention.self.query.weight"))
            layer.attn.query.bias.data.copy_(_w(f"{p}.attention.self.query.bias"))
            layer.attn.key.weight.data.copy_(_w(f"{p}.attention.self.key.weight"))
            layer.attn.key.bias.data.copy_(_w(f"{p}.attention.self.key.bias"))
            layer.attn.value.weight.data.copy_(_w(f"{p}.attention.self.value.weight"))
            layer.attn.value.bias.data.copy_(_w(f"{p}.attention.self.value.bias"))
            layer.attn.out_dense.weight.data.copy_(_w(f"{p}.attention.output.dense.weight"))
            layer.attn.out_dense.bias.data.copy_(_w(f"{p}.attention.output.dense.bias"))
            layer.attn.out_ln.weight.data.copy_(_w(f"{p}.attention.output.LayerNorm.weight"))
            layer.attn.out_ln.bias.data.copy_(_w(f"{p}.attention.output.LayerNorm.bias"))
            layer.inter.weight.data.copy_(_w(f"{p}.intermediate.dense.weight"))
            layer.inter.bias.data.copy_(_w(f"{p}.intermediate.dense.bias"))
            layer.out_dense.weight.data.copy_(_w(f"{p}.output.dense.weight"))
            layer.out_dense.bias.data.copy_(_w(f"{p}.output.dense.bias"))
            layer.out_ln.weight.data.copy_(_w(f"{p}.output.LayerNorm.weight"))
            layer.out_ln.bias.data.copy_(_w(f"{p}.output.LayerNorm.bias"))
        self.layers.eval()

    @staticmethod
    def _mean_pool_l2_np(last_hidden: "np.ndarray", mask: "np.ndarray") -> "np.ndarray":
        m = mask[..., None].astype(np.float32)
        summed = (last_hidden * m).sum(axis=1)
        denom = np.clip(m.sum(axis=1), 1e-9, None)
        emb = summed / denom
        norms = np.clip(np.linalg.norm(emb, axis=1, keepdims=True), 1e-12, None)
        return (emb / norms).astype(np.float32)

    def encode_texts(self, texts: list[str], *, is_query: bool = False, max_length: int = 256, batch_size: int = 32) -> "np.ndarray":
        if not texts:
            return np.empty((0, self.hidden_size), dtype=np.float32)
        pref = E5_QUERY_PREFIX if is_query else E5_PASSAGE_PREFIX
        prepared = [self.tokenizer.encode(pref + t, max_length=max_length) for t in texts]
        outputs: list[np.ndarray] = []

        for start in range(0, len(prepared), batch_size):
            chunk = prepared[start : start + batch_size]
            max_len = max(len(seq) for seq in chunk)
            ids_np = np.full((len(chunk), max_len), self.pad_id, dtype=np.int64)
            mask_np = np.zeros((len(chunk), max_len), dtype=np.int64)
            for i, seq in enumerate(chunk):
                ids_np[i, : len(seq)] = np.asarray(seq, dtype=np.int64)
                mask_np[i, : len(seq)] = 1

            if self._use_onnx:
                feed: dict[str, np.ndarray] = {"input_ids": ids_np, "attention_mask": mask_np}
                if "token_type_ids" in self._ort_inputs:
                    feed["token_type_ids"] = np.zeros_like(ids_np)
                hidden = self.session.run(None, feed)[0]
                outputs.append(self._mean_pool_l2_np(hidden, mask_np))
            else:
                with torch.inference_mode():
                    input_ids = torch.from_numpy(ids_np)
                    mask = torch.from_numpy(mask_np.astype(np.float32))
                    if "roberta" in self.model_type:
                        mask_int = input_ids.ne(self.pad_id).long()
                        pos_ids = (torch.cumsum(mask_int, dim=1) * mask_int) + self.pad_id
                    else:
                        pos_ids = torch.arange(max_len, dtype=torch.long).unsqueeze(0).expand_as(input_ids)
                    type_ids = torch.zeros_like(input_ids)
                    x = self.emb_ln(self.word_emb(input_ids) + self.pos_emb(pos_ids) + self.type_emb(type_ids))
                    ext_mask = (1.0 - mask[:, None, None, :]) * -1e4
                    for layer in self.layers:
                        x = layer(x, ext_mask)
                    hidden = x.float().numpy()
                    outputs.append(self._mean_pool_l2_np(hidden, mask_np))
        return np.concatenate(outputs, axis=0)


_ENCODER_CACHE: dict[str, object] = {}


def is_multilingual_ready() -> bool:
    mdir = resolve_multilingual_dir()
    if not (mdir / "tokenizer.json").is_file():
        return False
    has_onnx = _ORT_AVAILABLE and any(
        (mdir / p).is_file() for p in ("model_quantized.onnx", "onnx/model_quint8_avx2.onnx", "model.onnx")
    )
    has_torch = _TORCH_AVAILABLE and (mdir / "model.safetensors").is_file()
    return bool(has_onnx or has_torch)


def get_encoder_status() -> dict[str, object]:
    bge_dir = resolve_bge_dir()
    bge_ready = _is_readable(bge_dir / "model.safetensors") and _is_readable(bge_dir / "vocab.txt") and _TORCH_AVAILABLE
    multi_ready = is_multilingual_ready()
    active = "none (BM25 + CC-CEDICT)"
    if multi_ready:
        enc = get_bge_encoder()
        if enc is not None:
            active = getattr(enc, "backend_name", "multilingual-e5-small")
    elif bge_ready:
        active = "bge-small-en-v1.5-torch"
    return {
        "native_multilingual_ready": multi_ready,
        "onnx_runtime_available": _ORT_AVAILABLE,
        "bge_neural_ready": bge_ready,
        "active_encoder_backend": active,
    }


def get_bge_encoder():
    """Return cached local neural encoder keyed by resolved model directory (L03)."""
    if is_multilingual_ready():
        mdir = resolve_multilingual_dir().resolve()
        mkey = f"e5:{mdir}"
        if mkey in _ENCODER_CACHE:
            return _ENCODER_CACHE[mkey]
        try:
            enc = MultilingualE5Encoder(mdir)
            _ENCODER_CACHE[mkey] = enc
            return enc
        except Exception:
            pass
    if _TORCH_AVAILABLE:
        model_dir = resolve_bge_dir().resolve()
        if (model_dir / "model.safetensors").is_file() and (model_dir / "vocab.txt").is_file():
            bkey = f"bge:{model_dir}"
            if bkey not in _ENCODER_CACHE:
                _ENCODER_CACHE[bkey] = PureTorchBGEEncoder(model_dir)
            return _ENCODER_CACHE[bkey]
    return None


get_embedding_encoder = get_bge_encoder
