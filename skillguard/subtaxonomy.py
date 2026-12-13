"""Hierarchical L1 -> L2 Sub-Discipline & Cross-Disciplinary (Method x Domain) Taxonomy."""

from __future__ import annotations

import re

try:
    import numpy as np
except ImportError:  # pragma: no cover - optional dependency
    np = None  # type: ignore[assignment]

from .bilingual_dict import translate_zh_to_english_query
from .neural_bge import get_bge_encoder

SUBDISCIPLINE_TAXONOMY: dict[str, dict] = {
    # --- Natural, Biomedical & Cross-Disciplinary Sciences (8 L2 branches) ---
    "bioinformatics-genomics": {
        "parent_l1": "domain-science-other",
        "label_zh": "生物信息与基因组学",
        "prototype_en": "Bioinformatics, genomics, single-cell RNA sequencing, transcriptomics, proteomics, protein sequence and structure analysis, phylogenetic trees, GWAS, variant calling, and Snakemake or Nextflow omics pipelines.",
        "en_terms": [
            "bioinformatic", "genomic", "transcriptom", "single-cell", "scrna", "rna-seq",
            "chip-seq", "atac-seq", "proteom", "protein sequence", "protein structure",
            "sequence alignment", "phylogenet", "gwas", "variant calling", "variant interpretation",
            "copy number variation", "metagenom", "crispr", "fasta", "fastq", "snakemake",
            "nextflow", "gene expression", "multi-omics", "anndata", "scanpy",
        ],
        "zh_terms": [
            "生物信息", "生信", "基因组", "转录组", "单细胞", "测序", "蛋白质结构", "基因表达", "系统发育",
        ],
    },
    "biomedical-clinical-health": {
        "parent_l1": "domain-science-other",
        "label_zh": "生物医学、临床与医学影像",
        "prototype_en": "Biomedical research, clinical trials, medical imaging segmentation for CT MRI DICOM and NIfTI scans, digital histopathology whole-slide analysis, electronic health records, oncology, and epidemiology.",
        "en_terms": [
            "biomedical", "clinical trial", "clinical data", "medical imaging", "pathology",
            "histopatholog", "whole-slide", "radiology", "dicom", "nifti", "electronic health record",
            "pharmacovigilance", "epidemiolog", "oncology", "biomarker", "flow cytometry",
            "wet-lab", "healthcare", "medical image", "monai",
        ],
        "zh_terms": [
            "生物医学", "临床", "医学影像", "病理", "放射影像", "电子病历", "流行病学", "医疗健康",
        ],
    },
    "neuroscience-brain-bci": {
        "parent_l1": "domain-science-other",
        "label_zh": "神经科学、脑电与脑机接口",
        "prototype_en": "Computational neuroscience, spiking neural network simulation, electrophysiology, EEG and MEG neurophysiological signal processing, fMRI neuroimaging, NWB neurodata formats, and brain-computer interfaces.",
        "en_terms": [
            "neuroscience", "spiking neural", "electrophysiolog", "neurophysiolog", "eeg", "meg",
            "fmri", "neurodata", "nwb", "brain-computer", "connectom", "synaptic", "neural spike",
            "cortical", "neuroimaging", "neuron", "brian2",
        ],
        "zh_terms": [
            "神经科学", "脑科学", "脑电", "脉冲神经网络", "脑机接口", "神经电生理",
        ],
    },
    "chemistry-molecular-materials": {
        "parent_l1": "domain-science-other",
        "label_zh": "计算化学、药物分子与材料科学",
        "prototype_en": "Computational chemistry, cheminformatics, drug discovery, molecular docking, molecular dynamics simulation, alchemical free energy calculations, OpenMM, RDKit SMILES, DFT quantum chemistry, and materials thermodynamics.",
        "en_terms": [
            "cheminformatic", "medicinal chemistry", "computational chemistry", "molecular dynamics",
            "molecular simulation", "molecular docking", "alchemical free energy", "free energy calculation",
            "rbfe", "abfe", "openmm", "ligand", "smiles", "rdkit", "pharmacophore", "admet", "qsar",
            "density functional", "dft", "crystal structure", "calphad", "thermodynamic",
            "materials science", "catalysis", "polymer", "force field", "protein-ligand",
        ],
        "zh_terms": [
            "计算化学", "化学信息", "分子对接", "分子动力学", "自由能", "药物分子", "配体", "材料科学", "密度泛函", "晶体结构",
        ],
    },
    "geoscience-climate-gis": {
        "parent_l1": "domain-science-other",
        "label_zh": "地理科学、遥感 GIS 与气象气候",
        "prototype_en": "Geoscience, geospatial GIS analysis, satellite and aerial remote sensing imagery, GeoTIFF GeoJSON GDAL and raster pipelines, weather forecasting, meteorology, climate modeling, hydrology, and seismology.",
        "en_terms": [
            "geospatial", "geoscience", "remote sensing", "geotiff", "geojson", "gdal", "rasterio",
            "raster vision", "shapefile", "postgis", "satellite imagery", "aerial imagery",
            "earth observation", "meteorolog", "weather forecast", "climate model", "earth system",
            "nexrad", "hydrolog", "seismolog", "oceanograph", "cartograph", "spatial autocorrelation",
            "geopandas",
        ],
        "zh_terms": [
            "地理科学", "地理信息", "遥感", "卫星影像", "气象", "气候", "地球科学", "水文", "空间分析",
        ],
    },
    "physics-quantum-astronomy": {
        "parent_l1": "domain-science-other",
        "label_zh": "物理学、量子计算与天体物理",
        "prototype_en": "Physics simulation, quantum computing circuits, open quantum systems, Hamiltonians and qubits, computational fluid dynamics, finite element analysis, astrophysics, astronomy lightcurves, and particle physics.",
        "en_terms": [
            "quantum circuit", "quantum computing", "open quantum", "qubit", "hamiltonian",
            "lindblad", "quantum simulation", "physics simulation", "finite element",
            "computational fluid", "fluid-structure", "cfd", "astronomy", "astrophysic",
            "lightcurve", "exoplanet", "cosmolog", "telescope", "particle physics", "molecular beam",
        ],
        "zh_terms": [
            "量子计算", "量子物理", "物理仿真", "流体力学", "有限元", "天体物理", "天文学", "光变曲线",
        ],
    },
    "robotics-autonomous-embodied": {
        "parent_l1": "domain-science-other",
        "label_zh": "机器人学、自动驾驶与具身智能",
        "prototype_en": "Robotics, robot kinematics and inverse kinematics, collision-aware motion planning, trajectory optimization, MPC, embodied AI simulation, robotic manipulation, autonomous driving, LiDAR, and SLAM.",
        "en_terms": [
            "robotics", "robot motion", "robot model", "kinematics", "inverse kinematics",
            "motion planning", "trajectory optimization", "motion retargeting", "ros2",
            "embodied ai", "robotic manipulation", "locomotion", "autonomous driving", "self-driving",
            "autonomous vehicle", "lidar", "slam", "odometry", "lerobot", "sim-to-real",
        ],
        "zh_terms": [
            "机器人", "运动规划", "逆运动学", "轨迹优化", "具身智能", "自动驾驶", "激光雷达",
        ],
    },
    "math-optimization-econometrics": {
        "parent_l1": "domain-science-other",
        "label_zh": "数学规划、运筹优化与因果计量",
        "prototype_en": "Mathematical optimization, linear and mixed-integer programming, operations research, vehicle routing solvers, symbolic mathematics, formal theorem proving, causal inference, econometrics, and Bayesian MCMC.",
        "en_terms": [
            "mathematical optimization", "linear programming", "mixed-integer", "milp",
            "nonlinear programming", "vehicle routing", "operations research", "constraint programming",
            "convex optimization", "symbolic math", "theorem proving", "lean4", "coq",
            "causal inference", "econometric", "panel data", "bayesian inference",
            "markov chain monte carlo", "discrete-event simulation", "pyomo", "optimization model",
        ],
        "zh_terms": [
            "数学规划", "运筹优化", "线性规划", "整数规划", "因果推断", "计量经济", "贝叶斯推断", "定理证明",
        ],
    },
    # --- Computer Science, Deep Learning & Machine Learning (7 L2 branches) ---
    "dl-llm-nlp-rag": {
        "parent_l1": "ai-ml-llm",
        "label_zh": "大语言模型、自然语言处理与 RAG",
        "prototype_en": "Large language models, natural language processing, retrieval-augmented generation RAG, prompt engineering, instruction fine-tuning with LoRA or RLHF, tokenizers, text classification, and embedding retrieval benchmarks.",
        "en_terms": [
            "large language model", "language model", "rag", "retrieval-augmented", "prompt engineering",
            "fine-tuning", "instruction tuning", "lora", "qlora", "rlhf", "dpo", "tokenizer",
            "named entity recognition", "text classification", "text generation", "question answering",
            "semantic search", "embedding benchmark", "information retrieval", "nlp",
        ],
        "zh_terms": [
            "大语言模型", "大模型", "自然语言处理", "检索增强", "提示词工程", "指令微调", "分词",
        ],
    },
    "dl-computer-vision-3d": {
        "parent_l1": "ai-ml-llm",
        "label_zh": "深度学习：计算机视觉与三维感知",
        "prototype_en": "Deep learning computer vision, object detection, semantic and instance segmentation, video action recognition, 3D point clouds and bounding boxes, pose estimation, video matting, OCR, and diffusion image generation.",
        "en_terms": [
            "computer vision", "object detection", "semantic segmentation", "instance segmentation",
            "action recognition", "video matting", "optical flow", "3d point cloud", "3d bounding box",
            "3d object", "pose estimation", "image classification", "image segmentation",
            "image super-resolution", "diffusion model", "text-to-image", "ocr", "convolutional network",
            "3d resnet", "yolo", "object tracking",
        ],
        "zh_terms": [
            "计算机视觉", "目标检测", "图像分割", "视频动作识别", "三维点云", "三维卷积", "姿态估计", "图像生成",
        ],
    },
    "dl-speech-audio-multimodal": {
        "parent_l1": "ai-ml-llm",
        "label_zh": "深度学习：语音、音频与多模态",
        "prototype_en": "Deep learning speech and audio processing, automatic speech recognition ASR, text-to-speech synthesis TTS, voice cloning, speech enhancement and noise suppression, speaker diarization, and music transcription.",
        "en_terms": [
            "speech recognition", "automatic speech", "asr", "text-to-speech", "tts", "voice cloning",
            "speech enhancement", "noise suppression", "speaker diarization", "audio generation",
            "music information retrieval", "music transcription", "acoustic model",
        ],
        "zh_terms": [
            "语音识别", "语音合成", "语音降噪", "音频处理", "声纹识别",
        ],
    },
    "ml-classical-tabular-timeseries": {
        "parent_l1": "ai-ml-llm",
        "label_zh": "机器学习：表格特征、时序预测与聚类",
        "prototype_en": "Classical machine learning, tabular feature engineering, gradient boosting XGBoost and LightGBM, AutoML, UMAP dimensionality reduction, clustering, anomaly detection, time series forecasting, and label noise detection.",
        "en_terms": [
            "tabular data", "feature engineering", "automated feature", "gradient boosting",
            "xgboost", "lightgbm", "catboost", "scikit-learn", "automl", "dimensionality reduction",
            "umap", "t-sne", "anomaly detection", "outlier detection", "time series forecast",
            "confident learning", "label error", "label noise", "concept drift", "data drift",
            "hyperparameter optimization",
        ],
        "zh_terms": [
            "机器学习", "特征工程", "表格数据", "时间序列预测", "降维聚类", "异常检测", "超参数优化", "数据漂移",
        ],
    },
    "mlops-distributed-systems": {
        "parent_l1": "ai-ml-llm",
        "label_zh": "机器学习系统：分布式训练、算子与推理加速",
        "prototype_en": "Machine learning systems engineering, distributed GPU training with DeepSpeed FSDP and Accelerate, CUDA and Triton kernel optimization, TensorRT and vLLM inference acceleration, model quantization, and MLOps tracking.",
        "en_terms": [
            "distributed training", "deepspeed", "fsdp", "megatron", "data parallel", "model parallel",
            "cuda kernel", "triton kernel", "tensorrt", "vllm", "model quantization", "onnx runtime",
            "experiment tracking", "mlops", "model serving", "inference server", "cuda-accelerated",
        ],
        "zh_terms": [
            "分布式训练", "模型并行", "算子优化", "模型量化", "推理加速", "实验追踪",
        ],
    },
    "ai-safety-privacy-federated": {
        "parent_l1": "security",
        "label_zh": "AI 对抗安全、护栏与隐私联邦计算",
        "prototype_en": "AI security and privacy-preserving computing, adversarial robustness and attacks, federated learning, secure multiparty computation, differential privacy, homomorphic encryption, and LLM prompt injection guardrails.",
        "en_terms": [
            "adversarial robustness", "adversarial attack", "adversarial example", "federated learning",
            "secure multiparty", "differential privacy", "homomorphic encryption", "privacy-preserving",
            "llm guardrail", "prompt injection defense", "model watermark",
        ],
        "zh_terms": [
            "对抗鲁棒", "对抗样本", "联邦学习", "隐私计算", "差分隐私", "安全护栏",
        ],
    },
    "cs-systems-compilers-reverse": {
        "parent_l1": "devtools-automation",
        "label_zh": "计算机底层系统：编译原理、内核与逆向分析",
        "prototype_en": "Core computer science systems, compilers LLVM and MLIR, operating system kernels, eBPF, low-level concurrency and memory safety, network protocols, computer graphics shaders, and Ghidra binary reverse engineering.",
        "en_terms": [
            "compiler", "llvm", "mlir", "bytecode", "operating system", "linux kernel", "ebpf",
            "memory safety", "lock-free", "network protocol", "computer graphics", "ray tracing",
            "shader", "reverse engineer", "ghidra", "disassembl", "decompiler", "binary analysis",
        ],
        "zh_terms": [
            "编译原理", "操作系统内核", "内存安全", "网络协议", "计算机图形学", "二进制逆向",
        ],
    },
}


def _compile_sub_bank() -> dict[str, list[tuple[str, re.Pattern | None]]]:
    compiled: dict[str, list[tuple[str, re.Pattern | None]]] = {}
    for sub_id, spec in SUBDISCIPLINE_TAXONOMY.items():
        entries: list[tuple[str, re.Pattern | None]] = []
        seen: set[str] = set()
        for raw in [*spec["en_terms"], *spec["zh_terms"]]:
            low = raw.casefold()
            if low in seen:
                continue
            seen.add(low)
            if low.isascii() and " " not in low and "-" not in low and low.isalnum() and len(low) <= 6:
                pat = re.compile(rf"\b{re.escape(low)}\b")
            else:
                pat = None
            entries.append((low, pat))
        compiled[sub_id] = entries
    return compiled


_COMPILED_SUB_BANK = _compile_sub_bank()
_L2_BGE_PROTO: tuple[list[str], np.ndarray] | None = None


def _get_l2_bge_prototypes() -> tuple[list[str], np.ndarray] | None:
    global _L2_BGE_PROTO
    if _L2_BGE_PROTO is not None:
        return _L2_BGE_PROTO
    enc = get_bge_encoder()
    if enc is None:
        return None
    ids = sorted(SUBDISCIPLINE_TAXONOMY)
    vecs = enc.encode_texts([SUBDISCIPLINE_TAXONOMY[i]["prototype_en"] for i in ids], is_query=False, max_length=128)
    _L2_BGE_PROTO = (ids, vecs)
    return _L2_BGE_PROTO


def classify_subdisciplines(
    name: str,
    description: str,
    doc_text: str,
    *,
    use_bge: bool = False,
) -> dict:
    """Classify a skill into fine-grained multi-label L2 Science/AI/CS sub-disciplines."""
    body = re.sub(r"^---\s*\n.*?\n---(?:\s|$)", "", doc_text, count=1, flags=re.S).strip()
    headings = [m[1].strip() for m in re.finditer(r"(?m)^#{1,3}\s+(.+?)\s*$", body)][:8]
    intro = body[:600]

    name_norm = f" {name.lower().replace('-', ' ').replace('_', ' ')} "
    desc_norm = f" {description.lower()} "
    head_intro_norm = f" {' '.join(headings).lower()} {intro.lower()} "
    fields = ((name_norm, 4), (desc_norm, 3), (head_intro_norm, 1))

    scores: dict[str, int] = {}
    matched_terms: dict[str, list[str]] = {}
    for sub_id, term_list in _COMPILED_SUB_BANK.items():
        total = 0
        hits: list[str] = []
        for term, pat in term_list:
            term_hit = False
            for text, w in fields:
                cnt = len(pat.findall(text)) if pat else text.count(term)
                if cnt > 0:
                    term_hit = True
                    # Cap repeated occurrences of the same term per field to avoid spam inflation
                    total += w * min(cnt, 2)
            if term_hit:
                hits.append(term)
        if total >= 3:
            scores[sub_id] = total
            matched_terms[sub_id] = hits[:6]

    ranked = sorted(scores, key=lambda sid: (-scores[sid], sid))
    sub_categories: list[dict] = []
    if ranked:
        top_score = scores[ranked[0]]
        for sid in ranked[:3]:
            sc = scores[sid]
            if sc < 3 or sc < 0.40 * top_score:
                continue
            spec = SUBDISCIPLINE_TAXONOMY[sid]
            sub_categories.append({
                "id": sid,
                "label_zh": spec["label_zh"],
                "parent_l1": spec["parent_l1"],
                "score": sc,
                "matched": matched_terms[sid],
                "confidence": "high" if (sc >= 6 or len(matched_terms[sid]) >= 2) else "medium",
                "source": "lexical",
            })

    # Selective BGE L2 zero-shot fallback when lexical L2 found nothing (uses focused single-discipline prototypes)
    if use_bge and not sub_categories:
        proto = _get_l2_bge_prototypes()
        enc = get_bge_encoder()
        if proto is not None and enc is not None:
            en_exp, zh_pairs = translate_zh_to_english_query(f"{name} {description}")
            q_text = f"{name.replace('-', ' ')}. {description}. {' '.join(headings[:4])} {en_exp if zh_pairs else ''}".strip()
            if q_text:
                ids, pvecs = proto
                qvec = enc.encode_texts([q_text], is_query=True, max_length=160)[0]
                sims = pvecs @ qvec
                order = np.argsort(-sims)
                top_i, sec_i = int(order[0]), int(order[1])
                top_sim = float(sims[top_i])
                margin = top_sim - float(sims[sec_i])
                if top_sim >= 0.65 and margin >= 0.02:
                    sid = ids[top_i]
                    spec = SUBDISCIPLINE_TAXONOMY[sid]
                    sub_categories.append({
                        "id": sid,
                        "label_zh": spec["label_zh"],
                        "parent_l1": spec["parent_l1"],
                        "score": round(top_sim, 4),
                        "matched": [],
                        "confidence": "medium",
                        "source": "bge_prototype",
                    })

    primary_sub = sub_categories[0] if sub_categories else None
    cross_disc = len(sub_categories) >= 2 and len({s["id"] for s in sub_categories[:2]}) >= 2
    return {
        "sub_categories": sub_categories,
        "primary_sub_category": primary_sub["id"] if primary_sub else None,
        "primary_sub_category_zh": primary_sub["label_zh"] if primary_sub else None,
        "cross_disciplinary": cross_disc,
    }
