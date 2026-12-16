"""SkillGuard: Anti-Fluff Agent Skill Vetting Gateway & Local/Online Discovery Engine."""

from .context_trimmer import build_token_efficient_brief
from .engine import ContentAddressedCache, ProgressiveEvaluationPipeline, SCHEMA_VERSION, assess_skill
from .library_manager import SkillLibraryManager
from .online_discovery import OnlineSkillSearcher, build_github_queries, parse_github_target
from .quality_grader import grade_intrinsic_quality
from .sandbox_runner import run_tier3_sandbox_probe
from .subtaxonomy import SUBDISCIPLINE_TAXONOMY, classify_subdisciplines

__version__ = "1.4.1"

__all__ = [
    "__version__",
    "SCHEMA_VERSION",
    "SUBDISCIPLINE_TAXONOMY",
    "ContentAddressedCache",
    "OnlineSkillSearcher",
    "ProgressiveEvaluationPipeline",
    "SkillLibraryManager",
    "assess_skill",
    "build_github_queries",
    "build_token_efficient_brief",
    "classify_subdisciplines",
    "grade_intrinsic_quality",
    "parse_github_target",
    "run_tier3_sandbox_probe",
]
