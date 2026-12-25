# Third-Party Notices

SkillGuard uses or integrates the following open-source rules and optional model assets:

1. **NVIDIA SkillEvaluator Unicode Smuggling Patterns (`vendor_rules/unicode_smuggle_patterns.yaml`)**
   - License: Apache License 2.0
   - Source: NVIDIA SkillEvaluator v1.2.1

2. **BAAI `bge-small-en-v1.5` (Optional, downloaded on demand via `scripts/bootstrap_models.py`)**
   - License: MIT License
   - Source: https://huggingface.co/BAAI/bge-small-en-v1.5

3. **MDBG `CC-CEDICT` Chinese-English Dictionary (Bundled data snapshot, supplied manually; optional overrides)**
   - Attribution: CC-CEDICT contributors; published by MDBG Chinese Dictionary.
   - Referenced work (from the upstream data notice): CEDICT — Copyright (C) 1997, 1998 Paul Andrew Denisowski.
   - Bundled data header: version 1.0, 2026-12-24T09:06:28Z, 125640 entries. Supplied file and measured content/archive SHA-256 are recorded in the adjacent import manifest. Upstream identity was not independently authenticated.
   - License: Creative Commons Attribution-ShareAlike 4.0 International (CC BY-SA 4.0)
   - Source: https://www.mdbg.net/chinese/dictionary?page=cc-cedict
   - License text: https://creativecommons.org/licenses/by-sa/4.0/
   - Preserve upstream notices and the data import manifest when redistributing dictionary data. The import archive preserves the original decompressed data bytes.
