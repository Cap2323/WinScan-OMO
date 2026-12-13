# Third-party components

The file `models/EMBER2024_PE.model` is the authors' pretrained EMBER2024 PE baseline, not a model trained by the WinScan project.

- Model: https://huggingface.co/joyce8/EMBER2024-benchmark-models
- Revision: e5b945dd90e1a1a1ec0cc07b3a17b52e9ba2d0c2
- File: EMBER2024_PE.model
- Declared license: Apache-2.0 (model repository metadata).
- SHA-256 and exact feature-extractor identity are recorded in models/model-info.json.

The included thrember wheel was built from unmodified source:

- https://github.com/FutureComputing4AI/EMBER2024
- Commit: 0ef753e81d98bf209f71b03cd331dfc190b5b54d
- Version: thrember 0.1.0, EMBER feature version 3.
- License: Apache-2.0; original text is included in ml/vendor/EMBER2024-LICENSE.txt.
- The wheel is included to avoid requiring Git on the user's computer. Its runtime dependencies are installed separately using requirements.txt.

Reference: Robert J. Joyce, Gideon Miller, Phil Roth, Richard Zak, Elliott Zaresky-Williams, Hyrum Anderson, Edward Raff, James Holt. 2025. EMBER2024 - A Benchmark Dataset for Holistic Evaluation of Malware Classifiers. KDD 2025. https://arxiv.org/abs/2506.05074

LightGBM, NumPy, scikit-learn, pefile and other Python dependencies retain their respective licenses, distributed with their packages. 

## Additions in 1.0

The project's own `models/WinScan_PE.model` is trained on the bounded EMBER2024 sample documented in `research/data/manifest.json`. It is separate from the author-provided baseline. Dataset source: https://huggingface.co/datasets/joyce8/EMBER2024, pinned revision `3d23efef7c0f0b702c5024400cfff4c3744a3832`. Only numeric/string feature records are processed; malware executables are not downloaded or redistributed.

`ml/vendor/oscrypto-1.3.0-py3-none-any.whl` is built from unmodified https://github.com/wbond/oscrypto source commit `76bfdcb7285d856c44f8d0fbafe0ecca1c6d2f8b` (MIT). Its upstream version string remains 1.3.0; this is a source snapshot, **not** the older PyPI 1.3.0 wheel. This snapshot includes the upstream OpenSSL version-detection fix. License is in `ml/vendor/oscrypto-LICENSE.txt`; checksum is in `models/model-info.json`. Windows uses the native crypto backend.

YARA rules are executed by YARA-X 1.25.0 (BSD-3-Clause): https://github.com/VirusTotal/yara-x. Python API: https://virustotal.github.io/yara-x/docs/api/python/. Installed package includes its license. `rules/winscan.yar` contains original project demonstration/heuristic rules; it is not a curated malware signature feed.

Desktop UI uses Python's Tkinter (Python/Tcl/Tk licenses). History uses SQLite through the Python standard library. Process memory sampling uses psutil 7.2.2 (BSD-3-Clause). Exact direct dependency pins are in `requirements.txt`; environment snapshots are recorded in research results.

The Windows executable built from source includes the Go runtime. The Go BSD-style license is included in `licenses/GO-LICENSE.txt`.

## Data subset

The four compressed arrays in `research/data` are transformed subsets of EMBER2024 (Apache-2.0). The extraction, sampling, date splits and deduplication are described in `research/data/manifest.json`, `research/data/challenge-manifest.json` and `research/prepare.py`. The source authors are listed above. The Apache-2.0 license is bundled at `ml/vendor/EMBER2024-LICENSE.txt`. The source dataset and reference model are available from the links above.
