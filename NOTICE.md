# Notices and attribution

ProofGate was created by DoreCastro. Copyright (c) 2026 DoreCastro.

ProofGate's first-party code, documentation, and fictional demonstration data, including the data in the saved Relate graphs, are licensed under `MIT OR Apache-2.0`. Externally hosted audiovisual material is outside the scope of the grant. The upstream licenses and notices below apply to their respective third-party components. [ProofGate license](LICENSE)

Relate by Neo4j is the embedded graph engine. The native wheel `relate-db` 1.2.0 and browser package `@relate/relate-wasm` 1.5.0 use Apache 2.0. The repository includes the [native license](vendor/RELATE-LICENSE.txt) and [browser license](web/relate-demo/RELATE-LICENSE.txt). The browser build copies the license into the distribution. [Relate source](https://github.com/relatedb/relate)

The runtime downloads upstream distributions from PyPI and npm. The Python wheel lock records exact distribution hashes and the browser lock records npm integrity. The distributions carry their upstream notices.

| Python packages | License reported by the pinned distributions |
| --- | --- |
| annotated-doc, annotated-types, anyio, FastAPI, h11, Pydantic, pydantic-core, typing-inspection | MIT |
| Click, idna, Starlette, Uvicorn | BSD-3-Clause |
| typing-extensions | PSF-2.0 |
| relate-db | Apache-2.0 |

OpenAI Codex assisted engineering, testing and technical writing. Playwright and Chromium are used for verification. The demo uses fictional input data and locally executed rules and Cypher.

The public CPython lifecycle snapshots used by the DevOps comparison come from the Python Developer's Guide maintainers. The original evidence and its CC0 1.0 dedication are retained separately from ProofGate's policies and fixture artifacts. [Public data and upstream dedication](docs/competitive/REAL_DATA_PROVENANCE.md)

The archived actions/checkout package lockfiles are unmodified first-party downloads, verified against the commit IDs in the source manifest. GitHub, Inc. licenses the checkout files under MIT and the original notice accompanies each grouped archive. GitHub Security Advisories data is licensed under CC BY 4.0. ProofGate retains the advisory identifier, timestamps and npm version ranges as a JSON projection and links to the original. The captured dependencies are evidence and are never installed by the demo. [Manifest and original source links](docs/final-closure/public-data/checkout/manifest.json) · [actions/checkout MIT notice](docs/final-closure/public-data/checkout/LICENSE-UPSTREAM-MIT) · [Advisory data attribution](docs/final-closure/public-data/checkout/LICENSE-ADVISORY-CC-BY-4.0.md) · [Original advisory](https://github.com/advisories/GHSA-cxrh-j4jr-qwg3)
