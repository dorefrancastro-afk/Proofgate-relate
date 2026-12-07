# Notices and attribution

ProofGate was created by DoreCastro. The first-party code and fictional demonstration material are provided for private evaluation. The project owner has reserved the public licensing decision. The upstream licenses listed below apply to their respective third-party components.

Relate by Neo4j is the embedded graph engine. The native wheel `relate-db` 1.2.0 and browser package `@relate/relate-wasm` 1.5.0 use Apache 2.0. The repository includes the [native license](vendor/RELATE-LICENSE.txt) and [browser license](web/relate-demo/RELATE-LICENSE.txt). The browser build copies the license into the distribution. [Relate source](https://github.com/relatedb/relate)

The runtime downloads upstream distributions from PyPI and npm. The Python wheel lock records exact distribution hashes and the browser lock records npm integrity. The distributions carry their upstream notices.

| Python packages | License reported by the pinned distributions |
| --- | --- |
| annotated-doc, annotated-types, anyio, FastAPI, h11, Pydantic, pydantic-core, typing-inspection | MIT |
| Click, idna, Starlette, Uvicorn | BSD-3-Clause |
| typing-extensions | PSF-2.0 |
| relate-db | Apache-2.0 |

OpenAI Codex assisted engineering, testing and technical writing. Playwright and Chromium are used for verification. The demo uses fictional input data and locally executed rules and Cypher.
