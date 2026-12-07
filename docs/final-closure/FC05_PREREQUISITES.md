# FC-05 historical tests and protected Linux execution

**19 required Python tests remain blocked by prerequisites.** Ten require the original PG-19 custody package and nine require a qualifying protected Linux process. The review found no basis for reclassifying any of the 19 as inapplicable. Both the first run and the retained-input run collected every test. [Individual classification of all 63 omissions](FC05_OMISSIONS.tsv)

## Why two installations had different totals

| Qualification | Commit | Python tests | Skipped | Passed |
| --- | --- | ---: | ---: | ---: |
| Initial clean installation | `8feb86e8ec10847061b045da145b6975f90e21a5` | 951 | 63 | 888 |
| Installation supplied with original retained inputs | `4bbe549834a3907a938e1b59dd850dda2ccf49a9` | 951 | 19 | 932 |
| Competitive candidate, default installation | `ee531d34a2c1eeaff2047643fcc92d3bd4824c2a` | 964 | 63 | 901 |
| Same competitive candidate, retained-input installation | `ee531d34a2c1eeaff2047643fcc92d3bd4824c2a` | 964 | 19 | 945 |

The comparison matched individual unittest IDs in all four original transcripts and excluded the fixture's nested `test_pg35_inert` demonstration from the parent test count. The same 44 IDs passed in both retained-input runs. Their gates cover PG-06, PG-08, PG-09, PG-12, PG-16, PG-18, PG-20, PG-24, PG-33 and PG-35. Those lanes used verified retained inputs, an isolated CPython invocation for PG-24 and a separate subject Git repository for PG-35. A plain installation still omits those 44. The TSV gives the cause, functional impact, contest relevance and observed outcome for every test. [Individual test evidence](FC05_OMISSIONS.tsv)

## Ten tests requiring the original PG-19 data

Five PG-12 impact-cut tests, three PG-19 decision-history tests and two PG-19 pagination tests all consume the same prior custody package. The policy store must correspond to session `ecc3218bcb3646c389a177bdf345e0d9`. The test contract expects these *exact file bytes*. [Impact reader](../../tests/test_pg12_impact_read_cut.py) · [Historical decision reader](../../tests/test_pg19_active_board_history.py) · [Change pagination](../../tests/test_pg19_change_pages.py)

| Original file | Required SHA-256 |
| --- | --- |
| `policy.json` | `6a41f5609ad5712b5ee681e46578f6a1936f24a447f23e57f95c975954af8c71` |
| `certificate.json` | `83fe4b44794b320a5736fdf175cc922175b50f12dbededac36a5621bb9b9f0b8` |
| `inspect.json` | `88964d50662006c304d0782fd5add6d88faaf3a1d8fa90fbabd854221d454edf` |

The package also requires the native `policy/` and `certificate/` directories, including their session data. Recovery must verify the original inventory and every listed digest, then compare per-file hashes before and after read-only inspection. Related JavaScript receipt coverage separately pins `dossier/receipt.json` to `6e486a9b31ce72e6c547e693bcbd862218ee066f0a3e865e7e9d32cfd65cac29`. The JavaScript checks are outside the Python denominator. [JavaScript receipt contract](../../tests/test_pg19_active_board_receipt.mjs)

On 7 December 2026 the review enumerated 25 advertised branch heads in the private source and two in the private release repository. Their histories contained 393 and five reachable commits respectively. It searched 115 and 92 distinct Git JSON blobs by content digest, inspected the four source PR heads, and cross-checked accessible local project workspaces. The local pass read 6,316 JSON files by content, representing 1,212 distinct digests, plus 16 archives. Across Git and local sources the search inspected 42 distinct containers, including six Git bundles and the user-supplied portable archive. They held 5,624 archive members, including 1,329 JSON members. The four target digests had zero matches. The archive inventory had zero paths matching the native directories or expected session filename. GitHub listed zero release records and zero retained Actions artifacts in both repositories. Local project workspaces also contained no target files by original name. The supplemental PG-19 JavaScript materials preserve projections generated from different stores and independently document the missing receipt fixture. The original directory inventory and its authentication therefore remain unverified. This search describes the accessible custody sources as of that date. [Counts and transcript digests](results/fc05-prerequisites.json)

## Nine protected gateway tests

The unmodified launcher ran from the competitive base on this Cloud host. Installation and pinned-dependency preflight passed with Relate 1.2.0 and `product_execution=NOT_RUN`. Bubblewrap 0.12.0 then returned exit 1 with `bwrap: setting up uid map: Read-only file system`. The evidence includes no output receipt, graph or inner namespace. Debian 13 exposed the current process profile as `kernel` and had no readable enforced Bubblewrap profile. Its existing rootless Docker service listed no running containers or AppArmor security option. The GitHub integration returned HTTP 403 for runner administration, leaving the runner inventory unknown. No usable SSH identity for the historical Ubuntu VM was configured in this session. [Protected launcher](../../scripts/a1-protected.sh) · [Real kernel guard](../../app/src/proofgate_execution/demo_release.py) · [Nine tests](../../tests/test_pg14_demo_only_gateway.py)

An earlier private archive provides a useful distinction. Its two manifests verified across 22 referenced entries. Its Ubuntu 24.04.5 demonstration returned `A1_DEMO_ONLY_VERIFIED` at commit `cddf24929958705ae79465a5869af4c45d65e7d2`. The archive's separate test log explicitly records all nine protected tests as skipped. The archive SHA-256 is `b4e4e5445accd41077a249473c18028ce596dd95195c8422cc2354769eddfdd9`. This result establishes a historical protected demonstration. The nine tests still require an observed run on the final candidate.

## Recovery and acceptance

| Route | Historical custody | Protected execution |
| --- | --- | --- |
| A | Obtain the original producing workstation's sealed PG-19 output, including its manifest, three JSON documents and both native directories. | Restore an authorized non-root SSH identity and trusted host key for the previously used Ubuntu 24.04 VM. Verify the live kernel/profile and run the exact final checkout there. |
| B | Obtain the same bytes and manifest from the custodian's existing private backup or retained CI artifact. | Use an existing authorized Ubuntu workstation or private runner whose live AppArmor profile and network namespace satisfy the checked-in guard. |
| C | Have the custodian run the exact tests against the original material in place and retain the manifest, digest verification, exact candidate SHA and full transcript for independent inspection. | The owner can run the final candidate in an already approved protected environment and return a digest-bound transcript, an independent readback and kernel evidence. |

Set `PROOFGATE_PG19_RETAINED_V1_RECEIPT` only after the originals verify. Run the ten test IDs listed in the TSV and retain the read-only hashes before and after. For the Linux lane, verify the live distribution and the existing time-bound release. Run `bash scripts/a1-protected.sh NEW_RUN_DIR` from the candidate. Run the nine IDs inside the same protected runtime with the pinned environment and a read-only test checkout. Require a non-root UID, the expected enforced profile, distinct network namespace, loopback-only interfaces, no external routes or inherited sockets, `NoNewPrivs` and zero capabilities. Retain output proving nine passes, zero skips, the execution outcome and receipt on reopening. Repeat the final regression with the recovered prerequisites. Ordinary replay and regenerated stores cannot establish these historical or kernel-specific outcomes.
