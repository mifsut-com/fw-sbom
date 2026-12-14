# MIFSUT Scan

*Formerly `fw-sbom` (renamed in v3.0.0: command `mifsut-scan`, VEX file `mifsut-scan.vex.json`; the old VEX file name still works).*

SBOM, known vulnerabilities and evidence for the EU Cyber Resilience Act, for **ESP32 firmware** built with **PlatformIO / Arduino** or **ESP-IDF**.

```bash
pip install mifsut-scan==3.0.0                                  # standard library only, no dependencies
mifsut-scan path/to/project -o sbom.cdx.json                    # SBOM only, offline
mifsut-scan path/to/project --check --report cra-report.md      # + vulnerabilities and a report
```

From a clone, without installing: `python3 mifsut-scan/scan.py path/to/project`.

Why: the CRA (Regulation (EU) 2024/2847, Annex I part II) requires manufacturers to document the components of their products in a machine-readable SBOM and to handle their vulnerabilities for the whole support period. Since 11 September 2026, actively exploited vulnerabilities must be reported within 24 hours (Art. 14). To do any of that you first need to know what is inside your firmware.

## What it finds

**Components** (CycloneDX 1.5, with the dependency graph):
- `platformio.ini` (`platform`, `framework`, `lib_deps`, `extends`, `${section.key}`) and the **exact versions PlatformIO installed** in `.pio/libdeps`, including **transitive libraries** from each `library.json`.
- **The Espressif core that ends up in the firmware:** PlatformIO platform → arduino-esp32 → ESP-IDF → mbedTLS / lwIP. For example, `espressif32@6.12.0` ships arduino-esp32 2.0.17, which is built on ESP-IDF 4.4.7 with mbedTLS 2.28.7 and lwIP 2.1.2. The mapping lives in `mifsut_scan/data/core_map.json` (generated from public release data by `tools/build_core_map.py`).
- **ESP-IDF projects** from `dependencies.lock` of the IDF Component Manager: no ESP-IDF install and no build needed, so it runs in any CI.
- Dependencies declared without an exact version (`--strict` fails the build on them).

**Vulnerabilities** (`--check`, free sources only, cached for 24 h):
- **NVD** by CPE for ESP-IDF, arduino-esp32, mbedTLS and lwIP, with version ranges evaluated locally. ESP-IDF entries list the last affected release of each branch; a branch the NVD does not list is reported as *not assessed*, not as safe.
- **Espressif security advisories** (GitHub) for ESP-IDF.
- **OSV.dev** for libraries hosted on GitHub.
- **Git history:** when OSV records the commit that fixed a CVE and that commit is already in your release tag, the finding is dismissed with that evidence (backported fixes). A fix commit that is *not* in the tag proves nothing (maintenance branches get cherry-picks), so those stay open.
- **End of life:** warns when your ESP-IDF branch no longer gets security fixes from Espressif.

**Evidence for "not affected"** from the linker map (`.pio/build/*/firmware.map` or `build/*.map`): mifsut-scan counts the bytes each ESP-IDF library contributes to the image. A Bluetooth CVE in a firmware that links 0 bytes of the Bluetooth stack gets a *suggestion* of `not_affected / code_not_present`. A person confirms it; mifsut-scan never decides for you.

**VEX:** your decisions live in `mifsut-scan.vex.json` next to `platformio.ini` and go into the SBOM as CycloneDX `analysis`. Generate a template with `--vex-template mifsut-scan.vex.json`:

```json
{"CVE-2025-27809": {"component": "mbedtls", "state": "not_affected",
                    "justification": "code_not_present", "detail": "No TLS: libmbedtls links 0 bytes"}}
```

**Report** (`--report`, `--lang en|es`): Markdown for the technical file (Annex VII): components, core chain, findings to decide, decisions, dismissed findings with evidence, vendor advisories not assessed, end-of-life warnings and a CRA checklist.

## In CI (GitHub Actions)

```yaml
- uses: mifsut-com/mifsut-scan@v3
  with:
    project: .
    fail-on: high        # fail on open high/critical vulnerabilities
    report: mifsut-scan-report.md
```

The SBOM and the report are uploaded as an artifact and the report is added to the job summary.

## Options

| Option | |
|---|---|
| `-o FILE` | CycloneDX output (`-` stdout, `''` none) |
| `--env NAME` | one PlatformIO environment |
| `--strict` | exit 1 if a dependency has no exact version |
| `--check` | look up known vulnerabilities |
| `--fail-on SEV` | exit 1 if an open finding (to decide, or marked `exploitable`) is `low`/`medium`/`high`/`critical` or worse (exit 3 if a source was unreachable) |
| `--vex FILE`, `--vex-template FILE` | read your decisions / write a file to fill in |
| `--report FILE`, `--lang en\|es` | CRA report |
| `--core esp-idf=5.1.4` | force a core version that cannot be resolved |
| `--map FILE` | linker map to use as evidence |
| `--refresh`, `--no-git` | ignore the cache / skip the git-history check |

`NVD_API_KEY` (free) speeds up the first NVD download; `GITHUB_TOKEN` raises the GitHub API limit for the git-history check.

## Limits

- Arduino libraries rarely have CVE records; most real findings come from the Espressif core.
- NVD ranges are sometimes wrong for maintenance branches (e.g. mbedTLS 2.28 LTS). That is why findings start *in triage* and the report says what was checked and how.
- The linker map shows what is linked, not what is reachable at run time.
- It helps you build the evidence; the assessment of the product remains yours.

## Test

```bash
python3 -m pytest tests
```

MIT. Made by [MIFSUT](https://mifsut.com) · [mifsut-scan page and continuous monitoring waitlist](https://mifsut.com/mifsut-scan/). Free CRA classifier: [mifsut.com/cra](https://mifsut.com/cra). Guide: [CRA for ESP32 and PLC firmware](https://mifsut.com/guias/cra-firmware-esp32/) (Spanish).
