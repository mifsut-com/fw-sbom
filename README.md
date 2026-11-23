# fw-sbom

Generate a [CycloneDX](https://cyclonedx.org/) SBOM (software bill of materials) from a PlatformIO / Arduino-on-ESP32 project, and see which dependencies you have not pinned.

Why: the EU Cyber Resilience Act (Regulation 2024/2847, Annex I part II) requires manufacturers of products with digital elements to document their components in a machine-readable SBOM, covering at least top-level dependencies. If `lib_deps` says `PubSubClient` with no version, you cannot say what is inside your firmware, and you cannot match it against vulnerability data.

```bash
python3 fw_sbom.py path/to/project -o sbom.json
python3 fw_sbom.py path/to/project --strict   # exit 1 if anything is unpinned (for CI)
```

Standard library only, Python 3.9+. Reads `platformio.ini`: `platform`, `framework` and `lib_deps` of each `[env:*]` section (inheriting from `[env]`).

## What it does not do

- It reads declared dependencies. It does not resolve transitive libraries, read `library.json` of each library, or inspect compiled binaries.
- Ranges such as `^7.0.0` are reported as declared and flagged as not pinned. The exact version comes from your lock state, not from this tool.
- Only `${section.key}` references and `extends` are expanded; other PlatformIO macros are not.
- No vulnerability matching. Feed the output to Grype, Dependency-Track or similar.
- It does not make you CRA compliant. Check the result before you file it.

## Example

```
$ python3 fw_sbom.py examples -o sbom.json
6 components, 2 not pinned: ArduinoJson, Adafruit BME280 Library
```

## Test

```bash
python3 -m pytest tests   # or call the test functions directly
```

MIT. Made by [mifsut.com](https://mifsut.com). Free classifier for the CRA: [mifsut.com/cra](https://mifsut.com/cra). Guide: [CRA for ESP32 and PLC firmware](https://mifsut.com/guias/cra-firmware-esp32/) (Spanish).
