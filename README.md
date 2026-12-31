# Droidtect

Droidtect is an open-source desktop project for local Android APK security reviews. It is designed for developers, security learners and reviewers working with applications they own or have explicit permission to test.

## Project status

Phase 4 is the first usable local static-review milestone. Import an APK, run a static scan, review findings, reopen saved scans, and export JSON or HTML reports. The workflow runs offline after dependencies are installed.

## Run from source

Use a graphical desktop, Python 3.12 and `uv`. Run these commands from the project root. `uv` installs the versions in `uv.lock` into a project virtual environment. [uv installation guide](https://docs.astral.sh/uv/getting-started/installation/)

```sh
uv sync --locked --python 3.12
uv run --locked python -m droidtect
```

The workspace opens at 1280 × 800 logical pixels and supports resizing to 1000 × 640. Select **Import APK…** or press **Ctrl+O**, then choose an APK you are authorized to review. Import has a cancel action. **APK details** shows identity, manifest declarations, permissions, components, signing records and archive files. Select a table cell to read or copy its full value.

### APK coverage and limits

- Droidtect hashes a bounded in-memory snapshot in chunks, checks ZIP structure and member CRCs, and reads the compiled `AndroidManifest.xml`. Archive entries stay in memory during inspection. The worker uses the desktop user's OS permissions.
- The importer accepts standalone ZIP32 APKs with stored or deflated members. Inputs such as app bundles, split packages, encrypted ZIPs and ZIP64 are unsupported. Missing or resource-backed labels, version names and SDK values appear as **Unknown**. SDK fields represent declarations.
- Limits are 128 MiB per APK, 512 MiB expanded, up to 10,000 ZIP entries, components or permission declarations per inventory, a 4 MiB central directory, a 2 MiB manifest, and a 30-second import deadline. Certificate parsing has a separate 4 MiB limit for v1 records and the APK signing block.
- Signing evidence covers matched v1 records and readable v2, v3 and v3.1 records. The app shows SHA-256 fingerprints of embedded certificates. Signature validity, certificate trust, signing lineage and v4 sidecar signatures are outside this inspection. Unreadable certificate metadata can leave the rest of the APK details available.

### Run the static checks

1. In **Scan setup**, review the selected APK and choose **Standard** or **Manifest only**. Standard runs all six checks. Manifest only runs the five manifest-derived checks.
2. Select **Start scan**. The footer shows the active check and evaluated count. **Cancel scan** preserves checks that already finished. The worker has a cooperative 10-second deadline and records up to 100 observations per check.
3. In **Overview**, review finding severity counts, check coverage and scan status. Select a coverage row for its reason, scope and evidence.
4. Open **Findings** to search titles, rule IDs and evidence, or filter by severity, confidence or category. Select a row and choose **Open evidence** to read and copy its evidence and review its remediation. Use **Ctrl+F** to focus finding search. The table headers sort the results. Source, coverage and review filters appear when the result offers more than one value for that field.

### Reopen scans and export reports

1. In **Scan setup**, choose **Until deleted**, **30 days**, or **This session only** under **History retention**. **Until deleted** is the default. Retained scans save each completed check and the final result, including partial and cancelled scans.
2. Open **History**, search by package, filename, version name or SHA-256, and select **Open scan**. The original APK is optional when reopening a scan. Select **Delete scan…** to remove a saved scan and its evidence from history.
3. In **Reports**, choose HTML or JSON, select the findings to include, and optionally enable **Include redacted evidence and check observations**. Evidence is omitted by default. Every export includes input identity, profile, versions, check coverage and limitations. Check counts describe the full scan, and the findings section follows the selected scope.
4. Select **Export report…** and choose a local destination. The app displays a copyable path after the save succeeds. HTML is self-contained and works in a browser offline.

The JSON report has `schema_version: 1` and top-level `input`, `scan`, `selection`, `checks` and `findings` sections. `scan` records UTC timestamps, the profile, request limits and tool and rule-set versions. `checks` always represents coverage for the full profile. `selection` records the export's finding counts and evidence mode. Per-finding `evidence` and per-check `observations` appear when their inclusion is enabled.

Each rule below is version `1.0.0`.

| Rule | Output and scope |
| --- | --- |
| `DT-MAN-001` | Medium finding for an explicit debuggable flag. Debug and internal builds can enable it intentionally. [Android debuggable flag](https://developer.android.com/privacy-and-security/risks/android-debuggable) |
| `DT-MAN-002` | Low finding for an explicit or default backup allowance. Backup data selection and device transfer behavior require separate review. [Android backup configuration](https://developer.android.com/identity/data/autobackup) |
| `DT-CMP-001` | Inventory of explicit component exports and the presence of component permission attributes. Implicit exports and effective access are outside scope. [Android exported attribute](https://developer.android.com/privacy-and-security/risks/android-exported) |
| `DT-PERM-001` | Inventory of camera, microphone, fine and coarse location, contacts, and SMS read requests. Includes declared API bounds where available. [Android permission declarations](https://developer.android.com/guide/topics/manifest/uses-permission-element) |
| `DT-NET-001` | Medium finding for manifest cleartext allowance on Android 9 or later. Network Security Config XML, unknown targets, and targets API 38 or later are reported as unsupported by this check. [Android application manifest](https://developer.android.com/guide/topics/manifest/application-element#usesCleartextTraffic) |
| `DT-SGN-001` | Inventory of supported signing records and available embedded certificate fingerprints. Signature validity is unverified. [Android app signing](https://source.android.com/docs/security/features/apksigning) |

Inventory observations carry no severity and do not increase the findings count. Scan evidence uses canonical declarations and relative locations. It omits raw resource values, application-defined permission values and component names. Findings use stable fingerprints for equivalent observations within the same declared app identity. Static coverage is limited to the declarations and signing records described above.

## Development checks

```sh
uv run --locked python -m pytest
uv run --locked ruff check src tests
uv run --locked ruff format --check src tests
```

The suite covers bounded intake, rule outcomes, evidence redaction, history and report generation. Desktop cases include reopening a partial scan, cancellation, storage and export failures, finding selection, and confirmed per-scan deletion. Fixtures are generated in tests from [`tests/apk_fixture.py`](tests/apk_fixture.py). The base fixture declares `com.example.droidtectfixture`, version `1.2.3` / `42`, SDK levels `23` / `35`, and five components. Its SHA-256 is `06c548f55adedd278018d433f28e184bf2eed767422ac0985da77a6d9b068ace`.

### Verified environments

| Environment | Python / Qt | Result |
| --- | --- | --- |
| Windows x64, build 26300 | 3.12.3 / 6.11.1 | 99 tests passed. Two desktop sessions verified import, save, reopen and export at 1280 × 800 and 1000 × 640. |
| Ubuntu 26.04.1 LTS x86_64 under WSL2 with WSLg Wayland | 3.12.13 / 6.11.1 | 99 tests passed. Two desktop sessions verified import, save, reopen and export at 1280 × 800 and 1000 × 640 inside a network-isolated namespace. |

Both environments used uv 0.11.26 and passed the Ruff checks. Standalone Linux desktops and distribution installers are untested. The WSLg check used `QT_QPA_PLATFORM=wayland` and a separate Linux virtual environment via `UV_PROJECT_ENVIRONMENT`.

## Local data

Qt resolves the user data directory as `%LOCALAPPDATA%\Droidtect` on Windows and `$XDG_DATA_HOME/Droidtect` on Linux. When `XDG_DATA_HOME` is unset, Qt uses `~/.local/share/Droidtect`. The `history.sqlite3` database uses schema version 2 and stores normalized scan metadata, coverage, findings, review state and redacted evidence. The full APK inspection, archive listing and original file path stay in the current session. [Qt standard paths](https://doc.qt.io/qt-6/qstandardpaths.html)

When Droidtect reads history or starts another retained scan, it cleans up expired scans and recovers results with saved checkpoints from runs left unfinished for at least two minutes. A recovered result shows the checks available and their actual coverage. Deleting or expiring a scan removes its records from Droidtect's database. The original APK, exported files and external backups remain under your control. The database and reports rely on local filesystem access controls and are unencrypted. Redaction limits disclosure of recognized credentials. Review filenames, package metadata and evidence before sharing a report.

## Planned capabilities

- Expand the static rule catalog and inspect additional configuration resources.
- Observe application behavior in a dedicated Android test emulator.
- Record manual review notes on saved findings.
- Compare results across versions of an application.
- Export PDF reports.

Automated findings can be incomplete or incorrect, and some issues require manual verification. Droidtect does not certify that an application is secure.

## Intended workflow

1. Open a local APK file.
2. Choose a static analysis profile and review scan settings.
3. Start the scan and monitor progress.
4. Inspect findings and supporting evidence.
5. Optionally run dynamic analysis in an authorized test emulator.
6. Save or export the results. Comparison is planned for a later milestone.

## Planned architecture

```mermaid
flowchart LR
    UI[PySide6 Desktop UI] --> APP[Application Services]
    APP --> ENGINE[Analysis Engine]
    ENGINE --> STATIC[Static Analyzers]
    ENGINE --> DYNAMIC[Dynamic Observers]
    STATIC --> RULES[Rule Registry]
    DYNAMIC --> RULES
    APP --> DB[(SQLite)]
    APP --> REPORT[Report Export]
```

The security rules, analysis workflow and report model are developed for Droidtect. Androguard parses compiled manifests and modern APK signing blocks. JADX and ADB are planned supporting tools.

## Development and releases

The desktop uses a local APK inspection process and a static-check thread in `src/droidtect/app`. Shared data models live in `src/droidtect/domain`, the static orchestrator and rules in `src/droidtect/engine`, and views in `src/droidtect/ui`. The static engine consumes the normalized metadata from the imported snapshot. `src/droidtect/storage` manages SQLite migrations, retention and recovery. `src/droidtect/reports` renders JSON and HTML from the same selected data.

## Privacy and authorized use

Droidtect inspects APKs locally after dependencies are installed. Opening an APK keeps its contents and results on the device.

Use Droidtect only for applications you own or have permission to analyze. Dynamic analysis requires a dedicated, authorized test environment. Do not publish sensitive findings or personal data from a scan.

## Contributing

Contributions and feedback are welcome once the repository is public. Please use small, focused changes, documented behavior and reproducible tests. Report sensitive issues privately through the maintainer's published security contact once available.

## License

Droidtect source is licensed under [Apache License 2.0](LICENSE). The dependency lock records the runtime and development packages and their resolved versions.

| Direct dependency | Use | License and source |
| --- | --- | --- |
| PySide6 Essentials 6.11.1 | Runtime, including Qt Widgets | LGPL-3.0-only, GPL-2.0-only or GPL-3.0-only per the community package metadata. Review Qt's terms before redistributing binaries. [PySide6 Essentials](https://pypi.org/project/PySide6-Essentials/6.11.1/), [Shiboken6](https://pypi.org/project/shiboken6/6.11.1/), [Qt LGPL terms](https://doc.qt.io/qtforpython-6/overviews/qtdoc-lgpl.html) |
| Androguard 4.1.4 | Compiled manifest and APK signing-block parsing | Apache-2.0. [Androguard](https://pypi.org/project/androguard/4.1.4/) |
| cryptography 51.0.1 | Read PKCS#7 and X.509 certificate metadata | Apache-2.0 or BSD-3-Clause. [cryptography](https://pypi.org/project/cryptography/51.0.1/) |
| uv and uv_build 0.11.26 | Development setup and build backend | MIT or Apache-2.0. [uv_build](https://pypi.org/project/uv-build/0.11.26/) |
| pytest 9.0.2 | Development tests | MIT. [pytest](https://pypi.org/project/pytest/9.0.2/) |
| Ruff 0.15.12 | Development linting and formatting | MIT. [Ruff](https://pypi.org/project/ruff/0.15.12/) |

