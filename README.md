# Model MCP official packs

The official catalog of tool packs for [Model MCP](https://github.com/sharafutdinovdi/revit-model-mcp). A pack is a fingerprinted bundle of saved C# tools that you install into Model MCP and run from Revit or your AI app.

## Packs

| Pack | Tools | What it checks |
| --- | --- | --- |
| `model-mcp.bim-qa` | `qa_unplaced_rooms`, `qa_unnamed_views`, `qa_level_elevations` | Rooms that are not placed or have zero area, views named `Copy of ...` or `Untitled`, levels by elevation with element counts |
| `model-mcp.docs-sheets` | `docs_unplaced_views`, `docs_sheet_summary`, `docs_empty_sheets` | Plans, sections and elevations not on a sheet, sheets grouped by discipline and series, sheets with no viewports |

All current packs are read-only (`mode: "read"`). Results cover the host model, and long lists are capped at 500 rows with the full count reported.

Machine-readable catalog: [`index.json`](index.json).

## Install a pack

1. Download the pack file, for example `packs/model-mcp.bim-qa/model-mcp.bim-qa.mcptools.json`.
2. Copy it to `~/Documents/Model MCP/Packs` (or the folder set by `REVIT_MCP_EXCHANGE_ROOT`).
3. Ask your AI app to review the install with `revit_install_pack`. Pass the file name and the `sha256` from `index.json`.
4. Read the review, confirm, and the tools appear under **Model MCP > My tools**.

The `sha256` in `index.json` is the hash of the exact file bytes. Model MCP also checks the pack and tool fingerprints inside the file, so a modified file is rejected.

## How packs are validated

`python3 scripts/build_index.py --check` runs on every pull request and every push to `main`. It requires Python 3.11 or newer and uses only the standard library. It:

- discovers `packs/*/*.mcptools.json` and requires the path `packs/<id>/<id>.mcptools.json`;
- checks the v2 pack structure: ids, SemVer versions, URLs, text limits, tool names, modes, and closed parameter schemas;
- rejects unknown fields, because Model MCP refuses them;
- recomputes every tool fingerprint and the pack fingerprint from the canonical form (normalized text, sorted keys, SHA-256) and compares them with the stored values;
- recomputes `sha256` and `sizeBytes` for each file and fails when `index.json` is out of date.

`schemas/pack.schema.json` is a JSON Schema (draft 2020-12) for the pack file structure. It cannot check fingerprints, so the script is the authority.

Catalog fields that are not part of the pack file are derived into `index.json`: `capabilities` (`read`, `action`, `file-io`, `csharp-code`) comes from the tools, and `source` points to the file in this repository.

## Contribute a pack

1. Create the tool in Model MCP and test it on a real model, then export it as a pack.
2. Add the file as `packs/<id>/<id>.mcptools.json`. The id uses the form `publisher.pack-name`; the `modelmcp.` prefix is reserved.
3. Prefer `mode: "read"`. An `action` tool needs a clear description of what it changes and a preview.
4. Set `testedRevitYears` only for Revit versions you ran the tool on.
5. Run `python3 scripts/build_index.py --update-fingerprints` to normalize the file and refresh fingerprints and `index.json`, then `python3 scripts/build_index.py --check`.
6. Open a pull request. Describe what each tool does and which Revit versions you tested.

Bump `version` (SemVer) whenever a pack changes. Published versions are not edited in place.

## Licence

MIT. See [LICENSE](LICENSE).
