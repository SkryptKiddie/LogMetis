# Contributing to LogMetis

Issues and pull requests for fixes, documentation, tests, and new log sources are welcome. Describe the affected format and include sanitized examples where possible; logs can contain credentials, personal information, and internal addresses.

## Development setup

Follow the source installation steps in the [README](README.md#run-from-source). Run commands from the repository root so the source script can find `maps`. CI uses Python 3.12.

Run the test suite with:

```shell
python -m unittest discover -s tests -v
```

Keep changes focused and add tests for new behavior, including malformed input and CSV, JSON, and JSONL output where relevant.

## Creating a transformation

Copy [maps/template.yaml](maps/template.yaml) to `maps/<source-name>.yaml` and replace its example with your log format. Use spaces, not tabs, for YAML indentation. Select the new map with `--source <source-name>`.

1. Choose an extraction method:
   - `regex`: set `extraction.pattern` to a Python regular expression with named groups such as `(?P<field>\S+)`. The pattern must match the entire trimmed line. Named groups become output fields in pattern order; unmatched optional groups become null.
   - `fields_header`: set `extraction.header_prefix` to the literal prefix of a whitespace-separated field-name header, such as `#Fields:`. The most recent header controls the field names and order until another header appears. Records are split on whitespace; quoted fields containing spaces are not supported.
    - `key_value`: parse whitespace-separated `key=value` fields. Values may be double-quoted and may contain spaces or equals signs. Set `extraction.single_quotes: true` to also support single-quoted values. Within quoted values, escaped matching quotes and backslashes are decoded; other escapes and unquoted backslashes are preserved. Duplicate keys and malformed fields cause the record to be skipped. Optionally set `extraction.required_fields` to a list of keys that must be present and nonempty. An optional `extraction.prefix_pattern` matches the beginning of each line before the key-value fields; its named groups are retained as fields and must not collide with key-value keys. Keys may vary between records; CSV columns include all keys found in the input.
2. Set `input.missing_value` to the exact token representing a missing value. It becomes `null` in JSON and JSONL, and an empty value in CSV.
3. Set `ignore_lines.prefixes` to literal prefixes for lines to ignore, or `[]` for none. Blank lines are always ignored. A field header is processed before ignored prefixes.
4. Define fields under `fields` using names that exactly match the regex groups, header names, or key-value keys. Supported types are `string` and `integer`; unspecified fields default to `string`. An invalid integer causes that record to be skipped.
5. Add an `example.input` and `example.record`, then run the map against a representative log with `--verbose` and check the output. Example values, descriptions, units, and other metadata are informational and are not applied by the parser.

For example, a header-based map uses:

```yaml
extraction:
  method: fields_header
  header_prefix: '#Fields:'
```

Input must be UTF-8 text, optionally with a UTF-8 BOM, and each record must fit on one line. The parser trims surrounding whitespace but does not rename fields, decode URL encoding, or convert timestamps and time zones. Apart from key-value quote handling, escapes are preserved. Regex mismatches and invalid key-value records are skipped; if a file has candidate records and none match, validation fails. Use `--verbose` to see skipped lines and reasons. Binary logs, multiline records, and other extraction methods require additional parser code.

## Builds and releases

The [build workflow](.github/workflows/build.yml) installs [requirements.txt](requirements.txt) and PyInstaller, runs the tests, and builds Windows/Linux x64 and macOS x64/arm64 executables. Each artifact contains a separate `maps` directory. Frozen executables read maps next to the executable; the source script reads `maps` from the working directory.

The application version is defined in `__version__` in [logmetis.py](logmetis.py). Update it manually using semantic versioning: increment the major version for incompatible changes, minor for backwards-compatible features, and patch for backwards-compatible fixes. The executable version does not track independently updated maps.

Pushing a new tag beginning with `v` publishes a GitHub Release after all four builds succeed. The tag must match the application version, including any prerelease suffix. Tags containing a hyphen, such as `v0.2.0-rc.1`, are published as prereleases. Other pushes and pull requests produce workflow artifacts only.

For example, when the application version is `0.1.0`:

```shell
git tag v0.1.0
git push origin v0.1.0
```