# LogMetis

**Normalise the noise.**

LogMetis converts supported server and security logs into CSV, JSON, or JSON Lines (JSONL) using editable YAML maps. It provides a common workflow for processing logs from different sources.

> **Review skipped lines:** malformed or unmatched records can be skipped. Use `--strict` to fail validation on malformed records, and `--verbose` to report skipped file names, line numbers, and reasons. The report also includes intentionally ignored blank lines and directives.

## Installation

### Prebuilt binaries

Download an archive for Windows x64, Linux x64, or macOS x64/arm64 from [Releases](https://github.com/SkryptKiddie/LogMetis/releases), when available, or from a successful GitHub Actions run. Extract it and keep its `maps` directory next to the executable. Maps are loaded from disk and can be edited or replaced without rebuilding the binary.

The binaries are not signed with a trusted publisher identity or notarized. Included maps are a snapshot from the build and are not automatically updated.

### Run from source

Python 3.12 is used in CI. Clone the repository and create a virtual environment:

```shell
git clone https://github.com/SkryptKiddie/LogMetis.git
cd LogMetis
python -m venv .venv
```

Activate it with `.venv\Scripts\Activate.ps1` in Windows PowerShell or `source .venv/bin/activate` on macOS/Linux, then install the dependencies:

```shell
python -m pip install -r requirements.txt
```

## Quick Start

From the repository root, convert an IIS W3C log to CSV:

```shell
python logmetis.py -f path/to/iis.log --source windows-iis -o output --verbose
```

LogMetis prompts to create the output directory if it does not exist. Use `--format json` for a JSON array or `--format jsonl` for JSON Lines, `--version` to check the application version, or `--help` for the full CLI reference. Prebuilt executables accept the same arguments.

Use `--show-maps` to list the names and descriptions in the available YAML maps. The `--source` argument uses the map's filename without `.yaml`, which can differ from its displayed name.

## Usage

Process a directory with a filename filter:

```shell
python logmetis.py -d logs --include "*.log" --source windows-iis -o output --verbose
```

Directory selection is non-recursive and includes all regular files by default. Use a separate output directory to avoid selecting earlier output files. Interactive terminals show per-file progress during parsing; redirected output receives completion summaries. Existing output files are not overwritten.

Combine matching files into one JSON array and retain the original file path for each record:

```shell
python logmetis.py -d logs --include "*.log" --source windows-iis --combine -o output/combined.json --include-source --verbose
```

Without `--combine`, `--output` is a directory and each input gets a separate output file. With `--combine`, it is a file path. Its `.csv`, `.json`, or `.jsonl` extension selects the format when `--format` is omitted; without an extension, the selected format's extension is appended. An explicit format must match the extension. CSV is the default.

JSON output is an array; JSONL output contains one JSON object per line. A JSONL file with no records is empty.

`--include-source` appends `source_file` (the absolute input path) to each record. This can expose local paths when sharing output. If an input already has a `source_file` field, validation fails rather than overwriting it.

Use `--strict` to stop before output is written when validation finds malformed records. Blank lines and ignored directives do not cause failure. Without `--strict`, malformed records are skipped; use `--verbose` to list them.

Input content is checked between validation and parsing. Each output is written to a temporary file in its destination directory and published only after successful processing, without replacing an existing file. The destination filesystem must support hard links. In separate-file mode, outputs completed before a later file fails remain in place.

| Option | Purpose |
| --- | --- |
| `-f`, `--file` | Input file. |
| `-d`, `--directory` | Input directory. |
| `--include` | Filename glob for directory input; defaults to `*`. |
| `--source` | Name of a YAML map in `maps`, without the extension. |
| `-o`, `--output` | Output directory, or output file with `--combine`. |
| `--format` | `csv`, `json`, or `jsonl`. |
| `--combine` | Combine input records into one output file. |
| `--include-source` | Append the absolute source file path to each record. |
| `--strict` | Fail validation if any records are malformed. |
| `--verbose` | Report skipped lines and their reasons. |
| `--version` | Print the application version. |
| `--show-maps` | List available map names and descriptions. |

## Supported transformations
|Type|Source Name|
|-|-|
|Microsoft IIS|windows-iis|
|nginx access logs|nginx-access|
|nginx error logs|nginx-error|
|nginx Proxy Manager proxy-host access|nginx-proxymanager|
|Fortinet FortiGate raw logs|fortinet-fortigate|
|SonicWall Enhanced Syslog|sonicwall-firewall|
|Linux syslog|linux-syslog|
|Linux authentication logs|linux-auth|
|Linux system messages|linux-messages|
|Linux auditd records|linux-auditd|
|Apache HTTP Server access logs|apache-access|
|Apache HTTP Server error logs|apache-error|
|Apache Tomcat access logs|apache-tomcat|

### Transformation caveats
Input must be UTF-8 text with one record per line. Binary logs and multiline records require additional parser support.

> The `nginx-error` map supports standard text error logs. JSON, syslog-prefixed, and other custom formats require a different parser or map. The timestamp is local and has no explicit time zone; the error message and its context are preserved as text.

> The `fortinet-fortigate` map supports raw FortiGate key-value text records with nonempty `date`, `time`, `logid`, and `type` fields. Fields vary by log type; unknown fields are preserved as strings. Syslog-prefixed, CEF, CSV, and JSON exports are not supported by this map. Leading-zero log IDs and event timestamps remain strings.

> The `sonicwall-firewall` map supports Enhanced Syslog key-value records beginning with `id`, with optional priority, traditional syslog timestamp, and hostname headers. Headers are preserved in `syslog_header`; records require nonempty `id` and `sn`. Repeated keys are rejected, including repeated `msg` fields seen in some SonicWall events. RFC 5424 headers, other export formats, and unquoted values containing spaces are not supported.

> The Linux maps support local syslog text with traditional month/day or ISO-style timestamps, followed by a hostname and program name with an optional PID. They preserve the timestamp and complete message without inferring a missing year or time zone. Binary journals, forwarded RFC 5424 records, and custom formats require a different parser or map.

> The Apache HTTP Server and Tomcat maps support common and combined access logs. Escapes and timestamp offsets are preserved; other custom access formats and Tomcat application or stack-trace logs need a different map or parser.

> The `linux-auditd` map emits one row per raw audit record, not one row per event. Correlate records using their originating node, timestamp, and serial; payload fields remain unparsed. The `apache-error` map supports Apache HTTP Server 2.4 default text error logs; custom `ErrorLogFormat` values may require a different map.

## Contributing

Issues and pull requests are welcome. See the [contribution guide](CONTRIBUTING.md) for development, new maps, tests, and releases.

## License

LogMetis is licensed under the [GNU General Public License v3.0](LICENSE).