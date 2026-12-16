# LogMetis - Normalise the noise.
# https://github.com/SkryptKiddie/LogMetis
import os, argparse, re, yaml, json, csv, argcomplete, signal, sys, fnmatch, shutil, tempfile, hashlib

__version__ = '0.1.1'
SOURCE_FIELDS = ('source_file',)
KEY_VALUE_TOKEN = re.compile(r'(?P<key>[A-Za-z0-9_.-]+)=(?:"(?P<quoted>(?:[^"\\]|\\.)*)"|(?P<unquoted>[^\s"]*))(?=\s|$)')
SINGLE_QUOTE_KEY_VALUE_TOKEN = re.compile(r'''(?P<key>[A-Za-z0-9_.-]+)=(?:"(?P<quoted>(?:[^"\\]|\\.)*)"|'(?P<single_quoted>(?:[^'\\]|\\.)*)'|(?P<unquoted>(?!')[^\s"]*))(?=\s|$)''')


def source_map_path(source):
    base = os.path.dirname(os.path.abspath(sys.executable)) if getattr(sys, 'frozen', False) else os.curdir
    return os.path.join(base, 'maps', f'{source}.yaml')


class ShowMaps(argparse.Action):
    def __init__(self, option_strings, dest, **kwargs):
        super().__init__(option_strings, dest, nargs=0, **kwargs)

    def __call__(self, parser, namespace, values, option_string=None):
        directory = os.path.dirname(source_map_path(''))
        rows = []
        try:
            for filename in sorted(os.listdir(directory)):
                if filename.endswith('.yaml'):
                    with open(os.path.join(directory, filename), encoding='utf-8') as stream:
                        mapping = yaml.safe_load(stream)
                    if not isinstance(mapping, dict):
                        raise ValueError(f'{filename} is not a YAML mapping')
                    rows.append((str(mapping.get('name', filename[:-5])), str(mapping.get('description', ''))))
        except (OSError, yaml.YAMLError, ValueError) as error:
            parser.exit(2, f'Unable to list maps: {error}\n')
        width = max((len(name) for name, _ in rows), default=4)
        width = max(width, len('Name'))
        print(f'{"Name":<{width}}  Description')
        print(f'{"-" * width}  -----------')
        for name, description in rows:
            print(f'{name:<{width}}  {description}')
        parser.exit()


def parse_args():
    parser = argparse.ArgumentParser()
    parser.add_argument('--version', action='version', version=f'LogMetis {__version__}')
    parser.add_argument('--show-maps', action=ShowMaps, help='List available maps.')
    parser.add_argument("-f", "--file", required=False, type=str, help="Input file path.") # Either --file or --directory should be specified.
    parser.add_argument("-d", "--directory", required=False, type=str, help="Input directory path.") 
    parser.add_argument("--include", required=False, default="*", help="Filename glob for directory inputs (default: all files).")
    parser.add_argument("--source", type=str, required=True, help="YAML map file for transformation.") # Friendly name should correlate to a YAML file in the /maps/ folder.
    parser.add_argument("-o", "--output", required=True, type=str, help="Output folder, or output file when using --combine.") # Prompt the user to create that folder if it doesn't exist.
    parser.add_argument("--format", required=False, type=str, help="Output format: CSV, JSON, or JSONL (default: CSV).")
    parser.add_argument("--combine", default=False, action="store_true", help="Combine all input files into a single output.") # Taking the value from --output, if this flag is set then save all of the results to the location of --output. Check for an extension as well.
    parser.add_argument("--verbose", default=False, action="store_true", help="Return verbose output.") # Debug options
    parser.add_argument("--strict", default=False, action="store_true", help="Fail validation if any records are malformed.") # Validation options
    parser.add_argument("--include-source", default=False, action="store_true", help="Append the source file path to each record.") # Keep the source file path in the output file(s) for clarity.
    argcomplete.autocomplete(parser)
    return parser.parse_args()
    

class FileProgress:
    def __init__(self, phase, total):
        self.phase = phase
        self.total = total
        self.completed = 0
        self.width = 0
        self.enabled = sys.stderr.isatty()

    def __enter__(self):
        if self.enabled:
            sys.stdout.flush()
            self.display()
        return self

    def display(self, path=None):
        if not self.enabled:
            return
        columns = max(1, shutil.get_terminal_size((80, 24)).columns - 1)
        prefix = f"{self.phase} "
        suffix = f" {self.completed}/{self.total}"
        bar_width = max(1, min(20, columns - len(prefix) - len(suffix) - 2))
        filled = bar_width * self.completed // self.total if self.total else 0
        message = f"{prefix}[{'#' * filled}{'-' * (bar_width - filled)}]{suffix}"
        if path:
            name = ''.join(char if char.isprintable() else '?' for char in os.path.basename(path))
            message += f" {name}"
        message = message[:columns]
        print('\r' + message.ljust(self.width), end='', file=sys.stderr, flush=True)
        self.width = len(message)

    def start_file(self, path):
        self.display(path)

    def complete_file(self, path):
        self.completed += 1
        if self.enabled:
            columns = max(1, shutil.get_terminal_size((80, 24)).columns - 1)
            name = ''.join(char if char.isprintable() else '?' for char in os.path.basename(path))
            print('\r' + ' ' * self.width + '\r' + f"[x] {name}"[:columns], file=sys.stderr, flush=True)
            self.width = 0
            self.display()

    def __exit__(self, exc_type, exc_value, traceback):
        if self.enabled:
            print(file=sys.stderr, flush=True)

class LogMetis:
    def __init__(self, args):
        self.args = args
        self.verbose = getattr(args, 'verbose', False)
        self.strict = getattr(args, 'strict', False)
        self.include_source = getattr(args, 'include_source', False)
        self.mapping = None
        self.inputs = []
        self.columns = {}
        self.skipped_lines = {}
        self.output_format = None
        self.combined_output = None
        self.pattern = None
        self.input_hashes = {}
        self.invalid_records = 0

    def report_skipped(self):
        if not self.verbose or not self.skipped_lines:
            return
        sys.stdout.flush()
        print(f"[!] Skipped {len(self.skipped_lines)} line(s):", file=sys.stderr)
        for (path, line_number), reason in self.skipped_lines.items():
            print(f"[!] {path}:{line_number}: {reason}", file=sys.stderr)

    def check_source_fields(self, fields, location):
        if self.include_source:
            for field in SOURCE_FIELDS:
                if field in fields:
                    raise ValueError(f"{location}: source field '{field}' conflicts with --include-source")

    def skip_invalid(self, path, line_number, reason):
        if self.verbose:
            self.skipped_lines[(path, line_number)] = reason
        if self.strict:
            self.invalid_records += 1

    def read_records(self, path):
        fields = list(self.pattern.groupindex) if self.pattern else None
        method = self.mapping['extraction'].get('method')
        header_prefix = self.mapping['extraction'].get('header_prefix')
        prefix_pattern = self.mapping['extraction'].get('prefix_pattern') if method == 'key_value' else None
        prefix_pattern = re.compile(prefix_pattern) if prefix_pattern else None
        missing_value = self.mapping['input']['missing_value']
        unmatched = False
        matched = False
        digest = hashlib.sha256()
        if fields is not None:
            self.check_source_fields(fields, path)
            yield 'header', fields
        with open(path, encoding='utf-8', newline='') as source:
            initial_stat = os.fstat(source.fileno())
            bytes_read = 0
            for line_number, line in enumerate(source, 1):
                encoded_line = line.encode('utf-8')
                bytes_read += len(encoded_line)
                if bytes_read > initial_stat.st_size:
                    raise ValueError(f"{path}: input changed while being read")
                digest.update(encoded_line)
                if line_number == 1:
                    line = line.removeprefix('\ufeff')
                line = line.strip()
                if not line:
                    if self.verbose:
                        self.skipped_lines[(path, line_number)] = 'blank line'
                    continue
                if header_prefix is not None and line.startswith(header_prefix):
                    fields = line[len(header_prefix):].split()
                    if not fields or len(fields) != len(set(fields)):
                        raise ValueError(f"{path}:{line_number}: empty or duplicate field names")
                    self.check_source_fields(fields, f'{path}:{line_number}')
                    yield 'header', fields
                    continue
                if any(line.startswith(prefix) for prefix in self.mapping['ignore_lines']['prefixes']):
                    if self.verbose:
                        self.skipped_lines[(path, line_number)] = 'ignored comment or directive'
                    continue
                if self.pattern:
                    match = self.pattern.fullmatch(line)
                    if not match:
                        unmatched = True
                        self.skip_invalid(path, line_number, 'line does not match the selected format')
                        continue
                    matched = True
                    values = [match.group(field) for field in fields]
                elif method == 'key_value':
                    try:
                        prefix = {}
                        if prefix_pattern:
                            prefix_match = prefix_pattern.match(line)
                            if prefix_match is None:
                                raise ValueError('line does not match the key-value prefix')
                            prefix = {key: value for key, value in prefix_match.groupdict().items() if value is not None}
                            line = line[prefix_match.end():]
                        parsed = self.parse_key_value_record(line, self.mapping['extraction'].get('single_quotes', False))
                        if prefix.keys() & parsed.keys():
                            raise ValueError('key-value field conflicts with prefix field')
                        parsed = {**prefix, **parsed}
                        required = self.mapping['extraction'].get('required_fields', [])
                        missing = [field for field in required if field not in parsed or parsed[field] == '']
                        if missing:
                            raise ValueError(f"missing required fields: {', '.join(missing)}")
                    except ValueError as error:
                        unmatched = True
                        self.skip_invalid(path, line_number, str(error))
                        continue
                    matched = True
                    fields = list(parsed)
                    self.check_source_fields(fields, f'{path}:{line_number}')
                    yield 'header', fields
                    values = list(parsed.values())
                else:
                    if fields is None:
                        raise ValueError(f"{path}:{line_number}: record before {header_prefix} header")
                    values = line.split()
                    if len(values) != len(fields):
                        self.skip_invalid(path, line_number, f"expected {len(fields)} fields, found {len(values)}")
                        continue
                record = {}
                try:
                    for field, value in zip(fields, values):
                        field_type = self.mapping['fields'].get(field, {}).get('type', 'string')
                        if value is None or value == missing_value:
                            record[field] = None
                        elif field_type == 'integer':
                            record[field] = int(value)
                        else:
                            record[field] = value
                except ValueError:
                    self.skip_invalid(path, line_number, f"invalid integer for {field}: {value!r}")
                    continue
                if self.include_source:
                    record['source_file'] = os.path.abspath(path)
                yield 'record', record
            final_stat = os.fstat(source.fileno())
        if (initial_stat.st_size, initial_stat.st_mtime_ns, initial_stat.st_ctime_ns) != (
                final_stat.st_size, final_stat.st_mtime_ns, final_stat.st_ctime_ns):
            raise ValueError(f"{path}: input changed while being read")
        if fields is None and method != 'key_value':
            raise ValueError(f"{path}: missing {header_prefix} header")
        if (self.pattern or method == 'key_value') and unmatched and not matched:
            raise ValueError(f"{path}: no lines matched the selected format")
        actual_hash = digest.hexdigest()
        if path in self.input_hashes and self.input_hashes[path] != actual_hash:
            raise ValueError(f"{path}: input changed since validation")
        self.input_hashes[path] = actual_hash

    def validate(self):
        self.input_hashes = {}
        self.invalid_records = 0
        map_path = source_map_path(self.args.source)
        with open(map_path, encoding='utf-8') as source:
            self.mapping = yaml.safe_load(source)
        if not isinstance(self.mapping, dict) or self.mapping.get('extraction', {}).get('method') not in ('fields_header', 'regex', 'key_value'):
            raise ValueError(f"{map_path}: unsupported or invalid extraction method")
        if self.mapping['extraction']['method'] == 'regex':
            self.pattern = re.compile(self.mapping['extraction']['pattern'])
            if not self.pattern.groupindex:
                raise ValueError(f"{map_path}: regex must contain named fields")
        else:
            self.pattern = None
        combine = getattr(self.args, 'combine', False)
        extension = os.path.splitext(self.args.output)[1].lower() if combine else ''
        if combine and (not os.path.basename(self.args.output) or os.path.isdir(self.args.output)
                or (extension and extension not in ('.csv', '.json', '.jsonl'))):
            raise ValueError('Combined output must be a file with a .csv, .json, or .jsonl extension')
        self.output_format = (self.args.format or extension.lstrip('.') or 'csv').lower()
        if self.output_format not in ('csv', 'json', 'jsonl'):
            raise ValueError(f"Unsupported output format: {self.args.format}")
        if combine:
            if extension and extension != '.' + self.output_format:
                raise ValueError(f"Output extension {extension} does not match format {self.output_format}")
            self.combined_output = self.args.output if extension else self.args.output + '.' + self.output_format
            output_directory = os.path.dirname(os.path.abspath(self.combined_output))
            if os.path.lexists(self.combined_output):
                raise ValueError(f"Output file already exists: {self.combined_output}")
        else:
            output_directory = self.args.output
        if not os.path.isdir(output_directory):
            raise ValueError(f"Output path is not a directory: {output_directory}")

        if self.args.file:
            self.inputs.append(self.args.file)
        if self.args.directory:
            self.inputs.extend(os.path.join(self.args.directory, name) for name in sorted(os.listdir(self.args.directory))
                               if fnmatch.fnmatch(name, getattr(self.args, 'include', '*'))
                               and os.path.isfile(os.path.join(self.args.directory, name)))
        self.inputs = list(dict.fromkeys(os.path.abspath(path) for path in self.inputs))
        if not self.inputs:
            raise ValueError('No input files found matching the selection')
        output_paths = set()
        total_rows = 0
        all_columns = set()
        for path in self.inputs:
            if not combine:
                output_path = os.path.join(self.args.output, os.path.splitext(os.path.basename(path))[0] + '.' + self.output_format)
                output_key = os.path.normcase(os.path.abspath(output_path))
                if output_key in output_paths or os.path.exists(output_path):
                    raise ValueError(f"Output file already exists or conflicts with another input: {output_path}")
                output_paths.add(output_key)
            columns = []
            column_names = set()
            for kind, values in self.read_records(path):
                if kind == 'header':
                    for field in values:
                        if field not in column_names:
                            columns.append(field)
                            column_names.add(field)
                    all_columns.update(values)
                elif kind == 'record':
                    total_rows += 1
            self.columns[path] = columns
        if self.strict and self.invalid_records:
            raise ValueError(f"{self.invalid_records} malformed record(s); no output written. Use --verbose for details.")
        if self.include_source:
            all_columns.update(SOURCE_FIELDS)
        print(f"[+] Validation complete: {len(self.inputs)} file(s), {total_rows} valid row(s), {len(all_columns)} distinct column(s).")

    def process(self):
        with FileProgress('Parsing', len(self.inputs)) as progress:
            if self.combined_output is not None:
                count = self.write_output(self.combined_output, self.inputs, progress)
                output_location = self.combined_output
            else:
                count = 0
                for path in self.inputs:
                    output_path = os.path.join(self.args.output, os.path.splitext(os.path.basename(path))[0] + '.' + self.output_format)
                    progress.start_file(path)
                    count += self.write_output(output_path, [path])
                    progress.complete_file(path)
                output_location = self.args.output
        print(f"[+] Parsing complete: {len(self.inputs)} file(s), {count} record(s) written to {output_location}.")

    def write_output(self, output_path, paths, progress=None):
        count = 0
        temporary_path = None
        try:
            with tempfile.NamedTemporaryFile(mode='w', encoding='utf-8', newline='',
                                             dir=os.path.dirname(os.path.abspath(output_path)),
                                             prefix='.logmetis-', suffix='.tmp', delete=False) as destination:
                temporary_path = destination.name
                count = self.write_records(destination, paths, progress)
            os.link(temporary_path, output_path)
        finally:
            if temporary_path is not None and os.path.exists(temporary_path):
                os.unlink(temporary_path)
        return count

    def write_records(self, destination, paths, progress=None):
        count = 0
        if self.output_format == 'csv':
            columns = list(dict.fromkeys(column for path in paths for column in self.columns[path]))
            if self.include_source:
                columns.extend(SOURCE_FIELDS)
            writer = csv.DictWriter(destination, fieldnames=columns)
            writer.writeheader()
            for path in paths:
                if progress:
                    progress.start_file(path)
                for kind, record in self.read_records(path):
                    if kind == 'record':
                        writer.writerow(record)
                        count += 1
                if progress:
                    progress.complete_file(path)
        else:
            if self.output_format == 'json':
                destination.write('[\n')
            for path in paths:
                if progress:
                    progress.start_file(path)
                for kind, record in self.read_records(path):
                    if kind == 'record':
                        if self.output_format == 'json' and count:
                            destination.write(',\n')
                        json.dump(record, destination, ensure_ascii=False)
                        if self.output_format == 'jsonl':
                            destination.write('\n')
                        count += 1
                if progress:
                    progress.complete_file(path)
            if self.output_format == 'json':
                destination.write('\n]\n')
        return count

    def parse_key_value_record(self, line, single_quotes=False):
        fields = {}
        position = 0
        while position < len(line):
            while position < len(line) and line[position].isspace():
                position += 1
            if position == len(line):
                break
            match = (SINGLE_QUOTE_KEY_VALUE_TOKEN if single_quotes else KEY_VALUE_TOKEN).match(line, position)
            if match is None:
                raise ValueError(f'invalid key-value field at character {position + 1}')
            key = match.group('key')
            if key in fields:
                raise ValueError(f'duplicate key: {key}')
            value = match.group('quoted')
            if value is not None:
                value = re.sub(r'\\(["\\])', r'\1', value)
            elif single_quotes and match.group('single_quoted') is not None:
                value = re.sub(r"\\(['\\])", r'\1', match.group('single_quoted'))
            else:
                value = match.group('unquoted')
            fields[key] = value
            position = match.end()
        if not fields:
            raise ValueError('record has no key-value fields')
        return fields

class Prompts:
    def confirm_exit(signum=None, frame=None):
        previous_handler = signal.signal(signal.SIGINT, signal.default_int_handler)
        try:
            if not sys.stdin.isatty():
                raise EOFError
            while True:
                answer = input("\n[?] Exit LogMetis? (y/n): ").strip().lower()
                if answer in ("y", "yes"):
                    raise SystemExit(130)
                if answer in ("n", "no"):
                    return
                print("[!] Please enter y or n.")
        except (EOFError, KeyboardInterrupt):
            raise SystemExit(130)
        finally:
            signal.signal(signal.SIGINT, previous_handler)

    def prompt(message):
        while True:
            previous_handler = signal.signal(signal.SIGINT, signal.default_int_handler)
            try:
                return input(message)
            except KeyboardInterrupt:
                Prompts.confirm_exit()
            finally:
                signal.signal(signal.SIGINT, previous_handler)

if __name__ == "__main__":
    signal.signal(signal.SIGINT, Prompts.confirm_exit)
    try: 
        args = parse_args()
        print(r"""

    _                __  __      _   _
    | |    ___   __ _|  \/  | ___| |_(_)___
    | |   / _ \ / _` | |\/| |/ _ \ __| / __|
    | |__| (_) | (_| | |  | |  __/ |_| \__ \
    |_____\___/ \__, |_|  |_|\___|\__|_|___/
                |___/

        NORMALISE THE NOISE.
    Forensic Log Normalisation Framework
    """)

        # Sanity checks before handing off to the log processor.
        if not args.file and not args.directory: # Check that a source file or directory has been specified.
            print("[!] Either an input file or an input directory must be specified.")
            exit(1)
        if args.file and not os.path.isfile(args.file):
            print(f"[!] Specified input file '{args.file}' does not exist or is not a file.")
            exit(1)
        if args.directory and not os.path.isdir(args.directory):
            print(f"[!] Specified input directory '{args.directory}' does not exist or is not a directory.")
            exit(1)
        if args.file:
            print(f"[+] Using input file '{args.file}'.")
        if args.directory:
            print(f"[+] Using input directory '{args.directory}'.")

        output_directory = os.path.dirname(os.path.abspath(args.output)) if args.combine else args.output
        if not os.path.exists(output_directory): # Check output folder exists, if not prompt the user if it should be made.
            create_output = Prompts.prompt(f"[?] Output folder '{output_directory}' does not exist. Create it? (y/n): ").strip().lower()
            if create_output == 'y':
                os.makedirs(output_directory)
            else:
                print("[!] Output folder not created. Exiting.")
                exit(1)

        # Check which source YAML has been selected, and make sure it exists.
        source_path = source_map_path(args.source)
        if not os.path.exists(source_path):
            print(f"[!] Source YAML '{args.source}' not found: {source_path}")
            exit(1)

        # If we've made it this far, let's hand off to the LogMetis function to process the logs.
        processor = LogMetis(args)
        try:
            processor.validate()
            processor.process()
        except Exception as e:
            print(f"[!] An error occurred during processing: {e}")
            exit(1)
        finally:
            processor.report_skipped()
    except KeyboardInterrupt:
        exit(130)
    except Exception as e:
        print(f"[!] An unexpected error occurred: {e}")
        exit(1)