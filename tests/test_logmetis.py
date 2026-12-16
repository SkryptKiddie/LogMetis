import contextlib
import csv
import io
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
import yaml
from types import SimpleNamespace
from unittest.mock import patch

from logmetis import LogMetis, __version__


class LogMetisTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.log_path = os.path.join(self.temporary.name, 'input.log')
        self.args = SimpleNamespace(file=self.log_path, directory=None, source='windows-iis',
                                    output=self.temporary.name, format='csv', verbose=True)

    def write_log(self, text):
        with open(self.log_path, 'w', encoding='utf-8') as stream:
            stream.write(text)

    def test_version_option_requires_no_other_arguments(self):
        result = subprocess.run([sys.executable, 'logmetis.py', '--version'],
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), f'LogMetis {__version__}')
        self.assertRegex(__version__, r'^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$')

    def test_key_value_tokenizer_preserves_values(self):
        line = r'date=2026-12-16 logid="0000000013" msg="blocked \"quoted\" request" path=C:\Windows\System32 query=a=b empty=""'
        self.assertEqual(LogMetis(self.args).parse_key_value_record(line), {
            'date': '2026-12-16', 'logid': '0000000013', 'msg': 'blocked "quoted" request',
            'path': r'C:\Windows\System32', 'query': 'a=b', 'empty': '',
        })

    def test_key_value_tokenizer_rejects_malformed_and_duplicate_fields(self):
        for line in ('', 'field="unterminated', 'field="value"suffix', 'field=one field=two', 'not-a-pair'):
            with self.subTest(line=line):
                with self.assertRaises(ValueError):
                    LogMetis(self.args).parse_key_value_record(line)

    def test_key_value_reader_handles_variable_fields_and_errors(self):
        self.write_log('logid="0000000013" srcport=443 msg="blocked web request"\n'
                       'action=deny srcport=invalid\n'
                       'action=deny action=accept\n'
                       'action=accept extra=value\n')
        processor = LogMetis(self.args)
        processor.mapping = {'extraction': {'method': 'key_value'}, 'input': {'missing_value': None},
                             'ignore_lines': {'prefixes': []}, 'fields': {'srcport': {'type': 'integer'}}}
        output = list(processor.read_records(self.log_path))
        records = [values for kind, values in output if kind == 'record']
        self.assertEqual(records, [
            {'logid': '0000000013', 'srcport': 443, 'msg': 'blocked web request'},
            {'action': 'accept', 'extra': 'value'},
        ])
        self.assertIn('invalid integer for srcport', processor.skipped_lines[(self.log_path, 2)])
        self.assertIn('duplicate key', processor.skipped_lines[(self.log_path, 3)])

    def test_fortigate_csv_json_and_jsonl_with_variable_fields(self):
        self.write_log(r'date=2026-12-16 time=12:34:56 type="traffic" logid="0000000013" '
                       r'eventtime=1734352496123456789 srcip=192.0.2.10 srcport=51512 '
                       r'dstcountry="United States" msg="blocked web request" '
                       r'custom="keep = text" path=C:\Windows\System32' + '\n'
                       + r'date=2026-12-16 time=12:35:00 type="event" logid="0100032001" '
                       r'msg="Administrator \"Alice\" logged in" user="admin" action=login' + '\n'
                       + 'date=2026-12-16 time=12:35:01 logid=13 type=traffic srcport=invalid\n'
                       + 'action=deny action=accept\n'
                       + 'msg="unterminated\n')
        expected = [
            {'date': '2026-12-16', 'time': '12:34:56', 'type': 'traffic', 'logid': '0000000013',
             'eventtime': '1734352496123456789', 'srcip': '192.0.2.10', 'srcport': 51512,
             'dstcountry': 'United States', 'msg': 'blocked web request',
             'custom': 'keep = text', 'path': r'C:\Windows\System32'},
            {'date': '2026-12-16', 'time': '12:35:00', 'type': 'event', 'logid': '0100032001',
             'msg': 'Administrator "Alice" logged in', 'user': 'admin', 'action': 'login'},
        ]
        for output_format in ('csv', 'json', 'jsonl'):
            with self.subTest(output_format=output_format):
                output_directory = os.path.join(self.temporary.name, output_format)
                os.mkdir(output_directory)
                args = SimpleNamespace(file=self.log_path, directory=None, source='fortinet-fortigate',
                                       output=output_directory, format=output_format, verbose=True)
                processor = LogMetis(args)
                report = io.StringIO()
                with contextlib.redirect_stderr(report):
                    processor.validate()
                    processor.process()
                    processor.report_skipped()
                self.assertIn(f'{self.log_path}:3: invalid integer for srcport', report.getvalue())
                self.assertIn(f'{self.log_path}:4: duplicate key: action', report.getvalue())
                self.assertIn(f'{self.log_path}:5: invalid key-value field', report.getvalue())
                with open(os.path.join(output_directory, 'input.' + output_format), encoding='utf-8', newline='') as stream:
                    if output_format == 'csv':
                        reader = csv.DictReader(stream)
                        columns = reader.fieldnames
                        records = list(reader)
                        wanted = [{key: str(row[key]) if key in row else '' for key in columns} for row in expected]
                    elif output_format == 'json':
                        records = json.load(stream)
                        wanted = expected
                    else:
                        records = [json.loads(line) for line in stream]
                        wanted = expected
                self.assertEqual(records, wanted)

    def test_fortigate_strict_and_source_collision(self):
        self.write_log('date=2026-12-16 time=12:00:00 logid=13 type="traffic" srcport=443\n'
                   'action=deny action=accept\n')
        self.args.source = 'fortinet-fortigate'
        self.args.strict = True
        with self.assertRaisesRegex(ValueError, '1 malformed record'):
            LogMetis(self.args).validate()
        self.assertFalse(os.path.exists(os.path.join(self.temporary.name, 'input.csv')))
        self.write_log('date=2026-12-16 time=12:00:00 logid=13 type="traffic" source_file="original"\n')
        self.args.include_source = True
        with self.assertRaisesRegex(ValueError, 'source_file.*conflicts with --include-source'):
            LogMetis(self.args).validate()
        self.assertFalse(os.path.exists(os.path.join(self.temporary.name, 'input.csv')))

    def test_fortigate_rejects_unrelated_or_incomplete_key_values(self):
        self.args.source = 'fortinet-fortigate'
        for line in ('foo=bar', 'date=2026-12-16 time= logid=13 type=traffic'):
            with self.subTest(line=line):
                self.write_log(line + '\n')
                processor = LogMetis(self.args)
                with self.assertRaisesRegex(ValueError, 'no lines matched the selected format'):
                    processor.validate()
                self.assertIn('missing required fields', processor.skipped_lines[(self.log_path, 1)])
                self.assertFalse(os.path.exists(os.path.join(self.temporary.name, 'input.csv')))

    def test_fortigate_combined_jsonl_includes_source(self):
        input_directory = os.path.join(self.temporary.name, 'inputs')
        os.mkdir(input_directory)
        paths = [os.path.join(input_directory, name) for name in ('first.log', 'second.log')]
        for path, line in zip(paths, ('date=2026-12-16 time=12:00:00 logid=13 type="traffic" srcport=443',
                          'date=2026-12-16 time=12:00:01 logid=14 type="event" msg="login succeeded"')):
            with open(path, 'w', encoding='utf-8') as stream:
                stream.write(line + '\n')
        output_path = os.path.join(self.temporary.name, 'combined.jsonl')
        result = subprocess.run(
            [sys.executable, 'logmetis.py', '-d', input_directory, '--source', 'fortinet-fortigate',
             '--combine', '-o', output_path, '--include-source', '--strict'],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=15,
        )
        self.assertEqual(result.returncode, 0, result.stdout)
        with open(output_path, encoding='utf-8') as stream:
            records = [json.loads(line) for line in stream]
        self.assertEqual(records, [
            {'date': '2026-12-16', 'time': '12:00:00', 'logid': '13', 'type': 'traffic',
             'srcport': 443, 'source_file': paths[0]},
            {'date': '2026-12-16', 'time': '12:00:01', 'logid': '14', 'type': 'event',
             'msg': 'login succeeded', 'source_file': paths[1]},
        ])

    def test_fortigate_map_example(self):
        with open('maps/fortinet-fortigate.yaml', encoding='utf-8') as stream:
            mapping = yaml.safe_load(stream)
        self.write_log(mapping['example']['input'] + '\n')
        self.args.source = 'fortinet-fortigate'
        self.args.format = 'json'
        processor = LogMetis(self.args)
        processor.validate()
        processor.process()
        with open(os.path.join(self.temporary.name, 'input.json'), encoding='utf-8') as stream:
            self.assertEqual(json.load(stream), [mapping['example']['record']])

    def test_sonicwall_map_example(self):
        with open('maps/sonicwall-firewall.yaml', encoding='utf-8') as stream:
            mapping = yaml.safe_load(stream)
        self.write_log(mapping['example']['input'] + '\n')
        self.args.source = 'sonicwall-firewall'
        self.args.format = 'json'
        processor = LogMetis(self.args)
        processor.validate()
        processor.process()
        with open(os.path.join(self.temporary.name, 'input.json'), encoding='utf-8') as stream:
            self.assertEqual(json.load(stream), [mapping['example']['record']])

    def test_sonicwall_syslog_headers_and_single_quoted_values(self):
        self.write_log('id=firewall sn=00123 msg="Connection opened"\n'
                       '<134> id=office sn=00123 appName=\'General HTTPS\'\n'
                       'Dec  6 09:10:11 host id=firewall sn=00123 src=:443:X0\n'
                       '192.0.2.1 id=firewall sn=00123 note="user id=other"\n')
        self.args.source = 'sonicwall-firewall'
        self.args.format = 'jsonl'
        processor = LogMetis(self.args)
        processor.validate()
        processor.process()
        with open(os.path.join(self.temporary.name, 'input.jsonl'), encoding='utf-8') as stream:
            records = [json.loads(line) for line in stream]
        self.assertEqual(records, [
            {'id': 'firewall', 'sn': '00123', 'msg': 'Connection opened'},
            {'syslog_header': '<134>', 'id': 'office', 'sn': '00123', 'appName': 'General HTTPS'},
            {'syslog_header': 'Dec  6 09:10:11 host', 'id': 'firewall', 'sn': '00123', 'src': ':443:X0'},
            {'syslog_header': '192.0.2.1', 'id': 'firewall', 'sn': '00123', 'note': 'user id=other'},
        ])

    def test_sonicwall_rejects_malformed_and_duplicate_fields(self):
        self.write_log('id=firewall sn=00123 msg="ok"\n'
                       'id=firewall sn=00123 msg="first" msg="second"\n'
                       'id=firewall sn=00123 appName=\'unterminated\n'
                       'other=log\n')
        self.args.source = 'sonicwall-firewall'
        self.args.strict = True
        with self.assertRaisesRegex(ValueError, '3 malformed record'):
            LogMetis(self.args).validate()
        self.assertFalse(os.path.exists(os.path.join(self.temporary.name, 'input.csv')))

    def test_sonicwall_csv_discovers_fields_and_skips_invalid_records(self):
        self.write_log('<134> id=firewall sn=000123 msg="Connection closed" sent=257\n'
                       'id=office sn=000456 appName=\'General DNS\' src=:53:X0\n'
                       'id=firewall sn=000123 msg="first" msg="second"\n')
        self.args.source = 'sonicwall-firewall'
        processor = LogMetis(self.args)
        processor.validate()
        processor.process()
        with open(os.path.join(self.temporary.name, 'input.csv'), encoding='utf-8', newline='') as stream:
            records = list(csv.DictReader(stream))
        self.assertEqual(len(records), 2)
        self.assertEqual(records[0]['sn'], '000123')
        self.assertEqual(records[0]['sent'], '257')
        self.assertEqual(records[0]['appName'], '')
        self.assertEqual(records[1]['appName'], 'General DNS')
        self.assertEqual(records[1]['src'], ':53:X0')
        self.assertIn('duplicate key: msg', processor.skipped_lines[(self.log_path, 3)])

    def test_include_source_combined_and_separate_csv_json(self):
        input_directory = os.path.join(self.temporary.name, 'inputs')
        os.mkdir(input_directory)
        first_path = os.path.join(self.temporary.name, 'same.log')
        second_path = os.path.join(input_directory, 'same.log')
        with open(first_path, 'w', encoding='utf-8') as stream:
            stream.write('#Fields: date\n2026-03-19\n')
        with open(second_path, 'w', encoding='utf-8') as stream:
            stream.write('#Fields: date status\n2026-03-20 200\n')
        for combine, output_format in ((False, 'csv'), (False, 'json'), (True, 'csv'), (True, 'json')):
            with self.subTest(combine=combine, output_format=output_format):
                output_directory = os.path.join(self.temporary.name, f'{combine}-{output_format}')
                os.mkdir(output_directory)
                output_path = os.path.join(output_directory, 'combined.' + output_format) if combine else output_directory
                args = SimpleNamespace(file=first_path if combine else None, directory=input_directory,
                                       source='windows-iis', output=output_path, format=output_format,
                                       combine=combine, include_source=True, verbose=False)
                processor = LogMetis(args)
                summary = io.StringIO()
                with contextlib.redirect_stdout(summary):
                    processor.validate()
                    processor.process()
                self.assertIn('3 distinct column(s)', summary.getvalue())
                result_path = output_path if combine else os.path.join(output_directory, 'same.' + output_format)
                with open(result_path, encoding='utf-8', newline='') as stream:
                    if output_format == 'csv':
                        reader = csv.DictReader(stream)
                        self.assertEqual(reader.fieldnames[-1], 'source_file')
                        records = list(reader)
                    else:
                        records = json.load(stream)
                        self.assertTrue(all(list(record)[-1] == 'source_file' for record in records))
                self.assertEqual([record['source_file'] for record in records],
                                 [first_path, second_path] if combine else [second_path])
                self.assertTrue(all('source_line' not in record for record in records))

    def test_include_source_rejects_reserved_field_collision(self):
        self.write_log('#Fields: date source_file\n2026-03-19 original\n')
        self.args.include_source = True
        with self.assertRaisesRegex(ValueError, 'source_file.*conflicts with --include-source'):
            LogMetis(self.args).validate()
        self.assertFalse(os.path.exists(os.path.join(self.temporary.name, 'input.csv')))
        self.args.include_source = False
        processor = LogMetis(self.args)
        processor.validate()
        processor.process()
        with open(os.path.join(self.temporary.name, 'input.csv'), encoding='utf-8', newline='') as stream:
            self.assertEqual(next(csv.DictReader(stream))['source_file'], 'original')

    def test_include_source_rejects_regex_field_collision(self):
        self.write_log('original\n')
        self.args.include_source = True
        processor = LogMetis(self.args)
        processor.mapping = {'extraction': {}, 'input': {'missing_value': None},
                             'ignore_lines': {'prefixes': []}, 'fields': {}}
        processor.pattern = re.compile(r'(?P<source_file>.+)')
        with self.assertRaisesRegex(ValueError, 'source_file.*conflicts with --include-source'):
            list(processor.read_records(self.log_path))

    def test_include_source_preserves_original_source_line_field(self):
        self.write_log('#Fields: date source_line\n2026-03-19 original\n')
        self.args.include_source = True
        self.args.format = 'json'
        processor = LogMetis(self.args)
        processor.validate()
        processor.process()
        with open(os.path.join(self.temporary.name, 'input.json'), encoding='utf-8') as stream:
            records = json.load(stream)
        self.assertEqual(records, [{'date': '2026-03-19', 'source_line': 'original',
                        'source_file': self.log_path}])

    def test_include_source_cli_is_opt_in(self):
        self.write_log('#Fields: date\n2026-03-19\n')
        for enabled in (False, True):
            with self.subTest(enabled=enabled):
                output_directory = os.path.join(self.temporary.name, str(enabled))
                os.mkdir(output_directory)
                command = [sys.executable, 'logmetis.py', '-f', self.log_path, '--source', 'windows-iis',
                           '-o', output_directory, '--format', 'json']
                if enabled:
                    command.append('--include-source')
                result = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
                self.assertEqual(result.returncode, 0, result.stdout)
                with open(os.path.join(output_directory, 'input.json'), encoding='utf-8') as stream:
                    record = json.load(stream)[0]
                self.assertEqual(record.get('source_file'), self.log_path if enabled else None)
                self.assertEqual('source_file' in record, enabled)
                self.assertNotIn('source_line', record)

    def test_csv_uses_each_header_and_skips_invalid_records(self):
        self.write_log('#Version: 1.0\n#Fields: date sc-status cs-uri-query\n'
                       '2026-03-19 200 -\n'
                       '2026-03-19 invalid query\n'
                       '2026-03-19 200\n'
                       '#Fields: cs-uri-query custom sc-status\n'
                       'x=1,2 value 404\n')
        processor = LogMetis(self.args)
        errors = io.StringIO()
        with contextlib.redirect_stderr(errors):
            processor.validate()
            processor.process()
            processor.report_skipped()
        self.assertIn(':4:', errors.getvalue())
        self.assertIn(':5:', errors.getvalue())
        with open(os.path.join(self.temporary.name, 'input.csv'), encoding='utf-8', newline='') as stream:
            reader = csv.DictReader(stream)
            self.assertEqual(reader.fieldnames, ['date', 'sc-status', 'cs-uri-query', 'custom'])
            self.assertEqual(list(reader), [
                {'date': '2026-03-19', 'sc-status': '200', 'cs-uri-query': '', 'custom': ''},
                {'date': '', 'sc-status': '404', 'cs-uri-query': 'x=1,2', 'custom': 'value'},
            ])

    def test_json_preserves_types_and_missing_values(self):
        self.write_log('#Fields: date sc-status cs-username\n2026-03-19 200 -\n')
        self.args.format = 'json'
        processor = LogMetis(self.args)
        processor.validate()
        processor.process()
        with open(os.path.join(self.temporary.name, 'input.json'), encoding='utf-8') as stream:
            self.assertEqual(json.load(stream), [{'date': '2026-03-19', 'sc-status': 200, 'cs-username': None}])

    def test_jsonl_cli_writes_one_object_per_line(self):
        self.write_log('#Fields: date sc-status cs-username\n2026-03-19 200 -\n2026-03-20 404 alice\n')
        result = subprocess.run(
            [sys.executable, 'logmetis.py', '-f', self.log_path, '--source', 'windows-iis',
             '-o', self.temporary.name, '--format', 'JSONL'],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        )
        self.assertEqual(result.returncode, 0, result.stdout)
        with open(os.path.join(self.temporary.name, 'input.jsonl'), encoding='utf-8') as stream:
            content = stream.read()
        self.assertTrue(content.endswith('\n'))
        self.assertEqual([json.loads(line) for line in content.splitlines()], [
            {'date': '2026-03-19', 'sc-status': 200, 'cs-username': None},
            {'date': '2026-03-20', 'sc-status': 404, 'cs-username': 'alice'},
        ])

    def test_jsonl_combined_extension_and_source_paths(self):
        input_directory = os.path.join(self.temporary.name, 'inputs')
        os.mkdir(input_directory)
        paths = [os.path.join(input_directory, name) for name in ('first.log', 'second.log')]
        for path, date in zip(paths, ('2026-03-19', '2026-03-20')):
            with open(path, 'w', encoding='utf-8') as stream:
                stream.write(f'#Fields: date\n{date}\n')
        output_path = os.path.join(self.temporary.name, 'combined.jsonl')
        result = subprocess.run(
            [sys.executable, 'logmetis.py', '-d', input_directory, '--source', 'windows-iis',
             '--combine', '-o', output_path, '--include-source'],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        )
        self.assertEqual(result.returncode, 0, result.stdout)
        with open(output_path, encoding='utf-8') as stream:
            records = [json.loads(line) for line in stream]
        self.assertEqual(records, [
            {'date': '2026-03-19', 'source_file': paths[0]},
            {'date': '2026-03-20', 'source_file': paths[1]},
        ])

    def test_jsonl_empty_output_and_combined_extension_rules(self):
        self.write_log('#Fields: date\n')
        self.args.format = 'jsonl'
        processor = LogMetis(self.args)
        processor.validate()
        processor.process()
        with open(os.path.join(self.temporary.name, 'input.jsonl'), encoding='utf-8') as stream:
            self.assertEqual(stream.read(), '')
        self.args.combine = True
        self.args.output = os.path.join(self.temporary.name, 'combined')
        processor = LogMetis(self.args)
        processor.validate()
        processor.process()
        self.assertTrue(os.path.isfile(self.args.output + '.jsonl'))
        self.args.output = os.path.join(self.temporary.name, 'mismatch.jsonl')
        self.args.format = 'json'
        with self.assertRaisesRegex(ValueError, 'does not match format'):
            LogMetis(self.args).validate()
        self.assertFalse(os.path.exists(self.args.output))
        self.args.output = os.path.join(self.temporary.name, 'existing.jsonl')
        self.args.format = 'jsonl'
        with open(self.args.output, 'w', encoding='utf-8') as stream:
            stream.write('existing')
        with self.assertRaisesRegex(ValueError, 'already exists'):
            LogMetis(self.args).validate()
        with open(self.args.output, encoding='utf-8') as stream:
            self.assertEqual(stream.read(), 'existing')

    def test_jsonl_escapes_control_characters_and_preserves_unicode(self):
        message = 'contains\ta tab and "caf\u00e9"'
        self.write_log(f'2026-12-15T12:00:00Z INFO 200 {message}\n')
        self.args.source = 'template'
        self.args.format = 'jsonl'
        processor = LogMetis(self.args)
        processor.validate()
        processor.process()
        with open(os.path.join(self.temporary.name, 'input.jsonl'), encoding='utf-8') as stream:
            lines = stream.readlines()
        self.assertEqual(len(lines), 1)
        self.assertEqual(json.loads(lines[0])['message'], message)

    def test_invalid_headers_and_records_before_header_are_rejected(self):
        for contents in ('#Fields: date date\n', '#Fields:\n', '2026-03-19\n', '#Version: 1.0\n'):
            with self.subTest(contents=contents):
                self.write_log(contents)
                with self.assertRaises(ValueError):
                    LogMetis(self.args).validate()
        self.assertFalse(os.path.exists(os.path.join(self.temporary.name, 'input.csv')))

    def test_existing_output_is_not_overwritten(self):
        self.write_log('#Fields: date\n2026-03-19\n')
        output_path = os.path.join(self.temporary.name, 'input.csv')
        with open(output_path, 'w', encoding='utf-8') as stream:
            stream.write('existing')
        with self.assertRaises(ValueError):
            LogMetis(self.args).validate()
        with open(output_path, encoding='utf-8') as stream:
            self.assertEqual(stream.read(), 'existing')

    def test_failed_output_is_removed_and_can_be_retried(self):
        self.write_log('#Fields: date\n2026-03-19\n')
        for output_format in ('csv', 'json', 'jsonl'):
            with self.subTest(output_format=output_format):
                self.args.format = output_format
                processor = LogMetis(self.args)
                processor.validate()
                original = processor.read_records

                def fail_after_record(path):
                    for kind, value in original(path):
                        yield kind, value
                        if kind == 'record':
                            raise OSError('simulated read failure')

                with patch.object(processor, 'read_records', side_effect=fail_after_record):
                    with self.assertRaises(OSError):
                        processor.process()
                output_path = os.path.join(self.temporary.name, 'input.' + output_format)
                self.assertFalse(os.path.exists(output_path))
                self.assertFalse(any(name.startswith('.logmetis-') for name in os.listdir(self.temporary.name)))
                retry = LogMetis(self.args)
                retry.validate()
                retry.process()
                self.assertTrue(os.path.isfile(output_path))

    def test_output_race_does_not_overwrite_existing_file(self):
        self.write_log('#Fields: date\n2026-03-19\n')
        processor = LogMetis(self.args)
        processor.validate()
        original_link = os.link

        def create_competing_file(temporary_path, output_path):
            with open(output_path, 'x', encoding='utf-8') as stream:
                stream.write('existing')
            return original_link(temporary_path, output_path)

        with patch('logmetis.os.link', side_effect=create_competing_file):
            with self.assertRaises(FileExistsError):
                processor.process()
        with open(os.path.join(self.temporary.name, 'input.csv'), encoding='utf-8') as stream:
            self.assertEqual(stream.read(), 'existing')
        self.assertFalse(any(name.startswith('.logmetis-') for name in os.listdir(self.temporary.name)))

    def test_input_change_after_validation_does_not_publish_output(self):
        self.write_log('#Fields: value\nfirst\n')
        self.args.format = 'json'
        processor = LogMetis(self.args)
        processor.validate()
        original_stat = os.stat(self.log_path)
        self.write_log('#Fields: value\nother\n')
        os.utime(self.log_path, ns=(original_stat.st_atime_ns, original_stat.st_mtime_ns))
        with self.assertRaisesRegex(ValueError, 'input changed since validation'):
            processor.process()
        self.assertFalse(os.path.exists(os.path.join(self.temporary.name, 'input.json')))
        self.assertFalse(any(name.startswith('.logmetis-') for name in os.listdir(self.temporary.name)))

    def test_input_hash_preserves_bom_and_mixed_line_endings(self):
        with open(self.log_path, 'wb') as stream:
            stream.write(b'\xef\xbb\xbf#Fields: value\r\nfirst\rsecond\n')
        self.args.format = 'json'
        processor = LogMetis(self.args)
        processor.validate()
        processor.process()
        with open(os.path.join(self.temporary.name, 'input.json'), encoding='utf-8') as stream:
            self.assertEqual(json.load(stream), [{'value': 'first'}, {'value': 'second'}])

    def test_reader_rejects_data_beyond_initial_size(self):
        self.write_log('#Fields: value\nfirst\nsecond\n')
        processor = LogMetis(self.args)
        processor.validate()
        initial = os.stat(self.log_path)
        shortened = SimpleNamespace(st_size=initial.st_size - len('second\n'),
                                    st_mtime_ns=initial.st_mtime_ns, st_ctime_ns=initial.st_ctime_ns)
        with patch('logmetis.os.fstat', return_value=shortened):
            with self.assertRaisesRegex(ValueError, 'input changed while being read'):
                processor.process()
        self.assertFalse(os.path.exists(os.path.join(self.temporary.name, 'input.csv')))
        self.assertFalse(any(name.startswith('.logmetis-') for name in os.listdir(self.temporary.name)))

    def test_input_change_during_parsing_does_not_publish_output(self):
        self.write_log('#Fields: value\nfirst\n')
        self.args.format = 'json'
        processor = LogMetis(self.args)
        processor.validate()
        original = processor.read_records

        def append_during_read(path):
            appended = False
            for kind, value in original(path):
                yield kind, value
                if kind == 'record' and not appended:
                    with open(path, 'a', encoding='utf-8') as stream:
                        stream.write('second\n')
                    appended = True

        with patch.object(processor, 'read_records', side_effect=append_during_read):
            with self.assertRaisesRegex(ValueError, 'input changed'):
                processor.process()
        self.assertFalse(os.path.exists(os.path.join(self.temporary.name, 'input.json')))
        self.assertFalse(any(name.startswith('.logmetis-') for name in os.listdir(self.temporary.name)))

    def test_cancelled_write_does_not_publish_output(self):
        self.write_log('#Fields: value\nfirst\n')
        for exception in (KeyboardInterrupt, SystemExit):
            with self.subTest(exception=exception):
                processor = LogMetis(self.args)
                processor.validate()
                original = processor.read_records

                def interrupt_after_record(path):
                    for kind, value in original(path):
                        yield kind, value
                        if kind == 'record':
                            raise exception()

                with patch.object(processor, 'read_records', side_effect=interrupt_after_record):
                    with self.assertRaises(exception):
                        processor.process()
                self.assertFalse(os.path.exists(os.path.join(self.temporary.name, 'input.csv')))
                self.assertFalse(any(name.startswith('.logmetis-') for name in os.listdir(self.temporary.name)))

    def test_directory_selection_supports_any_extension_and_globs(self):
        input_directory = os.path.join(self.temporary.name, 'inputs')
        os.mkdir(input_directory)
        for name in ('first.txt', 'second.data'):
            with open(os.path.join(input_directory, name), 'w', encoding='utf-8') as stream:
                stream.write('#Fields: date\n2026-03-19\n')
        self.args.file = None
        self.args.directory = input_directory
        self.args.include = '*'
        processor = LogMetis(self.args)
        processor.validate()
        self.assertEqual({os.path.basename(path) for path in processor.inputs}, {'first.txt', 'second.data'})
        self.args.include = '*.txt'
        processor = LogMetis(self.args)
        processor.validate()
        self.assertEqual([os.path.basename(path) for path in processor.inputs], ['first.txt'])
        processor.process()
        self.assertTrue(os.path.isfile(os.path.join(self.temporary.name, 'first.csv')))
        self.assertFalse(os.path.exists(os.path.join(self.temporary.name, 'second.csv')))

    def test_each_step_reports_once_for_multiple_files(self):
        input_directory = os.path.join(self.temporary.name, 'inputs')
        os.mkdir(input_directory)
        for name, contents in (
            ('first.log', '#Fields: date sc-status\n2026-03-19 200\n2026-03-19 invalid\n'
                          '#Fields: date extra\n2026-03-20 value\n'),
            ('second.log', '#Fields: date cs-method\n2026-03-21 GET\n'),
        ):
            with open(os.path.join(input_directory, name), 'w', encoding='utf-8') as stream:
                stream.write(contents)
        self.args.file = None
        self.args.directory = input_directory
        output = io.StringIO()
        errors = io.StringIO()
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(errors):
            processor = LogMetis(self.args)
            processor.validate()
            self.assertEqual(output.getvalue().splitlines(),
                             ['[+] Validation complete: 2 file(s), 3 valid row(s), 4 distinct column(s).'])
            processor.process()
        lines = output.getvalue().splitlines()
        self.assertEqual(len(lines), 2)
        self.assertIn('Parsing complete: 2 file(s), 3 record(s)', lines[1])
        self.assertNotIn('first.log', output.getvalue())
        self.assertNotIn('second.log', output.getvalue())
        self.assertEqual(errors.getvalue(), '')

    def test_progress_is_not_emitted_when_stderr_is_redirected(self):
        self.write_log('#Fields: date\n2026-03-19\n')
        progress = io.StringIO()
        with contextlib.redirect_stderr(progress):
            processor = LogMetis(self.args)
            processor.validate()
            processor.process()
        self.assertEqual(progress.getvalue(), '')

    def test_interactive_file_progress_for_combined_and_separate_outputs(self):
        input_directory = os.path.join(self.temporary.name, 'inputs')
        os.mkdir(input_directory)
        for name in ('first.log', 'second.log'):
            with open(os.path.join(input_directory, name), 'w', encoding='utf-8') as stream:
                stream.write('#Fields: date\n2026-03-19\n')
        for combine, output_format in ((False, 'csv'), (True, 'csv'), (True, 'json')):
            with self.subTest(combine=combine, output_format=output_format):
                output_directory = os.path.join(self.temporary.name, f'{combine}-{output_format}')
                os.mkdir(output_directory)
                output_path = os.path.join(output_directory, 'combined.' + output_format) if combine else output_directory
                args = SimpleNamespace(file=None, directory=input_directory, source='windows-iis',
                                       output=output_path, format=output_format, combine=combine, verbose=False)
                progress = io.StringIO()
                with contextlib.redirect_stderr(progress), patch.object(progress, 'isatty', return_value=True):
                    processor = LogMetis(args)
                    processor.validate()
                    self.assertEqual(progress.getvalue(), '')
                    processor.process()
                text = progress.getvalue()
                self.assertNotIn('Validating', text)
                self.assertIn('Parsing [--------------------] 0/2', text)
                self.assertIn('Parsing [##########----------] 1/2', text)
                self.assertIn('Parsing [####################] 2/2', text)
                self.assertEqual(text.count('[x] first.log'), 1)
                self.assertEqual(text.count('[x] second.log'), 1)

    def test_validation_failure_does_not_show_progress(self):
        input_directory = os.path.join(self.temporary.name, 'inputs')
        os.mkdir(input_directory)
        for name, contents in (('first.log', '#Fields: date\n2026-03-19\n'),
                               ('second.log', '#Fields:\n')):
            with open(os.path.join(input_directory, name), 'w', encoding='utf-8') as stream:
                stream.write(contents)
        self.args.file = None
        self.args.directory = input_directory
        progress = io.StringIO()
        with contextlib.redirect_stderr(progress), patch.object(progress, 'isatty', return_value=True):
            with self.assertRaises(ValueError):
                LogMetis(self.args).validate()
        self.assertEqual(progress.getvalue(), '')

    def test_interactive_parsing_does_not_complete_failed_file(self):
        input_directory = os.path.join(self.temporary.name, 'inputs')
        os.mkdir(input_directory)
        for name in ('first.log', 'second.log'):
            with open(os.path.join(input_directory, name), 'w', encoding='utf-8') as stream:
                stream.write('#Fields: date\n2026-03-19\n')
        for combine in (False, True):
            with self.subTest(combine=combine):
                output_directory = os.path.join(self.temporary.name, str(combine))
                os.mkdir(output_directory)
                output_path = os.path.join(output_directory, 'combined.csv') if combine else output_directory
                args = SimpleNamespace(file=None, directory=input_directory, source='windows-iis',
                                       output=output_path, format='csv', combine=combine, verbose=False)
                processor = LogMetis(args)
                with contextlib.redirect_stderr(io.StringIO()):
                    processor.validate()
                read_records = processor.read_records

                def fail_second_file(path):
                    if os.path.basename(path) == 'second.log':
                        raise OSError('test read failure')
                    return read_records(path)

                progress = io.StringIO()
                with contextlib.redirect_stderr(progress), patch.object(progress, 'isatty', return_value=True), \
                        patch.object(processor, 'read_records', side_effect=fail_second_file):
                    with self.assertRaises(OSError):
                        processor.process()
                self.assertIn('[x] first.log', progress.getvalue())
                self.assertNotIn('[x] second.log', progress.getvalue())
                self.assertNotIn('2/2', progress.getvalue())

    def test_final_summary_reports_skipped_lines_across_files_once(self):
        input_directory = os.path.join(self.temporary.name, 'inputs')
        os.mkdir(input_directory)
        first_path = os.path.join(input_directory, 'first.txt')
        second_path = os.path.join(input_directory, 'second.data')
        with open(first_path, 'w', encoding='utf-8') as stream:
            stream.write('#Version: 1.0\n#Fields: date sc-status\n2026-03-19 invalid\n\n')
        with open(second_path, 'w', encoding='utf-8') as stream:
            stream.write('#Fields: date sc-status\n2026-03-19\n2026-03-19 200\n')
        self.args.file = None
        self.args.directory = input_directory
        output = io.StringIO()
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
            processor = LogMetis(self.args)
            processor.validate()
            processor.process()
            processor.report_skipped()
        text = output.getvalue()
        summary = text[text.index('[!] Skipped 4 line(s):'):]
        self.assertIn(f'{first_path}:1: ignored comment or directive', summary)
        self.assertIn(f'{first_path}:3: invalid integer', summary)
        self.assertIn(f'{first_path}:4: blank line', summary)
        self.assertIn(f'{second_path}:2: expected 2 fields, found 1', summary)
        self.assertNotIn(f'{first_path}:2:', summary)
        self.assertGreater(text.index('[!] Skipped 4 line(s):'), text.rindex('[+] Parsing complete:'))

    def test_cli_prints_summary_last_on_success_and_validation_failure(self):
        for contents, expected_code, preceding_message in (
            ('#Version: 1.0\n#Fields: date\n2026-03-19\n', 0, '[+] Parsing complete:'),
            ('#Version: 1.0\n#Fields:\n', 1, '[!] An error occurred during processing:'),
        ):
            with self.subTest(expected_code=expected_code):
                self.write_log(contents)
                result = subprocess.run(
                    [sys.executable, 'logmetis.py', '-f', self.log_path, '--source', 'windows-iis',
                     '-o', self.temporary.name, '--format', 'json' if expected_code else 'csv', '--verbose'],
                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                )
                self.assertEqual(result.returncode, expected_code, result.stdout)
                summary = '[!] Skipped 1 line(s):'
                self.assertGreater(result.stdout.index(summary), result.stdout.index(preceding_message))
                self.assertTrue(result.stdout.rstrip().endswith(f'{self.log_path}:1: ignored comment or directive'))

    def test_cli_reports_skips_only_with_verbose(self):
        self.write_log('#Version: 1.0\n#Fields: date sc-status\n2026-03-19 invalid\n2026-03-19 200\n')
        outputs = []
        for verbose in (False, True):
            output_path = os.path.join(self.temporary.name, f'{verbose}.csv')
            command = [sys.executable, 'logmetis.py', '-f', self.log_path, '--source', 'windows-iis',
                       '--combine', '-o', output_path]
            if verbose:
                command.append('--verbose')
            result = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
            self.assertEqual(result.returncode, 0, result.stdout)
            if verbose:
                self.assertIn('invalid integer', result.stdout)
                self.assertIn('Skipped 2 line(s)', result.stdout)
                self.assertIn(f'{self.log_path}:3:', result.stdout)
            else:
                self.assertNotIn('invalid integer', result.stdout)
                self.assertNotIn('skipping record', result.stdout)
                self.assertNotIn('Skipped', result.stdout)
            with open(output_path, encoding='utf-8', newline='') as stream:
                outputs.append(list(csv.DictReader(stream)))
        self.assertEqual(outputs[0], outputs[1])
        self.assertEqual(outputs[0], [{'date': '2026-03-19', 'sc-status': '200'}])

    def test_strict_cli_rejects_malformed_records_before_output(self):
        self.write_log('#Version: 1.0\n#Fields: date sc-status\n2026-03-19 200\n'
                       '2026-03-20 invalid\n2026-03-21\n\n')
        for verbose in (False, True):
            with self.subTest(verbose=verbose):
                output_directory = os.path.join(self.temporary.name, str(verbose))
                os.mkdir(output_directory)
                command = [sys.executable, 'logmetis.py', '-f', self.log_path, '--source', 'windows-iis',
                           '-o', output_directory, '--strict']
                if verbose:
                    command.append('--verbose')
                result = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn('2 malformed record(s); no output written', result.stdout)
                self.assertEqual('Skipped' in result.stdout, verbose)
                if verbose:
                    self.assertIn(f'{self.log_path}:4:', result.stdout)
                    self.assertIn(f'{self.log_path}:5:', result.stdout)
                self.assertFalse(os.path.exists(os.path.join(output_directory, 'input.csv')))

    def test_strict_allows_intentionally_ignored_lines(self):
        self.write_log('#Version: 1.0\n\n#Fields: date\n2026-03-19\n')
        self.args.strict = True
        processor = LogMetis(self.args)
        processor.validate()
        processor.process()
        with open(os.path.join(self.temporary.name, 'input.csv'), encoding='utf-8', newline='') as stream:
            self.assertEqual(list(csv.DictReader(stream)), [{'date': '2026-03-19'}])

    def test_strict_rejects_regex_mismatches(self):
        self.write_log('2026-12-15T12:00:00Z INFO 200 valid\ninvalid line\n')
        self.args.source = 'template'
        self.args.strict = True
        with self.assertRaisesRegex(ValueError, '1 malformed record'):
            LogMetis(self.args).validate()
        self.assertFalse(os.path.exists(os.path.join(self.temporary.name, 'input.csv')))

    def test_fatal_validation_error_is_reported_without_verbose(self):
        self.write_log('#Fields:\n')
        result = subprocess.run(
            [sys.executable, 'logmetis.py', '-f', self.log_path, '--source', 'windows-iis',
             '-o', self.temporary.name],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('empty or duplicate field names', result.stdout)

    def test_combine_csv_merges_fields_across_files(self):
        input_directory = os.path.join(self.temporary.name, 'inputs')
        os.mkdir(input_directory)
        for name, contents in (
            ('first.log', '#Fields: date sc-status\n2026-03-19 200\n'),
            ('second.log', '#Fields: cs-method date\nGET 2026-03-20\n'),
        ):
            with open(os.path.join(input_directory, name), 'w', encoding='utf-8') as stream:
                stream.write(contents)
        self.args.file = None
        self.args.directory = input_directory
        self.args.combine = True
        self.args.output = os.path.join(self.temporary.name, 'combined')
        processor = LogMetis(self.args)
        processor.validate()
        processor.process()
        with open(self.args.output + '.csv', encoding='utf-8', newline='') as stream:
            reader = csv.DictReader(stream)
            self.assertEqual(reader.fieldnames, ['date', 'sc-status', 'cs-method'])
            self.assertEqual(list(reader), [
                {'date': '2026-03-19', 'sc-status': '200', 'cs-method': ''},
                {'date': '2026-03-20', 'sc-status': '', 'cs-method': 'GET'},
            ])

    def test_combine_json_cli_infers_extension(self):
        input_directory = os.path.join(self.temporary.name, 'inputs')
        os.mkdir(input_directory)
        for name, contents in (
            ('first.log', '#Fields: sc-status\n200\n'),
            ('second.log', '#Fields: cs-username\n-\n'),
        ):
            with open(os.path.join(input_directory, name), 'w', encoding='utf-8') as stream:
                stream.write(contents)
        output_path = os.path.join(self.temporary.name, 'combined.json')
        result = subprocess.run(
            [sys.executable, 'logmetis.py', '-d', input_directory, '--source', 'windows-iis',
             '-o', output_path, '--combine'],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        )
        self.assertEqual(result.returncode, 0, result.stdout)
        with open(output_path, encoding='utf-8') as stream:
            self.assertEqual(json.load(stream), [{'sc-status': 200}, {'cs-username': None}])

    def test_combine_rejects_bad_extensions_and_existing_output(self):
        self.write_log('#Fields: date\n2026-03-19\n')
        self.args.combine = True
        for name, output_format in (('combined.txt', 'csv'), ('combined.json', 'csv'), ('.', 'csv')):
            with self.subTest(name=name):
                self.args.output = os.path.join(self.temporary.name, name)
                self.args.format = output_format
                with self.assertRaises(ValueError):
                    LogMetis(self.args).validate()
        self.args.output = os.path.join(self.temporary.name, 'existing.csv')
        with open(self.args.output, 'w', encoding='utf-8') as stream:
            stream.write('existing')
        with self.assertRaises(ValueError):
            LogMetis(self.args).validate()
        with open(self.args.output, encoding='utf-8') as stream:
            self.assertEqual(stream.read(), 'existing')

    def test_nginx_combined_access_log_csv_and_json(self):
        self.write_log('2001:db8::1 - alice [19/Mar/2026:00:00:10 +0530] '
                       '"GET /a%20b?q=x+y HTTP/2.0" 200 512 '
                       '"https://example.test/a,b" "Example/1.0\\x22quoted\\x22"\n'
                       '192.0.2.1 - - [19/Mar/2026:00:00:11 +0000] "-" - - "-" "-"\n'
                       'malformed line\n'
                       '192.0.2.1 - - [19/Mar/2026:00:00:12 +0000] "GET / HTTP/1.1" '
                       'invalid 123 "-" "-"\n')
        self.args.source = 'nginx-access'
        expected = [
            {'remote_addr': '2001:db8::1', 'remote_user': 'alice',
             'time_local': '19/Mar/2026:00:00:10 +0530', 'request': 'GET /a%20b?q=x+y HTTP/2.0',
             'status': 200, 'body_bytes_sent': 512, 'http_referer': 'https://example.test/a,b',
             'http_user_agent': 'Example/1.0\\x22quoted\\x22'},
            {'remote_addr': '192.0.2.1', 'remote_user': None, 'time_local': '19/Mar/2026:00:00:11 +0000',
             'request': None, 'status': None, 'body_bytes_sent': None, 'http_referer': None,
             'http_user_agent': None},
        ]
        for output_format in ('csv', 'json'):
            with self.subTest(output_format=output_format):
                self.args.format = output_format
                processor = LogMetis(self.args)
                report = io.StringIO()
                with contextlib.redirect_stderr(report):
                    processor.validate()
                    processor.process()
                    processor.report_skipped()
                self.assertIn(f'{self.log_path}:3: line does not match', report.getvalue())
                self.assertIn(f'{self.log_path}:4: invalid integer for status', report.getvalue())
                with open(os.path.join(self.temporary.name, 'input.' + output_format),
                          encoding='utf-8', newline='') as stream:
                    records = list(csv.DictReader(stream)) if output_format == 'csv' else json.load(stream)
                if output_format == 'csv':
                    csv_expected = [{key: '' if value is None else str(value) for key, value in row.items()}
                                    for row in expected]
                    self.assertEqual(records, csv_expected)
                else:
                    self.assertEqual(records, expected)

    def test_nginx_rejects_nonmatching_file_before_creating_output(self):
        self.write_log('not an nginx combined log\n')
        self.args.source = 'nginx-access'
        with self.assertRaisesRegex(ValueError, 'no lines matched the selected format'):
            LogMetis(self.args).validate()
        self.assertFalse(os.path.exists(os.path.join(self.temporary.name, 'input.csv')))

    def test_nginx_cli_converts_access_log(self):
        self.write_log('192.0.2.10 - - [19/Mar/2026:00:00:10 +0000] '
                       '"GET /index.html HTTP/1.1" 200 512 "-" "Example/1.0"\n')
        result = subprocess.run(
            [sys.executable, 'logmetis.py', '-f', self.log_path, '--source', 'nginx-access',
             '-o', self.temporary.name],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        )
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertIn('1 valid row(s), 8 distinct column(s)', result.stdout)
        with open(os.path.join(self.temporary.name, 'input.csv'), encoding='utf-8', newline='') as stream:
            self.assertEqual(next(csv.DictReader(stream))['request'], 'GET /index.html HTTP/1.1')

    def test_optional_regex_fields_are_null_when_absent(self):
        self.write_log('WARN no connection\nERROR 123 connection failed\n')
        processor = LogMetis(self.args)
        processor.mapping = {'extraction': {}, 'input': {'missing_value': '-'},
                             'ignore_lines': {'prefixes': []}, 'fields': {'connection_id': {'type': 'integer'}}}
        processor.pattern = re.compile(r'(?P<level>\w+)(?: (?P<connection_id>\d+))? (?P<message>.+)')
        records = [values for kind, values in processor.read_records(self.log_path) if kind == 'record']
        self.assertEqual(records, [
            {'level': 'WARN', 'connection_id': None, 'message': 'no connection'},
            {'level': 'ERROR', 'connection_id': 123, 'message': 'connection failed'},
        ])

    def test_nginx_error_log_csv_and_json(self):
        levels = ('emerg', 'alert', 'crit', 'error', 'warn', 'notice', 'info', 'debug')
        entries = [f'2026/12/15 12:34:56 [{level}] 1234#0: '
                   f'{"*42 " if index % 2 else ""}message {index}, client: 192.0.2.10'
                   for index, level in enumerate(levels)]
        entries.extend(('2026/12/15 12:34:57 [error] 10#11: -', 'malformed line'))
        self.write_log('\n'.join(entries) + '\n')
        self.args.source = 'nginx-error'
        expected = [
            {'timestamp': '2026/12/15 12:34:56', 'level': level, 'pid': 1234, 'tid': 0,
             'connection_id': 42 if index % 2 else None,
             'message': f'message {index}, client: 192.0.2.10'}
            for index, level in enumerate(levels)
        ]
        expected.append({'timestamp': '2026/12/15 12:34:57', 'level': 'error', 'pid': 10, 'tid': 11,
                         'connection_id': None, 'message': '-'})
        for output_format in ('csv', 'json'):
            with self.subTest(output_format=output_format):
                self.args.format = output_format
                processor = LogMetis(self.args)
                errors = io.StringIO()
                with contextlib.redirect_stderr(errors):
                    processor.validate()
                    processor.process()
                    processor.report_skipped()
                self.assertIn(f'{self.log_path}:10: line does not match', errors.getvalue())
                with open(os.path.join(self.temporary.name, 'input.' + output_format),
                          encoding='utf-8', newline='') as stream:
                    records = list(csv.DictReader(stream)) if output_format == 'csv' else json.load(stream)
                if output_format == 'csv':
                    csv_expected = [{key: '' if value is None else str(value) for key, value in row.items()}
                                    for row in expected]
                    self.assertEqual(records, csv_expected)
                else:
                    self.assertEqual(records, expected)

    def test_nginx_error_cli_converts_map_example(self):
        with open('maps/nginx-error.yaml', encoding='utf-8') as stream:
            mapping = yaml.safe_load(stream)
        self.write_log(mapping['example']['input'] + '\n')
        result = subprocess.run(
            [sys.executable, 'logmetis.py', '-f', self.log_path, '--source', 'nginx-error',
             '-o', self.temporary.name, '--format', 'json'],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        )
        self.assertEqual(result.returncode, 0, result.stdout)
        with open(os.path.join(self.temporary.name, 'input.json'), encoding='utf-8') as stream:
            self.assertEqual(json.load(stream), [mapping['example']['record']])

    def test_nginx_error_rejects_nonmatching_input(self):
        self.write_log('not an nginx error log\n')
        self.args.source = 'nginx-error'
        with self.assertRaisesRegex(ValueError, 'no lines matched the selected format'):
            LogMetis(self.args).validate()
        self.assertFalse(os.path.exists(os.path.join(self.temporary.name, 'input.csv')))

    def test_proxy_manager_access_log_csv_and_json(self):
        self.write_log('[13/Dec/2026:02:38:33 +0800] MISS 502, 200 200 - GET https example.test '
                       '"/path?q=a%20b+x" [Client 2001:db8::1] [Length 123] [Gzip 3.23] '
                       '[Sent-to [2001:db8::2]:8080] "Example/1.0\\x22quoted\\x22" '
                       '"https://example.test/a,b"\n'
                       '[13/Dec/2026:02:38:34 +0800] - - 403 - GET https example.test '
                       '"/" [Client 192.0.2.1] [Length 0] [Gzip -] [Sent-to 192.0.2.2] "-" "-"\n'
                       'malformed line\n')
        self.args.source = 'nginx-proxymanager'
        expected = [
            {'time_local': '13/Dec/2026:02:38:33 +0800', 'upstream_cache_status': 'MISS',
             'upstream_status': '502, 200', 'status': 200, 'request_method': 'GET', 'scheme': 'https',
             'host': 'example.test', 'request_uri': '/path?q=a%20b+x', 'remote_addr': '2001:db8::1',
             'body_bytes_sent': 123, 'gzip_ratio': '3.23', 'server': '[2001:db8::2]:8080',
             'http_user_agent': 'Example/1.0\\x22quoted\\x22', 'http_referer': 'https://example.test/a,b'},
            {'time_local': '13/Dec/2026:02:38:34 +0800', 'upstream_cache_status': None,
             'upstream_status': None, 'status': 403, 'request_method': 'GET', 'scheme': 'https',
             'host': 'example.test', 'request_uri': '/', 'remote_addr': '192.0.2.1',
             'body_bytes_sent': 0, 'gzip_ratio': None, 'server': '192.0.2.2',
             'http_user_agent': None, 'http_referer': None},
        ]
        for output_format in ('csv', 'json'):
            with self.subTest(output_format=output_format):
                self.args.format = output_format
                processor = LogMetis(self.args)
                errors = io.StringIO()
                with contextlib.redirect_stderr(errors):
                    processor.validate()
                    processor.process()
                    processor.report_skipped()
                self.assertIn(f'{self.log_path}:3: line does not match', errors.getvalue())
                with open(os.path.join(self.temporary.name, 'input.' + output_format),
                          encoding='utf-8', newline='') as stream:
                    records = list(csv.DictReader(stream)) if output_format == 'csv' else json.load(stream)
                if output_format == 'csv':
                    csv_expected = [{key: '' if value is None else str(value) for key, value in row.items()}
                                    for row in expected]
                    self.assertEqual(records, csv_expected)
                else:
                    self.assertEqual(records, expected)

    def test_proxy_manager_map_example(self):
        with open('maps/nginx-proxymanager.yaml', encoding='utf-8') as stream:
            mapping = yaml.safe_load(stream)
        self.write_log(mapping['example']['input'] + '\n')
        self.args.source = 'nginx-proxymanager'
        self.args.format = 'json'
        processor = LogMetis(self.args)
        processor.validate()
        processor.process()
        with open(os.path.join(self.temporary.name, 'input.json'), encoding='utf-8') as stream:
            self.assertEqual(json.load(stream), [mapping['example']['record']])

    def test_linux_syslog_auth_and_messages_csv_json(self):
        self.write_log('Mar  9 12:34:56 web01 sshd[1234]: Failed password for alice from 192.0.2.10\n'
                       '2026-03-09T12:34:57.123456+05:30 web01 kernel: usb 1-1: device disconnected\n'
                       '2026-03-09T07:04:58Z host sudo: alice : command, quoted "value"\n'
                       'Mar 10 00:00:00 web01 systemd[1]: -\n'
                       'malformed line\n')
        expected = [
            {'timestamp': 'Mar  9 12:34:56', 'hostname': 'web01', 'program': 'sshd', 'pid': 1234,
             'message': 'Failed password for alice from 192.0.2.10'},
            {'timestamp': '2026-03-09T12:34:57.123456+05:30', 'hostname': 'web01', 'program': 'kernel',
             'pid': None, 'message': 'usb 1-1: device disconnected'},
            {'timestamp': '2026-03-09T07:04:58Z', 'hostname': 'host', 'program': 'sudo', 'pid': None,
             'message': 'alice : command, quoted "value"'},
            {'timestamp': 'Mar 10 00:00:00', 'hostname': 'web01', 'program': 'systemd', 'pid': 1,
             'message': '-'},
        ]
        for source in ('linux-syslog', 'linux-auth', 'linux-messages'):
            for output_format in ('csv', 'json'):
                with self.subTest(source=source, output_format=output_format):
                    output_directory = os.path.join(self.temporary.name, source + '-' + output_format)
                    os.mkdir(output_directory)
                    self.args.source = source
                    self.args.format = output_format
                    self.args.output = output_directory
                    processor = LogMetis(self.args)
                    report = io.StringIO()
                    with contextlib.redirect_stderr(report):
                        processor.validate()
                        processor.process()
                        processor.report_skipped()
                    self.assertIn(f'{self.log_path}:5: line does not match', report.getvalue())
                    with open(os.path.join(output_directory, 'input.' + output_format),
                              encoding='utf-8', newline='') as stream:
                        records = list(csv.DictReader(stream)) if output_format == 'csv' else json.load(stream)
                    if output_format == 'csv':
                        csv_expected = [{key: '' if value is None else str(value) for key, value in row.items()}
                                        for row in expected]
                        self.assertEqual(records, csv_expected)
                    else:
                        self.assertEqual(records, expected)

    def test_linux_maps_cli_examples(self):
        for source in ('linux-syslog', 'linux-auth', 'linux-messages'):
            with self.subTest(source=source):
                with open(os.path.join('maps', source + '.yaml'), encoding='utf-8') as stream:
                    mapping = yaml.safe_load(stream)
                self.write_log(mapping['example']['input'] + '\n')
                output_directory = os.path.join(self.temporary.name, source)
                os.mkdir(output_directory)
                result = subprocess.run(
                    [sys.executable, 'logmetis.py', '-f', self.log_path, '--source', source,
                     '-o', output_directory, '--format', 'json'],
                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                )
                self.assertEqual(result.returncode, 0, result.stdout)
                with open(os.path.join(output_directory, 'input.json'), encoding='utf-8') as stream:
                    self.assertEqual(json.load(stream), [mapping['example']['record']])


    def test_apache_and_tomcat_common_combined_csv_json(self):
        request = r'GET /a\"b?q=x+y HTTP/1.1'
        agent = r'Example/1.0 \"quoted\" \\path'
        self.write_log(f'2001:db8::1 - alice [15/Dec/2026:12:34:56 +0530] "{request}" 200 512 '
                       f'"https://example.test/a,b" "{agent}"\n'
                       '192.0.2.1 - - [15/Dec/2026:12:34:57 +0000] "GET / HTTP/1.1" 204 -\n'
                       '192.0.2.1 - - [15/Dec/2026:12:34:58 +0000] "GET / HTTP/1.1" invalid 1\n'
                       '192.0.2.1 - - [15/Dec/2026:12:34:59 +0000] "GET / HTTP/1.1" 200 1 "referer only"\n')
        expected = [
            {'remote_host': '2001:db8::1', 'remote_logname': None, 'remote_user': 'alice',
             'time_local': '15/Dec/2026:12:34:56 +0530', 'request': request, 'status': 200,
             'body_bytes_sent': 512, 'http_referer': 'https://example.test/a,b', 'http_user_agent': agent},
            {'remote_host': '192.0.2.1', 'remote_logname': None, 'remote_user': None,
             'time_local': '15/Dec/2026:12:34:57 +0000', 'request': 'GET / HTTP/1.1', 'status': 204,
             'body_bytes_sent': None, 'http_referer': None, 'http_user_agent': None},
        ]
        for source in ('apache-access', 'apache-tomcat'):
            for output_format in ('csv', 'json'):
                with self.subTest(source=source, output_format=output_format):
                    output_directory = os.path.join(self.temporary.name, source + '-' + output_format)
                    os.mkdir(output_directory)
                    self.args.source = source
                    self.args.format = output_format
                    self.args.output = output_directory
                    processor = LogMetis(self.args)
                    report = io.StringIO()
                    with contextlib.redirect_stderr(report):
                        processor.validate()
                        processor.process()
                        processor.report_skipped()
                    self.assertIn(f'{self.log_path}:3: invalid integer for status', report.getvalue())
                    self.assertIn(f'{self.log_path}:4: line does not match', report.getvalue())
                    with open(os.path.join(output_directory, 'input.' + output_format),
                              encoding='utf-8', newline='') as stream:
                        records = list(csv.DictReader(stream)) if output_format == 'csv' else json.load(stream)
                    if output_format == 'csv':
                        csv_expected = [{key: '' if value is None else str(value) for key, value in row.items()}
                                        for row in expected]
                        self.assertEqual(records, csv_expected)
                    else:
                        self.assertEqual(records, expected)

    def test_apache_and_tomcat_cli_examples(self):
        for source in ('apache-access', 'apache-tomcat'):
            with self.subTest(source=source):
                with open(os.path.join('maps', source + '.yaml'), encoding='utf-8') as stream:
                    mapping = yaml.safe_load(stream)
                self.write_log(mapping['example']['input'] + '\n')
                output_directory = os.path.join(self.temporary.name, source)
                os.mkdir(output_directory)
                result = subprocess.run(
                    [sys.executable, 'logmetis.py', '-f', self.log_path, '--source', source,
                     '-o', output_directory, '--format', 'json'],
                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                )
                self.assertEqual(result.returncode, 0, result.stdout)
                with open(os.path.join(output_directory, 'input.json'), encoding='utf-8') as stream:
                    self.assertEqual(json.load(stream), [mapping['example']['record']])

    def test_apache_and_tomcat_reject_nonmatching_input(self):
        self.write_log('not an access log\n')
        for source in ('apache-access', 'apache-tomcat'):
            with self.subTest(source=source):
                self.args.source = source
                with self.assertRaisesRegex(ValueError, 'no lines matched the selected format'):
                    LogMetis(self.args).validate()
        self.assertFalse(os.path.exists(os.path.join(self.temporary.name, 'input.csv')))

    def test_linux_auditd_csv_and_json_preserve_correlated_records(self):
        self.write_log('node=web01 type=SYSCALL msg=audit(1700000000.123:42): '
                       'arch=c000003e syscall=59 success=yes\n'
                       'node=web01 type=PATH msg=audit(1700000000.123:42): '
                       'item=0 name="/etc/a,b" nametype=NORMAL\n'
                       'type=EOE msg=audit(1700000000.123:42):\n'
                       'type=1300 msg=audit(1700000001.000:43): proctitle=2D\n'
                       'malformed line\n')
        self.args.source = 'linux-auditd'
        expected = [
            {'node': 'web01', 'record_type': 'SYSCALL', 'timestamp': '1700000000.123', 'serial': 42,
             'message': 'arch=c000003e syscall=59 success=yes'},
            {'node': 'web01', 'record_type': 'PATH', 'timestamp': '1700000000.123', 'serial': 42,
             'message': 'item=0 name="/etc/a,b" nametype=NORMAL'},
            {'node': None, 'record_type': 'EOE', 'timestamp': '1700000000.123', 'serial': 42, 'message': ''},
            {'node': None, 'record_type': '1300', 'timestamp': '1700000001.000', 'serial': 43,
             'message': 'proctitle=2D'},
        ]
        for output_format in ('csv', 'json'):
            with self.subTest(output_format=output_format):
                self.args.format = output_format
                processor = LogMetis(self.args)
                report = io.StringIO()
                with contextlib.redirect_stderr(report):
                    processor.validate()
                    processor.process()
                    processor.report_skipped()
                self.assertIn(f'{self.log_path}:5: line does not match', report.getvalue())
                with open(os.path.join(self.temporary.name, 'input.' + output_format),
                          encoding='utf-8', newline='') as stream:
                    records = list(csv.DictReader(stream)) if output_format == 'csv' else json.load(stream)
                if output_format == 'csv':
                    csv_expected = [{key: '' if value is None else str(value) for key, value in row.items()}
                                    for row in expected]
                    self.assertEqual(records, csv_expected)
                else:
                    self.assertEqual(records, expected)

    def test_apache_error_csv_and_json(self):
        self.write_log('[Tue Dec 15 12:34:56.123456 2026] [core:error] [pid 1234:tid 5678] '
                       '[client 192.0.2.10:54321] AH00124: Request failed, referer: "https://example.test/"\n'
                       '[Tue Dec 15 12:34:57.123456 2026] [notice] [pid 100] starting server\n'
                       '[Tue Dec 15 12:34:58.123456 2026] [proxy:error] [pid 101:tid 202] '
                       '[client [2001:db8::1]:443] backend failed\n'
                       'malformed line\n')
        self.args.source = 'apache-error'
        expected = [
            {'timestamp': 'Tue Dec 15 12:34:56.123456 2026', 'module': 'core', 'level': 'error',
             'pid': 1234, 'tid': 5678, 'client': '192.0.2.10:54321',
             'message': 'AH00124: Request failed, referer: "https://example.test/"'},
            {'timestamp': 'Tue Dec 15 12:34:57.123456 2026', 'module': None, 'level': 'notice',
             'pid': 100, 'tid': None, 'client': None, 'message': 'starting server'},
            {'timestamp': 'Tue Dec 15 12:34:58.123456 2026', 'module': 'proxy', 'level': 'error',
             'pid': 101, 'tid': 202, 'client': '[2001:db8::1]:443', 'message': 'backend failed'},
        ]
        for output_format in ('csv', 'json'):
            with self.subTest(output_format=output_format):
                self.args.format = output_format
                processor = LogMetis(self.args)
                report = io.StringIO()
                with contextlib.redirect_stderr(report):
                    processor.validate()
                    processor.process()
                    processor.report_skipped()
                self.assertIn(f'{self.log_path}:4: line does not match', report.getvalue())
                with open(os.path.join(self.temporary.name, 'input.' + output_format),
                          encoding='utf-8', newline='') as stream:
                    records = list(csv.DictReader(stream)) if output_format == 'csv' else json.load(stream)
                if output_format == 'csv':
                    csv_expected = [{key: '' if value is None else str(value) for key, value in row.items()}
                                    for row in expected]
                    self.assertEqual(records, csv_expected)
                else:
                    self.assertEqual(records, expected)

    def test_auditd_and_apache_error_cli_examples(self):
        for source in ('linux-auditd', 'apache-error'):
            with self.subTest(source=source):
                with open(os.path.join('maps', source + '.yaml'), encoding='utf-8') as stream:
                    mapping = yaml.safe_load(stream)
                self.write_log(mapping['example']['input'] + '\n')
                output_directory = os.path.join(self.temporary.name, source)
                os.mkdir(output_directory)
                result = subprocess.run(
                    [sys.executable, 'logmetis.py', '-f', self.log_path, '--source', source,
                     '-o', output_directory, '--format', 'json'],
                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                )
                self.assertEqual(result.returncode, 0, result.stdout)
                with open(os.path.join(output_directory, 'input.json'), encoding='utf-8') as stream:
                    self.assertEqual(json.load(stream), [mapping['example']['record']])

    def test_auditd_and_apache_error_reject_nonmatching_input(self):
        self.write_log('not a matching log record\n')
        for source in ('linux-auditd', 'apache-error'):
            with self.subTest(source=source):
                self.args.source = source
                with self.assertRaisesRegex(ValueError, 'no lines matched the selected format'):
                    LogMetis(self.args).validate()
        self.assertFalse(os.path.exists(os.path.join(self.temporary.name, 'input.csv')))

    def test_frozen_build_loads_external_map_next_to_executable(self):
        maps_directory = os.path.join(self.temporary.name, 'maps')
        os.mkdir(maps_directory)
        mapping = {'extraction': {'method': 'regex', 'pattern': '(?P<value>.+)'},
                   'input': {'missing_value': None}, 'ignore_lines': {'prefixes': []}, 'fields': {}}
        with open(os.path.join(maps_directory, 'custom.yaml'), 'w', encoding='utf-8') as stream:
            yaml.safe_dump(mapping, stream)
        self.write_log('first value\n')
        self.args.source = 'custom'
        self.args.format = 'json'
        executable = os.path.join(self.temporary.name, 'logmetis.exe')
        with patch.object(sys, 'frozen', True, create=True), patch.object(sys, 'executable', executable):
            processor = LogMetis(self.args)
            processor.validate()
            processor.process()
        with open(os.path.join(self.temporary.name, 'input.json'), encoding='utf-8') as stream:
            self.assertEqual(json.load(stream), [{'value': 'first value'}])

    def test_release_workflow_requires_tag_push_and_all_builds(self):
        with open('.github/workflows/build.yml', encoding='utf-8') as stream:
            workflow = yaml.load(stream, Loader=yaml.BaseLoader)
        self.assertIn('push', workflow['on'])
        release = workflow['jobs']['release']
        self.assertEqual(release['needs'], 'build')
        self.assertIn("github.event_name == 'push'", release['if'])
        self.assertIn("startsWith(github.ref, 'refs/tags/v')", release['if'])
        self.assertEqual(release['permissions']['contents'], 'write')
        download = next(step for step in release['steps'] if step.get('uses', '').startswith('actions/download-artifact@'))
        self.assertEqual(download['with']['pattern'], 'logmetis-*')
        self.assertEqual(download['with']['merge-multiple'], 'true')
        publish = next(step for step in release['steps'] if step.get('name') == 'Publish binaries')
        platforms = {entry['platform'] for entry in workflow['jobs']['build']['strategy']['matrix']['include']}
        for platform in platforms:
            self.assertIn(f'logmetis-{platform}.tar.gz', publish['run'])
        self.assertIn('--verify-tag --generate-notes', publish['run'])
        self.assertIn('--prerelease', publish['run'])

    def test_build_workflow_checks_release_tag_and_binary_version(self):
        with open('.github/workflows/build.yml', encoding='utf-8') as stream:
            workflow = yaml.load(stream, Loader=yaml.BaseLoader)
        steps = workflow['jobs']['build']['steps']
        tag_check = next(step for step in steps if step.get('name') == 'Verify release tag')
        self.assertIn("github.event_name == 'push'", tag_check['if'])
        self.assertIn("startsWith(github.ref, 'refs/tags/v')", tag_check['if'])
        self.assertIn('__version__', tag_check['run'])
        self.assertIn('$env:GITHUB_REF_NAME -cne $expected', tag_check['run'])
        smoke = next(step for step in steps if step.get('name') == 'Smoke test external maps')
        self.assertIn('--version', smoke['run'])
        self.assertIn('$actualVersion -cne $expectedVersion', smoke['run'])

    def test_template_example_converts_to_expected_record(self):
        with open('maps/template.yaml', encoding='utf-8') as stream:
            mapping = yaml.safe_load(stream)
        self.write_log(mapping['example']['input'] + '\n')
        self.args.source = 'template'
        self.args.format = 'json'
        processor = LogMetis(self.args)
        processor.validate()
        processor.process()
        with open(os.path.join(self.temporary.name, 'input.json'), encoding='utf-8') as stream:
            self.assertEqual(json.load(stream), [mapping['example']['record']])


if __name__ == '__main__':
    unittest.main()