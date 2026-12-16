import os
import subprocess
import sys
import tempfile
import unittest


SCRIPT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', 'logmetis.py'))


class ShowMapsTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)

    def run_show_maps(self):
        return subprocess.run([sys.executable, SCRIPT, '--show-maps'], cwd=self.temporary.name,
                              capture_output=True, text=True, timeout=15)

    def test_lists_yaml_metadata_without_conversion_arguments(self):
        maps = os.path.join(self.temporary.name, 'maps')
        os.mkdir(maps)
        with open(os.path.join(maps, 'example.yaml'), 'w', encoding='utf-8') as stream:
            stream.write('name: Display name\ndescription: Example description\n')
        with open(os.path.join(maps, 'fallback.yaml'), 'w', encoding='utf-8') as stream:
            stream.write('description: Another description\n')
        with open(os.path.join(maps, 'ignored.txt'), 'w', encoding='utf-8') as stream:
            stream.write('not YAML')
        result = self.run_show_maps()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('Name', result.stdout)
        self.assertIn('Description', result.stdout)
        self.assertIn('Display name  Example description', result.stdout)
        self.assertIn('fallback      Another description', result.stdout)
        self.assertNotIn('ignored', result.stdout)

    def test_reports_invalid_yaml_and_missing_directory(self):
        result = self.run_show_maps()
        self.assertEqual(result.returncode, 2)
        self.assertIn('Unable to list maps:', result.stderr)
        maps = os.path.join(self.temporary.name, 'maps')
        os.mkdir(maps)
        with open(os.path.join(maps, 'broken.yaml'), 'w', encoding='utf-8') as stream:
            stream.write('name: [unterminated')
        result = self.run_show_maps()
        self.assertEqual(result.returncode, 2)
        self.assertIn('Unable to list maps:', result.stderr)
        self.assertIn('broken.yaml', result.stderr)


if __name__ == '__main__':
    unittest.main()