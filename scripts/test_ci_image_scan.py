"""The image scan stops a push: ci-image-scan.sh passes on Grype's verdict, and the workflow scans before it pushes."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent.parent


class Scan(unittest.TestCase):
    def run_scan(self, update=0, verdict=0):
        with tempfile.TemporaryDirectory() as tmp:
            grype, calls = Path(tmp, 'grype'), Path(tmp, 'calls')
            grype.write_text(f'#!/bin/sh\necho "$*" >> {calls}\n[ "$1" = db ] && exit {update}\nexit {verdict}\n')
            grype.chmod(0o755)
            code = subprocess.run(['bash', ROOT / 'scripts/ci-image-scan.sh', '/x/image.tar'], capture_output=True,
                                  env={**os.environ, 'GRYPE': str(grype)}).returncode
            return code, calls.read_text().splitlines()

    def test_clean(self):
        code, calls = self.run_scan()
        self.assertEqual(code, 0)
        self.assertEqual(calls[-1], 'docker-archive:/x/image.tar --only-fixed --fail-on critical -q')

    def test_finding(self):
        self.assertEqual(self.run_scan(verdict=2)[0], 1)

    def test_no_database(self):
        code, calls = self.run_scan(update=1)
        self.assertNotEqual(code, 0)
        self.assertEqual(len(calls), 1)

    def test_scan_comes_before_the_push(self):
        workflow = next((ROOT / '.github/workflows').glob('image.y*ml')).read_text()
        self.assertEqual(workflow.count('          push: '), 1)
        self.assertIn('run: bash scripts/ci-image-scan.sh', workflow.split('          push: ')[0])


if __name__ == '__main__':
    unittest.main()
