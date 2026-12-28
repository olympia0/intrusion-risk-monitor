import subprocess
import sys
import unittest
from pathlib import Path


class MonitorIntegrationTests(unittest.TestCase):

    def test_demo_execution(self):
        script = Path(__file__).with_name("monitor.py")

        result = subprocess.run(
            [sys.executable, str(script), "--demo"],
            capture_output=True,
            text=True,
            timeout=10
        )

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("70/100", result.stdout)
        self.assertIn("HIGH", result.stdout)
        self.assertNotIn("\x1b", result.stdout)


if __name__ == "__main__":
    unittest.main()