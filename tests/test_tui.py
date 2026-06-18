import unittest

from ip_multitool.tui import capture_print


class CapturePrintTests(unittest.TestCase):
    def test_capture_print_strips_trailing_newline(self):
        self.assertEqual(capture_print(print, "hello"), "hello")


if __name__ == "__main__":
    unittest.main()
