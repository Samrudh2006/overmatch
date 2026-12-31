"""The three answers scripts/file_bytes.py has to give, kept as tests.

A CRLF checkout is the same content as an LF commit; a real difference is still a
difference; and a binary is never normalised, because the bytes a reader downloads are the
bytes that must be compared.
"""

import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                                "scripts"))

import file_bytes


class Content(unittest.TestCase):
    def test_crlf_is_the_same_content(self):
        self.assertEqual(file_bytes.content(b"a\r\nb\r\n"), b"a\nb\n")

    def test_a_real_difference_survives(self):
        self.assertNotEqual(file_bytes.content(b"a\r\nb\r\n"), file_bytes.content(b"a\r\nc\r\n"))

    def test_a_binary_is_not_normalised(self):
        png = b"\x89PNG\r\n\x1a\n\x00\r\n\x00"
        self.assertEqual(file_bytes.content(png), png)

    def test_a_non_utf8_text_is_compared_as_bytes(self):
        latin1 = b"caf\xe9\r\n"
        self.assertEqual(file_bytes.content(latin1), latin1)


if __name__ == "__main__":
    unittest.main()
