"""The package declares its shallow public import surface."""

import unittest

import phantom_http


class PackageExportTests(unittest.TestCase):
    def test_all_declares_each_public_package_name_once(self):
        public_names = [name for name in vars(phantom_http) if not name.startswith("_")]
        self.assertCountEqual(phantom_http.__all__, public_names)
