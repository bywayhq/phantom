import unittest

from layout import ordered_symbols


class LayoutTests(unittest.TestCase):
    def test_only_linked_code_is_selected_in_first_observed_order(self):
        listing = "10 t slow\n20 T fast\n30 D data\n40 t other\n"
        self.assertEqual(
            ordered_symbols(["fast", "missing", "data", "slow", "fast"], listing),
            ["fast", "slow"],
        )

    def test_local_llvm_suffixes_are_resolved_against_each_binary(self):
        listing = "10 t path.llvm.42\n20 t path.llvm.76\n"
        self.assertEqual(
            ordered_symbols(["path.llvm.13"], listing),
            ["path.llvm.42", "path.llvm.76"],
        )
