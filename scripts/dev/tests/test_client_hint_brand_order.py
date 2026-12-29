"""Brand lists in the catalog follow Chromium's version-seeded order."""

import json
import re
import unittest
from pathlib import Path

CATALOG = Path(__file__).resolve().parents[3] / "crates/phantom-profile/catalog"
# `GenerateBrandVersionList` in Chromium's
# `components/embedder_support/user_agent_utils.cc` places the greasey brand,
# `Chromium` and the product brand, in that order, at these positions. The
# major version selects the row.
ORDERS = {
    2: ((0, 1), (1, 0)),
    3: ((0, 1, 2), (0, 2, 1), (1, 0, 2), (1, 2, 0), (2, 0, 1), (2, 1, 0)),
}


def expected_order(names):
    grease = next(name for name in names if name.startswith("Not"))
    product = [name for name in names if name not in (grease, "Chromium")]
    return [grease, "Chromium", *product]


class BrandOrderTests(unittest.TestCase):
    def setUp(self):
        document = json.loads(
            (CATALOG / "client-hints-components.json").read_text(encoding="utf-8")
        )
        self.components = {item["id"]: item for item in document["components"]}

    def hints(self, identifier):
        component = self.components[identifier]
        values = {}
        if component.get("base"):
            values = dict(self.hints(component["base"]))
        for hint in component.get("values", {}).get("hints", []):
            values[hint["name"]] = hint["value"]
        return values

    def brands(self, identifier, name):
        value = self.hints(identifier).get(name)
        if not value or value.get("kind") != "Literal":
            return None
        return re.findall(r'"([^"]*)";v="([^"]*)"', value["value"])

    def test_every_chromium_brand_list_has_the_order_of_its_major_version(self):
        checked = 0
        for identifier in sorted(self.components):
            for name in ("sec-ch-ua", "sec-ch-ua-full-version-list"):
                brands = self.brands(identifier, name)
                if not brands or "Chromium" not in dict(brands):
                    continue
                names = [brand for brand, _ in brands]
                if len(names) not in ORDERS:
                    # Opera adds a fourth brand; its order is not modelled.
                    continue
                major = int(dict(brands)["Chromium"].split(".")[0])
                order = ORDERS[len(names)][major % len(ORDERS[len(names)])]
                placed = [None] * len(names)
                for position, brand in zip(order, expected_order(names), strict=True):
                    placed[position] = brand
                self.assertEqual(names, placed, f"{identifier} {name}")
                checked += 1
        self.assertGreater(checked, 40)

    def test_chrome_157_rows_name_the_installed_browser(self):
        # These rows were captured from Chrome for Testing, which names only
        # `Chromium`. Their lists are the ones Chrome 157 builds, in the order
        # the Brave 157 and Edge 157 captures show for this major version.
        for platform in ("windows", "linux", "macos"):
            identifier = f"chrome_{platform}_157_client_hints"
            self.assertEqual(
                self.brands(identifier, "sec-ch-ua"),
                [("Not-A.Brand", "99"), ("Google Chrome", "157"), ("Chromium", "157")],
            )
            self.assertEqual(
                self.brands(identifier, "sec-ch-ua-full-version-list"),
                [
                    ("Not-A.Brand", "99.0.0.0"),
                    ("Google Chrome", "157.0.8103.78"),
                    ("Chromium", "157.0.8103.78"),
                ],
            )


if __name__ == "__main__":
    unittest.main()
