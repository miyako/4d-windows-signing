import re
import unittest

from scripts import fleet_patch

TEMPLATE = """# header
name: Build & Release

on:
  push:
    tags:
      - 'v*.*.*'
  workflow_dispatch:
    inputs:
      tag:
        description: Existing tag
        required: true

permissions:
  contents: write

env:
  PRODUCT_NAME: "Media Access Control"
  BASE_DIR: test

jobs:

  version:
    runs-on: ubuntu-latest
    steps:
      - run: echo version

  build-windows:
    name: Build Windows (x64)
    needs: version
    runs-on: windows-latest
    steps:
      - uses: actions/checkout@v4
      - name: upload windows binaries
        uses: actions/upload-artifact@v4
        with:
          name: windows-binaries
          # canonical case only
          path: ${{ env.BASE_DIR }}/Plugins/${{ env.PRODUCT_NAME }}.bundle/Contents/Windows64/${{ env.PRODUCT_NAME }}.4DX
          if-no-files-found: error

  build-macos:
    name: Build macOS
    needs: [version, build-windows]
    runs-on: macos-latest
    steps:
      - name: download windows binaries
        uses: actions/download-artifact@v4
        with:
          name: windows-binaries
          path: winbuild
      - run: find winbuild -name "x.4DX"
"""


class FleetPatchTest(unittest.TestCase):
    def test_tag_template_is_patched(self):
        out, info = fleet_patch.patch(TEMPLATE)
        self.assertEqual(info["file"], "Media Access Control.4DX")
        self.assertNotIn("tags:", out)
        self.assertNotIn("name: windows-binaries", out)
        self.assertIn("uses: " + fleet_patch.SIGNER, out)
        self.assertIn("      windows-signing-canary:\n", out)
        self.assertIn("      tag:\n", out)
        self.assertIn("    if: ${{ !inputs.windows-signing-canary }}\n", out)
        self.assertIn("SIGNED_FILE: Media Access Control.4DX", out)
        self.assertIn("          # canonical case only\n", out)
        windows = re.search(r"^  build-windows:\n(.*?)^  sign-windows:", out, re.S | re.M).group(1)
        self.assertIn("      contents: read\n", windows)
        self.assertNotIn("id-token", windows)
        self.assertIn("refs/heads/main", windows)
        self.assertLess(out.index("  sign-windows:"), out.index("  build-macos:"))

    def test_dispatch_only_and_block_path(self):
        text = TEMPLATE.replace(
            "  push:\n    tags:\n      - 'v*.*.*'\n  workflow_dispatch:\n    inputs:\n"
            "      tag:\n        description: Existing tag\n        required: true\n",
            "  workflow_dispatch:\n",
        ).replace(
            "          path: ${{ env.BASE_DIR }}",
            "          path: |\n            ${{ env.BASE_DIR }}",
        )
        out, info = fleet_patch.patch(text, canary=True)
        self.assertEqual(info["file"], "Media Access Control.4DX")
        self.assertIn("  workflow_dispatch:\n    inputs:\n      windows-signing-canary:\n", out)
        self.assertNotIn("windows-signing-canary", fleet_patch.patch(text)[0])

    def test_zero_input_dispatch_gets_no_canary_input(self):
        text = TEMPLATE.replace(
            "  push:\n    tags:\n      - 'v*.*.*'\n  workflow_dispatch:\n    inputs:\n"
            "      tag:\n        description: Existing tag\n        required: true\n",
            "  workflow_dispatch:\n",
        ).replace("      - run: echo version\n",
                  "      - run: python3 .github/scripts/release.py preflight\n")
        out, info = fleet_patch.patch(text)
        self.assertFalse(info["canary"])
        self.assertIn("on:\n  workflow_dispatch:\n\n", out)
        self.assertNotIn("windows-signing-canary", out)
        self.assertIn("needs: [version, build-windows, sign-windows, verify-signed-windows]\n    runs-on", out)
        # macOS keeps the checkout clean: the signed artifact lands in the runner temp folder.
        self.assertIn("          path: ${{ runner.temp }}/signed-windows\n", out)
        self.assertIn('cp "$RUNNER_TEMP/signed-windows/signed/$SIGNED_FILE"', out)
        # an explicit request still wins
        out2, info2 = fleet_patch.patch(text, canary=True)
        self.assertIn("windows-signing-canary", out2)

    def test_refuses_multi_file_and_already_signed(self):
        multi = TEMPLATE.replace(
            "          path: ${{ env.BASE_DIR }}/Plugins/${{ env.PRODUCT_NAME }}.bundle/Contents/Windows64/${{ env.PRODUCT_NAME }}.4DX\n",
            "          path: winbin/\n",
        )
        with self.assertRaises(fleet_patch.PatchError):
            fleet_patch.patch(multi)
        out, _ = fleet_patch.patch(TEMPLATE)
        with self.assertRaises(fleet_patch.PatchError):
            fleet_patch.patch(out)

    def test_refuses_extra_trigger(self):
        with self.assertRaises(fleet_patch.PatchError):
            fleet_patch.patch(TEMPLATE.replace("on:\n", "on:\n  schedule:\n    - cron: '0 0 * * *'\n", 1))


if __name__ == "__main__":
    unittest.main()
