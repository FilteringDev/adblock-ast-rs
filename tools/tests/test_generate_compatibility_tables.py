"""Focused tests for the standard-library compatibility-data generator."""

from __future__ import annotations

from contextlib import redirect_stderr
from io import StringIO
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock


TOOLS_DIRECTORY = Path(__file__).resolve().parents[1]
if str(TOOLS_DIRECTORY) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIRECTORY))

import generate_compatibility_tables as generator  # noqa: E402
from reference_check_manifest import load_manifest  # noqa: E402


class AuditedYamlTests(unittest.TestCase):
    """Exercise only syntax admitted by the narrow YAML parser."""

    def test_parses_anchors_merges_sequences_and_block_scalars(self) -> None:
        document = generator.AuditedYamlParser(
            """\
define:
  - &shared
    name: example
    aliases:
      - alias
    description: |-
      line one
      # this is source text
      line two
adg_any:
  <<: *shared
  negatable: false
""",
            "fixture.yml",
        ).parse()

        self.assertEqual(
            document["adg_any"],
            {
                "name": "example",
                "aliases": ["alias"],
                "description": "line one\n# this is source text\nline two",
                "negatable": False,
            },
        )

    def test_rejects_unsupported_inline_yaml(self) -> None:
        with self.assertRaisesRegex(generator.GenerationError, "inline YAML"):
            generator.AuditedYamlParser(
                "adg_any: [not, supported]\n", "fixture.yml"
            ).parse()


class PlatformAndAliasTests(unittest.TestCase):
    """Check platform mask and complete-row alias invariants."""

    def test_platform_subtraction_and_unknown_name(self) -> None:
        mask = generator.parse_platforms(
            "adg_any|~adg_cb_android", "fixture.yml:platform"
        )
        self.assertFalse(mask & generator.SPECIFIC_PLATFORMS["adg_cb_android"])
        self.assertTrue(mask & generator.SPECIFIC_PLATFORMS["adg_os_windows"])
        with self.assertRaisesRegex(generator.GenerationError, "unknown platform"):
            generator.parse_platforms("unknown_any", "fixture.yml:platform")

    def test_reused_alias_in_one_row_is_allowed(self) -> None:
        entry = generator.Entry(1, {"name": "one", "aliases": ["shared"]})
        row = generator.Row(
            "modifiers",
            "modifiers/one",
            "one.yml",
            "a" * 40,
            ("one", "shared"),
            (entry, entry),
        )
        generator.validate_aliases({"modifiers": [row]})

    def test_alias_collision_between_rows_is_rejected(self) -> None:
        def row(identity: str) -> generator.Row:
            entry = generator.Entry(1, {"name": "same", "aliases": []})
            return generator.Row(
                "modifiers",
                identity,
                f"{identity}.yml",
                "a" * 40,
                ("same",),
                (entry,),
            )

        with self.assertRaisesRegex(generator.GenerationError, "ambiguous"):
            generator.validate_aliases(
                {"modifiers": [row("modifiers/one"), row("modifiers/two")]}
            )

    def test_argument_roles_are_scriptlet_specific(self) -> None:
        self.assertEqual(
            generator.argument_role("json-prune.js", "propsToRemove"),
            ("JsonPath", True),
        )
        self.assertEqual(
            generator.argument_role("m3u-prune", "propsToRemove"),
            ("RegularExpression", False),
        )
        self.assertEqual(
            generator.argument_role("prevent-fetch", "propsToMatch"),
            ("RegularExpression", False),
        )
        self.assertEqual(
            generator.argument_role("trusted-replace-fetch-response", "pattern"),
            ("RegularExpression", False),
        )
        for scriptlet, parameter in [
            ("abort-current-inline-script", "search"),
            ("abort-current-script", "search"),
            ("adjust-setTimeout", "matchCallback"),
            ("close-window", "path"),
            ("m3u-prune", "urlToMatch"),
            ("prevent-addEventListener", "listenerSearch"),
            ("prevent-window-open", "delay"),
            ("no-window-open-if", "match"),
            ("no-setTimeout-if", "matchCallback"),
            ("no-requestAnimationFrame-if", "search"),
            ("remove-node-text", "textMatch"),
            ("xml-prune", "urlToMatch"),
        ]:
            self.assertEqual(
                generator.argument_role(scriptlet, parameter),
                ("RegularExpression", False),
            )
        self.assertEqual(
            generator.argument_role("xml-prune", "propsToMatch"),
            ("Selector", False),
        )
        self.assertEqual(
            generator.argument_role(
                "trusted-replace-outbound-text", "rawPattern"
            ),
            ("RegularExpression", False),
        )
        self.assertEqual(
            generator.argument_role(
                "trusted-override-element-method", "selector"
            ),
            ("Selector", False),
        )

    def test_independent_behavior_catalog_preserves_source_boundaries(self) -> None:
        tools = Path(generator.__file__).resolve().parent
        head_sources = load_manifest(
            tools / "committed-head-resource-sources.toml"
        )
        self.assertEqual(
            {(source.repository, source.commit) for source in head_sources},
            {
                (
                    "gorhill/uBlock",
                    "c25d489eaa34bf97d1188d5cf0ac1b0de0e76452",
                ),
                (
                    "brave/adblock-rust",
                    "e164df59a751c48e598aad5dd55f31dc5235c144",
                ),
                (
                    "brave/adblock-resources",
                    "f86113be156df2728634820d8b53fbda6d7da84f",
                ),
            },
        )
        (
            rows,
            manifests,
            resources,
            value_contracts,
            modifier_sets,
            modifier_shapes,
        ) = generator.independent_compatibility(
            tools / "independent-compatibility-data.toml"
        )
        by_identity = {row.identity: row for row in rows}
        self.assertEqual(len(by_identity), 4)
        prevent = by_identity["scriptlets/trusted-prevent-dom-bypass"]
        self.assertEqual(prevent.repository, "gorhill/uBlock")
        self.assertEqual(prevent.license, "GPL-3.0")
        self.assertEqual(
            prevent.provenance_kind,
            "IndependentlyAuthoredFactualMetadata",
        )
        self.assertTrue(prevent.entries[0].data["requires_trust"])
        self.assertFalse(
            by_identity["scriptlets/zee-media-video"]
            .entries[0]
            .data["requires_trust"]
        )
        outbound = by_identity["scriptlets/trusted-replace-outbound-text"]
        self.assertTrue(outbound.entries[0].data["parameters_variadic"])
        self.assertEqual(len(resources), 12)
        brave_resources = [
            resource
            for resource in resources
            if resource.repository == "brave/adblock-resources"
        ]
        self.assertTrue(
            all(resource.repository == "brave/adblock-resources" for resource in brave_resources)
        )
        self.assertEqual(len(brave_resources), 2)
        for resource in brave_resources:
            self.assertEqual(len(resource.names), 68)
            self.assertIn("brave-fix.js", resource.names)
            self.assertIn("complianz-reject-unblock.js", resource.names)
            self.assertIn("cookiebot-reject-unblock.js", resource.names)
            self.assertIn("sirdata-reject-unblock.js", resource.names)
            self.assertIn("sirdata-reject.js", resource.names)
            self.assertIn("trustcommander-reject.js", resource.names)
            self.assertNotIn("noop.js", resource.names)
        ubo_scriptlets = next(
            resource
            for resource in resources
            if resource.identity == "consumer/ubo/scriptlets"
        )
        ubo_redirects = next(
            resource
            for resource in resources
            if resource.identity == "consumer/ubo/redirects"
        )
        self.assertEqual(len(ubo_scriptlets.names), 100)
        self.assertEqual(len(ubo_redirects.names), 51)
        scriptlet_by_name = {
            entry.name: entry for entry in ubo_scriptlets.entries
        }
        redirect_by_name = {
            entry.name: entry for entry in ubo_redirects.entries
        }
        self.assertEqual(
            scriptlet_by_name["href-sanitizer.js"].aliases, ("urlskip.js",)
        )
        self.assertFalse(
            scriptlet_by_name["trusted-prevent-xhr.js"].requires_trust
        )
        self.assertTrue(
            scriptlet_by_name["prevent-clipboard-write.js"].requires_trust
        )
        self.assertEqual(
            redirect_by_name["google-ima-dai.js"].aliases,
            ("google-ima3-dai",),
        )
        self.assertTrue(redirect_by_name["google-ima-dai.js"].requires_trust)
        admitted_paths = {
            blob.path for blob in head_sources[0].blobs
        }
        self.assertTrue(
            all(
                entry.path in admitted_paths
                for entry in (*ubo_scriptlets.entries, *ubo_redirects.entries)
            )
        )
        wblock_trust = next(
            resource
            for resource in resources
            if resource.identity == "consumer/wblock/trusted-scriptlets"
        )
        self.assertIn("adg:js", wblock_trust.names)
        wblock_scriptlets = next(
            resource
            for resource in resources
            if resource.identity == "consumer/wblock/ubo-scriptlets"
        )
        self.assertEqual(len(wblock_scriptlets.names), 150)
        self.assertIn("popads.net", wblock_scriptlets.names)
        self.assertNotIn("prevent-popads-net", wblock_scriptlets.names)
        wblock_redirects = {
            name: resource.resource_types
            for resource in resources
            if resource.identity.startswith("consumer/wblock/redirects/")
            for name in resource.names
        }
        self.assertEqual(len(wblock_redirects), 112)
        self.assertEqual(
            wblock_redirects["noop.js"], ("script", "xmlhttprequest")
        )
        self.assertEqual(wblock_redirects["noopframe"], ("sub_frame",))
        self.assertNotIn("click2load.html", wblock_redirects)
        self.assertEqual(len(value_contracts), 2)
        values = next(
            value
            for value in value_contracts
            if value.identity == "scriptlet-values/adguard-limited-values"
        )
        self.assertEqual(values.repository, "AdguardTeam/Scriptlets")
        self.assertEqual(values.syntax, "AdGuard")
        self.assertEqual(values.minimum_integer, -32767)
        self.assertEqual(values.maximum_integer, 32767)
        self.assertIn("agree", values.shared_keywords)
        self.assertIn("[]", values.storage_keywords)
        self.assertIn("", values.storage_keywords)
        self.assertIn("set-cookie", values.cookie_scriptlets)
        self.assertIn("set-session-storage-item.js", values.storage_scriptlets)
        wblock_values = next(
            value
            for value in value_contracts
            if value.identity == "scriptlet-values/wblock-limited-values"
        )
        self.assertEqual(wblock_values.repository, "0xCUB3/wBlock")
        self.assertEqual(wblock_values.syntax, "UBlockOrigin")
        self.assertTrue(wblock_values.ascii_case_folding)
        self.assertEqual(len(modifier_sets), 12)
        by_stage = {
            (modifier_set.consumer, modifier_set.stage): modifier_set
            for modifier_set in modifier_sets
        }
        self.assertNotIn(
            "redirect-rule", by_stage[("UBlockOriginLite", "Dnr")].names
        )
        self.assertIn("redirect-rule", by_stage[("UBlockOrigin", "Mv2")].names)
        self.assertIn("requestheader", by_stage[("UBlockOrigin", "Mv2")].names)
        self.assertNotIn(
            "requestheader", by_stage[("UBlockOriginLite", "Dnr")].names
        )
        self.assertNotIn("rewrite", by_stage[("Firefox", "Mv2")].names)
        self.assertIn(
            "removeparam",
            next(
                modifier_set
                for modifier_set in modifier_sets
                if modifier_set.identity
                == "consumer-modifiers/wblock/safari-dnr-removeparam"
            ).names,
        )
        self.assertIn(
            "redirect",
            next(
                modifier_set
                for modifier_set in modifier_sets
                if modifier_set.identity
                == "consumer-modifiers/wblock/safari-dnr-redirect"
            ).names,
        )
        self.assertEqual(len(modifier_shapes), 20)
        popup = next(
            shape
            for shape in modifier_shapes
            if shape.identity == "consumer-modifier/brave/popup"
        )
        self.assertTrue(popup.data["negatable"])
        self.assertFalse(popup.data["assignable"])
        self.assertEqual(len(manifests), 199)
        self.assertEqual(
            len(
                [
                    manifest
                    for manifest in manifests
                    if manifest.identity.startswith("consumer/ubo/")
                ]
            ),
            151,
        )
        generated = (
            Path(generator.__file__).resolve().parents[1]
            / "src/compatibility_tables/generated.rs"
        ).read_text(encoding="utf-8")
        for row in rows:
            self.assertIn(generator.indent(generator.render_row(row), 4), generated)
        self.assertIn(
            "pub static BRAVE_REDIRECT_DATA: &[RedirectData] = &[",
            generated,
        )
        self.assertIn(
            "pub static BRAVE_SCRIPTLET_DATA: &[ScriptletData] = &[",
            generated,
        )
        self.assertIn(
            "pub static UBO_SCRIPTLET_DATA: &[ScriptletData] = &[",
            generated,
        )
        self.assertIn(
            "pub static UBO_REDIRECT_DATA: &[RedirectData] = &[",
            generated,
        )
        for name in brave_resources[0].names:
            self.assertIn(generator.indent(generator.render_brave_redirect(name), 4), generated)
        for name in brave_resources[1].names:
            self.assertIn(
                generator.indent(generator.render_brave_scriptlet(name), 4),
                generated,
            )
        self.assertIn('aliases: &["urlskip.js"]', generated)
        self.assertIn('aliases: &["google-ima3-dai"]', generated)
        self.assertIn(
            'name: "trusted-prevent-xhr.js"',
            generated,
        )
        self.assertIn(
            "pub static WBLOCK_REDIRECT_DATA: &[RedirectData] = &[",
            generated,
        )
        for name, resource_types in wblock_redirects.items():
            self.assertIn(
                generator.indent(
                    generator.render_consumer_redirect(name, resource_types), 4
                ),
                generated,
            )
        self.assertIn(
            "pub static WBLOCK_TRUSTED_SCRIPTLET_NAMES: &[&str] = &[",
            generated,
        )
        self.assertIn(
            "pub static WBLOCK_SCRIPTLET_NAMES: &[&str] = &[",
            generated,
        )
        self.assertIn(
            "pub static WBLOCK_SCRIPTLET_DATA: &[ScriptletData] = &[",
            generated,
        )
        self.assertIn(
            generator.indent(
                generator.render_scriptlet_value_contract(value_contracts[0]), 4
            ),
            generated,
        )
        for modifier_set in modifier_sets:
            self.assertIn(
                generator.indent(
                    generator.render_consumer_modifier_set(modifier_set), 4
                ),
                generated,
            )
        for shape in modifier_shapes:
            self.assertIn(
                generator.indent(
                    generator.render_consumer_modifier_shape(shape), 4
                ),
                generated,
            )

    def test_overlapping_platform_variants_are_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "overlap.yml"
            path.write_text(
                "adg_any:\n"
                "  name: domain\n"
                "adg_os_windows:\n"
                "  name: domain\n",
                encoding="utf-8",
            )
            with self.assertRaisesRegex(generator.GenerationError, "overlap"):
                generator.parse_row(path, "modifiers/overlap.yml", "a" * 40, "modifiers")


class CheckoutLocationTests(unittest.TestCase):
    """The AGTree checkout is located only through its environment variable."""

    def test_environment_names_the_checkout(self) -> None:
        self.assertEqual(
            generator.agtree_root({"ADBLOCK_AST_AGTREE_ROOT": "/reference/agtree"}),
            Path("/reference/agtree"),
        )

    def test_missing_environment_fails(self) -> None:
        stderr = StringIO()
        with mock.patch.dict(os.environ), redirect_stderr(stderr):
            os.environ.pop("ADBLOCK_AST_AGTREE_ROOT", None)
            self.assertEqual(generator.main(["--check"]), 1)
        self.assertIn("ADBLOCK_AST_AGTREE_ROOT is not set", stderr.getvalue())

    def test_command_line_location_is_rejected(self) -> None:
        with redirect_stderr(StringIO()), self.assertRaises(SystemExit):
            generator.parse_arguments(["--agtree-root", "/reference/agtree", "--check"])


if __name__ == "__main__":
    unittest.main()
