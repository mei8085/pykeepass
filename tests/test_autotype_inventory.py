"""Tests for the auditable Auto-Type inventory feature.

Covers the KeePass group/entry inheritance rules for the effective enabled
state and default sequence, per-association effective sequence resolution,
secret-free output, rendering/export formats and the command-line entry
point.
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
import uuid
from pathlib import Path

from lxml.builder import E

from pykeepass import PyKeePass, create_database
from pykeepass.autotype import (
    DEFAULT_AUTOTYPE_SEQUENCE,
    AutoTypeInventory,
    autotype_inventory,
    build_autotype_inventory,
    write_autotype_inventory,
)

BASE_DIR = Path(__file__).resolve().parent
REPO_ROOT = BASE_DIR.parent


def set_group_autotype(group, enabled=None, sequence=None):
    """Set group-level Auto-Type XML directly (Group has no public setter).

    ``enabled=None`` writes the KeePass tri-state ``null`` (inherit).
    """
    element = group._element
    enable = element.find('EnableAutoType')
    if enable is None:
        enable = E.EnableAutoType()
        element.append(enable)
    if enabled is None:
        enable.text = 'null'
    else:
        enable.text = 'True' if enabled else 'False'

    default_seq = element.find('DefaultAutoTypeSequence')
    if default_seq is None:
        default_seq = E.DefaultAutoTypeSequence()
        element.append(default_seq)
    default_seq.text = sequence if sequence else ''


def add_association(entry, window, sequence):
    auto_type = entry._element.find('AutoType')
    auto_type.append(E.Association(
        E.Window(window),
        E.KeystrokeSequence(sequence),
    ))


class FixtureInventoryTests(unittest.TestCase):
    """Inventory behaviour against the committed KDBX3/KDBX4 fixtures."""

    database = BASE_DIR / 'test4.kdbx'
    keyfile = BASE_DIR / 'test4.key'
    password = 'password'

    def setUp(self):
        self.kp = PyKeePass(
            self.database, password=self.password, keyfile=self.keyfile
        )
        self.inventory = self.kp.autotype_inventory()

    def test_returns_inventory_of_reports(self):
        self.assertIsInstance(self.inventory, AutoTypeInventory)
        self.assertIsInstance(self.inventory, list)
        self.assertEqual(len(self.inventory), len(self.kp.entries) - 1)
        for report in self.inventory:
            self.assertIn('uuid', report)
            self.assertIn('group_path', report)
            self.assertIn('default_sequence', report)
            self.assertIn('associations', report)
            # attribute access works as well as mapping access
            self.assertEqual(report.uuid, report['uuid'])
            self.assertEqual(report.default_sequence, report['default_sequence'])

    def test_explicitly_disabled_entry_excluded(self):
        disabled = self.kp.find_entries(autotype_enabled=False, first=True)
        self.assertIsNotNone(disabled)
        uuids = {r['uuid'] for r in self.inventory}
        self.assertNotIn(str(disabled.uuid), uuids)
        # every other current entry is present (fixture groups all inherit)
        self.assertEqual(len(uuids), len(self.kp.entries) - 1)

    def test_window_association_effective_sequence(self):
        # Entry with the 'TEST' window association and an empty association
        # sequence; its effective sequence is the built-in default.
        target_uuid = '5060e2e0-29aa-11e8-8aa8-0021ccb990c2'
        report = next(r for r in self.inventory if r['uuid'] == target_uuid)
        self.assertEqual(report['group_path'], [])
        self.assertEqual(report['default_sequence'], DEFAULT_AUTOTYPE_SEQUENCE)
        assoc = next(a for a in report['associations'] if a['window'] == 'TEST')
        self.assertEqual(assoc['raw_sequence'], '')
        self.assertEqual(assoc['sequence'], DEFAULT_AUTOTYPE_SEQUENCE)
        self.assertEqual(assoc['sequence_source'], 'inherited_default')

    def test_explicit_entry_default_sequence_recorded(self):
        target_uuid = '5da63f9a-29aa-11e8-8aa8-0021ccb990c2'
        report = next(r for r in self.inventory if r['uuid'] == target_uuid)
        self.assertEqual(report['group_path'], ['foobar_group'])
        self.assertEqual(
            report['default_sequence'],
            '{USERNAME}{TAB}{PASSWORD}{ENTER}',
        )
        self.assertEqual(report['default_sequence_source'], 'entry')

    def test_group_path_for_nested_group(self):
        report = next(
            r for r in self.inventory
            if r['uuid'] == '1e73786c-7495-8c4c-9b3d-ff273aad5b54'
        )
        self.assertEqual(report['group_path'], ['foobar_group', 'subgroup'])
        self.assertEqual(report['group_path_str'], 'foobar_group/subgroup')

    def test_renderings_contain_no_field_values(self):
        rendered = '\n'.join([
            self.inventory.to_json(),
            self.inventory.to_csv(),
            self.inventory.to_text(),
            self.inventory.to_markdown(),
            json.dumps(self.inventory),
        ])
        # distinctive (non-substring-noise) field values must never appear
        for secret in (
            'passw0rd', 'foobar_user', 'entry notes', 'blank_title',
            'http://example.com', 'localhost', 'poop', 'asdf',
        ):
            self.assertNotIn(secret, rendered)

        # structural guarantee: the report schema has no field-value keys
        allowed_entry_keys = {
            'uuid', 'group_path', 'path', 'group_path_str', 'group',
            'enabled', 'default_sequence', 'sequence',
            'default_sequence_source', 'default_sequence_detail',
            'enabled_source', 'enabled_source_detail', 'associations',
        }
        allowed_assoc_keys = {
            'window', 'sequence', 'raw_sequence', 'sequence_source',
        }
        report_string_values = set()

        def collect_strings(node):
            if isinstance(node, str):
                report_string_values.add(node)
            elif isinstance(node, dict):
                self.assertTrue(set(node) <= (allowed_entry_keys | allowed_assoc_keys))
                for value in node.values():
                    collect_strings(value)
            elif isinstance(node, list):
                for item in node:
                    collect_strings(item)

        collect_strings(self.inventory)

        # every entry field value (title/user/password/url/notes) must be
        # absent from the set of values carried by the manifest
        for entry in self.kp.entries:
            for value in (
                entry.title, entry.username, entry.password, entry.url,
                entry.notes,
            ):
                if value:
                    self.assertNotIn(
                        value, report_string_values,
                        'field value {!r} leaked into inventory'.format(value),
                    )

    def test_json_round_trip(self):
        data = json.loads(self.inventory.to_json())
        self.assertEqual(len(data), len(self.inventory))
        self.assertEqual(data[0]['uuid'], self.inventory[0]['uuid'])
        # reports are plain JSON-serializable dicts via the module function too
        self.assertEqual(autotype_inventory(self.kp)[:], self.inventory[:])

    def test_csv_has_one_row_per_association(self):
        csv_text = self.inventory.to_csv()
        lines = csv_text.strip().splitlines()
        self.assertEqual(
            lines[0],
            'entry_uuid,group_path,entry_default_sequence,'
            'default_sequence_source,association_window,'
            'association_sequence,association_sequence_source',
        )
        assoc_count = sum(len(r['associations']) or 1 for r in self.inventory)
        self.assertEqual(len(lines) - 1, assoc_count)
        self.assertIn('TEST', csv_text)

    def test_text_and_markdown_mention_uuid_and_window(self):
        text = self.inventory.to_text()
        markdown = self.inventory.to_markdown()
        self.assertIn('5060e2e0-29aa-11e8-8aa8-0021ccb990c2', text)
        self.assertIn('TEST', text)
        self.assertIn('TEST', markdown)
        self.assertIn('| UUID | Group path', markdown)

    def test_build_is_read_only(self):
        before = self.kp.xml()
        build_autotype_inventory(self.kp)
        self.assertEqual(self.kp.xml(), before)

    def test_export_to_file_with_format_inference(self):
        with tempfile.TemporaryDirectory() as tmp:
            json_path = os.path.join(tmp, 'manifest.json')
            returned = self.kp.export_autotype_inventory(json_path)
            self.assertEqual(returned, json_path)
            data = json.load(open(json_path, encoding='utf-8'))
            self.assertEqual(len(data), len(self.inventory))

            csv_path = os.path.join(tmp, 'manifest.csv')
            write_autotype_inventory(self.inventory, csv_path)
            self.assertTrue(open(csv_path, encoding='utf-8').readline().startswith('entry_uuid'))

            md_path = os.path.join(tmp, 'manifest.md')
            write_autotype_inventory(self.kp, md_path, fmt='markdown')
            self.assertIn('# ', open(md_path, encoding='utf-8').read())

            txt_path = os.path.join(tmp, 'manifest.txt')
            write_autotype_inventory(self.kp, txt_path)
            self.assertIn('AUTO-TYPE INVENTORY', open(txt_path, encoding='utf-8').read())

    def test_export_without_filename_returns_content(self):
        content = self.kp.export_autotype_inventory(fmt='json')
        self.assertIsInstance(content, str)
        self.assertEqual(len(json.loads(content)), len(self.inventory))
        csv_content = self.kp.export_autotype_inventory(fmt='csv')
        self.assertTrue(csv_content.startswith('entry_uuid,'))
        # default format when neither filename nor fmt is given is JSON
        self.assertTrue(json.loads(self.kp.export_autotype_inventory()))

    def test_manifest_alias_matches_inventory(self):
        alias = self.kp.autotype_manifest()
        self.assertEqual(
            [r['uuid'] for r in alias],
            [r['uuid'] for r in self.inventory],
        )

    def test_existing_autotype_interfaces_unchanged(self):
        entry = self.kp.find_entries(
            title='foobar_entry', first=True, group=self.kp.find_groups(
                name='foobar_group', first=True
            )
        )
        self.assertIsNotNone(entry)
        self.assertTrue(entry.autotype_enabled)
        self.assertEqual(
            entry.autotype_sequence, '{USERNAME}{TAB}{PASSWORD}{ENTER}'
        )
        # the first association window is still exposed by the legacy property
        root_entry = self.kp.find_entries(
            autotype_window='test', regex=True, flags='i', first=True
        )
        self.assertEqual(root_entry.autotype_window, 'TEST')
        # new aggregate property lists all associations as raw tuples
        self.assertIn(('TEST', ''), root_entry.autotype_associations)


class KDBX3FixtureInventoryTests(FixtureInventoryTests):
    database = BASE_DIR / 'test3.kdbx'
    keyfile = BASE_DIR / 'test3.key'


class InheritanceMatrixTests(unittest.TestCase):
    """Synthetic database exercising every inheritance branch."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.db_path = os.path.join(self.tmp, 'inherit.kdbx')
        self.kp = create_database(self.db_path, password='secret-db-pw')
        self.root = self.kp.root_group

        # G_seq: group default sequence, tri-state enabled unset ('null')
        self.g_seq = self.kp.add_group(self.root, 'G_seq')
        set_group_autotype(
            self.g_seq, enabled=None, sequence='{USERNAME}{TAB}{GSEQ}'
        )
        # G_seq/G2: explicit enable, no sequence
        self.g2 = self.kp.add_group(self.g_seq, 'G2')
        set_group_autotype(self.g2, enabled=True)
        # G_off: explicit disable; child G_on explicitly re-enables
        self.g_off = self.kp.add_group(self.root, 'G_off')
        set_group_autotype(self.g_off, enabled=False)
        self.g_on = self.kp.add_group(self.g_off, 'G_on')
        set_group_autotype(self.g_on, enabled=True)
        # group providing only a sequence deep in the tree
        self.g_seq_deep = self.kp.add_group(self.root, 'G_seq_deep')
        set_group_autotype(
            self.g_seq_deep, enabled=None, sequence='{GROUPDEEP}'
        )
        # canonical KeePass capitalization of the null tri-state
        self.g_nullcase = self.kp.add_group(self.root, 'G_nullcase')
        set_group_autotype(self.g_nullcase, enabled=None)
        self.g_nullcase._element.find('EnableAutoType').text = 'Null'

        self.e1 = self._add_entry(
            self.g_seq, 'E1',
            associations=[('Window A', '^{a}'), ('Window B', '')],
        )
        self.e2 = self._add_entry(self.g2, 'E2', seq='{ENTRYSEQ}')
        self.e3 = self._add_entry(self.g2, 'E3-entry-disabled', enabled=False)
        self.e4 = self._add_entry(self.g_off, 'E4-group-disabled')
        self.e5 = self._add_entry(self.g_on, 'E5-group-reenabled')
        self.e6 = self._add_entry(self.g_seq_deep, 'E6-group-sequence')
        self.e7 = self._add_entry(self.root, 'E7-root-default')
        self.e8 = self._add_entry(self.g_nullcase, 'E8-null-case')

        # entry with no AutoType element at all
        self.e9 = self._add_entry(self.root, 'E9-no-autotype-element')
        auto_type = self.e9._element.find('AutoType')
        self.e9._element.remove(auto_type)

        self.kp.save()
        # reopen from disk to exercise the serialized XML path
        self.kp = PyKeePass(self.db_path, password='secret-db-pw')
        self.inventory = build_autotype_inventory(self.kp)
        self.by_title = {}
        for report in self.inventory:
            entry = self.kp.find_entries(
                uuid=uuid.UUID(report['uuid']), first=True
            )
            self.by_title[entry.title] = report

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _add_entry(self, group, title, seq=None, enabled=None, associations=()):
        entry = self.kp.add_entry(
            group, title, 'user-' + title, 'password-' + title,
            url='http://example.invalid/' + title,
        )
        auto_type = entry._element.find('AutoType')
        if seq is not None:
            auto_type.find('DefaultSequence').text = seq
        if enabled is not None:
            auto_type.find('Enabled').text = 'True' if enabled else 'False'
        for window, sequence in associations:
            add_association(entry, window, sequence)
        return entry

    def test_exactly_the_enabled_entries_are_listed(self):
        self.assertEqual(
            set(self.by_title),
            {
                'E1', 'E2', 'E5-group-reenabled', 'E6-group-sequence',
                'E7-root-default', 'E8-null-case', 'E9-no-autotype-element',
            },
        )

    def test_entry_level_disable_wins_over_enabled_group(self):
        self.assertNotIn('E3-entry-disabled', self.by_title)

    def test_group_disable_inherited(self):
        self.assertNotIn('E4-group-disabled', self.by_title)

    def test_nearest_explicit_group_enable_wins(self):
        report = self.by_title['E5-group-reenabled']
        self.assertEqual(report['group_path'], ['G_off', 'G_on'])
        self.assertEqual(report['enabled_source'], 'group')
        self.assertEqual(report['enabled_source_detail'], 'G_off/G_on')
        self.assertEqual(
            report['default_sequence'], DEFAULT_AUTOTYPE_SEQUENCE
        )
        self.assertEqual(report['default_sequence_source'], 'builtin')

    def test_group_sequence_inheritance(self):
        report = self.by_title['E1']
        self.assertEqual(report['group_path'], ['G_seq'])
        self.assertEqual(
            report['default_sequence'], '{USERNAME}{TAB}{GSEQ}'
        )
        self.assertEqual(report['default_sequence_source'], 'group')
        self.assertEqual(report['default_sequence_detail'], 'G_seq')

        report6 = self.by_title['E6-group-sequence']
        self.assertEqual(report6['default_sequence'], '{GROUPDEEP}')
        self.assertEqual(report6['default_sequence_source'], 'group')

    def test_entry_sequence_overrides_group(self):
        report = self.by_title['E2']
        self.assertEqual(report['group_path'], ['G_seq', 'G2'])
        self.assertEqual(report['default_sequence'], '{ENTRYSEQ}')
        self.assertEqual(report['default_sequence_source'], 'entry')
        # the library-created default empty association inherits the entry seq
        self.assertEqual(report['associations'][0]['window'], '')
        self.assertEqual(
            report['associations'][0]['sequence'], '{ENTRYSEQ}'
        )

    def test_builtin_default_for_root_entry(self):
        report = self.by_title['E7-root-default']
        self.assertEqual(report['group_path'], [])
        self.assertEqual(report['group_path_str'], '')
        self.assertEqual(report['default_sequence'], DEFAULT_AUTOTYPE_SEQUENCE)
        self.assertEqual(report['default_sequence_source'], 'builtin')
        self.assertEqual(report['enabled_source'], 'builtin')

    def test_null_tri_state_means_inherit(self):
        report = self.by_title['E8-null-case']
        self.assertTrue(report['enabled'])
        self.assertEqual(report['enabled_source'], 'builtin')

    def test_missing_autotype_element_defaults(self):
        report = self.by_title['E9-no-autotype-element']
        self.assertEqual(report['associations'], [])
        self.assertEqual(report['default_sequence'], DEFAULT_AUTOTYPE_SEQUENCE)
        self.assertTrue(report['enabled'])

    def test_association_sequence_resolution(self):
        report = self.by_title['E1']
        by_window = {a['window']: a for a in report['associations']}
        self.assertEqual(by_window['Window A']['sequence'], '^{a}')
        self.assertEqual(
            by_window['Window A']['sequence_source'], 'association'
        )
        # empty association sequence falls back to the effective default
        self.assertEqual(
            by_window['Window B']['sequence'], '{USERNAME}{TAB}{GSEQ}'
        )
        self.assertEqual(
            by_window['Window B']['sequence_source'], 'inherited_default'
        )
        # the constructor's own empty association resolves the same way
        self.assertEqual(
            by_window['']['sequence'], '{USERNAME}{TAB}{GSEQ}'
        )

    def test_no_secret_values_in_any_export(self):
        rendered = '\n'.join([
            self.inventory.to_json(),
            self.inventory.to_csv(),
            self.inventory.to_text(),
            self.inventory.to_markdown(),
        ])
        for secret in (
            'password-E1', 'password-E2', 'password-E3-entry-disabled',
            'password-E4-group-disabled', 'user-E1',
            'http://example.invalid/E1', 'secret-db-pw',
        ):
            self.assertNotIn(secret, rendered)

    def test_module_and_package_entry_points_agree(self):
        self.assertEqual(
            build_autotype_inventory(self.kp), autotype_inventory(self.kp)
        )
        from pykeepass import autotype_inventory as package_function
        self.assertEqual(
            [r['uuid'] for r in package_function(self.kp)],
            [r['uuid'] for r in self.inventory],
        )

    def test_cli_json_export(self):
        env = dict(os.environ)
        env['PYTHONPATH'] = str(REPO_ROOT) + os.pathsep + env.get('PYTHONPATH', '')
        result = subprocess.run(
            [
                sys.executable, '-m', 'pykeepass.autotype',
                self.db_path, '--password', 'secret-db-pw',
                '--format', 'json',
            ],
            cwd=str(REPO_ROOT), env=env, capture_output=True, text=True,
            timeout=120,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        data = json.loads(result.stdout)
        self.assertEqual(len(data), len(self.inventory))

    def test_cli_bad_credentials_exit_nonzero(self):
        env = dict(os.environ)
        env['PYTHONPATH'] = str(REPO_ROOT) + os.pathsep + env.get('PYTHONPATH', '')
        result = subprocess.run(
            [
                sys.executable, '-m', 'pykeepass',
                self.db_path, '--password', 'wrong-password',
            ],
            cwd=str(REPO_ROOT), env=env, capture_output=True, text=True,
            timeout=120,
        )
        self.assertNotEqual(result.returncode, 0)


if __name__ == '__main__':
    unittest.main()
