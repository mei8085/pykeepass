"""Unit tests for the shared attachment binary pool.

A KeePass database stores attachment bytes in a single positional pool
(``/KeePassFile/Meta/Binaries`` for KDBX3, the inner-header binary list for
KDBX4).  Every ``<Binary>`` attachment inside an entry references a pool slot
by its integer ``Ref`` index.  When a pool slot is removed, the slots after it
shift down and every reference with a larger ``Ref`` must be rewritten so
that each attachment keeps pointing at the *same original bytes*.

These tests build KDBX3 and KDBX4 scenarios with several entries and multiple
references to the pool (including binaries shared by more than one
attachment), delete one pool entry and then assert, for **every** remaining
attachment, all three parts of the ownership chain:

    attachment filename  ->  Ref index  ->  bytes at that pool index

The same assertions are repeated after saving and reopening the database, and
the empty-pool boundary (drain everything, save/reopen, delete from an empty
pool, repopulate) is covered as well.  Counts alone are never asserted.
"""

import shutil
import tempfile
import unittest
from pathlib import Path

from pykeepass import PyKeePass, create_database
from pykeepass.exceptions import BinaryError

TESTS_DIR = Path(__file__).resolve().parent
FIXTURE_KDBX3 = TESTS_DIR / 'test3.kdbx'
FIXTURE_KDBX3_KEY = TESTS_DIR / 'test3.key'

# Pairwise-distinct payloads that also contain NUL/high bytes so a test that
# only compared decoded text could not pass by accident.  The markers make
# any cross-wired content immediately identifiable.
PAYLOADS = [
    b'POOL-PAYLOAD-ALPHA\x00\x01\x02-' + b'A' * 40 + b'-ALPHA-END',
    b'POOL-PAYLOAD-BETA\x00\x02\x03-' + b'B' * 40 + b'-BETA-END!',
    b'\x89PNG\r\n\x1a\n' + b'POOL-GAMMA-' + b'G' * 32 + b'\x00\xff\xfe',
    b'POOL-PAYLOAD-DELTA\x00\x04\x05-' + b'D' * 40 + b'-DELTA-END',
]

ENTRY_TITLES = {
    'A': 'PoolEntry-Alpha',
    'B': 'PoolEntry-Beta',
    'C': 'PoolEntry-Gamma',
}

# (entry key, attachment filename, index into PAYLOADS)
# P0 is referenced twice (same entry, two filenames) and P2 is shared across
# two different entries, so the scenario exercises a genuinely shared pool.
SCENARIO = [
    ('A', 'pool-alpha-report.bin', 0),
    ('A', 'pool-alpha-shared-copy.bin', 0),
    ('B', 'pool-beta-notes.bin', 1),
    ('B', 'pool-gamma-image.png', 2),
    ('C', 'pool-gamma-cross-entry.bin', 2),
    ('C', 'pool-delta-secret.dat', 3),
]

POOL_FILENAME_PREFIX = 'pool-'


class PoolVault:
    """A disposable on-disk KDBX vault for one format."""

    def __init__(self, fmt):
        if fmt not in (3, 4):
            raise ValueError('unsupported format {}'.format(fmt))
        self.fmt = fmt
        self._tmp = tempfile.TemporaryDirectory(prefix='pykeepass-pool-test-')
        self.dir = Path(self._tmp.name)
        self.db_path = self.dir / 'shared-pool.kdbx'

        if fmt == 3:
            # Start from the checked-in KDBX3 fixture (with its keyfile) and
            # copy both into the temp dir so the pristine fixtures are never
            # mutated.  The fixture already contains one legacy binary; the
            # scenario builder records the pool offset and asserts relative to
            # it, so exact absolute indices are still checked.
            self.key_path = self.dir / 'shared-pool.key'
            shutil.copy(FIXTURE_KDBX3, self.db_path)
            shutil.copy(FIXTURE_KDBX3_KEY, self.key_path)
            self.password = 'password'
            self.keyfile = str(self.key_path)
            self.kp = PyKeePass(
                str(self.db_path),
                password=self.password,
                keyfile=self.keyfile,
            )
        else:
            # create_database() writes the blank KDBX4 database to the path.
            self.password = 'pool-test-password'
            self.keyfile = None
            self.kp = create_database(str(self.db_path), password=self.password)

    def save(self):
        self.kp.save(str(self.db_path))

    def reopen(self):
        """Open a fresh PyKeePass instance from the saved file."""
        if self.fmt == 3:
            return PyKeePass(
                str(self.db_path),
                password=self.password,
                keyfile=self.keyfile,
            )
        return PyKeePass(str(self.db_path), password=self.password)

    def close(self):
        self.kp = None
        self._tmp.cleanup()


def build_rich_scenario(kp):
    """Create three entries, four pool binaries and six references.

    Returns a state dict with the live entries, the pool offset before the
    scenario binaries were appended, the assigned absolute binary ids and
    the individual reference records.
    """
    entries = {}
    for key, title in ENTRY_TITLES.items():
        entries[key] = kp.add_entry(
            kp.root_group,
            title=title,
            username='pool-' + key.lower(),
            password='pool-test-password',
        )

    base = len(kp.binaries)
    ids = [kp.add_binary(data) for data in PAYLOADS]
    assert ids == list(range(base, base + len(PAYLOADS))), \
        'test setup: assigned binary ids are not contiguous'

    records = []
    for entry_key, filename, payload_index in SCENARIO:
        attachment = entries[entry_key].add_attachment(
            ids[payload_index], filename
        )
        records.append({
            'entry': entry_key,
            'filename': filename,
            'payload_index': payload_index,
            'attachment': attachment,
        })

    return {
        'entries': entries,
        'base': base,
        'ids': ids,
        'records': records,
    }


class SharedAttachmentPoolMixin:
    """Format-independent assertions; concrete subclasses set ``format``."""

    format = None

    def setUp(self):
        self.vault = PoolVault(self.format)
        self.assertEqual(
            self.vault.kp.version[0], self.format,
            'test vault did not open as KDBX{}'.format(self.format),
        )

    def tearDown(self):
        self.vault.close()

    # ------------------------------------------------------------------
    # core assertion helper
    # ------------------------------------------------------------------

    def assert_pool_ownership(self, kp, scenario, deleted_payload_index):
        """Assert name + Ref index + byte ownership for every scenario ref.

        ``deleted_payload_index`` is the index into :data:`PAYLOADS` whose
        pool slot was removed with ``PyKeePass.delete_binary``.
        """
        base = scenario['base']
        ids = scenario['ids']
        deleted = deleted_payload_index

        def expected_ref(payload_index):
            # Removing slot ``ids[deleted]`` shifts every later slot down by
            # one; earlier slots keep their absolute index.
            return ids[payload_index] - 1 if payload_index > deleted else ids[payload_index]

        # 1. The pool itself must contain exactly the surviving original byte
        #    blobs, in their original order, at the expected positions.
        expected_pool_slice = [
            PAYLOADS[p] for p in range(len(PAYLOADS)) if p != deleted
        ]
        self.assertEqual(
            kp.binaries[base:],
            expected_pool_slice,
            'pool slice after deletion is not the surviving original bytes '
            'in original order',
        )
        self.assertEqual(
            len(kp.binaries), base + len(PAYLOADS) - 1,
            'pool length after deletion is wrong',
        )

        # 2. Walk every declared reference and verify the full chain.
        checked = 0
        for entry_key, filename, payload_index in SCENARIO:
            entry = kp.find_entries_by_title(ENTRY_TITLES[entry_key], first=True)
            self.assertIsNotNone(
                entry, 'expected owning entry {} missing'.format(ENTRY_TITLES[entry_key])
            )
            attachments_by_name = {a.filename: a for a in entry.attachments}

            if payload_index == deleted:
                # delete_binary() must also remove every reference to the
                # deleted pool slot (here each deleted payload has >=1 ref).
                self.assertNotIn(
                    filename,
                    attachments_by_name,
                    'reference {} to deleted binary was not removed'.format(filename),
                )
                continue

            self.assertIn(
                filename,
                attachments_by_name,
                'attachment {} vanished after pool deletion'.format(filename),
            )
            attachment = attachments_by_name[filename]

            # name and owning entry
            self.assertEqual(attachment.filename, filename)
            self.assertEqual(attachment.entry.title, ENTRY_TITLES[entry_key])

            # rewritten positional index
            self.assertEqual(
                attachment.id,
                expected_ref(payload_index),
                '{}: Ref {} does not match reindexed slot {}'.format(
                    filename, attachment.id, expected_ref(payload_index)
                ),
            )

            # the index must resolve through the pool to THIS blob's bytes
            self.assertEqual(
                kp.binaries[attachment.id],
                PAYLOADS[payload_index],
                '{}: pool index {} resolves to another entry\'s bytes '
                '(cross-wired pool)'.format(filename, attachment.id),
            )
            # and via the Attachment convenience property
            self.assertEqual(
                attachment.binary,
                PAYLOADS[payload_index],
                '{}: attachment.binary returned bytes belonging to another '
                'payload (cross-wired pool)'.format(filename),
            )
            # explicit anti-aliasing: it must not equal any other payload
            for other_index, other_payload in enumerate(PAYLOADS):
                if other_index != payload_index:
                    self.assertNotEqual(
                        attachment.binary,
                        other_payload,
                        '{} content aliases payload {}'.format(filename, other_index),
                    )
            checked += 1

        # 3. Global cross-check: the set of pool-test filenames visible in
        #    the whole vault must be exactly the surviving references.
        surviving_names = {
            filename
            for _, filename, payload_index in SCENARIO
            if payload_index != deleted
        }
        present_names = {
            attachment.filename
            for attachment in kp.attachments
            if attachment.filename.startswith(POOL_FILENAME_PREFIX)
        }
        self.assertEqual(
            present_names,
            surviving_names,
            'set of surviving attachment names does not match the scenario',
        )
        return checked

    # ------------------------------------------------------------------
    # tests
    # ------------------------------------------------------------------

    def test_delete_middle_binary_reindexes_and_survives_reopen(self):
        """Headline scenario: delete the middle pool slot, verify all refs
        in memory and again after save + fresh reopen."""
        kp = self.vault.kp
        scenario = build_rich_scenario(kp)

        deleted_payload = 1  # P1 = pool-beta-notes.bin, the second slot
        kp.delete_binary(scenario['ids'][deleted_payload])

        checked = self.assert_pool_ownership(kp, scenario, deleted_payload)
        self.assertEqual(checked, len(SCENARIO) - 1)  # one reference removed

        self.vault.save()
        reopened = self.vault.reopen()
        try:
            self.assertEqual(reopened.version[0], self.format)
            # The reopened database must re-establish the exact same
            # name -> index -> bytes mapping; a serialization/reindex bug
            # would surface here as cross-wired content.
            self.assert_pool_ownership(reopened, scenario, deleted_payload)
        finally:
            # drop the extra instance's references before tmp cleanup
            del reopened

    def test_delete_at_every_pool_position(self):
        """Deleting first, middle or last slot must remap every reference
        correctly, both before and after save/reopen."""
        for deleted_payload in range(len(PAYLOADS)):
            with self.subTest(deleted_payload=deleted_payload, fmt=self.format):
                vault = PoolVault(self.format)
                try:
                    scenario = build_rich_scenario(vault.kp)
                    vault.kp.delete_binary(scenario['ids'][deleted_payload])
                    self.assert_pool_ownership(
                        vault.kp, scenario, deleted_payload
                    )

                    vault.save()
                    reopened = vault.reopen()
                    try:
                        self.assert_pool_ownership(
                            reopened, scenario, deleted_payload
                        )
                    finally:
                        del reopened
                finally:
                    vault.close()

    def test_multi_digit_reference_indices_remap_after_delete(self):
        """With >=10 pool slots the Ref predicates and rewrites involve
        two-digit indices (e.g. Ref 10/11 shifting to 9/10)."""
        count = 12
        payloads = [
            b'MULTI-POOL-PAYLOAD-%02d-' % i + bytes([0x41 + (i % 26)]) * 32
            for i in range(count)
        ]

        kp = self.vault.kp
        entry = kp.add_entry(
            kp.root_group,
            title='PoolEntry-MultiDigit',
            username='multi',
            password='pool-test-password',
        )
        base = len(kp.binaries)
        ids = [kp.add_binary(data) for data in payloads]
        for i in range(count):
            entry.add_attachment(ids[i], 'pool-multi-%02d.bin' % i)

        deleted = 2
        kp.delete_binary(ids[deleted])

        def expected_ref(i):
            return ids[i] - 1 if i > deleted else ids[i]

        # exact surviving pool order
        self.assertEqual(
            kp.binaries[base:],
            [payloads[i] for i in range(count) if i != deleted],
        )
        for i in range(count):
            if i == deleted:
                self.assertIsNone(
                    kp.find_attachments(
                        filename='pool-multi-%02d.bin' % i, first=True
                    )
                )
                continue
            attachment = kp.find_attachments(
                filename='pool-multi-%02d.bin' % i, first=True
            )
            self.assertIsNotNone(attachment, 'missing multi attachment %d' % i)
            self.assertEqual(attachment.id, expected_ref(i))
            self.assertEqual(attachment.binary, payloads[i])

        # the two-digit cases that distinguish numeric from lexicographic
        # index handling
        for i in (10, 11):
            attachment = kp.find_attachments(
                filename='pool-multi-%02d.bin' % i, first=True
            )
            self.assertEqual(attachment.id, expected_ref(i))
            self.assertEqual(attachment.binary, payloads[i])

        self.vault.save()
        reopened = self.vault.reopen()
        try:
            self.assertEqual(
                reopened.binaries[base:],
                [payloads[i] for i in range(count) if i != deleted],
            )
            for i in range(count):
                if i == deleted:
                    self.assertIsNone(
                        reopened.find_attachments(
                            filename='pool-multi-%02d.bin' % i, first=True
                        )
                    )
                    continue
                attachment = reopened.find_attachments(
                    filename='pool-multi-%02d.bin' % i, first=True
                )
                self.assertEqual(attachment.id, expected_ref(i))
                self.assertEqual(attachment.binary, payloads[i])
        finally:
            del reopened

    def test_empty_pool_boundary_save_reopen_and_reuse(self):
        """Drain the pool completely: no binaries and no attachments remain;
        deleting from the empty pool raises BinaryError; the empty state
        survives save/reopen and the pool can be repopulated."""
        kp = self.vault.kp
        scenario = build_rich_scenario(kp)

        # First remove one shifted slot so the drain exercises reindexing
        # while shrinking, not just a pristine sequential teardown.
        kp.delete_binary(scenario['ids'][1])
        self.assertEqual(len(kp.binaries), scenario['base'] + len(PAYLOADS) - 1)

        while kp.binaries:
            kp.delete_binary(0)

        self.assertEqual(kp.binaries, [])
        self.assertEqual(kp.attachments, [])

        # boundary: deleting an id from an empty pool is a clean error, not
        # an IndexError leaking out
        with self.assertRaises(BinaryError):
            kp.delete_binary(0)
        with self.assertRaises(BinaryError):
            kp.delete_binary(999)

        self.vault.save()
        reopened = self.vault.reopen()
        try:
            self.assertEqual(reopened.binaries, [])
            self.assertEqual(reopened.attachments, [])

            # an empty pool must be reusable: the next binary gets id 0 and
            # a new attachment round-trips its bytes through save/reopen
            reborn_payload = b'REBORN-AFTER-EMPTY-POOL\x00\x01-' + b'R' * 32
            new_id = reopened.add_binary(reborn_payload)
            self.assertEqual(new_id, 0)

            reborn_entry = reopened.add_entry(
                reopened.root_group,
                title='PoolEntry-Reborn',
                username='reborn',
                password='pool-test-password',
            )
            reborn_attachment = reborn_entry.add_attachment(
                new_id, 'pool-reborn.bin'
            )
            self.assertEqual(reborn_attachment.id, 0)
            self.assertEqual(reborn_attachment.binary, reborn_payload)

            reopened.save()
        finally:
            del reopened

        final = self.vault.reopen()
        try:
            self.assertEqual(final.binaries, [reborn_payload])
            attachment = final.find_attachments(
                filename='pool-reborn.bin', first=True
            )
            self.assertIsNotNone(attachment)
            self.assertEqual(attachment.id, 0)
            self.assertEqual(attachment.binary, reborn_payload)
            self.assertEqual(attachment.entry.title, 'PoolEntry-Reborn')
        finally:
            del final

    def test_reference_only_delete_does_not_touch_pool_indices(self):
        """Deleting just an Attachment reference (Entry.delete_attachment)
        removes the <Binary> link but leaves the shared pool and every other
        index/byte mapping untouched, including after reopen."""
        kp = self.vault.kp
        scenario = build_rich_scenario(kp)
        pool_before = list(kp.binaries)

        entry_b = kp.find_entries_by_title(ENTRY_TITLES['B'], first=True)
        beta = next(
            a for a in entry_b.attachments if a.filename == 'pool-beta-notes.bin'
        )
        self.assertEqual(beta.id, scenario['ids'][1])
        entry_b.delete_attachment(beta)

        # the reference is gone but its bytes remain in the pool at the same
        # index (reference-only deletion never reindexes the pool)
        remaining_b_names = [a.filename for a in entry_b.attachments]
        self.assertNotIn('pool-beta-notes.bin', remaining_b_names)
        self.assertEqual(kp.binaries, pool_before)
        self.assertEqual(kp.binaries[scenario['ids'][1]], PAYLOADS[1])

        # every other reference still points at its original slot/bytes
        for entry_key, filename, payload_index in SCENARIO:
            if filename == 'pool-beta-notes.bin':
                continue
            entry = kp.find_entries_by_title(ENTRY_TITLES[entry_key], first=True)
            attachment = next(
                a for a in entry.attachments if a.filename == filename
            )
            self.assertEqual(attachment.id, scenario['ids'][payload_index])
            self.assertEqual(attachment.binary, PAYLOADS[payload_index])

        self.vault.save()
        reopened = self.vault.reopen()
        try:
            self.assertEqual(reopened.binaries, pool_before)
            entry_b2 = reopened.find_entries_by_title(ENTRY_TITLES['B'], first=True)
            self.assertNotIn(
                'pool-beta-notes.bin',
                [a.filename for a in entry_b2.attachments],
            )
            for entry_key, filename, payload_index in SCENARIO:
                if filename == 'pool-beta-notes.bin':
                    continue
                entry = reopened.find_entries_by_title(
                    ENTRY_TITLES[entry_key], first=True
                )
                attachment = next(
                    a for a in entry.attachments if a.filename == filename
                )
                self.assertEqual(attachment.id, scenario['ids'][payload_index])
                self.assertEqual(attachment.binary, PAYLOADS[payload_index])
        finally:
            del reopened

    def test_delete_unknown_binary_raises_binary_error(self):
        with self.assertRaises(BinaryError):
            self.vault.kp.delete_binary(999)

        # the failed deletion must not have disturbed the pool
        scenario = build_rich_scenario(self.vault.kp)
        self.assertEqual(
            len(self.vault.kp.binaries), scenario['base'] + len(PAYLOADS)
        )
        self.assertEqual(
            self.vault.kp.binaries[scenario['ids'][0]], PAYLOADS[0]
        )


class AttachmentPoolKDBX3Tests(SharedAttachmentPoolMixin, unittest.TestCase):
    """Shared-pool invariants against the KDBX3 fixture (Meta/Binaries)."""

    format = 3


class AttachmentPoolKDBX4Tests(SharedAttachmentPoolMixin, unittest.TestCase):
    """Shared-pool invariants against a fresh KDBX4 database (inner header)."""

    format = 4


if __name__ == '__main__':
    unittest.main(verbosity=2)
