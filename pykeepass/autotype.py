"""Auditable Auto-Type inventory for KeePass databases.

This module generates a read-only manifest of every entry that actually
participates in Auto-Type, together with the effective default keystroke
sequence and the effective sequence of every window association.

The resolution of the enabled state and of the default sequence follows
KeePass's own inheritance rules (as implemented by ``PwEntry`` and
``PwGroup`` in KeePassLib):

* An entry's ``AutoType/Enabled`` is a plain boolean which defaults to
  enabled.  An explicit ``False`` disables Auto-Type for the entry,
  regardless of any group setting.
* Otherwise the nearest ancestor group carrying an explicit
  ``EnableAutoType`` value (``True``/``False``; ``null``/empty means
  *unset, inherit from the parent group*) decides.  If no group sets it,
  Auto-Type is enabled by the built-in default (``True``).
* The effective default sequence is the entry's
  ``AutoType/DefaultSequence`` when it is non-empty; otherwise the nearest
  non-empty group ``DefaultAutoTypeSequence``; otherwise KeePass's built-in
  default sequence ``{USERNAME}{TAB}{PASSWORD}{ENTER}``.
* For each ``AutoType/Association`` the sequence that is actually used is
  the association's own ``KeystrokeSequence`` when non-empty, and the
  entry's effective default sequence otherwise.

The manifest deliberately contains **no entry field values** (passwords,
usernames, URLs, notes, custom properties, ...).  Keystroke sequences
are reported as their configured templates (e.g. ``{USERNAME}{TAB}``);
placeholders are never expanded, so no secret material can end up in the
report.
"""

import csv
import io
import json
from typing import Any, Dict, Iterable, List, Optional, Union

from .entry import Entry
from .group import Group

#: KeePass built-in default Auto-Type sequence (PwDefs.DefaultAutoTypeSequence).
DEFAULT_AUTOTYPE_SEQUENCE = '{USERNAME}{TAB}{PASSWORD}{ENTER}'

#: Provenance of an effective sequence / enabled state, used in audit output.
SOURCE_ENTRY = 'entry'
SOURCE_GROUP = 'group'
SOURCE_BUILTIN = 'builtin'
SOURCE_ASSOCIATION = 'association'
SOURCE_INHERITED = 'inherited_default'

_FORMATS = ('json', 'csv', 'text', 'markdown')


class AutoTypeAssociationReport(dict):
    """One window association with the sequence it actually uses.

    Keys:
        window (str): the raw target-window filter (may be empty).
        sequence (str): the effective keystroke sequence for this
            association (its own sequence or the inherited entry default).
        raw_sequence (str): the association's configured
            ``KeystrokeSequence`` (empty string if unset).
        sequence_source (str): where ``sequence`` came from; one of
            :data:`SOURCE_ASSOCIATION` or :data:`SOURCE_INHERITED`.
    """

    def __getattr__(self, name):
        try:
            return self[name]
        except KeyError:
            raise AttributeError(name)


class AutoTypeEntryReport(dict):
    """One Auto-Type-enabled entry and its resolved configuration.

    Keys:
        uuid (str): canonical lowercase UUID of the entry.
        group_path (list[str]): names of the ancestor groups from the
            database root's child down to the entry's direct parent.
            Empty list for entries directly in the root group.
        path (list[str]): alias for ``group_path``.
        group_path_str (str): ``group_path`` joined with ``'/'``.
        group (str): alias for ``group_path_str``.
        enabled (bool): always ``True`` in the inventory; the effective
            enabled state after group/entry inheritance.
        default_sequence (str): the effective default keystroke sequence.
        sequence (str): alias for ``default_sequence``.
        default_sequence_source (str): provenance of the default sequence;
            one of :data:`SOURCE_ENTRY`, :data:`SOURCE_GROUP` or
            :data:`SOURCE_BUILTIN`.
        enabled_source (str): provenance of the enabled decision; one of
            :data:`SOURCE_ENTRY`, :data:`SOURCE_GROUP` or
            :data:`SOURCE_BUILTIN`.
        associations (list[AutoTypeAssociationReport]): every window
            association of the entry, in document order.
    """

    def __getattr__(self, name):
        try:
            return self[name]
        except KeyError:
            raise AttributeError(name)


class AutoTypeInventory(list):
    """Ordered list of :class:`AutoTypeEntryReport` objects.

    Behaves like a ``list`` of report dicts (so indexing, iteration,
    slicing and ``json.dumps`` work directly) and adds rendering helpers
    for the export formats.
    """

    def __init__(self, reports: Optional[Iterable[AutoTypeEntryReport]] = None,
                 database_name: Optional[str] = None):
        super().__init__(reports or [])
        #: Name of the source database (if known), for report headers.
        self.database_name = database_name

    @property
    def entries(self) -> List[AutoTypeEntryReport]:
        """Plain list of the entry reports."""
        return list(self)

    def to_dict(self) -> List[Dict[str, Any]]:
        """Return the inventory as plain JSON-serializable data."""
        return [dict(report) for report in self]

    def to_json(self, indent: Optional[int] = 2,
                ensure_ascii: bool = False, **kwargs: Any) -> str:
        """Render the inventory as a JSON string."""
        return json.dumps(self.to_dict(), indent=indent,
                          ensure_ascii=ensure_ascii, **kwargs)

    def to_csv(self) -> str:
        """Render the inventory as CSV (one row per window association).

        Entries without any association get a single row with empty
        association columns.
        """
        buffer = io.StringIO()
        writer = csv.writer(buffer, lineterminator='\n')
        writer.writerow([
            'entry_uuid', 'group_path', 'entry_default_sequence',
            'default_sequence_source', 'association_window',
            'association_sequence', 'association_sequence_source',
        ])
        for report in self:
            base = [
                report['uuid'],
                report['group_path_str'],
                report['default_sequence'],
                report['default_sequence_source'],
            ]
            associations = report['associations'] or [None]
            for assoc in associations:
                if assoc is None:
                    writer.writerow(base + ['', '', ''])
                else:
                    writer.writerow(base + [
                        assoc['window'],
                        assoc['sequence'],
                        assoc['sequence_source'],
                    ])
        return buffer.getvalue()

    def to_text(self) -> str:
        """Render a human-readable, audit-oriented plain-text report."""
        return _render_text(self, markdown=False)

    def to_markdown(self) -> str:
        """Render a Markdown report with a summary table and per-entry detail."""
        return _render_text(self, markdown=True)

    def __repr__(self) -> str:
        return 'AutoTypeInventory({} entries)'.format(len(self))


#: Spelling alias matching the module name's ``Autotype`` casing.
AutotypeInventory = AutoTypeInventory


def _parse_explicit_bool(text: Optional[str]) -> Optional[bool]:
    """Parse a KeePass boolean XML text.

    Returns ``True``/``False`` for explicit values and ``None`` for an
    unset tri-state (missing element, empty text or the literal ``null``,
    as written by KeePass for ``bool?`` group settings).  Comparison is
    case-insensitive to tolerate writers that emit ``Null``/``null``.
    """
    if text is None:
        return None
    value = text.strip()
    if not value or value.lower() == 'null':
        return None
    if value.lower() in ('true', '1', 'yes'):
        return True
    if value.lower() in ('false', '0', 'no'):
        return False
    return None


def group_path_parts(group: Optional[Group]) -> List[str]:
    """Names of ancestor groups from the root child down to ``group``.

    The database root group itself is never included (its XML ``Name`` is
    conventionally ``Root`` but it is the orphan root).  ``None`` group
    names are represented as empty strings.
    """
    parts: List[str] = []
    current = group
    seen = set()
    while current is not None:
        element_id = id(current._element)
        if element_id in seen:  # pragma: no cover - defensive against cycles
            break
        seen.add(element_id)
        if current.is_root_group:
            break
        name = current.name
        parts.append(name if name is not None else '')
        current = current.parentgroup
    parts.reverse()
    return parts


def _group_display_path(group: Group) -> str:
    return '/'.join(group_path_parts(group))


def effective_autotype_enabled(entry: Entry) -> tuple:
    """Resolve the effective Auto-Type enabled state of an entry.

    Returns ``(enabled, source, source_detail)`` where ``source`` is one of
    :data:`SOURCE_ENTRY`, :data:`SOURCE_GROUP` or :data:`SOURCE_BUILTIN`
    and ``source_detail`` is the group path when ``source`` is
    ``SOURCE_GROUP`` (otherwise ``None``).
    """
    auto_type = entry._element.find('AutoType')
    entry_enabled: Optional[bool] = None
    if auto_type is not None:
        enabled_elem = auto_type.find('Enabled')
        if enabled_elem is not None:
            entry_enabled = _parse_explicit_bool(enabled_elem.text)

    # KeePass reads the entry Enabled flag with a default of True
    # (AutoTypeConfig.Enabled defaults to true and ReadBool defaults to the
    # supplied default when the text is not True/False).
    if entry_enabled is False:
        return False, SOURCE_ENTRY, None

    group = entry.group
    while group is not None:
        enable_elem = group._element.find('EnableAutoType')
        group_enabled = _parse_explicit_bool(
            enable_elem.text if enable_elem is not None else None
        )
        if group_enabled is not None:
            return group_enabled, SOURCE_GROUP, _group_display_path(group)
        group = group.parentgroup

    # PwGroup.DefaultAutoTypeEnabled
    return True, SOURCE_BUILTIN, None


def effective_default_sequence(entry: Entry) -> tuple:
    """Resolve the effective default keystroke sequence of an entry.

    Returns ``(sequence, source, source_detail)`` where ``source`` is one
    of :data:`SOURCE_ENTRY`, :data:`SOURCE_GROUP` or
    :data:`SOURCE_BUILTIN` and ``source_detail`` is the group path for a
    group-provided sequence (otherwise ``None``).
    """
    auto_type = entry._element.find('AutoType')
    if auto_type is not None:
        default_elem = auto_type.find('DefaultSequence')
        if default_elem is not None and default_elem.text:
            return default_elem.text, SOURCE_ENTRY, None

    group = entry.group
    while group is not None:
        group_seq_elem = group._element.find('DefaultAutoTypeSequence')
        if group_seq_elem is not None and group_seq_elem.text:
            return (
                group_seq_elem.text,
                SOURCE_GROUP,
                _group_display_path(group),
            )
        group = group.parentgroup

    return DEFAULT_AUTOTYPE_SEQUENCE, SOURCE_BUILTIN, None


def association_reports(entry: Entry, default_sequence: str) -> List[AutoTypeAssociationReport]:
    """Build the per-association reports for an entry.

    Every ``AutoType/Association`` element is returned in document order.
    The reported sequence is the one KeePass would actually use for that
    association: the association's own ``KeystrokeSequence`` if non-empty,
    otherwise the entry's effective default sequence.
    """
    reports: List[AutoTypeAssociationReport] = []
    auto_type = entry._element.find('AutoType')
    if auto_type is None:
        return reports

    for association in auto_type.findall('Association'):
        window_elem = association.find('Window')
        sequence_elem = association.find('KeystrokeSequence')

        window = window_elem.text if window_elem is not None and window_elem.text is not None else ''
        raw_sequence = (
            sequence_elem.text
            if sequence_elem is not None and sequence_elem.text is not None
            else ''
        )

        if raw_sequence:
            effective_sequence = raw_sequence
            source = SOURCE_ASSOCIATION
        else:
            effective_sequence = default_sequence
            source = SOURCE_INHERITED

        reports.append(AutoTypeAssociationReport(
            window=window,
            sequence=effective_sequence,
            raw_sequence=raw_sequence,
            sequence_source=source,
        ))

    return reports


def build_autotype_inventory(kp: Any) -> AutoTypeInventory:
    """Build the Auto-Type inventory for a :class:`~pykeepass.PyKeePass` database.

    Only non-history entries whose *effective* Auto-Type state is enabled
    (entry-level and group-level inheritance applied per KeePass rules) are
    included.  The returned reports contain UUIDs, group paths and
    Auto-Type configuration only — never entry field values.

    Args:
        kp: an open :class:`pykeepass.PyKeePass` instance.

    Returns:
        AutoTypeInventory: entry reports in database document order.
    """
    reports: List[AutoTypeEntryReport] = []

    for entry in kp.entries:
        enabled, enabled_source, enabled_detail = effective_autotype_enabled(entry)
        if not enabled:
            continue

        default_sequence, sequence_source, sequence_detail = effective_default_sequence(entry)
        group_path = group_path_parts(entry.group)
        group_path_str = '/'.join(group_path)
        associations = association_reports(entry, default_sequence)

        report = AutoTypeEntryReport(
            uuid=str(entry.uuid),
            group_path=group_path,
            path=list(group_path),  # common alias for the group path list
            group_path_str=group_path_str,
            group=group_path_str,   # common alias for the joined path
            enabled=True,
            default_sequence=default_sequence,
            sequence=default_sequence,  # common alias
            default_sequence_source=sequence_source,
            default_sequence_detail=sequence_detail,
            enabled_source=enabled_source,
            enabled_source_detail=enabled_detail,
            associations=associations,
        )
        reports.append(report)

    database_name = None
    try:
        database_name = kp.database_name
    except Exception:  # pragma: no cover - database without Meta/Name
        database_name = None

    return AutoTypeInventory(reports, database_name=database_name)


#: Idiomatic functional alias for :func:`build_autotype_inventory`.
autotype_inventory = build_autotype_inventory


def _source_description(source: str, detail: Optional[str] = None) -> str:
    if source == SOURCE_ENTRY:
        return 'entry setting'
    if source == SOURCE_GROUP:
        return 'group default{}'.format(' ({})'.format(detail) if detail else '')
    if source == SOURCE_ASSOCIATION:
        return 'association sequence'
    if source == SOURCE_INHERITED:
        return 'inherited entry default'
    return 'KeePass built-in default'


def _render_text(inventory: AutoTypeInventory, markdown: bool) -> str:
    lines: List[str] = []
    title = 'Auto-Type inventory' if markdown else 'AUTO-TYPE INVENTORY'
    lines.append('# {} — auditable Auto-Type rules'.format(title) if markdown
                 else '{}'.format(title))
    if inventory.database_name:
        lines.append('Database: {}'.format(inventory.database_name))
    lines.append('Entries with Auto-Type enabled: {}'.format(len(inventory)))
    lines.append(
        'Default sequence fallback: {}'.format(DEFAULT_AUTOTYPE_SEQUENCE)
    )
    lines.append('')

    if markdown:
        lines.append('| # | UUID | Group path | Effective default sequence | Window associations |')
        lines.append('|---|------|------------|---------------------------|---------------------|')
        for i, report in enumerate(inventory, 1):
            assoc_summary = '<br>'.join(
                '`{}` → `{}`'.format(_md_escape(a['window'] or '(empty)'),
                                    _md_escape(a['sequence']))
                for a in report['associations']
            ) or '(none)'
            lines.append('| {} | `{}` | {} | `{}` | {} |'.format(
                i,
                report['uuid'],
                _md_escape(report['group_path_str'] or '(root)'),
                _md_escape(report['default_sequence']),
                assoc_summary,
            ))
        lines.append('')
        lines.append('## Details')
        lines.append('')

    for i, report in enumerate(inventory, 1):
        header = '{}. {} [{}]'.format(
            i, report['uuid'], report['group_path_str'] or '(root group)'
        )
        if markdown:
            lines.append('### {}'.format(header))
        else:
            lines.append(header)
            lines.append('-' * len(header))

        lines.append('  UUID: {}'.format(report['uuid']))
        lines.append('  Group path: {}'.format(
            report['group_path_str'] or '(root)'
        ))
        lines.append('  Auto-Type enabled: True (resolved via {})'.format(
            _source_description(report['enabled_source'],
                               report.get('enabled_source_detail'))
        ))
        lines.append('  Effective default sequence: {} [source: {}]'.format(
            report['default_sequence'],
            _source_description(report['default_sequence_source'],
                                report.get('default_sequence_detail')),
        ))

        if markdown:
            lines.append('')
            lines.append('  | Window filter | Effective sequence | Source |')
            lines.append('  |----------------|--------------------|--------|')
            for assoc in report['associations']:
                lines.append('  | `{}` | `{}` | {} |'.format(
                    _md_escape(assoc['window'] or '(empty)'),
                    _md_escape(assoc['sequence']),
                    _source_description(assoc['sequence_source']),
                ))
        else:
            if report['associations']:
                lines.append('  Window associations ({}):'.format(
                    len(report['associations'])))
                for assoc in report['associations']:
                    lines.append(
                        '    - Window: {!r}'.format(assoc['window'])
                    )
                    lines.append(
                        '      Sequence: {} [source: {}]'.format(
                            assoc['sequence'],
                            _source_description(assoc['sequence_source']),
                        )
                    )
            else:
                lines.append('  Window associations: none')
        lines.append('')

    return '\n'.join(lines).rstrip() + '\n'


def _md_escape(value: str) -> str:
    """Escape pipe characters and newlines in Markdown table cells."""
    return value.replace('\\', '\\\\').replace('|', '\\|').replace('\n', ' ')


def render_inventory(inventory: AutoTypeInventory, fmt: str = 'json') -> str:
    """Render an inventory in the requested format.

    Args:
        inventory: an :class:`AutoTypeInventory`.
        fmt: one of ``'json'``, ``'csv'``, ``'text'`` or ``'markdown'``.

    Returns:
        The rendered report as a string.
    """
    fmt = fmt.lower()
    if fmt == 'json':
        return inventory.to_json()
    if fmt == 'csv':
        return inventory.to_csv()
    if fmt in ('text', 'txt'):
        return inventory.to_text()
    if fmt in ('markdown', 'md'):
        return inventory.to_markdown()
    raise ValueError(
        'Unsupported inventory format {!r}; choose one of {}'.format(
            fmt, ', '.join(_FORMATS)
        )
    )


def write_autotype_inventory(kp_or_inventory: Union[Any, AutoTypeInventory],
                             filename: str, fmt: Optional[str] = None) -> str:
    """Write the inventory of a database (or an existing inventory) to a file.

    The format is inferred from the filename extension when ``fmt`` is not
    given (``.json``, ``.csv``, ``.md``/``.markdown``, everything else is
    treated as plain text).  Files are written as UTF-8.

    Returns:
        The path written.
    """
    if isinstance(kp_or_inventory, AutoTypeInventory):
        inventory = kp_or_inventory
    else:
        inventory = build_autotype_inventory(kp_or_inventory)

    if fmt is None:
        lower = filename.lower()
        if lower.endswith('.json'):
            fmt = 'json'
        elif lower.endswith('.csv'):
            fmt = 'csv'
        elif lower.endswith(('.md', '.markdown')):
            fmt = 'markdown'
        else:
            fmt = 'text'

    content = render_inventory(inventory, fmt)
    with open(filename, 'w', encoding='utf-8') as handle:
        handle.write(content)
    return filename


def main(argv: Optional[List[str]] = None) -> int:
    """Command-line entry point: ``python -m pykeepass.autotype``."""
    import argparse
    import getpass
    import sys

    parser = argparse.ArgumentParser(
        prog='python -m pykeepass.autotype',
        description='Export an auditable Auto-Type inventory from a KeePass database.',
    )
    parser.add_argument('database', help='path to the .kdbx database')
    parser.add_argument('--password', help='database password (prompted if omitted)')
    parser.add_argument('--keyfile', help='path to the key file')
    parser.add_argument(
        '--format', '-f', choices=_FORMATS, default=None,
        help='output format (inferred from --output extension, default: json)',
    )
    parser.add_argument('--output', '-o', help='write report to this file (default: stdout)')
    args = parser.parse_args(argv)

    # Imported here so importing the module (and its library API) stays
    # lightweight and does not pull in the CLI argument stack.
    from .pykeepass import PyKeePass
    from .exceptions import CredentialsError

    password = args.password
    if password is None:
        password = getpass.getpass('Database password (leave empty for none): ') or None

    try:
        kp = PyKeePass(args.database, password=password, keyfile=args.keyfile)
    except CredentialsError:
        print('error: invalid credentials for {}'.format(args.database),
              file=sys.stderr)
        return 1

    inventory = build_autotype_inventory(kp)

    if args.output:
        # When --format is omitted the format is inferred from the extension.
        write_autotype_inventory(inventory, args.output, fmt=args.format)
        print('Wrote {} Auto-Type entries to {}'.format(len(inventory), args.output))
    else:
        fmt = args.format or 'json'
        sys.stdout.write(render_inventory(inventory, fmt))

    return 0


if __name__ == '__main__':  # pragma: no cover
    raise SystemExit(main())
