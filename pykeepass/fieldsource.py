"""Audit records describing where an entry field's value comes from.

A field reference (``{REF:<field>@<searchfield>:<value>}``) lets one entry's
standard field take its value from a field of another entry.  Security audits
need to know the exact chain of entries a value was read from, but the audit
record itself must never become another place where secrets are exposed.

This module provides the immutable record objects used for that purpose.
They intentionally contain **only entry UUIDs and field names** -- never any
field content -- so they can be logged, printed or stored as-is.

See `PyKeePass.field_source` and `Entry.field_source` for the API which
produces these records.
"""

from collections import namedtuple

__all__ = [
    'FieldSource',
    'FieldSourceHop',
    'FieldSourceStatus',
]


class FieldSourceStatus:
    """Conclusion of a source trace.

    The values are plain strings so they are easy to log and compare:

    - `LITERAL`: the field is ordinary text; it does not reference another
      entry.  No hops are recorded.
    - `RESOLVED`: the field references other entries and the chain ends at an
      ordinary text field.  Hops are recorded in the order they were read;
      their length distinguishes a direct reference (one hop) from an
      indirect, multi-level reference (two or more hops).
    - `MISSING`: at least one reference could not be resolved because no
      entry matched it.  Hops recorded before the failure are still listed.
    - `CIRCULAR`: the reference chain loops back on itself.  Tracing stops
      once a loop is detected, so it always terminates and still returns a
      conclusion.
    """

    LITERAL = 'literal'
    RESOLVED = 'resolved'
    MISSING = 'missing'
    CIRCULAR = 'circular'


class FieldSourceHop(namedtuple('FieldSourceHop', ['uuid', 'field'])):
    """One step of a reference chain.

    Attributes:
        uuid (`uuid.UUID`): UUID of the referenced entry.  This is the exact
            entry an auditor can look up in the database.
        field (`str`): name of the field whose value was taken from that
            entry (``title``, ``username``, ``password``, ``url``, ``notes``,
            ``uuid`` or ``otp``).

    The hop holds no field content.  ``uuid`` and ``field`` are the only
    values it ever exposes.
    """

    __slots__ = ()

    def __str__(self):
        return '<FieldSourceHop {} {}>'.format(self.uuid, self.field)

    def as_dict(self):
        """Return a serialisable form containing only UUID and field name."""
        return {
            'uuid': self.uuid.hex.upper(),
            'field': self.field,
        }


class FieldSource:
    """Where an entry field's value ultimately comes from.

    Attributes:
        entry_uuid (`uuid.UUID`): UUID of the entry whose field was traced.
        field (`str`): name of the traced field.
        status (`str`): one of the `FieldSourceStatus` values -- the
            conclusion of the trace.
        hops (`tuple` of `FieldSourceHop`): entries read along the way, in
            the order their values were read.

    The record never stores or prints field content.  Only entry UUIDs and
    field names are exposed by ``hops``, ``origin``, `as_dict` and the string
    representations, so the record is safe to hand to an auditor or write to
    an audit log.
    """

    #: convenience aliases for the status constants
    LITERAL = FieldSourceStatus.LITERAL
    RESOLVED = FieldSourceStatus.RESOLVED
    MISSING = FieldSourceStatus.MISSING
    CIRCULAR = FieldSourceStatus.CIRCULAR

    def __init__(self, entry_uuid, field, status, hops=()):
        self.entry_uuid = entry_uuid
        self.field = field
        self.status = status
        self.hops = tuple(hops)

    @property
    def depth(self):
        """`int`: number of entries traversed before the value's origin.

        ``0`` means the field is ordinary text (or no reference could be
        resolved), ``1`` a direct reference and ``>1`` a multi-level,
        indirect reference.
        """
        return len(self.hops)

    @property
    def kind(self):
        """`str`: fine-grained conclusion, distinguishing every case.

        - ``'literal'``: ordinary text, references nothing
        - ``'direct'``: one reference, whose target holds the final value
        - ``'indirect'``: two or more references chained together
        - ``'missing'``: a reference target does not exist
        - ``'circular'``: the reference chain loops back on itself

        This is a convenience over `status` plus `depth`; both remain
        available when only the coarse conclusion is needed.
        """
        if self.status == FieldSourceStatus.LITERAL:
            return 'literal'
        if self.status == FieldSourceStatus.RESOLVED:
            if self.depth == 1:
                return 'direct'
            return 'indirect'
        return self.status

    @property
    def is_direct(self):
        """`bool`: the field references exactly one entry directly."""
        return self.status == FieldSourceStatus.RESOLVED and self.depth == 1

    @property
    def is_indirect(self):
        """`bool`: the field follows two or more references."""
        return self.status == FieldSourceStatus.RESOLVED and self.depth > 1

    @property
    def origin(self):
        """`FieldSourceHop` or `None`: the field that holds the final value.

        - for `FieldSourceStatus.LITERAL` this is the traced field itself,
        - for `FieldSourceStatus.RESOLVED` it is the last hop of the chain,
        - for `FieldSourceStatus.MISSING` and
          `FieldSourceStatus.CIRCULAR` there is no definite origin, so
          ``None`` is returned.
        """
        if self.status == FieldSourceStatus.LITERAL:
            return FieldSourceHop(self.entry_uuid, self.field)
        if self.status == FieldSourceStatus.RESOLVED and self.hops:
            return self.hops[-1]
        return None

    @property
    def is_literal(self):
        """`bool`: the field is ordinary text and references nothing."""
        return self.status == FieldSourceStatus.LITERAL

    @property
    def is_resolved(self):
        """`bool`: the reference chain ends at an ordinary text field."""
        return self.status == FieldSourceStatus.RESOLVED

    @property
    def is_missing(self):
        """`bool`: at least one reference target does not exist."""
        return self.status == FieldSourceStatus.MISSING

    @property
    def is_circular(self):
        """`bool`: the reference chain loops back on itself."""
        return self.status == FieldSourceStatus.CIRCULAR

    def as_dict(self):
        """Return a serialisable audit record with no field content."""
        return {
            'entry_uuid': self.entry_uuid.hex.upper() if self.entry_uuid is not None else None,
            'field': self.field,
            'status': self.status,
            'kind': self.kind,
            'hops': [hop.as_dict() for hop in self.hops],
        }

    def __eq__(self, other):
        if isinstance(other, FieldSource):
            return (
                self.entry_uuid == other.entry_uuid
                and self.field == other.field
                and self.status == other.status
                and self.hops == other.hops
            )
        return NotImplemented

    def __hash__(self):
        return hash((self.entry_uuid, self.field, self.status, self.hops))

    def __str__(self):
        entry = self.entry_uuid.hex.upper() if self.entry_uuid is not None else None
        return '<FieldSource {}:{} {} {}>'.format(
            entry,
            self.field,
            self.status,
            list(self.hops),
        )

    __repr__ = __str__
