"""
.. include:: ../README.md
"""

from .pykeepass import PyKeePass, create_database
from .entry import Entry
from .group import Group
from .attachment import Attachment
from .icons import icons
from .version import __version__
from .autotype import (
    AutoTypeInventory,
    AutotypeInventory,
    AutoTypeEntryReport,
    AutoTypeAssociationReport,
    autotype_inventory,
    build_autotype_inventory,
    write_autotype_inventory,
    render_inventory,
    DEFAULT_AUTOTYPE_SEQUENCE,
)

__all__ = [
    "__version__",
    "PyKeePass",
    "Entry",
    "Group",
    "Attachment",
    "icons",
    "create_database",
    "AutoTypeInventory",
    "AutotypeInventory",
    "AutoTypeEntryReport",
    "AutoTypeAssociationReport",
    "autotype_inventory",
    "build_autotype_inventory",
    "write_autotype_inventory",
    "render_inventory",
    "DEFAULT_AUTOTYPE_SEQUENCE",
]
