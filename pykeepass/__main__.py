"""Allow ``python -m pykeepass`` to run the Auto-Type inventory exporter."""

from .autotype import main

if __name__ == '__main__':
    raise SystemExit(main())
