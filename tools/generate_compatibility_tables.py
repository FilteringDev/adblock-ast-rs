#!/usr/bin/env python3
"""Generate static Rust compatibility tables from an exact AGTree checkout.

This deliberately implements only the audited YAML subset used by the pinned
AGTree compatibility data. It does not import PyYAML or another runtime parser.
"""

if __package__:
    from .generate_compatibility_tables_common import *
    from .generate_compatibility_tables_source import *
    from .generate_compatibility_tables_model import *
    from .generate_compatibility_tables_render import *
    from .generate_compatibility_tables_cli import *
else:
    from generate_compatibility_tables_common import *
    from generate_compatibility_tables_source import *
    from generate_compatibility_tables_model import *
    from generate_compatibility_tables_render import *
    from generate_compatibility_tables_cli import *


if __name__ == "__main__":
    raise SystemExit(main())
