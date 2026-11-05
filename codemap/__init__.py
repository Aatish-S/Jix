"""codemap: a map of a source repository built from the code itself.

The structure (files, symbols, imports, calls) comes from parsers, never from a model, so it
cannot be invented. A model can add short summaries on top later; they are stored beside the
structure and tagged with the model that wrote them.
"""
