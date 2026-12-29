"""Shared pieces of the pollution scanners (``hpp`` and ``header-pollution``).

The two scanners detect the same class of defect - a duplicated parameter or
header whose resolution the server shows deterministically - so they share the
transform language, the observation comparison, the operator-facing texts and
the run configuration. Everything here is shared because both plugins use it;
each plugin keeps its own detector, finding words and cache logic.
"""
