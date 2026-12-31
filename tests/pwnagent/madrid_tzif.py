"""A real Europe/Madrid TZif read by zoneinfo (from memory).

The test machine may have no zone database at all (Windows without the
``tzdata`` package), yet the DST rules still have to be proven. This holds
the official Europe/Madrid TZif bytes (from the ``tzdata`` package) and
loads them through ``ZoneInfo.from_file`` -- the same parser
``resolve_timezone`` uses, just fed from memory instead of the disk.
"""

from __future__ import annotations

import base64
import io
from functools import lru_cache
from zoneinfo import ZoneInfo

_MADRID_TZIF_B64 = (
    'VFppZjIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAQAAAAEAAAAAAAAAVFppZjIAAAAAAAAAAAAA'
    'AAAAAAAAAAAAAAAAAAAAAAAAAABPAAAABgAAABv/////fja1AP////+eusXw/////5+gOQD/////oJAb8P////+h'
    'gWyA/////6oF73D/////quduAP////+tyafw/////66nMgD/////r6BPcP////+whxQA/////7GJegD/////snAw'
    'gP////+zcohw/////7RQEoD/////wsns8P/////DWF0A/////8RIP/D/////xG0b4P/////FOXRg/////8chW4D/'
    '////x/WO8P/////L9d5g/////8yVcfD/////zcNLYP/////OoNVw/////8+jLWD/////0IC3cP/////Rgw9g////'
    '/9JgmXD/////02LxYP/////UQHtw/////9keRuD/////2elb8AAAAAAIDc3gAAAAAAj0knAAAAAACe2v4AAAAAAK'
    '1HRwAAAAAAu7HOAAAAAADKsb8AAAAAANpDlgAAAAAA6K/fAAAAAAD4RFkAAAAAAQdDaQAAAAABFkJ5AAAAAAElQY'
    'kAAAAAATTUQQAAAAABQz+pAAAAAAFSPrkAAAAAAWE9yQAAAAABcDzZAAAAAAF/O+kAAAAAAY46+QAAAAABnToJAA'
    'AAAAGsORkAAAAAAbvL0QAAAAABysrhAAAAAAHZyfEAAAAAAejJAQAAAAAB98gRAAAAAAIGxyEAAAAAAhXGMQAAAA'
    'ACJMVBAAAAAAIzxFEAAAAAAkLDYQAAAAACUcJxAAAAAAJgwYEAAAAAAnBUOQAAAAACf1NJAAAAAAKOUlkAAAAAAp'
    '1RaQAAAAACrFB5AAAAAAK7T4kAAAAAAspOmQAAAAAC2U2pAAAAAALoTLkAAAAAAvdLyQAAAAADBkrZAAAAAAMV3Z'
    'EAIBAgECAQIBAgECAQIBAgECAQMBAgUEBQQFBAUEBQQFBAUEBQQFBAUEBQQFBAUEBQQFBAUEBQQFBAUEBQQFBAUE'
    'BQQFBAUEBQQFBAUEBQT///yMAAAAAA4QAQQAAAAAAAkAABwgAQ0AABwgARIAAA4QABdMTVQAV0VTVABXRVQAV0VN'
    'VABDRVNUAENFVAAKQ0VULTFDRVNULE0zLjUuMCxNMTAuNS4wLzMK'
)


@lru_cache(maxsize=1)
def madrid_zone() -> ZoneInfo:
    """A DST-having Europe/Madrid ``ZoneInfo`` with no tzdata installed."""
    raw = base64.b64decode("".join(_MADRID_TZIF_B64))
    return ZoneInfo.from_file(io.BytesIO(raw), key="Europe/Madrid")
