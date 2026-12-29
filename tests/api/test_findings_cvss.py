"""``PATCH /api/v1/findings/{finding_id}/cvss`` (D18): record a CVSS assessment.

The vector and score are stored exactly as assessed (simple endpoint, no
CVSS formula); ``cvss_severity`` is derived from the score band. Every rule
has its negative case: malformed vector, out-of-range score, unknown finding.
"""

import asyncio
import tempfile
from pathlib import Path
from unittest.mock import MagicMock

import pytest
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
from sqlalchemy.orm import sessionmaker

from pwnproxy.shared.findings.storage import FindingORM, FindingStorage
from pwnproxy.transport.rest.app import app
from pwnproxy.transport.rest.findings import cvss_severity_for_score

VECTOR = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"


@pytest.fixture
def cvss_api(api_client):
    """The real API app over a fresh findings table holding one finding."""
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
        engine = create_async_engine(
            f"sqlite+aiosqlite:///{Path(tmp) / 'scanner_results.db'}"
        )
        asyncio.run(FindingStorage(engine).create_table())

        async def _seed() -> int:
            factory = sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
            async with factory() as session:
                row = FindingORM(
                    scanner="sqli",
                    url="https://target.local/item?id=1",
                    method="GET",
                    param_name="id",
                    param_location="query",
                    technique="error-based",
                    severity="high",
                    confidence="confirmed",
                    payload="' OR 1=1-- -",
                    evidence="SQL syntax error in the response body",
                )
                session.add(row)
                await session.commit()
                return row.id

        finding_id = asyncio.run(_seed())
        session_mgr = MagicMock()
        session_mgr.get_scanner_engine.return_value = engine
        app.state.session_manager = session_mgr
        with api_client(app) as client:
            yield client, engine, finding_id
        asyncio.run(engine.dispose())
        delattr(app.state, "session_manager")


def _cvss_triple(finding: dict) -> dict:
    return {key: finding[key] for key in ("cvss_vector", "cvss_score", "cvss_severity")}


def test_happy_path_stores_vector_score_and_derived_severity(cvss_api):
    client, engine, finding_id = cvss_api

    response = client.patch(
        f"/api/v1/findings/{finding_id}/cvss",
        json={"cvss_vector": VECTOR, "cvss_score": 9.8},
    )

    assert response.status_code == 200
    assert _cvss_triple(response.json()["finding"]) == {
        "cvss_vector": VECTOR,
        "cvss_score": 9.8,
        "cvss_severity": "critical",
    }
    stored = asyncio.run(FindingStorage(engine).get(finding_id))
    assert _cvss_triple(stored) == {
        "cvss_vector": VECTOR,
        "cvss_score": 9.8,
        "cvss_severity": "critical",
    }


@pytest.mark.parametrize(
    ("score", "severity"),
    [(0.0, "none"), (2.5, "low"), (5.0, "medium"), (7.5, "high"), (9.8, "critical")],
)
def test_severity_is_derived_in_each_band(cvss_api, score, severity):
    client, _, finding_id = cvss_api

    response = client.patch(
        f"/api/v1/findings/{finding_id}/cvss",
        json={"cvss_vector": VECTOR, "cvss_score": score},
    )

    assert response.status_code == 200
    assert _cvss_triple(response.json()["finding"]) == {
        "cvss_vector": VECTOR,
        "cvss_score": score,
        "cvss_severity": severity,
    }


@pytest.mark.parametrize(
    ("score", "severity"),
    [
        (0.0, "none"),
        (0.1, "low"),
        (3.9, "low"),
        (4.0, "medium"),
        (6.9, "medium"),
        (7.0, "high"),
        (8.9, "high"),
        (9.0, "critical"),
        (10.0, "critical"),
    ],
)
def test_cvss_severity_band_boundaries(score, severity):
    assert cvss_severity_for_score(score) == severity


@pytest.mark.parametrize("vector", ["CVSS:2.0/AV:N/AC:L", "AV:N/AC:L/PR:N", "cvss:3.1/AV:N"])
def test_malformed_vector_is_422(cvss_api, vector):
    client, _, finding_id = cvss_api

    response = client.patch(
        f"/api/v1/findings/{finding_id}/cvss",
        json={"cvss_vector": vector, "cvss_score": 5.0},
    )

    assert response.status_code == 422


@pytest.mark.parametrize("score", [-1.0, 10.5])
def test_out_of_range_score_is_422(cvss_api, score):
    client, _, finding_id = cvss_api

    response = client.patch(
        f"/api/v1/findings/{finding_id}/cvss",
        json={"cvss_vector": VECTOR, "cvss_score": score},
    )

    assert response.status_code == 422


def test_unknown_finding_is_404(cvss_api):
    client, _, _ = cvss_api

    response = client.patch(
        "/api/v1/findings/999/cvss",
        json={"cvss_vector": VECTOR, "cvss_score": 7.5},
    )

    assert (response.status_code, response.json()) == (404, {"detail": "Finding not found"})
