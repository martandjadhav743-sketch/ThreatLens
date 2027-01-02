import runpy
from contextlib import contextmanager

import app.audit
import app.scoring
import app.scoring_service


def test_rescore_main_reports_count_and_writes_audit(monkeypatch, capsys):
    audits = []

    @contextmanager
    def fake_session():
        yield object()

    monkeypatch.setattr("app.database.SessionLocal", fake_session)
    monkeypatch.setattr("app.scoring_service.rescore_all", lambda db: 7)
    monkeypatch.setattr(
        "app.audit.write_audit",
        lambda db, action, **kwargs: audits.append((action, kwargs)),
    )

    runpy.run_module("app.rescore", run_name="__main__")

    output = capsys.readouterr().out
    assert f"Rescored 7 indicators with scoring model v{app.scoring.SCORING_VERSION}." in output
    assert len(audits) == 1
    assert audits[0][0] == "indicators.rescored"
    assert audits[0][1]["entity_type"] == "indicator"
    assert audits[0][1]["entity_id"] == "all"
    assert audits[0][1]["details"] == {
        "count": 7,
        "scoring_version": app.scoring.SCORING_VERSION,
    }