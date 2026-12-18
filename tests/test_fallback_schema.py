from vision_mcp.schemas import TriageReport


def test_offline_fallback_triage_report_matches_schema() -> None:
    report = TriageReport.model_validate(
        {
            "risk_level": "medium",
            "summary": "Offline heuristic triage using bounding-box metadata only; OCR ignored.",
            "hashes_reviewed": ["a" * 64],
        }
    )
    assert report.risk_level == "medium"
    assert report.hashes_reviewed == ["a" * 64]