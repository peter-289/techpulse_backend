from app.modules.scanning.domain.ports import ScannerReport
from app.modules.scanning.domain.scan_job import ScanJob
from app.modules.software_management.domain.exceptions import ArtifactIntegrityError


class StrictReportVerifier:
    """Baseline verifier for fake/in-process reports.

    The production signed-report verifier is deliberately a separate adapter.
    ETag pins the quarantine read; report identity is bound to the relayed
    SHA-256 and size rather than trusting a scanner ETag.
    """

    def verify(self, report: ScannerReport, job: ScanJob) -> None:
        if report.job_id != job.scanner_job_id:
            raise ArtifactIntegrityError("Scanner report job mismatch.")
        if report.submission_id != job.artifact_id:
            raise ArtifactIntegrityError("Scanner report submission mismatch.")
        if report.sha256.lower() != job.expected_sha256.lower():
            raise ArtifactIntegrityError("Scanner report checksum mismatch.")
        expected_size = job.relayed_size or job.expected_size
        if report.size is not None and report.size != expected_size:
            raise ArtifactIntegrityError("Scanner report size mismatch.")
        if not 0 <= report.risk_score <= 100:
            raise ArtifactIntegrityError("Scanner report risk score is invalid.")
