from dataclasses import asdict, dataclass


SEVERITIES = ("critical", "high", "medium", "low", "info")


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: str
    message: str
    file: str
    line: int
    engine: str = "pipelinesentinel"
    confidence: int | None = None

    def __post_init__(self) -> None:
        if self.severity not in SEVERITIES:
            raise ValueError(f"Unsupported severity: {self.severity}")
        if self.line < 1:
            raise ValueError("Finding line numbers must be positive")
        if self.confidence is not None and not 0 <= self.confidence <= 100:
            raise ValueError("Finding confidence must be between 0 and 100")

    def to_dict(self) -> dict[str, str | int]:
        finding = asdict(self)
        if self.confidence is None:
            finding.pop("confidence")
        return finding
