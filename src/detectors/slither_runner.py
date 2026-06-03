"""Slither integration for running static analysis on Solidity contracts."""

import json
import logging
import os
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from ..config import settings

logger = logging.getLogger(__name__)


@dataclass
class SlitherFinding:
    """A single finding from Slither analysis."""
    detector: str
    impact: str  # high, medium, low, informational
    confidence: str  # high, medium, low
    description: str
    contract: str
    function: str = ""
    line: int = 0
    source_mapping: dict = field(default_factory=dict)
    extra: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "detector": self.detector,
            "impact": self.impact,
            "confidence": self.confidence,
            "description": self.description,
            "contract": self.contract,
            "function": self.function,
            "line": self.line,
            "source_mapping": self.source_mapping,
        }


class SlitherRunner:
    """Runs Slither static analysis on Solidity source code."""

    # Detectors we care about most
    HIGH_PRIORITY_DETECTORS = [
        "reentrancy-eth",
        "reentrancy-no-eth",
        "reentrancy-events",
        "reentrancy-benign",
        "arbitrary-send-eth",
        "controlled-delegatecall",
        "delegatecall-loop",
        "msg-value-loop",
        "unchecked-transfer",
        "unchecked-send",
        "unchecked-lowlevel",
        "tx-origin",
        "suicidal",
        "uninitialized-state",
        "uninitialized-storage",
        "uninitialized-local",
        "write-after-write",
        "incorrect-equality",
        "incorrect-exp",
        "weak-prng",
        "shadowing-state",
        "shadowing-builtin",
        "shadowing-local",
        "void-cst",
        "constable-states",
        "constable-states",
        "external-function",
        "naming-convention",
        "pragma",
        "solc-version",
        "assembly",
        "low-level-calls",
        "block-timestamp",
        "block-members",
        "assembly-usage",
        "boolean-cst",
    ]

    def run_slither(self, source_code: str, filename: str = "Contract.sol") -> list[SlitherFinding]:
        """Run Slither on a Solidity source file."""
        with tempfile.TemporaryDirectory() as tmpdir:
            solc_path = Path(tmpdir) / filename
            solc_path.write_text(source_code)

            # Try to auto-detect and install solc version
            self._ensure_solc(source_code)

            try:
                result = subprocess.run(
                    [
                        "slither",
                        str(solc_path),
                        "--json", "-",
                        "--disable-color",
                        "--filter-paths", tmpdir,
                    ],
                    capture_output=True,
                    text=True,
                    timeout=settings.slither_timeout,
                    cwd=tmpdir,
                )

                if result.returncode not in (0, 1):
                    logger.warning(f"Slither exited with code {result.returncode}: {result.stderr}")

                if not result.stdout.strip():
                    logger.warning("Slither produced no output")
                    return []

                data = json.loads(result.stdout)
                return self._parse_findings(data)

            except subprocess.TimeoutExpired:
                logger.error(f"Slither timed out after {settings.slither_timeout}s")
                return []
            except json.JSONDecodeError as e:
                logger.error(f"Failed to parse Slither JSON: {e}")
                return []
            except FileNotFoundError:
                logger.error("Slither not found. Install with: pip install slither-analyzer")
                return []

    def _ensure_solc(self, source_code: str) -> None:
        """Ensure the correct solc version is installed."""
        import re
        pragma_match = re.search(r"pragma\s+solidity\s+[\^~>=<]*\s*([\d.]+)", source_code)
        if pragma_match:
            version = pragma_match.group(1)
            try:
                subprocess.run(
                    ["solc-select", "install", version],
                    capture_output=True, timeout=60,
                )
                subprocess.run(
                    ["solc-select", "use", version],
                    capture_output=True, timeout=10,
                )
            except Exception:
                pass  # Fall back to whatever is installed

    def _parse_findings(self, data: dict) -> list[SlitherFinding]:
        """Parse Slither JSON output into structured findings."""
        findings = []

        for detector_result in data.get("results", {}).get("detectors", []):
            detector = detector_result.get("check", "unknown")
            impact = detector_result.get("impact", "Informational").lower()
            confidence = detector_result.get("confidence", "Low").lower()
            description = detector_result.get("description", "")

            # Extract contract/function info from elements
            contract = ""
            function = ""
            line = 0
            source_mapping = {}

            for elem in detector_result.get("elements", []):
                if elem.get("type") == "contract":
                    contract = elem.get("name", "")
                elif elem.get("type") == "function":
                    function = elem.get("name", "")
                if elem.get("source_mapping"):
                    source_mapping = elem["source_mapping"]
                    lines = source_mapping.get("lines", [])
                    if lines:
                        line = lines[0]

            findings.append(SlitherFinding(
                detector=detector,
                impact=impact,
                confidence=confidence,
                description=description,
                contract=contract,
                function=function,
                line=line,
                source_mapping=source_mapping,
            ))

        return findings

    def get_findings_summary(self, findings: list[SlitherFinding]) -> dict:
        """Generate a summary of findings by severity."""
        summary = {"high": [], "medium": [], "low": [], "informational": []}
        for f in findings:
            category = f.impact if f.impact in summary else "informational"
            summary[category].append(f.to_dict())
        return {
            "total": len(findings),
            "by_impact": {k: len(v) for k, v in summary.items()},
            "findings": summary,
        }
