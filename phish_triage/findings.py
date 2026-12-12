"""The Finding record that every detector returns."""

from dataclasses import dataclass


@dataclass(frozen=True)
class Finding:
    rule: str      # stable id, used to look up the weight in scoring.WEIGHTS
    category: str  # header, url, attachment or content
    detail: str    # plain-English reason shown in the report
