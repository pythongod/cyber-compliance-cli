from __future__ import annotations

from typing import Any, Dict, List


class DiffInputError(ValueError):
    """Raised when an assessment cannot be compared."""


def _frameworks_map(assessment: Dict[str, Any], label: str) -> Dict[str, Any]:
    if not isinstance(assessment, dict):
        raise DiffInputError(f"{label} assessment must be a JSON object")
    frameworks = assessment.get("frameworks", {})
    if frameworks is None:
        return {}
    if not isinstance(frameworks, dict):
        raise DiffInputError(f"{label} assessment 'frameworks' must be an object")
    return frameworks


def _statuses_map(frameworks: Dict[str, Any], framework: str) -> Dict[str, Any]:
    entry = frameworks.get(framework, {})
    if not isinstance(entry, dict):
        return {}
    statuses = entry.get("statuses", {})
    if not isinstance(statuses, dict):
        return {}
    return statuses


def _status_of(assessment_frameworks: Dict[str, Any], framework: str, control: str) -> str:
    return str(_statuses_map(assessment_frameworks, framework).get(control, "missing")).lower()


def compare_assessments(old: Dict[str, Any], new: Dict[str, Any]) -> Dict[str, Any]:
    old_frameworks = _frameworks_map(old, "Baseline")
    new_frameworks = _frameworks_map(new, "Current")
    frameworks = sorted(set(old_frameworks.keys()) | set(new_frameworks.keys()))
    improved: List[Dict[str, str]] = []
    regressed: List[Dict[str, str]] = []
    unchanged = 0

    rank = {"missing": 0, "partial": 1, "implemented": 2}

    for fw in frameworks:
        old_controls = set(_statuses_map(old_frameworks, fw).keys())
        new_controls = set(_statuses_map(new_frameworks, fw).keys())
        controls = sorted(old_controls | new_controls)

        for c in controls:
            s_old = _status_of(old_frameworks, fw, c)
            s_new = _status_of(new_frameworks, fw, c)
            if rank.get(s_new, -1) > rank.get(s_old, -1):
                improved.append({"framework": fw, "control": c, "from": s_old, "to": s_new})
            elif rank.get(s_new, -1) < rank.get(s_old, -1):
                regressed.append({"framework": fw, "control": c, "from": s_old, "to": s_new})
            else:
                unchanged += 1

    return {
        "frameworks": frameworks,
        "improved": improved,
        "regressed": regressed,
        "unchanged_count": unchanged,
    }
