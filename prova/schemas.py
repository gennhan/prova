"""Five core PROVA JSON Schemas and pure-Python stdlib JSON Schema validator."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

PROVA_DIR_NAME = ".prova"
SCHEMAS_DIR_NAME = "schemas"


class SchemaValidationError(Exception):
    """Raised when a JSON document fails schema validation."""


CORE_SCHEMAS: dict[str, dict[str, Any]] = {
    "charter.schema.json": {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "title": "PROVA Project Charter",
        "type": "object",
        "required": [
            "schema_version",
            "project_name",
            "business_goal",
            "risk_level",
            "mode",
            "baseline",
            "stop_criteria",
            "preflight_checklist",
        ],
        "properties": {
            "schema_version": {"type": "string"},
            "project_name": {"type": "string"},
            "business_goal": {"type": "string"},
            "risk_level": {"type": "string", "enum": ["LOW", "MEDIUM", "HIGH"]},
            "mode": {"type": "string", "enum": ["LITE", "FULL"]},
            "baseline": {"type": "object"},
            "stop_criteria": {
                "type": "array",
                "minItems": 1,
                "items": {"type": "string"},
            },
            "preflight_checklist": {
                "type": "array",
                "minItems": 10,
                "items": {
                    "type": "object",
                    "required": ["id", "criterion", "passed"],
                    "properties": {
                        "id": {"type": "integer", "minimum": 1},
                        "criterion": {"type": "string"},
                        "passed": {"type": "boolean"},
                        "evidence": {"type": "string"},
                    },
                    "additionalProperties": False,
                },
            },
            "owner": {"type": "string"},
        },
        "additionalProperties": False,
    },
    "business_rules.schema.json": {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "title": "PROVA Business Rules SSOT",
        "type": "object",
        "required": ["schema_version", "rules"],
        "properties": {
            "schema_version": {"type": "string"},
            "rules": {
                "type": "array",
                "minItems": 1,
                "items": {
                    "type": "object",
                    "required": [
                        "rule_id",
                        "description",
                        "truth_status",
                        "formula_or_invariant",
                    ],
                    "properties": {
                        "rule_id": {"type": "string"},
                        "description": {"type": "string"},
                        "truth_status": {
                            "type": "string",
                            "enum": ["FACT", "ASSUMPTION", "UNAPPROVED"],
                        },
                        "formula_or_invariant": {"type": "string"},
                        "approved_by_sig": {"type": ["string", "null"]},
                    },
                    "additionalProperties": False,
                },
            },
        },
        "additionalProperties": False,
    },
    "plan.schema.json": {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "title": "PROVA Execution DAG Plan",
        "type": "object",
        "required": ["schema_version", "plan_id", "tasks"],
        "properties": {
            "schema_version": {"type": "string"},
            "plan_id": {"type": "string"},
            "tasks": {
                "type": "array",
                "minItems": 1,
                "items": {
                    "type": "object",
                    "required": [
                        "task_id",
                        "depends_on",
                        "file_ownership",
                        "touched_zones",
                        "regression_targets",
                        "acceptance_criteria",
                    ],
                    "properties": {
                        "task_id": {"type": "string"},
                        "depends_on": {
                            "type": "array",
                            "items": {"type": "string"},
                        },
                        "file_ownership": {
                            "type": "array",
                            "minItems": 1,
                            "items": {"type": "string"},
                        },
                        "touched_zones": {
                            "type": "array",
                            "minItems": 1,
                            "items": {"type": "string", "enum": ["A", "B", "C"]},
                        },
                        "regression_targets": {
                            "type": "array",
                            "items": {"type": "string"},
                        },
                        "acceptance_criteria": {
                            "type": "array",
                            "minItems": 1,
                            "items": {"type": "string"},
                        },
                    },
                    "additionalProperties": False,
                },
            },
        },
        "additionalProperties": False,
    },
    "audit_report.schema.json": {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "title": "PROVA Blind Audit Report",
        "type": "object",
        "required": ["schema_version", "auditor_id", "diff_sha256", "findings", "verdict"],
        "properties": {
            "schema_version": {"type": "string"},
            "auditor_id": {"type": "string"},
            "diff_sha256": {"type": "string"},
            "findings": {
                "type": "array",
                "items": {
                    "type": "object",
                    "required": ["severity", "category", "description"],
                    "properties": {
                        "severity": {
                            "type": "string",
                            "enum": ["CRITICAL", "HIGH", "MEDIUM", "LOW"],
                        },
                        "category": {
                            "type": "string",
                            "enum": [
                                "LOGIC",
                                "AUTHZ",
                                "SECURITY",
                                "DATA_RISK",
                                "FAKE_DATA",
                                "DRIFT",
                            ],
                        },
                        "description": {"type": "string"},
                        "file": {"type": "string"},
                        "line": {"type": "integer", "minimum": 1},
                    },
                    "additionalProperties": False,
                },
            },
            "verdict": {"type": "string", "enum": ["PASS", "BLOCK"]},
        },
        "additionalProperties": False,
    },
    "evidence_bundle.schema.json": {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "title": "PROVA Chained Evidence Bundle",
        "type": "object",
        "required": [
            "schema_version",
            "run_id",
            "timestamp_utc",
            "prev_bundle_sha256",
            "git_snapshot",
            "module_hashes",
            "t1_result",
            "t2_result",
            "t3_live_result",
            "verdict",
            "bundle_sha256",
        ],
        "properties": {
            "schema_version": {"type": "string"},
            "run_id": {"type": "string"},
            "timestamp_utc": {"type": "string"},
            "pack": {"type": "string"},
            "prev_bundle_sha256": {"type": "string"},
            "git_snapshot": {"type": "object"},
            "module_hashes": {"type": "object"},
            "t1_result": {"type": "object"},
            "t2_result": {"type": "object"},
            "t3_live_result": {"type": "object"},
            "verdict": {"type": "string", "enum": ["PASS", "FAIL"]},
            "bundle_sha256": {"type": "string"},
        },
        "additionalProperties": True,
    },
}


def _matches_type(value: Any, expected_type: str) -> bool:
    if expected_type == "object":
        return isinstance(value, dict)
    if expected_type == "array":
        return isinstance(value, list)
    if expected_type == "string":
        return isinstance(value, str)
    if expected_type == "boolean":
        return isinstance(value, bool)
    if expected_type == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if expected_type == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    if expected_type == "null":
        return value is None
    return False


def _enum_contains(enum_values: list[Any], value: Any) -> bool:
    for item in enum_values:
        if type(item) is type(value) and item == value:
            return True
    return False


def validate_json_schema(data: Any, schema: dict[str, Any], path: str = "$") -> list[str]:
    """Validate `data` against a JSON Schema subset using pure Python stdlib.

    Supports: `type`, `required`, `properties`, `enum`, `items`, `minItems`,
    `minimum`, and `additionalProperties`. Returns a list of validation errors.
    """
    errors: list[str] = []
    if not isinstance(schema, dict):
        return [f"{path}: schema itself must be a JSON object"]

    # 1. type check
    if "type" in schema:
        expected = schema["type"]
        allowed_types = [expected] if isinstance(expected, str) else list(expected)
        if not any(_matches_type(data, t) for t in allowed_types):
            errors.append(
                f"{path}: expected type {'|'.join(allowed_types)}, got {type(data).__name__}"
            )
            return errors

    # 2. enum check
    if "enum" in schema:
        enum_vals = schema["enum"]
        if not _enum_contains(enum_vals, data):
            errors.append(f"{path}: value {data!r} is not in enum {enum_vals!r}")

    # 3. minimum check (numeric)
    if "minimum" in schema and isinstance(data, (int, float)) and not isinstance(data, bool):
        if data < schema["minimum"]:
            errors.append(f"{path}: value {data} is less than minimum {schema['minimum']}")

    # 4. object checks: required, properties, additionalProperties
    if isinstance(data, dict):
        required = schema.get("required", [])
        for req_key in required:
            if req_key not in data:
                errors.append(f"{path}: missing required property '{req_key}'")

        properties = schema.get("properties", {})
        for key, prop_schema in properties.items():
            if key in data:
                errors.extend(validate_json_schema(data[key], prop_schema, f"{path}.{key}"))

        if "additionalProperties" in schema:
            add_props = schema["additionalProperties"]
            for key, val in data.items():
                if key in properties:
                    continue
                if add_props is False:
                    errors.append(f"{path}: unexpected additional property '{key}'")
                elif isinstance(add_props, dict):
                    errors.extend(validate_json_schema(val, add_props, f"{path}.{key}"))

    # 5. array checks: minItems, items
    if isinstance(data, list):
        if "minItems" in schema and len(data) < schema["minItems"]:
            errors.append(
                f"{path}: array length {len(data)} is less than minItems {schema['minItems']}"
            )
        if "items" in schema and isinstance(schema["items"], dict):
            item_schema = schema["items"]
            for idx, item in enumerate(data):
                errors.extend(validate_json_schema(item, item_schema, f"{path}[{idx}]"))

    return errors


def write_core_schemas(project_root: Path, force: bool = False) -> list[str]:
    """Write all 5 core JSON Schemas to `.prova/schemas/`."""
    sdir = project_root / PROVA_DIR_NAME / SCHEMAS_DIR_NAME
    sdir.mkdir(parents=True, exist_ok=True)
    created: list[str] = []

    for filename, schema_obj in CORE_SCHEMAS.items():
        target = sdir / filename
        if force or not target.exists():
            target.write_text(
                json.dumps(schema_obj, indent=2, ensure_ascii=False) + "\n",
                encoding="utf-8",
            )
            created.append(f".prova/{SCHEMAS_DIR_NAME}/{filename}")
    return created


def load_schema(project_root: Path, schema_filename: str) -> dict[str, Any]:
    """Load one of the 5 core schemas from `.prova/schemas/`."""
    path = project_root / PROVA_DIR_NAME / SCHEMAS_DIR_NAME / schema_filename
    if not path.is_file():
        raise SchemaValidationError(f"Missing schema file: {path}")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise SchemaValidationError(f"Corrupted schema file {path}: {exc}") from exc
    if not isinstance(data, dict) or data.get("type") != "object":
        raise SchemaValidationError(f"Invalid JSON Schema object in {path}")
    return data


def verify_core_schemas(project_root: Path) -> dict[str, Any]:
    """Check that all 5/5 core JSON Schemas exist and are structurally valid."""
    results: dict[str, str] = {}
    passed = 0
    for filename in CORE_SCHEMAS:
        try:
            schema = load_schema(project_root, filename)
            if "properties" not in schema or "required" not in schema:
                results[filename] = "INVALID: missing properties/required"
            else:
                results[filename] = "PASS"
                passed += 1
        except SchemaValidationError as exc:
            results[filename] = f"FAIL: {exc}"
    return {
        "passed": passed,
        "total": len(CORE_SCHEMAS),
        "all_valid": passed == len(CORE_SCHEMAS),
        "details": results,
    }
