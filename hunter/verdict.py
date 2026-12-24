"""Fail-closed verdict rules for single-request output-based cases."""
import hashlib


def payload_parts(record, field):
    return [index for index, part in enumerate(record["query"]) if part["name"] == field]


def ssrf_problem(execution, mode, prefix):
    facts = execution.get("facts") or {}
    if facts.get("canary_running") is not True:
        return f"{prefix}_CANARY_NOT_RUNNING"
    log = facts.get("canary_log")
    if not isinstance(log, str):
        return f"{prefix}_CANARY_LOG_INVALID"
    lines = log.splitlines()
    if mode == "control":
        return f"{prefix}_NOT_SILENT" if lines else None
    expected = f"CANARY path=/{execution['nonce']}"
    if expected not in lines:
        return f"{prefix}_CANARY_TOKEN_MISSING"
    if lines != [expected]:
        return f"{prefix}_CANARY_REQUEST_COUNT"
    return None


def command_problem(execution, mode, prefix):
    facts = execution.get("facts") or {}
    if facts.get("app_running") is not True:
        return f"{prefix}_APP_NOT_RUNNING"
    if facts.get("proof_file_error"):
        return f"{prefix}_PROOF_FILE_CHECK_FAILED"
    if facts.get("proof_file_nonce") != execution.get("nonce"):
        return f"{prefix}_PROOF_FILE_NONCE_MISMATCH"
    exists = facts.get("proof_file_exists")
    if type(exists) is not bool:
        return f"{prefix}_PROOF_FILE_CHECK_FAILED"
    if mode == "attack" and not exists:
        return f"{prefix}_PROOF_FILE_MISSING"
    if mode == "control" and exists:
        return f"{prefix}_NOT_SILENT"
    return None


def execution_problem(execution, mode, round_number, all_secrets, route, field, bug_type="path_traversal"):
    prefix = f"ROUND_{round_number}_{mode.upper()}"
    error = execution.get("error")
    if error:
        return f"{prefix}_{error}"
    facts = execution.get("facts") or {}
    if facts.get("witness_log_error"):
        return f"{prefix}_WITNESS_LOG_ERROR"
    records = facts.get("witness_requests")
    if not isinstance(records, list) or len(records) != 1:
        return f"{prefix}_REQUEST_COUNT"
    record = records[0]
    if not record.get("complete") or record.get("incomplete"):
        return f"{prefix}_INCOMPLETE_REQUEST"
    if record.get("response_status") != 200:
        return f"{prefix}_STATUS"
    output = execution.get("output") or ""
    secret = execution["secret"]
    if bug_type in {"path_traversal", "idor"}:
        if mode == "attack" and secret not in output:
            return f"{prefix}_SECRET_MISSING"
    elif bug_type == "ssrf":
        problem = ssrf_problem(execution, mode, prefix)
        if problem:
            return problem
    elif bug_type == "command_injection":
        problem = command_problem(execution, mode, prefix)
        if problem:
            return problem
    else:
        return f"{prefix}_UNSUPPORTED_BUG_TYPE"
    if mode == "control" and any(other and other in output for other in all_secrets):
        return f"{prefix}_NOT_SILENT"
    if record.get("route") != route:
        return f"{prefix}_ROUTE_MISMATCH"
    indexes = payload_parts(record, field)
    if len(indexes) != 1:
        return f"{prefix}_PAYLOAD_FIELD_COUNT"
    expected_hash = hashlib.sha256(execution["payload"].encode("utf-8")).hexdigest()
    if record["query"][indexes[0]]["value_sha256"] != expected_hash:
        return f"{prefix}_PAYLOAD_MISMATCH"
    return None


def raw_requests_match(attack, control, field):
    first = attack["facts"]["witness_requests"][0]
    second = control["facts"]["witness_requests"][0]
    for key in ("method", "route", "headers", "body_length", "body_sha256"):
        if first.get(key) != second.get(key):
            return False
    first_indexes = payload_parts(first, field)
    second_indexes = payload_parts(second, field)
    if first_indexes != second_indexes or len(first_indexes) != 1:
        return False
    payload_index = first_indexes[0]
    first_raw = [part["segment_sha256"] for index, part in enumerate(first["query"]) if index != payload_index]
    second_raw = [part["segment_sha256"] for index, part in enumerate(second["query"]) if index != payload_index]
    return first_raw == second_raw


def evaluate_rounds(rounds, route, field, bug_type="path_traversal"):
    all_secrets = [execution["secret"] for pair in rounds for execution in (pair["attack"], pair["control"])]
    for round_number, pair in enumerate(rounds, 1):
        for mode in ("attack", "control"):
            problem = execution_problem(pair[mode], mode, round_number, all_secrets, route, field, bug_type)
            if problem:
                return "LEAD", problem
        if not raw_requests_match(pair["attack"], pair["control"], field):
            return "LEAD", f"ROUND_{round_number}_REQUEST_MISMATCH"
    return "REPRODUCED", "ALL_CHECKS_PASSED"
