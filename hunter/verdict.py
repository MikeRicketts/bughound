"""Fail-closed verdict rules for single-request output-based cases."""
import hashlib
from urllib.parse import quote_plus


OUTPUT_TYPES = {"path_traversal", "idor", "sql_injection"}  # The planted secret must come back.


def payload_parts(record, field):
    return [index for index, part in enumerate(record["query"]) if part["name"] == field]


def ssrf_problem(execution, mode, prefix):
    facts = execution.get("facts") or {}
    if facts.get("canary_running") is not True:
        return f"{prefix}_CANARY_NOT_RUNNING"
    if facts.get("canary_log_error"):
        return f"{prefix}_CANARY_LOG_ERROR"
    if "canary_requests" in facts:
        records = facts["canary_requests"]
        if not isinstance(records, list):
            return f"{prefix}_CANARY_LOG_INVALID"
        if mode == "control":
            return f"{prefix}_NOT_SILENT" if records else None
        if len(records) != 1:
            return f"{prefix}_CANARY_REQUEST_COUNT"
        record = records[0]
        expected = hashlib.sha256(f"/{execution['nonce']}".encode("ascii")).hexdigest()
        if record.get("method") != "GET" or record.get("path_sha256") != expected:
            return f"{prefix}_CANARY_TOKEN_MISSING"
        if not record.get("complete") or record.get("incomplete"):
            return f"{prefix}_CANARY_INCOMPLETE"
        return None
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


def data_problem(execution, mode, prefix):
    """The manager read the victim's records before and after the requests."""
    facts = execution.get("facts") or {}
    if facts.get("app_running") is not True:
        return f"{prefix}_APP_NOT_RUNNING"
    if facts.get("data_check_error") is not False or type(facts.get("data_changed")) is not bool:
        return f"{prefix}_DATA_CHECK_FAILED"
    if mode == "attack" and not facts["data_changed"]:
        return f"{prefix}_DATA_UNCHANGED"
    if mode == "control" and facts["data_changed"]:
        return f"{prefix}_NOT_SILENT"
    return None


def execution_problem(execution, mode, round_number, all_secrets, route, field, bug_type="path_traversal", query_payload=True, check_route=True, status=200):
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
    if record.get("response_status") != status:
        return f"{prefix}_STATUS"
    output = execution.get("output") or ""
    secret = execution["secret"]
    if bug_type in OUTPUT_TYPES:
        if mode == "attack" and secret not in output:
            return f"{prefix}_SECRET_MISSING"
        # The script is the agent's, so its silence proves nothing. Trust the witness.
        if mode == "attack" and record.get("secret_in_response") is not True:
            return f"{prefix}_SECRET_NOT_IN_RESPONSE"
        if mode == "control" and record.get("secret_in_response") is not False:
            return f"{prefix}_NOT_SILENT"
    elif bug_type == "ssrf":
        problem = ssrf_problem(execution, mode, prefix)
        if problem:
            return problem
    elif bug_type == "command_injection":
        problem = command_problem(execution, mode, prefix)
        if problem:
            return problem
    elif bug_type == "data_change":
        problem = data_problem(execution, mode, prefix)
        if problem:
            return problem
    else:
        return f"{prefix}_UNSUPPORTED_BUG_TYPE"
    if mode == "control" and any(other and other in output for other in all_secrets):
        return f"{prefix}_NOT_SILENT"
    route_hash = hashlib.sha256(route.encode("utf-8")).hexdigest()
    if check_route and record.get("route") != route and record.get("route_sha256") != route_hash:
        return f"{prefix}_ROUTE_MISMATCH"
    if not query_payload:
        return None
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
    for key in ("method", "route", "route_sha256", "headers", "body_length", "body_sha256"):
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


def query_part(name, value):
    raw = f"{quote_plus(name)}={quote_plus(value)}"
    return {
        "name": name,
        "name_sha256": hashlib.sha256(name.encode("utf-8")).hexdigest(),
        "value_sha256": hashlib.sha256(value.encode("utf-8")).hexdigest(),
        "segment_sha256": hashlib.sha256(raw.encode("utf-8")).hexdigest(),
    }


def expected_header(name, value):
    return {"name": name.lower(), "value_sha256": hashlib.sha256(value.encode("utf-8")).hexdigest()}


def manifest_request_problem(execution, step, selected_query, prefix):
    record = execution["facts"]["witness_requests"][0]
    route_hash = hashlib.sha256(step["route"].encode("utf-8")).hexdigest()
    if record.get("method") != step["method"] or (
        record.get("route") != step["route"] and record.get("route_sha256") != route_hash
    ):
        return f"{prefix}_MANIFEST_REQUEST"
    if record.get("response_status") != step["response_status"] or record.get("body_length") != 0:
        return f"{prefix}_MANIFEST_REQUEST"
    if record.get("body_sha256") != hashlib.sha256(b"").hexdigest():
        return f"{prefix}_MANIFEST_REQUEST"
    expected_query = []
    for index, entry in enumerate(step["query"]):
        value = execution["payload"] if index == selected_query else entry["value"]
        expected_query.append(query_part(entry["name"], value))
    if record.get("query") != expected_query:
        return f"{prefix}_MANIFEST_QUERY"
    expected_headers = [expected_header("Host", "app:8080"), expected_header("Accept-Encoding", "identity")]
    expected_headers.extend(expected_header(item["name"], item["value"]) for item in step["headers"])
    if record.get("headers") != expected_headers:
        return f"{prefix}_MANIFEST_HEADERS"
    return None


def v2_request_problem(execution, expected, prefix, record_index=0):
    record = execution["facts"]["witness_requests"][record_index]
    for key in (
        "method", "route_sha256", "path_segments", "query", "form", "json",
        "content_type", "body_length", "body_sha256", "response_status",
    ):
        if record.get(key) != expected[key]:
            return f"{prefix}_MANIFEST_{key.upper()}"
    if record.get("headers") != expected["headers"]:
        return f"{prefix}_MANIFEST_HEADERS"
    return None


def apply_control_status(expected, case, mode):
    """The operator, never the agent, may say the harmless request gets a different status."""
    if mode == "control" and "control_status" in case:
        return {**expected, "response_status": case["control_status"]}
    return expected


def evaluate_v2_rounds(rounds, case, frozen):
    from proof_manifest import expected_request
    all_secrets = [execution["secret"] for pair in rounds for execution in (pair["attack"], pair["control"])]
    for round_number, pair in enumerate(rounds, 1):
        for mode in ("attack", "control"):
            execution = pair[mode]
            prefix = f"ROUND_{round_number}_{mode.upper()}"
            try:
                expected = apply_control_status(expected_request(frozen, execution["payload"]), case, mode)
            except (TypeError, ValueError, UnicodeError):
                return "LEAD", f"{prefix}_INVALID_REQUEST"
            problem = execution_problem(
                execution, mode, round_number, all_secrets, expected["route"], expected["field"],
                case.get("bug_type", "path_traversal"), query_payload=False, check_route=False, status=expected["response_status"],
            )
            if problem:
                return "LEAD", problem
            problem = v2_request_problem(execution, expected, prefix)
            if problem:
                return "LEAD", problem
    return "REPRODUCED", "ALL_CHECKS_PASSED"


def sequence_occurrence_problem(records, selector, expected, prefix, allowed_occurrences=None, searched=True):
    """searched is False for a payload too short to look for; the nonce is still checked."""
    allowed_occurrences = allowed_occurrences or set()
    kind = selector["kind"]
    selected_index = selector["step"]
    location = f"{kind}:{expected[selected_index]['field']}"
    found = False
    for index, record in enumerate(records):
        for match in record.get("occurrences", []):
            if (index, match["location"], match["id"], match["encoding"]) in allowed_occurrences:
                continue
            if index != selected_index:
                return f"{prefix}_FORBIDDEN_OCCURRENCE"
            if match["count"] != 1:
                return f"{prefix}_FORBIDDEN_OCCURRENCE"
            if match["location"] == location:
                if match["encoding"] != "raw":
                    return f"{prefix}_NONCANONICAL_OCCURRENCE"
                if match["id"] == "payload":
                    found = True
                continue
            if match["location"] not in {"target", "body"}:
                return f"{prefix}_FORBIDDEN_OCCURRENCE"
            if match["location"] == "target" and kind not in {"query", "path"}:
                return f"{prefix}_FORBIDDEN_OCCURRENCE"
            if match["location"] == "body" and kind not in {"form", "json"}:
                return f"{prefix}_FORBIDDEN_OCCURRENCE"
            allowed = {"raw", "url", "form"} if kind in {"query", "path", "form"} else {"raw"}
            if match["encoding"] not in allowed:
                return f"{prefix}_NONCANONICAL_OCCURRENCE"
    if searched and not found:
        return f"{prefix}_SELECTOR_PAYLOAD_MISSING"
    return None


def sequence_secret_problem(execution, mode, selector, all_secrets, prefix, later=False):
    """With later, a request after the payload's may return the secret, as when a bad value is saved and read back.

    The control sends the same requests with a harmless value and must stay silent throughout,
    so the payload is still what makes the difference.
    """
    records = execution["facts"]["witness_requests"]
    secret_hashes = {hashlib.sha256(secret.encode("utf-8")).hexdigest() for secret in all_secrets}
    if mode == "control":
        for record in records:
            if record.get("secret_in_response") is not False or secret_hashes.intersection(record.get("response_lines", [])):
                return f"{prefix}_NOT_SILENT"
        return None
    if later:
        if any(record.get("secret_in_response") is not False for record in records[:selector["step"]]):
            return f"{prefix}_SECRET_BEFORE_PAYLOAD"
        if not any(record.get("secret_in_response") is True for record in records[selector["step"]:]):
            return f"{prefix}_SECRET_NOT_IN_RESPONSE"
        return None
    for index, record in enumerate(records):
        if index == selector["step"]:
            if record.get("secret_in_response") is not True:
                return f"{prefix}_SELECTOR_SECRET_MISSING"
        elif record.get("secret_in_response") is not False:
            return f"{prefix}_SECRET_OUTSIDE_SELECTOR"
    return None


def evaluate_sequence_rounds(rounds, case, frozen):
    from proof_manifest import SHORT_PAYLOAD, expected_sequence
    selector = frozen["manifest"]["payload_selector"]
    bug_type = case.get("bug_type", "path_traversal")
    all_secrets = [execution["secret"] for pair in rounds for execution in (pair["attack"], pair["control"])]
    for round_number, pair in enumerate(rounds, 1):
        for mode in ("attack", "control"):
            execution = pair[mode]
            prefix = f"ROUND_{round_number}_{mode.upper()}"
            if execution.get("error"):
                return "LEAD", f"{prefix}_{execution['error']}"
            facts = execution.get("facts") or {}
            if facts.get("witness_log_error"):
                return "LEAD", f"{prefix}_WITNESS_LOG_ERROR"
            records = facts.get("witness_requests")
            try:
                expected = expected_sequence(frozen, execution["payload"])
                expected[selector["step"]] = apply_control_status(expected[selector["step"]], case, mode)
            except (TypeError, ValueError, UnicodeError):
                return "LEAD", f"{prefix}_INVALID_REQUEST"
            if not isinstance(records, list) or len(records) != len(expected):
                return "LEAD", f"{prefix}_REQUEST_COUNT"
            for index, record in enumerate(records):
                if not record.get("complete") or record.get("incomplete"):
                    return "LEAD", f"{prefix}_INCOMPLETE_REQUEST"
                problem = v2_request_problem(execution, expected[index], prefix, index)
                if problem:
                    return "LEAD", problem
            problem = sequence_occurrence_problem(
                records, selector, expected, prefix, searched=len(execution["payload"].encode("utf-8")) >= SHORT_PAYLOAD)
            if problem:
                return "LEAD", problem
            if mode == "control":
                problem = sequence_secret_problem(execution, mode, selector, all_secrets, prefix)
                if problem:
                    return "LEAD", problem
            output = execution.get("output") or ""
            if bug_type in OUTPUT_TYPES:
                if mode == "attack":
                    if execution["secret"] not in output:
                        return "LEAD", f"{prefix}_SECRET_MISSING"
                    problem = sequence_secret_problem(execution, mode, selector, all_secrets, prefix, later=True)
                    if problem:
                        return "LEAD", problem
            elif bug_type == "ssrf":
                problem = ssrf_problem(execution, mode, prefix)
                if problem:
                    return "LEAD", problem
            elif bug_type == "command_injection":
                problem = command_problem(execution, mode, prefix)
                if problem:
                    return "LEAD", problem
            elif bug_type == "data_change":
                problem = data_problem(execution, mode, prefix)
                if problem:
                    return "LEAD", problem
            else:
                return "LEAD", f"{prefix}_UNSUPPORTED_BUG_TYPE"
            if mode == "control" and any(secret and secret in output for secret in all_secrets):
                return "LEAD", f"{prefix}_NOT_SILENT"
    return "REPRODUCED", "ALL_CHECKS_PASSED"


def evaluate_manifest_rounds(rounds, case, frozen):
    if frozen.get("executor") == "python-auth-sequence-v1":
        from auth_proof import evaluate_auth_rounds
        return evaluate_auth_rounds(rounds, case, frozen)
    if frozen.get("executor") == "python-sequence-v1":
        return evaluate_sequence_rounds(rounds, case, frozen)
    if frozen.get("executor") == "python-single-request-v2":
        return evaluate_v2_rounds(rounds, case, frozen)
    step = frozen["manifest"]["steps"][0]
    route = step["route"]
    field = step["query"][frozen["manifest"]["payload_selector"]["query"]]["name"]
    selected_query = frozen["manifest"]["payload_selector"]["query"]
    bug_type = case.get("bug_type", "path_traversal")
    all_secrets = [execution["secret"] for pair in rounds for execution in (pair["attack"], pair["control"])]
    for round_number, pair in enumerate(rounds, 1):
        for mode in ("attack", "control"):
            execution = pair[mode]
            prefix = f"ROUND_{round_number}_{mode.upper()}"
            problem = execution_problem(execution, mode, round_number, all_secrets, route, field, bug_type)
            if problem:
                return "LEAD", problem
            problem = manifest_request_problem(execution, step, selected_query, prefix)
            if problem:
                return "LEAD", problem
        if not raw_requests_match(pair["attack"], pair["control"], field):
            return "LEAD", f"ROUND_{round_number}_REQUEST_MISMATCH"
    return "REPRODUCED", "ALL_CHECKS_PASSED"
