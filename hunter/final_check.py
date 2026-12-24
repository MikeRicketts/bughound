"""Two rounds, with a newly prepared target set and tokens for every execution."""
import hashlib
import secrets

from proof_manifest import arm_config, canonical
from verdict import evaluate_manifest_rounds, evaluate_rounds


def finalization_problem(execution, frozen, case, mode):
    facts = execution.get("facts") or {}
    if facts.get("finalization_error"):
        return "FINALIZATION_FAILED"
    if facts.get("witness_log_error") or facts.get("canary_log_error"):
        return "EVIDENCE_LOG_ERROR"
    if facts.get("witness_sealed") is not True or facts.get("canary_sealed") is not True:
        return "EVIDENCE_NOT_SEALED"
    if facts.get("witness_ack_valid") is not True or facts.get("canary_ack_valid") is not True:
        return "EVIDENCE_ACK_MISMATCH"
    if facts.get("app_stopped") is not True:
        return "APP_NOT_STOPPED"
    if facts.get("witness_armed") is not True:
        return "WITNESS_NOT_ARMED"
    config = arm_config(frozen, case, mode, execution["payload"], execution.get("nonce"))
    expected = hashlib.sha256(canonical(config)).hexdigest()
    if facts.get("witness_config_sha256") != expected:
        return "ARM_CONFIG_MISMATCH"
    return None


def perform_final(manager, case, frozen, route, field, token_factory=None):
    token_factory = token_factory or secrets.token_hex
    used_tokens = set()
    rounds = []
    for round_number in (1, 2):
        pair = {}
        for mode in ("attack", "control"):
            secret = token_factory(32)
            nonce = token_factory(32)
            if secret in used_tokens or nonce in used_tokens or secret == nonce:
                return "LEAD", "TOKEN_REUSE"
            used_tokens.update((secret, nonce))
            template = frozen["payload"] if mode == "attack" else case["control_payload"]
            payload = template.replace("{nonce}", nonce)
            try:
                observation = manager(case["case_id"], secret, nonce, payload, mode)
            except Exception:
                return "LEAD", f"ROUND_{round_number}_{mode.upper()}_MANAGER_ERROR"
            observation = dict(observation)
            observation["secret"] = secret
            observation["nonce"] = nonce
            observation["payload"] = payload
            if not observation.get("error"):
                finalization_error = finalization_problem(observation, frozen, case, mode)
                if finalization_error:
                    observation["error"] = finalization_error
            if observation.get("error"):
                return "LEAD", f"ROUND_{round_number}_{mode.upper()}_{observation['error']}"
            pair[mode] = observation
        rounds.append(pair)
    if frozen.get("schema") == 2:
        return evaluate_manifest_rounds(rounds, case, frozen)
    return evaluate_rounds(rounds, route, field, case.get("bug_type", "path_traversal"))
