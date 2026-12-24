"""Two rounds, with a newly prepared target set and tokens for every execution."""
import secrets

from verdict import evaluate_rounds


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
            if observation.get("error"):
                return "LEAD", f"ROUND_{round_number}_{mode.upper()}_{observation['error']}"
            pair[mode] = observation
        rounds.append(pair)
    return evaluate_rounds(rounds, route, field, case.get("bug_type", "path_traversal"))
