#!/usr/bin/env python3
"""Repeat one user's ordinary requests as somebody else, and see what comes back.

    ./setup/use-real-keys.sh
    python3 setup/replay.py SNAPSHOT NAME [RESULT_FOLDER]
    ./setup/use-real-keys.sh off

NAME is an app that setup/auto_setup.py prepared in runs/apps. A cheap model writes one ordinary request
for every address (hunter/listing.py). The rest is plain code on fresh copies without a network:

1. Both users do everything once, each with their own records. Every text they save has a mark of its own.
2. The other user and a visitor open every page about the first user's records. A mark that shows up there was private.
3. They also send every request that changes something, and the first user looks whether anything is different.
4. A user's own request is sent with a single ID of somebody else in it.
5. After signing out or changing the password, the old sign-in is tried again.
6. Everything that stood out is repeated on a fresh copy with only the requests that it needs.

What is left goes into RESULT_FOLDER/findings.json like the leads of a reader. It is not a proof: the
second opinion still decides whether the app means it that way, and proves it.
"""
import json
from pathlib import Path
import re
import subprocess
import sys

import auto_setup
import build_app
import second_opinion

sys.path.insert(0, str(auto_setup.ROOT / "hunter"))
import report

SECONDS, SIZE = 900, 24_000_000  # For one copy, which gets up to thousands of requests.
MAX_SENT, MAX_PAGES, OWN_PAGES = 1500, 30, 10  # Requests in one copy after the two users' own, and pages to look at after each change.
MANY_COPIES, FEW_PAGES = 12, 8  # An app with hundreds of addresses gets fewer pages after each change instead of an hour of copies.
MAX_ENDINGS, MAX_BREAKS, MAX_PROBES, MAX_FINDINGS = 8, 8, 8, 12  # Each finding is checked by the expensive model.
SOON, LATER = .4, 1  # Seconds for work that the app does after its answer.
SENT = ("method", "path", "json", "form", "files", "headers")
NAME = re.compile(r"\$\{(\w+?)_(OWNER|ME)\}")
PUBLIC = re.compile(r"PUBLIC\w*_OWNER\b")  # How the list names a record that everybody may read.
SHARES = re.compile(r"(?i)shar|member|invit|public|publish|visib|collab|access|join|role|group|perm|team|owner|grant|follow|friend|user")
WHO = {"visitor": "A visitor without an account", "A": "Another user"}


class ReplayError(Exception):
    pass


def good(answer):
    return 200 <= answer.get("status", 0) < 400


def same(one, other):
    return (one.get("status"), one.get("hash")) == (other.get("status"), other.get("hash"))


def sign_in(accounts):
    """The headers with which the setup itself opens user B's page, written for whoever sends them. Asked for these, the model went in circles."""
    found = next((check["headers"] for check in accounts["checks"] if check.get("secret") and check.get("headers")), {})
    return json.loads(re.sub(r"_B\}", "_ME}", json.dumps(found)))


class Replay:
    def __init__(self, accounts, listing, answers=second_opinion.answers):
        self.accounts, self.answers = accounts, answers
        self.steps, self.logins, self.endings, self.addresses = [{**step, "public": True} if step.get("public") or PUBLIC.search(" ".join([step["path"], *step.get("save", {})])) else step for step in listing["steps"]], listing["logins"], listing.get("endings", []), listing.get("addresses", [])
        self.sent = self.copies = self.lost = 0
        self.works = set(range(len(self.steps)))  # Until they were tried.
        self.sort()
        self.most = MAX_PAGES
        self.breaks, self.shares = [], []
        self.usual, self.secret = sign_in(accounts), {name.removesuffix("_B") for name in accounts.get("other", [])}

    def sort(self):
        changes = [step.get("method", "GET") != "GET" or bool(step.get("changes")) for step in self.steps]
        self.reads = [i for i, change in enumerate(changes) if not change]
        self.writes = [i for i, change in enumerate(changes) if change]

    def settle(self):
        """A request that ends the user's own sign-in, such as a new API key, spoils all that follow. Find those by trying, and put them last."""
        checks = {"": next(({"path": check["path"], "headers": check["headers"]} for check in self.accounts["checks"] if check.get("secret") and check.get("headers")), None)}
        for step in self.steps:
            if step.get("login") and step.get("method", "GET") == "GET" and "${" not in step["path"]:
                checks.setdefault(step["login"], {"path": step["path"], "headers": {name: value.replace("_ME}", "_B}") for name, value in self.logins.get(step["login"], self.usual).items()}})
        checks = {kind: check for kind, check in checks.items() if check}
        for _ in range(MAX_BREAKS if checks else 0):
            named = [(("start", kind), check) for kind, check in checks.items()]
            for i, step in enumerate(self.steps):
                if not step.get("last"):
                    named += [(i, self.made(i, "B", "B", "B", saves=True)), *(((i, kind), check) for kind, check in checks.items() if i in self.writes)]
            got = self.ask(named)
            works = [kind for kind in checks if got[("start", kind)].get("status") == 200]
            broken = next((i for i in self.writes if i in got and any(got[(i, kind)].get("status") != 200 for kind in works)), None)
            if broken is None:
                return
            self.breaks.append(self.title(broken))
            self.put_last(broken, breaks=True)

    def maybe(self, step, *values):
        """These only make the rest better, so a copy that stops here does not end everything."""
        try:
            return step(*values)
        except ReplayError as error:
            print(f"The replay goes on without one check: {str(error).strip().splitlines()[-1][:200]}", file=sys.stderr)
            return None

    def put_last(self, i, **marks):
        """Out of the story, but others still try it."""
        self.steps.append({**self.steps.pop(i), "last": True, **marks})
        self.sort()

    def sharing(self, hits):
        """The step with which user B shares a record on purpose, or None. A page that showed nothing of B then has older texts, while a leak shows each text once it is saved. It also has to look like sharing, or a leak that needs another step first would be missed."""
        probes = [self.made(hit["step"], "A" if hit["own"] else "B", "A" if hit["who"] == "A" else None, "Q") for hit in sorted(hits, key=lambda hit: -len(hit["marks"])) if not hit["own"] or not self.ids(hit["step"])]
        probes = probes[::-(-len(probes) // MAX_PROBES) or 1]  # From pages with many of B's texts to pages with one.
        named, seen = [], [None] * len(probes)
        for i, step in enumerate(self.steps):
            if probes and not step.get("last"):
                named += [(i, self.made(i, "B", "B", "B", saves=True)), *(((i, n), probe) for n, probe in enumerate(probes) if i in self.writes)]
        got = self.ask(named) if named else {}
        for i in self.writes:
            for n in range(len(probes)) if i in got else ():
                if "status" not in got[(i, n)]:  # The record has no ID yet.
                    continue
                marks = set(self.private(got[(i, n)]))
                if seen[n] == set() and any(mark < i for mark in marks) and self.may_share(i):
                    return i
                seen[n] = marks | (seen[n] or set())
        return None

    def may_share(self, i):
        step = self.steps[i]
        fields = [body for body in (step.get("json"), step.get("form")) if isinstance(body, dict)]
        return bool(SHARES.search(" ".join([NAME.sub("", step["path"]), *(field for body in fields for field in body)])))

    # The requests.

    def title(self, i):
        return f"{self.steps[i].get('method', 'GET')} {NAME.sub(lambda name: '{' + name[1] + '}', self.steps[i]['path'])}"

    def ids(self, i):
        """The names of records in a request."""
        return sorted({name for name, whose in NAME.findall(json.dumps({key: self.steps[i].get(key) for key in ("path", "json", "form")})) if whose == "OWNER"})

    def made(self, i, owner, actor, letter, saves=False, only=None):
        """Step i about the records of owner, sent by actor. No actor is a visitor. With only, this one ID is the owner's, and the rest is the actor's."""
        step, rest = self.steps[i], actor if only else owner
        out = {key: value for key, value in step.items() if key in SENT or (saves and key == "wait")}
        out["headers"] = {**{key: value for key, value in step.get("headers", {}).items() if actor or key.lower() not in ("cookie", "authorization")}, **(self.logins.get(step["login"], self.usual) if actor and step.get("login") else {})}
        text = json.dumps(out).replace("{letter}", rest).replace("{text}", f"mk{letter}{i:03}z").replace("{password_me}", "{password_%s}" % actor.lower() if actor else "none")
        out = json.loads(NAME.sub(lambda name: "none" if name[2] == "ME" and not actor and name[1] in self.secret else  # A visitor has no sign-in in the address either.
                                  "${%s_%s}" % (name[1], (actor or "A") if name[2] == "ME" else owner if only in (None, name[1]) else rest), text))
        if saves and step.get("save"):
            out["save"] = {re.sub(r"_(OWNER|ME)$", f"_{owner}", name): place for name, place in step["save"].items()}
        return out

    def story(self):
        """Both users do everything once with their own records. Only deleting waits."""
        return [(("own", user, i), self.made(i, user, user, user, saves=True)) for user in "BA" for i, step in enumerate(self.steps) if not step.get("last")]

    def ask(self, named):
        """named is a list of (name, request). Each call gets a fresh copy."""
        result = self.answers(self.accounts, [request for _, request in named], compare=True, seconds=SECONDS, size=SIZE)
        self.sent += len(named)
        self.copies += 1
        if not result["ok"]:
            raise ReplayError(result["text"][-1500:])
        return {name: json.loads(line) for (name, _), line in zip(named, result["text"].splitlines())}

    def private(self, answer):
        """The steps with which B saved a text that is in this answer, without what is public on purpose."""
        found = {int(mark[3:6]) for mark in answer.get("marks", []) if mark.startswith("mkb")}
        return sorted(i for i in found if i < len(self.steps) and not self.steps[i].get("public"))

    # What stands out.

    def look(self):
        """Every page about B's records, opened by everybody. Returns what stood out."""
        got, each = {}, MAX_SENT // 4
        for start in range(0, max(1, len(self.reads)), each):
            named = self.story()
            for i in self.reads[start:start + each]:
                named += [(("B", i), self.made(i, "B", "B", "Q")), (("A", i), self.made(i, "B", "A", "Q")), (("visitor", i), self.made(i, "B", None, "Q")), (("own page", i), self.made(i, "A", "A", "Q"))]
            got = {**self.ask(named), **got}
        first = {i: got[("own", "B", i)] for i, step in enumerate(self.steps) if not step.get("last")}
        self.works = {i for i, answer in first.items() if good(answer)}
        self.failed = [(self.title(i), answer.get("status") or answer.get("error")) for i, answer in first.items() if i not in self.works]
        self.tried = {i for i, step in enumerate(self.steps) if i in self.works or step.get("last") or first[i].get("status", 0) >= 500}  # A crash can come after the change.
        self.pages = [i for i in self.reads if i in self.works]
        self.shows = {i: {int(mark[3:6]) for mark in got[("B", i)].get("marks", []) if mark.startswith("mkb")} for i in self.pages}
        hits = []
        for i in self.reads:
            for who, name in (("visitor", "visitor"), ("A", "A"), ("A", "own page")):
                if marks := self.private(got[(name, i)]):
                    hits.append({"kind": "sees", "who": who, "step": i, "own": name == "own page", "marks": marks})
        self.leaking = {hit["step"] for hit in hits if hit["own"]}
        return hits

    def near(self, i):
        """The pages to look at after step i: first those about the same records."""
        records = {*self.ids(i), *(name.removesuffix("_OWNER") for name in self.steps[i].get("save", {}))}
        about = lambda j: records & {*self.ids(j), *(name.removesuffix("_OWNER") for name in self.steps[j].get("save", {}))}
        close = [page for page in self.pages if about(page) or any(about(j) for j in self.shows[page] if j < len(self.steps))]
        return (close + [page for page in self.pages if page not in close])[:self.most]

    def cases(self):
        """Who tries what. The first two are about records that are all B's, the last kind mixes one of them into A's own."""
        order = sorted(self.tried, key=lambda i: (bool(self.steps[i].get("last")), i))
        yield [("A", i, None) for i in order if i in self.writes and (self.ids(i) or not self.steps[i].get("breaks"))]  # Or user A has no sign-in for the rest.
        yield [("visitor", i, None) for i in order if i in self.writes]
        yield [("A", i, name) for i in order if len(self.ids(i)) > 1 for name in self.ids(i)]

    def change(self, cases):
        """Everything that changes something, sent as somebody else. Returns what stood out."""
        hits, part, room = [], [], MAX_SENT
        for case in [*cases, None]:
            need = 1 + len(self.near(case[1])) + OWN_PAGES if case else 0
            if part and (case is None or need > room):
                try:
                    hits += self.try_part(part)
                except ReplayError as error:
                    self.lost += len(part)
                    print(f"{len(part)} requests could not be tried: {str(error).strip().splitlines()[-1][:200]}", file=sys.stderr)
                part, room = [], MAX_SENT
            if case:
                part.append(case)
                room -= need
        return hits

    def try_part(self, cases):
        looks = {n: self.near(i) if i in self.writes else [] for n, (_, i, _) in enumerate(cases)}
        mine = {n: [page for page in self.near(i) if page not in self.leaking][:OWN_PAGES] if only and i in self.writes else [] for n, (_, i, only) in enumerate(cases)}
        pages = sorted({page for part in looks.values() for page in part})
        named = self.story() + [((tag, page), {**self.made(page, "B", "B", "Q"), **({"wait": LATER} if tag == "again" and page == pages[0] else {})}) for tag in ("start", "again") for page in pages]
        for n, (who, i, only) in enumerate(cases):
            named.append((("try", n), self.made(i, "B", None if who == "visitor" else "A", "X", only=only)))
            named += [(("after", n, page), {**self.made(page, "B", "B", "Q"), **({"wait": SOON} if number == 0 else {})}) for number, page in enumerate(looks[n])]
            named += [(("mine", n, page), self.made(page, "A", "A", "Q")) for page in mine[n]]
        got = self.ask(named)
        noisy = {page for page in pages if not same(got[("start", page)], got[("again", page)])}
        before, differs = {page: got[("again", page)] for page in pages}, {page: [] for page in pages}
        for n in range(len(cases)):
            for page in looks[n]:
                differs[page].append(not same(got[("after", n, page)], before[page]))
                before[page] = got[("after", n, page)]
        noisy |= {page for page, found in differs.items() if sum(found) > max(5, len(found) / 3)}  # It changes by itself, only more slowly.
        before, hits, known = {page: got[("again", page)] for page in pages}, [], set()
        for n, (who, i, only) in enumerate(cases):
            changed = [page for page in looks[n] if (page not in noisy and not same(got[("after", n, page)], before[page])) or f"mkx{i:03}z" in got[("after", n, page)].get("marks", [])]
            before.update({page: got[("after", n, page)] for page in looks[n]})
            if changed and (who == "visitor" or only or self.ids(i)):  # Without an ID it is a record that both share on purpose.
                hits.append({"kind": "changes", "who": who, "step": i, "only": only, "pages": changed})
            if marks := self.private(got[("try", n)]):
                hits.append({"kind": "sees", "who": who, "step": i, "only": only, "own": False, "marks": marks})
            shown = [(page, marks) for page in mine[n] if (marks := [mark for mark in self.private(got[("mine", n, page)]) if (page, mark) not in known])]
            known |= {(page, mark) for page, marks in shown for mark in marks}  # It stays there for all the requests that follow.
            if shown:  # One cause, however many pages show it.
                hits.append({"kind": "sees", "who": who, "step": shown[0][0], "own": True, "marks": shown[0][1], "after": i, "only": only})
        return hits

    def end(self):
        """Is an old sign-in worthless after it should have ended?"""
        hits = []
        for number, ending in enumerate(self.endings[:MAX_ENDINGS]):
            try:
                still = ending["still"]
                bare = {**still, "headers": {key: value for key, value in still.get("headers", {}).items() if "${" not in value}}
                named = [(("in", n), step) for n, step in enumerate(ending["sign_in"])] + [("before", still)] + [(("end", n), step) for n, step in enumerate(ending["end"])] + [("after", still), ("visitor", bare)]
                got = self.ask(named)
                last = got[("end", len(ending["end"]) - 1)]
            except (ReplayError, KeyError, TypeError, AttributeError) as error:
                print(f"One ending could not be tried: {type(error).__name__}: {str(error)[-200:]}", file=sys.stderr)
                continue
            if good(got["before"]) and good(last) and good(got["after"]) and not same(got["before"], got["visitor"]) and not same(got["after"], got["visitor"]):
                hits.append({"kind": "ended", "number": number, "requests": [{"as": "visitor" if name == "visitor" else "d", **step} for name, step in named], "statuses": [got[name].get("status") for name, _ in named]})
        return hits

    # The same again, with only what it takes.

    def needs(self, requests):
        """The two users' own steps that save the names in these requests, and what those need themselves. In the order of the story."""
        needed, texts = set(), [(json.dumps(request), len(self.steps)) for request in requests]
        while texts:
            text, before = texts.pop()
            for name, user in re.findall(r"\$\{(\w+)_([AB])\}", text):
                saving = [j for j, step in enumerate(self.steps) if {f"{name}_OWNER", f"{name}_ME"} & set(step.get("save", {})) and not step.get("last")]
                j = max((j for j in saving if j < before), default=saving[-1] if saving else None)
                made = [k for k in range(j) if self.creates(k, j)] if j in self.reads and f"{name}_OWNER" in self.steps[j]["save"] else []
                for k in [*made, *([] if j is None else [j])]:  # A page that gives an ID needs what was created before it without giving one.
                    if (user, k) not in needed:
                        needed.add((user, k))
                        texts.append((json.dumps(self.made(k, user, user, user, saves=True)), k))
        return needed

    def creates(self, k, j):
        """Step k may have made what page j lists, without saying its ID."""
        step, place = self.steps[k], lambda step: re.split(r"[/?]", step["path"])[1]
        return step.get("method") == "POST" and not step.get("save") and not step.get("last") and k in self.works and place(step) == place(self.steps[j])

    def order(self, needed):
        return [((user, j), self.made(j, user, user, user, saves=True)) for user, j in sorted(needed, key=lambda one: (one[0] != "B", one[1]))]

    def short(self, hit, whole):
        """The list of (name, sender, request) that shows this on its own. One private text is enough, but the whole story of all of them is surer."""
        i, actor = hit["step"], None if hit["who"] == "visitor" else "A"
        if hit["kind"] == "sees" and hit["own"]:
            last = [("try", "a", self.made(hit["after"], "B", actor, "X", only=hit["only"]))] if "after" in hit else []
            last += [("hit", "a", self.made(i, "A", "A", "Q"))]
        elif hit["kind"] == "sees":
            last = [("hit", "a" if actor else "visitor", self.made(i, "B", actor, "X", only=hit.get("only")))]
        else:  # Something new may still be worked on, so the first look waits as well.
            page = self.made(next((page for page in hit["pages"]), None), "B", "B", "Q")
            last = [("first", "b", {**page, "wait": LATER}), ("before", "b", {**page, "wait": LATER}), ("hit", "a" if actor else "visitor", self.made(i, "B", actor, "X", only=hit["only"])), ("after", "b", {**page, "wait": LATER})]
        needed = self.needs([request for *_, request in last])
        saving = [{("B", mark)} | self.needs([self.made(mark, "B", "B", "B")]) for mark in hit.get("marks", [])]
        needed = needed.union(*saving) if whole else needed | min(saving, key=lambda steps: len(steps - needed), default=set())
        return [(name, name[0].lower(), request) for name, request in self.order(needed)] + last

    def again(self, hit):
        """Repeat it on fresh copies, with as few requests as it takes. Adds them and what came back. None if it does not show again: then something else was behind it."""
        for whole in (False, True) if len(hit.get("marks", [])) > 1 else (False,):
            if (found := self.try_again(hit, self.short(hit, whole)))["shown"]:
                return found
        last = [part for part in self.short(hit, False) if isinstance(part[0], str)]
        found = self.try_again(hit, [(name, "", request) for name, request in self.story()] + last)
        return {**found, "requests": found["requests"][-len(last):], "statuses": found.get("statuses", [])[-len(last):], "after_all": True} if found["shown"] else None

    def try_again(self, hit, plan):
        try:
            got = self.ask([(name, request) for name, _, request in plan])
        except ReplayError:
            return {**hit, "requests": [{"as": who, **request} for _, who, request in plan], "shown": False}
        if hit["kind"] == "sees":
            shown = bool(set(self.private(got["hit"])) & set(hit["marks"]))
        else:
            shown = (same(got["first"], got["before"]) and not same(got["before"], got["after"])) or f"mkx{hit['step']:03}z" in got["after"].get("marks", [])
        return {**hit, "requests": [{"as": who, **request} for _, who, request in plan], "statuses": [got[name].get("status") for name, *_ in plan], "shown": shown}

    def run(self):
        self.maybe(self.settle)
        hits = self.look()
        while hits and len(self.shares) < MAX_BREAKS and (i := self.maybe(self.sharing, hits)) is not None:
            self.shares.append(self.title(i))
            self.put_last(i, shares=True)
            hits = self.look()
        parts = list(self.cases())
        counts = sum(map(len, parts))
        self.most = max(FEW_PAGES, min(MAX_PAGES, MANY_COPIES * MAX_SENT // max(1, counts) - 1 - OWN_PAGES))
        for cases in parts:
            hits += self.change(cases)
        best = {}  # One for each request that causes something, and the one that takes least: a visitor, then another user, then a mix of IDs.
        for hit in sorted(hits, key=lambda hit: (hit["who"] != "visitor", bool(hit.get("own")), bool(hit.get("only")))):
            best.setdefault((hit["kind"], hit.get("after"), hit["step"]), hit)
        lists = []  # One thing that everybody sees is on many pages, such as every form where it can be chosen. That is one finding.
        for key, hit in sorted(best.items(), key=lambda one: len(one[1].get("marks", []))):  # A page that shows everything joins the page that shows just this.
            if hit["kind"] == "sees" and "after" not in hit and hit["step"] in self.reads and (hit["own"] or not self.ids(hit["step"])):
                same_thing = next((other for other in lists if other["who"] == hit["who"] and (set(hit["marks"]) <= set(other["marks"]) or set(other["marks"]) <= set(hit["marks"]))), None)
                if same_thing:
                    same_thing.setdefault("also", []).append(best.pop(key)["step"])
                else:
                    lists.append(hit)
        ended = self.end()
        ordered = sorted(best.values(), key=lambda hit: (hit["kind"] != "changes", hit["who"] != "visitor", hit["step"]))
        room = max(0, MAX_FINDINGS - len(ended))
        self.left_out = [f"{hit['kind']}: {self.title(hit['step'])}" for hit in ordered[room:]]
        again = [found for hit in ordered[:room] if (found := self.again(hit))]
        return ended + again, {"asked": sum(not step.get("last") for step in self.steps), "worked": len(self.works), "tried": counts, "lost": self.lost, "sent": self.sent, "copies": self.copies,
                                                                    "failed": self.failed, "breaks": self.breaks, "shares": self.shares, "not_repeated": len(ordered[:room]) - len(again), "left_out": self.left_out}

    # In the words of a finding.

    def finding(self, hit, number, model):
        if hit["kind"] == "ended":
            ending = self.endings[hit["number"]]
            route, where = ending.get("route"), f"{ending['end'][-1].get('method', 'POST')} {ending['end'][-1]['path']}"
            title, kind = f"An old sign-in still works after: {str(ending.get('name') or 'it was ended')[:120]}", "login"
            needs, impact = "A sign-in of this account from before", "Somebody who got hold of a sign-in keeps it, although the user did what should end it."
            shown = f"The sign-in opened {ending['still']['path']} before and after {where}. Without a sign-in the page answers differently"
        else:
            step, who = self.steps[hit["step"]], WHO[hit["who"]]
            route, where, needs = step.get("route"), self.title(hit["step"]), "Nothing, not even an account" if hit["who"] == "visitor" else "An ordinary account"
            mix = f" The request is about the attacker's own records, except for {hit['only']}, which is the other user's." if hit.get("only") else ""
            also = f" The same is shown on {', '.join([page for page in dict.fromkeys(map(self.title, hit['also'])) if page != where][:8])}." if hit.get("also") else ""
            if hit["kind"] == "sees":
                title, kind = f"{who} sees what a user saved as private: {where}", "idor"
                impact = f"Texts that a user saved with {', '.join(self.title(mark) for mark in hit['marks'][:3])} are shown to somebody they were not shared with.{also}{mix}"
                shown = f"The answer to {where} holds a text that user B saved for themselves" + (f", after {self.title(hit['after'])}" if "after" in hit else "")
            else:
                title, kind = f"{who} changes another user's data: {where}", "data_change"
                impact = f"The other user's {', '.join(self.title(page) for page in hit['pages'][:3])} shows something else afterwards.{mix}"
                shown = f"User B's {self.title(hit['pages'][0])} was the same twice, and different after {where} from {'a visitor' if hit['who'] == 'visitor' else 'user A'}"
        entry = self.addresses[route - 1] if type(route) is int and 1 <= route <= len(self.addresses) else None
        sure = not hit.get("after_all")
        return {"id": f"replay-{number}", "type": kind, "title": title, "entry_point": where, "attacker_needs": needs, "impact": impact, "trace": [{key: entry[key] for key in ("file", "line", "code")}] if entry else [],
                "confidence": "high" if sure else "low", "missing": "" if sure else "It showed twice after all ordinary requests of both users, but not with only the requests that it seems to need.", "fix": "",
                "summary": "Plain code repeated a user's ordinary requests with another sign-in.", "severity": "medium", "reproduce": [], "model": model, "state": "LEAD", "reason": "SEEN_BY_REPLAY",
                "replay": {"shown": shown + ("" if sure else ". This takes more of the ordinary requests before it than the ones here"), "requests": hit["requests"], "statuses": hit.get("statuses", [])}}


def write_list(snapshot, name, about, accounts, out):
    """Have the model in the agent container write the requests. What it cost is copied back in any case."""
    place = f"/work/{name}-read-replay"
    auto_setup.send_snapshot(snapshot, place)
    auto_setup.agent("sh", "-c", 'cat > "$1/about.json"', "_", place, input=json.dumps({"steps": accounts["steps"], "logins": {"main": usual} if (usual := sign_in(accounts)) else {}, **{key: about[key] for key in ("names", "notes")}}).encode(), check=True)
    try:
        done = auto_setup.agent("python3", auto_setup.CLI, "requests", f"{place}/snapshot", f"{place}/run", f"{place}/about.json", capture_output=True, text=True, stdin=subprocess.DEVNULL)
    finally:
        for file in ("cost.jsonl", "replies.jsonl"):
            copied = auto_setup.agent("cat", f"{place}/run/{file}", capture_output=True)
            if copied.returncode == 0:
                (out / file).write_bytes(copied.stdout)
        auto_setup.drop_snapshot(place)
    if done.returncode or not done.stdout.strip():
        raise ReplayError(f"The list could not be written: {done.stderr.strip()[-400:]}")
    answer = json.loads(done.stdout.splitlines()[-1])
    return answer["listing"], answer["summary"]


def main():
    if len(sys.argv) not in (3, 4) or not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,40}", sys.argv[2]):
        print(__doc__, file=sys.stderr)
        return 64
    snapshot, name = Path(sys.argv[1]).resolve(), sys.argv[2]
    out, app = Path(sys.argv[3]) if len(sys.argv) == 4 else auto_setup.ROOT / "runs/hunts" / f"{name}-read-replay", auto_setup.ROOT / "runs/apps" / name
    source = json.loads((snapshot / "snapshot.json").read_text(encoding="utf-8"))
    accounts, about = second_opinion.about(app)
    out.mkdir(parents=True, exist_ok=True)
    summary, saved = {"finished": False, "error": None, "usd": 0}, out / "list.json"
    try:
        if saved.is_file():  # It is paid for.
            kept = json.loads(saved.read_text(encoding="utf-8"))
            listing, summary = kept["listing"], kept["summary"]
        else:
            listing, summary = write_list(snapshot, name, about, accounts, out)
            if summary["finished"]:
                saved.write_text(json.dumps({"listing": listing, "summary": summary}, indent=1) + "\n", encoding="utf-8")
        if not listing["steps"]:
            raise ReplayError(summary["error"] or "The model wrote no usable request.")
        auto_setup.copy_kit(app)
        build_app.build(app / "app.json")  # Another project may have used the shared image since.
        replay = Replay(accounts, listing)
        hits, counts = replay.run()
        findings = [replay.finding(hit, number, summary["model"]) for number, hit in enumerate(hits, 1)]
        (out / "findings.json").write_text(json.dumps({"target": {key: source.get(key) for key in ("repo", "commit")}, "findings": findings}, indent=2) + "\n", encoding="utf-8")
        report.load_findings(out)
        summary = {**summary, **counts, "forgotten": listing.get("forgotten", [])}
        print(f"{counts['worked']} of {counts['asked']} ordinary requests worked, {counts['tried'] - counts['lost']} tried as somebody else. {len(findings)} stood out" + (f", and {len(counts['left_out'])} more than fit" if counts["left_out"] else "") + f". ${summary['usd']:.2f}")
    except (ReplayError, report.ReportError, build_app.BuildError, OSError, ValueError, KeyError, TypeError) as error:
        summary = {**summary, "finished": False, "error": summary.get("error") or f"{type(error).__name__}: {str(error)[-600:]}"}
        print(f"The replay did not work: {summary['error'].strip().splitlines()[-1][:300]}")
    (out / "run.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    return 0 if summary["finished"] else 3


if __name__ == "__main__":
    sys.exit(main())
