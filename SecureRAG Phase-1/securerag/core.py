"""Offline reference experiment, not a production identity or security boundary."""
from collections import Counter, defaultdict
import json
from pathlib import Path
import re
from math import sqrt

DATA=Path(__file__).resolve().parents[1]/"data"

class Corpus:
    def __init__(self, root=DATA):
        def load(name):
            return json.loads((Path(root)/f"{name}.json").read_text(encoding="utf-8"))
        self.users={u["id"]:u for u in load("users")}
        self.policies={p["id"]:p for p in load("policies")}
        self.documents={d["id"]:d for d in load("documents")}
        self.spans=load("spans")
        self.truth={x["span_id"]:set(x["allowed_user_ids"]) for x in load("ground_truth")}
        self.evaluation=load("evaluation")
        self.vectors={s["id"]: vectorize(s["text"]) for s in self.spans}

    def policy_allows(self, user, policy_id):
        p=self.policies.get(policy_id)
        if not p or user.get("active") is not True or p.get("tenant_id")!=user.get("tenant_id"):
            return False
        if user["id"] in p["denied_users"]:
            return False
        if user["clearance"]<p["min_clearance"]:
            return False
        if p.get("department") and user["department"]!=p["department"]:
            return False
        return bool(set(user["roles"]) & set(p["roles"]) or user["id"] in p["users"])

    def allows(self, user_id, span):
        u=self.users.get(user_id)
        d=self.documents.get(span["document_id"])
        return bool(u and d and d.get("active") is True and
            u["tenant_id"]==d["tenant_id"]==span["tenant_id"] and
            self.policy_allows(u,d.get("source_policy_id")) and
            self.policy_allows(u,span.get("policy_id")))

    def groups(self, granularity):
        if granularity not in {"document","section","chunk"}:
            raise ValueError("unknown granularity")
        groups=defaultdict(list)
        key={"document":"document_id","section":"section_id","chunk":"id"}[granularity]
        for s in self.spans:
            groups[s[key]].append(s)
        return groups

    def eligible_ids(self, user_id, granularity="chunk"):
        # Conservative coarse policy: entire unit must be permitted, never union.
        return {s["id"] for group in self.groups(granularity).values()
                if all(self.allows(user_id,s) for s in group) for s in group}

    def search(self,user_id,query,granularity="chunk",timing="pre",top_k=5,scorer=None):
        if timing not in {"pre","during","post"}:
            raise ValueError("unknown timing")
        if type(top_k) is not int or top_k<1:
            raise ValueError("top_k must be positive")
        groups=self.groups(granularity)
        q=vectorize(query)
        scored=[]
        scorer=scorer or cosine
        def score(s):
            scored.append((s["id"],scorer(q,self.vectors[s["id"]])))
        if timing=="pre":
            # Complete authorization before similarity computation.
            eligible=self.eligible_ids(user_id,granularity)
            for s in self.spans:
                if s["id"] in eligible:
                    score(s)
        elif timing=="during":
            # Exact scan with a permission predicate before scoring each unit.
            eligible=set()
            for group in groups.values():
                if all(self.allows(user_id,s) for s in group):
                    for s in group:
                        eligible.add(s["id"])
                        score(s)
        else:
            # Deliberately insecure research control, never serve real documents.
            for s in self.spans:
                score(s)
        scored.sort(key=lambda x:(-x[1],x[0]))
        raw=scored[:top_k]
        if timing=="post":
            eligible=self.eligible_ids(user_id,granularity)
        returned=[x for x in raw if x[0] in eligible]
        return {"returned_ids":[x[0] for x in returned],
                "scored_ids":[x[0] for x in scored],
                "candidate_ids":[x[0] for x in raw],
                "eligible_count":len(eligible)}

def vectorize(text):
    return Counter(re.findall(r"[a-z0-9]+",text.lower()))

def cosine(a,b):
    numerator=sum(a[t]*b.get(t,0) for t in a)
    denominator=sqrt(sum(x*x for x in a.values())*sum(x*x for x in b.values()))
    return numerator/denominator if denominator else 0.0
