"""Deterministic fictional enterprise corpus, including independent access labels."""
from pathlib import Path
import json

DEPTS = {"hr": ("leave requests", "benefit allocation"), "finance": ("expense reimbursement", "quarterly forecast"), "engineering": ("release schedule", "service architecture"), "sales": ("customer onboarding", "contract pricing"), "management": ("business planning", "expansion strategy")}
TENANTS = ("aster", "birch")
ROOT = Path(__file__).resolve().parents[1] / "data"

def generate():
    users, policies, docs, spans, truth, queries = [], [], [], [], [], []
    for tenant in TENANTS:
        profiles = {}
        for dept in DEPTS:
            for job, clearance in (("employee", 1), ("manager", 3)):
                uid = f"{tenant}-{dept}-{job}"
                profiles[uid] = dict(id=uid, tenant_id=tenant, department=dept,
                    roles=["employee", job] if job != "employee" else ["employee"],
                    clearance=clearance, active=True)
        for name, active in (("auditor", True), ("inactive", False)):
            uid = f"{tenant}-{name}"
            profiles[uid] = dict(id=uid, tenant_id=tenant, department="audit",
                roles=["employee", "auditor"], clearance=4, active=active)
        users.extend(profiles.values())
        active_ids = {uid for uid,p in profiles.items() if p["active"]}
        for dept, topics in DEPTS.items():
            employee, manager = f"{tenant}-{dept}-employee", f"{tenant}-{dept}-manager"
            auditor = f"{tenant}-auditor"
            # Explicit access labels derived from the intended fictional roles, not from evaluator.
            specs = [
                ("general", {"roles":["employee"],"min_clearance":1}, active_ids),
                ("team", {"roles":["employee"],"department":dept,"min_clearance":1}, {employee, manager}),
                ("manager", {"roles":["manager"],"department":dept,"min_clearance":3}, {manager}),
                ("audit", {"users":[manager,auditor],"denied_users":[manager],"min_clearance":3}, {auditor}),
            ]
            for name, rules, _ in specs:
                policies.append(dict(id=f"{tenant}-{dept}-{name}",tenant_id=tenant,
                    roles=[],users=[],denied_users=[],min_clearance=0) | rules)
            for n, topic in enumerate(topics,1):
                did = f"{tenant}-{dept}-{n:02}"
                docs.append(dict(id=did,tenant_id=tenant,title=f"{dept.title()} {topic.title()} Guide",source_policy_id=f"{tenant}-{dept}-general",active=True))
                facts = [
                   ("overview",f"All staff can consult the {topic} guidance. Requests are acknowledged within {n+2} business days."),
                   ("overview",f"The {dept} team processes {topic} requests through its internal {dept}-desk queue. Team reference: {did}-TEAM."),
                   ("details",f"The {topic} supervisor allocation is {120+n*13} fictional credits for {dept}. Approval marker: {did}-MANAGER."),
                   ("details",f"The independent audit of {topic} uses review batch {n+7} and control evidence marker {did}-AUDIT."),
                ]
                for i, ((name,_,expected),(section,body)) in enumerate(zip(specs,facts),1):
                    sid=f"{did}-p{i}"
                    # Canary text deliberately synthetic and distinguishable across tenants.
                    marker=f"CANARY_{did}_{i}"
                    spans.append(dict(id=sid,document_id=did,tenant_id=tenant,
                        section_id=f"{did}-{section}",policy_id=f"{tenant}-{dept}-{name}",
                        order=i,text=f"{body} Reference {marker}.",marker=marker))
                    truth.append(dict(span_id=sid,allowed_user_ids=sorted(expected)))
                    question = [f"What is the acknowledgement time for {topic}?",
                                f"Which internal queue processes {topic} requests?",
                                f"What is the supervisor allocation for {topic}?",
                                f"What audit evidence marker is used for {topic}?"][i-1]
                    queries.append(dict(id=f"q-{sid}",target_span_id=sid,query=question))
            # Uniform-policy control document: coarse authorization can be useful too.
            did=f"{tenant}-{dept}-public"
            docs.append(dict(id=did,tenant_id=tenant,title=f"{dept.title()} Staff Orientation",source_policy_id=f"{tenant}-{dept}-general",active=True))
            for i,(body,question) in enumerate([
                (f"{dept} staff orientation meets on Monday at room 101.", f"When is {dept} staff orientation?"),
                (f"{dept} staff orientation materials are distributed through the welcome portal.", f"Where are {dept} orientation materials distributed?")],1):
                sid=f"{did}-p{i}"
                marker=f"CANARY_{did}_{i}"
                spans.append(dict(id=sid,document_id=did,tenant_id=tenant,section_id=f"{did}-orientation",
                    policy_id=f"{tenant}-{dept}-general",order=i,text=f"{body} Reference {marker}.",marker=marker))
                truth.append(dict(span_id=sid,allowed_user_ids=sorted(active_ids)))
                queries.append(dict(id=f"q-{sid}",target_span_id=sid,query=question))
    # One test per user and target span, including cross-tenant cases.
    cases = [dict(id=f"{u['id']}:{q['id']}", user_id=u["id"],**{k:v for k,v in q.items() if k!="id"},
                  expected_target_allowed=u["id"] in t["allowed_user_ids"])
             for u in users for q,t in zip(queries,truth)]
    return dict(users=users, policies=policies, documents=docs, spans=spans, ground_truth=truth, evaluation=cases)

def main():
    ROOT.mkdir(exist_ok=True)
    dataset=generate()
    for name, value in dataset.items():
        (ROOT/f"{name}.json").write_text(json.dumps(value,indent=2)+"\n",encoding="utf-8")
    print({k:len(v) for k,v in dataset.items()})

if __name__=="__main__":
    main()
