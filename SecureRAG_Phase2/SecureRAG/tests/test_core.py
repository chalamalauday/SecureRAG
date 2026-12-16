import unittest
from copy import deepcopy
from securerag.core import Corpus, cosine

class PermissionTests(unittest.TestCase):
    def setUp(self):
        self.c=Corpus()

    def test_ground_truth_every_user_and_span(self):
        for uid in self.c.users:
            for s in self.c.spans:
                with self.subTest(user=uid,span=s["id"]):
                    self.assertEqual(self.c.allows(uid,s),uid in self.c.truth[s["id"]])

    def test_deny_overrides_user_grant(self):
        s=next(s for s in self.c.spans if s["id"]=="aster-finance-01-p4")
        self.assertFalse(self.c.allows("aster-finance-manager",s))
        self.assertTrue(self.c.allows("aster-auditor",s))

    def test_missing_policy_and_source(self):
        s=deepcopy(self.c.spans[0])
        s["policy_id"]="unknown"
        self.assertFalse(self.c.allows("aster-finance-employee",s))
        s=deepcopy(self.c.spans[0])
        self.c.documents[s["document_id"]]["source_policy_id"]="unknown"
        self.assertFalse(self.c.allows("aster-finance-employee",s))

    def test_unknown_user_and_inactive_user(self):
        for uid in ("unknown","aster-inactive"):
            r=self.c.search(uid,"salary")
            self.assertEqual(r["scored_ids"],[])
            self.assertEqual(r["returned_ids"],[])

    def test_pre_and_during_only_score_authorized_vectors(self):
        for uid in self.c.users:
            expected={s for s,users in self.c.truth.items() if uid in users}
            for timing in ("pre","during"):
                observed=[]
                def scorer(query,vec):
                    observed.append(next(sid for sid,v in self.c.vectors.items() if v is vec))
                    return cosine(query,vec)
                r=self.c.search(uid,"expense reimbursement",timing=timing,scorer=scorer)
                self.assertEqual(set(observed),expected)
                self.assertTrue(set(r["candidate_ids"])<=expected)

    def test_post_filter_is_not_pre_authorization(self):
        r=self.c.search("aster-finance-employee","supervisor allocation",timing="post")
        expected={s for s,users in self.c.truth.items() if "aster-finance-employee" in users}
        self.assertTrue(set(r["scored_ids"])-expected)
        self.assertTrue(set(r["returned_ids"])<=expected)

    def test_granularity_coarse_is_conservative(self):
        for uid in self.c.users:
            doc=self.c.eligible_ids(uid,"document")
            section=self.c.eligible_ids(uid,"section")
            chunk=self.c.eligible_ids(uid,"chunk")
            self.assertTrue(doc<=section<=chunk)
        self.assertTrue(self.c.eligible_ids("aster-finance-employee","document"))
        self.assertLess(len(self.c.eligible_ids("aster-finance-employee","document")),len(self.c.eligible_ids("aster-finance-employee","chunk")))

    def test_revocation_without_reembedding(self):
        uid="aster-finance-manager"
        self.assertIn("aster-finance-01-p3", self.c.search(uid,"supervisor allocation",top_k=100)["scored_ids"])
        vectors=self.c.vectors
        self.c.users[uid]["clearance"]=1
        self.assertNotIn("aster-finance-01-p3",self.c.search(uid,"supervisor allocation",top_k=100)["scored_ids"])
        self.assertIs(self.c.vectors,vectors)

    def test_cross_tenant_mismatch(self):
        span=deepcopy(self.c.spans[0])
        span["tenant_id"]="birch"
        self.assertFalse(self.c.allows("aster-finance-employee",span))

    def test_all_evaluation_labels_match_oracle(self):
        for case in self.c.evaluation:
            self.assertEqual(case["expected_target_allowed"],case["user_id"] in self.c.truth[case["target_span_id"]])

if __name__=="__main__":
    unittest.main()
