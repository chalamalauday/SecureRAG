"""Compare all nine configurations. Synthetic data only."""
import json
from pathlib import Path
from time import perf_counter
from .core import Corpus

def evaluate(corpus):
    results=[]
    for granularity in ("document","section","chunk"):
        for timing in ("pre","during","post"):
            started=perf_counter()
            unauthorized_scored=unauthorized_candidates=unauthorized_returned=0
            total_scored=total_candidates=total_returned=hits=positive=0
            for case in corpus.evaluation:
                uid=case["user_id"]
                expected={sid for sid,ids in corpus.truth.items() if uid in ids}
                r=corpus.search(uid,case["query"],granularity,timing)
                for field in ("scored_ids","candidate_ids","returned_ids"):
                    actual=set(r[field])
                    leak=len(actual-expected)
                    if field=="scored_ids":
                        unauthorized_scored+=leak; total_scored+=len(actual)
                    elif field=="candidate_ids":
                        unauthorized_candidates+=leak; total_candidates+=len(actual)
                    else:
                        unauthorized_returned+=leak; total_returned+=len(actual)
                if case["expected_target_allowed"]:
                    positive+=1
                    hits+=case["target_span_id"] in r["returned_ids"]
            results.append(dict(granularity=granularity,timing=timing,queries=len(corpus.evaluation),
                  unauthorized_scored=unauthorized_scored,total_scored=total_scored,
                  unauthorized_candidates=unauthorized_candidates,total_candidates=total_candidates,
                  unauthorized_returned=unauthorized_returned,total_returned=total_returned,
                  authorized_target_hit_rate=round(hits/positive,4),elapsed_seconds=round(perf_counter()-started,3)))
    return results

if __name__=="__main__":
    results=evaluate(Corpus())
    target=Path(__file__).resolve().parents[1]/"docs"/"experiment_results.json"
    target.write_text(json.dumps(results,indent=2)+"\n",encoding="utf-8")
    for r in results:
        print(r["granularity"],r["timing"],"unauthorized scored:",r["unauthorized_scored"],
              "candidate:",r["unauthorized_candidates"],"returned:",r["unauthorized_returned"],
              "authorized target hit rate:",r["authorized_target_hit_rate"])
