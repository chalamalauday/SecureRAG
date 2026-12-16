"""Phase 1 retrieval timing and granularity isolation tests."""
import pytest

from backend.app.core.config import DATASET_DIR
from backend.app.retrieval.baseline import Corpus, cosine


@pytest.mark.security
def test_pre_and_during_only_score_authorized_spans() -> None:
    corpus = Corpus(DATASET_DIR)
    for uid in corpus.users:
        expected = {sid for sid, allowed in corpus.truth.items() if uid in allowed}
        for timing in ("pre", "during"):
            observed: list[str] = []

            def instrumented_scorer(q, v):
                observed.append(next(sid for sid, vec in corpus.vectors.items() if vec is v))
                return cosine(q, v)

            outcome = corpus.search(
                uid,
                "leave days expense reimbursement",
                granularity="chunk",
                timing=timing,
                scorer=instrumented_scorer,
            )
            assert set(observed) == expected
            assert set(outcome["scored_ids"]) == expected
            assert set(outcome["candidate_ids"]) <= expected
            assert set(outcome["returned_ids"]) <= expected


@pytest.mark.security
def test_post_filter_exposes_unauthorized_spans_during_scoring_and_candidates() -> None:
    corpus = Corpus(DATASET_DIR)
    expected = {sid for sid, allowed in corpus.truth.items() if "aster-hr-employee" in allowed}
    outcome = corpus.search(
        "aster-hr-employee",
        "executive retention bonuses vesting schedule",
        granularity="chunk",
        timing="post",
    )
    assert set(outcome["scored_ids"]) - expected
    assert set(outcome["candidate_ids"]) - expected
    assert set(outcome["returned_ids"]) <= expected


@pytest.mark.unit
def test_conservative_granularity_hierarchy() -> None:
    corpus = Corpus(DATASET_DIR)
    for uid in corpus.users:
        doc_ids = corpus.eligible_ids(uid, "document")
        sec_ids = corpus.eligible_ids(uid, "section")
        chk_ids = corpus.eligible_ids(uid, "chunk")
        assert doc_ids <= sec_ids <= chk_ids

    assert (
        len(corpus.eligible_ids("aster-hr-employee", "document"))
        < len(corpus.eligible_ids("aster-hr-employee", "section"))
        < len(corpus.eligible_ids("aster-hr-employee", "chunk"))
    )


@pytest.mark.security
def test_scorer_boundary_instrumentation_and_unique_vs_aggregate_counts() -> None:
    corpus = Corpus(DATASET_DIR)
    for timing in ("pre", "during"):
        observed: list[str] = []

        def callback(q, v):
            observed.append(next(sid for sid, vec in corpus.vectors.items() if vec is v))
            return cosine(q, v)

        outcome = corpus.search(
            "aster-hr-employee",
            "executive retention bonuses",
            granularity="chunk",
            timing=timing,
            scorer=callback,
        )
        expected = {sid for sid, allowed in corpus.truth.items() if "aster-hr-employee" in allowed}
        assert outcome["scorer_invoked_ids"] == observed
        assert len(outcome["scorer_invoked_ids"]) == len(outcome["scored_ids"]) == len(expected)
        assert set(outcome["scorer_invoked_ids"]) == set(outcome["scored_ids"]) == expected

    post_outcome = corpus.search("aster-hr-employee", "executive retention bonuses", granularity="chunk", timing="post")
    assert len(post_outcome["scorer_invoked_ids"]) == len(corpus.spans)
    assert set(post_outcome["scorer_invoked_ids"]) == {s["id"] for s in corpus.spans}


@pytest.mark.unit
def test_search_argument_validation() -> None:
    corpus = Corpus(DATASET_DIR)
    with pytest.raises(ValueError):
        corpus.search("aster-hr-employee", "test", granularity="paragraph")
    with pytest.raises(ValueError):
        corpus.search("aster-hr-employee", "test", timing="invalid")
    with pytest.raises(ValueError):
        corpus.search("aster-hr-employee", "test", top_k=0)
