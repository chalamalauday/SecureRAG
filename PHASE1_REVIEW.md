# Phase 1 Technical Review Summary

**Status:** Approved & Completed (25/25 tests passing)

## Key Verified Findings

1. **Dataset & Independent Ground Truth (`v1`):**
   - `28` users across `2` tenants (`aster`, `birch`) and `6` departments (`hr`, `finance`, `engineering`, `sales`, `legal`, `executive`) plus scoped `it_admin` and `audit`.
   - `42` policies covering RBAC, ABAC (`department`, `allowed_departments`, `min_clearance`, `required_project`), ACL (`users`), explicit denies (`denied_users`, `denied_roles`), and time windows (`valid_from`, `valid_until`).
   - `34` documents, `106` spans paired across mixed-permission sections, `106` independent ground-truth labels, `2,968` evaluation cases, and `6` revocation scenarios.
   - Independent ground truth authored directly from scenario intent in [generate.py](file:///C:/Users/Uday%20Chalamala/OneDrive/Desktop/SecureRag/research/datasets/generate.py) with `0.0` false allow rate (`0/2,330`) and `0.0` false deny rate (`0/638`).

2. **9-Configuration Baseline & Timing Equivalence:**
   - `pre` and `during` are mathematically equivalent in single-process exact scan (`0` unauthorized scoring ops, identical `returned_ids` and hit rates).
   - `post` selects `scored[:top_k]` **before** filtering, generating `246,980` aggregate unauthorized scoring operations (`106` unique unauthorized spans) and `10,528` unauthorized top-5 candidate slots across `2,968` queries.
   - `chunk` hit rate (`614/638 = 0.9624`) nearly doubles `document` (`314/638 = 0.4922`) and improves over `section` (`394/638 = 0.6176`). All `24` chunk misses (`*-sales-reports-p1`) are stemless bag-of-tokens ranking misses (`"renewal"` vs `"renewals"`), with `0` authorization false denials.

3. **Artifacts Preserved:**
   - [phase1_baseline.json](file:///C:/Users/Uday%20Chalamala/OneDrive/Desktop/SecureRag/research/results/phase1_baseline.json) & `.csv`
   - [phase1_benchmark_report.json](file:///C:/Users/Uday%20Chalamala/OneDrive/Desktop/SecureRag/research/results/phase1_benchmark_report.json) & `.csv`
