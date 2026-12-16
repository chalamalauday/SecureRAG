from pathlib import Path
r=Path('report_work')
a=(r/'a.txt').read_text(encoding='utf8')
b=(r/'b.txt').read_text(encoding='utf8')
def sub(start,end,t):
 global a
 i=a.index(start);j=a.index(end,i);a=a[:i]+t+'\n'+a[j:]
sub('The project studies','The distinction','''SecureRAG implements a multi-tenant question-answering application. It evaluates document, section and chunk permissions before, during and after scoring in an offline benchmark. The live service carries the decision through ingestion, retrieval, local generation and later conversation access.''')
sub('Filtering the final','@','''The stage at which filtering occurs also matters. If three of the first five results fail the check after selection, only two remain. Lower-ranked eligible evidence cannot enter a list that has already been truncated. The offline benchmark records the passages scored and selected as well as those returned.''')
sub('The first objective','The third objective','''The first objective is to compare how many permitted targets a search returns when the decision covers a document, a section or one source span. A consistent rule requires permission for every span in the selected unit. This isolates the cost of making that unit larger.
The second objective is to trace which passages reach the scorer, the candidate list and the reader. Recording these stages separately tests whether the service can avoid processing denied passages even when two implementations produce the same visible answer.''')
sub('The study uses','#Literature','''The project uses fictional organisations, policy assignments and test records. Its scope includes document ingestion, local dense and lexical retrieval, rank fusion, optional reranking, grounded generation and access changes affecting stored conversations. The benchmark view presents completed evaluations. Offline controls that score restricted material are confined to research code.
Access checks and answer quality are evaluated separately. A model may fail to answer a question even after receiving the correct authorised passage. Conversely, the model may give the correct response while the retrieval process handles additional material outside the user’s rights. Chapter 7 examines both conditions.''')
sub('A passage that fails','@','''A passage rejected after ranking has already consumed computation. SecureRAG first restricts the rows available to both search branches. It then refreshes access before the local cross-encoder receives candidate text. The MS MARCO collection [13] provides the training context for the reranker used in this stage.''')
sub('The controlled study extends','!Literature','''SecureRAG uses these ideas to distinguish file access from the effective restrictions on neighbouring spans.''')
sub('The 512-CR','Greshake','''SecureRAG addresses this comparison through nine offline configurations. Each combines a grouping unit with a point at which access is evaluated. The same source spans, questions and expected decisions are used throughout. The recorded score invocations permit a distinction between a passage that was never processed and one removed just before release.
.Evidence and evaluation
Answer benchmarks such as SQuAD [14] relate a predicted answer to a reference. Enterprise answers also require evidence that remains available to the current reader. SecureRAG records the expected keywords and supporting chunk identifiers for each answerable generation case. This lets the evaluator check a response and its sources independently.
.Boundaries of the comparison''')
sub('The application treats','@' if False else '#System Analysis','''The application treats evidence as untrusted text and checks the response. Its small set of test cases cannot establish resistance to every such disclosure.''')
sub('The research pipeline',':Dataset','''SecureRAG represents a source as an ordered collection of text spans. A span carries a policy identifier and belongs to a document and section. For a user u and span s, let P(u, s) equal one when the reference evaluator permits the read and zero otherwise. For the offline comparison a group G is eligible only when all of its members are readable.
=Eligible(u, G) = min {P(u, s) for s in G}.     (1)
A document group includes all spans in the file. A section group covers a smaller region. In chunk mode each source span forms its own group. A single denied passage therefore excludes less neighbouring material as the group becomes smaller.
.Advantages of the proposed system
The application can retain the general leave entitlement even when the same employee cannot read the escalation instructions. It records each contributing policy so that a later change can be detected. The database also limits which vectors and text rows are available for scoring.
.From experiment to application
In the offline comparison, a span is the smallest retrieval unit. In the ingestion service, a stored chunk can contain several spans with matching restrictions. A region can also be split into smaller pieces to meet a token budget. The important property is that crossing an access boundary always ends the current region. This allows semantic splitting to improve readability without broadening the audience of a passage.
@''')
sub('.Controlled research corpus','.Application corpus','''.Source records
The demonstration generator produces related records for subjects, content and expected outcomes. Reference time is fixed at 9 December 2026 for dataset v1 so that expiry decisions can be reproduced independently of the machine clock. A policy can therefore be tested in its original state and again after an explicit change.
!Demonstration dataset and evaluation records
File|Records|Purpose
users.json|28|Identity, department, role and clearance
policies.json|42|Applicable access conditions
documents.json|34|Parent records and tenant ownership
spans.json|106|Ordered text with assigned policies
ground_truth.json|106|Permitted readers per span
evaluation.json|2,968|Question, user and expected decision''')
sub('The project combines','@\n:Model Validation','''The offline retriever converts text into lower-case alphanumeric tokens and counts their occurrences. It compares query vector q and span vector s by cosine similarity. Empty vectors receive a score of zero. Sorting by decreasing similarity and then span identifier makes the result reproducible when scores tie.
=cos(q, s) = (q · s) / (‖q‖ × ‖s‖).     (2)
!Timing modes in the offline retrieval module
Mode|When access is evaluated|Input to scoring
Pre|Build the eligible set before the scan.|Only spans in eligible groups.
During|Check one group at a time within the scan.|Members of the current group after it passes.
Post|Filter the top five after scoring and sorting.|All spans in the offline corpus.
.Nine configurations
Each timing mode runs at document, section and chunk granularity. The pre and during modes use the same condition at different points in the scan. The post mode is an offline comparison that measures work done on passages later rejected. The application exposes only its protected retrieval path.
The live implementation replaces token-count vectors with local BGE embeddings and adds PostgreSQL full-text retrieval. A fusion stage combines the rankings. A pretrained cross-encoder can refine that order before the context builder accepts evidence. No model training step is required to apply a revised policy.''')
sub('The controlled comparison',':Feasibility','''The reference access lists provide the expected decision for each user and target. The evaluation records which spans reached the similarity function, which entered the first five positions and which survived filtering. At each stage a result is counted as unauthorised if its span is absent from the user’s allowed set.
=Target hit rate (%) = 100 × H / A.     (3)
Here A is the number of cases where the user may read the target. H counts those cases in which the target appears in the returned list. The denominator is 638 for the complete offline dataset. A denial of a restricted target cannot increase the hit rate.
.Ranking measures
Hit@k records whether a target occurs within the first k positions. Mean reciprocal rank (MRR) gives greater weight to a result near the top. Each hit contributes the reciprocal of its first relevant rank, with zero for a miss over the evaluated list.
=MRR = (sum of reciprocal ranks) / query count.     (4)
.Generation measures
For each answerable case the evaluator calculates the share of expected keywords present in the response. Strict correctness requires all expected keywords and a response that did not abstain. Citation precision compares the cited chunk identifiers with the expected support set.
=Completeness = matched keywords / expected keywords.     (5)
The faithfulness measure averages citation support scores across answerable cases, assigning zero when citations are absent. Median end-to-end latency includes the work required to produce a completed response.
@''')
b=b.split('A single NVIDIA')[0]+'''The live retrieval benchmark records CPU execution and a 512-token maximum sequence length for the embedding model. Capacity planning must account for the number of simultaneously active users and the size of the authorised relation scored for each request.
#Design'''+b.split('#Design')[1]
b=b.split('This preserves the original')[0]+'''This preserves the measurements for the specific machine and model versions used during the project.'''
s=(a+b).replace(' [3]','').replace(' [2]','').replace(' [2, 3]','').replace(' [13]',' [11]').replace(' [14]',' [12]').replace(' [15]',' [13]').replace(' [16]',' [14]')
import re
s=re.sub(r'\[(\d+)\]',lambda m:'['+str({1:1,4:2,5:3,6:4,7:5,8:6,9:7,10:8,11:9,12:10}.get(int(m[1]),int(m[1])))+']',s)
s=s.replace('collection [9]','collection [11]').replace('SQuAD [10]','SQuAD [12]')
(r/'project.txt').write_text(s,encoding='utf8')

