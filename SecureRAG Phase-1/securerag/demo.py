import argparse
from .core import Corpus
if __name__=="__main__":
    p=argparse.ArgumentParser(description="Local synthetic user simulation (not authentication)")
    p.add_argument("--user",default="aster-finance-employee")
    p.add_argument("--query",default="What is the expense reimbursement procedure?")
    args=p.parse_args()
    c=Corpus()
    if args.user not in c.users:
        p.error("unknown synthetic user")
    r=c.search(args.user,args.query)
    print("Eligible source spans:",r["eligible_count"])
    for sid in r["returned_ids"]:
        s=next(s for s in c.spans if s["id"]==sid)
        if not c.allows(args.user,s):
            raise RuntimeError("authorization changed")
        print(f"{sid}: {s['text']}")
