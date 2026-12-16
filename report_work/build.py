from pathlib import Path
import docx,glob,re
from docx.shared import Pt,Inches,RGBColor
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from copy import deepcopy
from docx.enum.text import WD_TAB_ALIGNMENT,WD_TAB_LEADER
r=Path('report_work')
d=docx.Document(glob.glob('Y23*')[0])
p=d.paragraphs
body=d._element.body
sec=deepcopy(d.sections[3]._sectPr)
for el in list(body)[list(body).index(p[67]._p):]:body.remove(el)
body.append(sec)
def node(parent,tag,**a):
 e=OxmlElement('w:'+tag)
 for k,v in a.items():e.set(qn('w:'+k),str(v))
 parent.append(e);return e
def run(z,t,sz=12,b=False):
 x=z.add_run(t);x.font.name='Times New Roman';x.font.size=Pt(sz);x.bold=b;x.font.color.rgb=RGBColor(0,0,0);return x
title='Granularity and Timing in Permission-Aware Retrieval-Augmented Generation'
p[0].clear();run(p[0],'SecureRAG\nGRANULARITY AND TIMING IN\nPERMISSION-AWARE RETRIEVAL-\nAUGMENTED GENERATION',16,True).font.color.rgb=RGBColor(255,0,0)
p[0].paragraph_format.line_spacing=1.0
for i in [1,7,9,13,19]:
 if not p[i].text.strip() and 'drawing' not in p[i]._p.xml:
  p[i].paragraph_format.line_spacing=Pt(4);p[i].paragraph_format.space_after=Pt(0)
for i in [29,43]:
 for x in p[i].runs:
  if 'Title of Project' in x.text or 'Project Title' in x.text:x.text=x.text.replace('Title of Project',title).replace('Project Title',title)
for i,t in enumerate(['We thank the management of R.V.R. & J.C. College of Engineering for the resources and facilities that made the SecureRAG project possible.',
'We are grateful to Dr. Kolla Srinivas, Principal, for encouraging student research and providing the opportunity to carry out this project.',
'We thank Dr. M.V.P. Chandra Sekhara Rao, Professor and Head of the Department of Computer Science and Engineering (Data Science), for the laboratory facilities and academic support provided throughout the project.',
'We appreciate the guidance of our project coordinator and the opportunity to present our progress at each stage of development.',
'We are especially grateful to our project guide for the time devoted to reviewing the design, discussing the experimental results and helping us refine the documentation.',
'We thank the teaching and technical staff of the department for their assistance during implementation and testing.',
'Finally, we thank our families and classmates for their encouragement and support.'],57):
 p[i].clear();run(p[i],t)
def field(z,instr,txt):
 node(z.add_run()._r,'fldChar',fldCharType='begin');node(z.add_run()._r,'instrText').text=' '+instr+' ';node(z.add_run()._r,'fldChar',fldCharType='separate');run(z,str(txt));node(z.add_run()._r,'fldChar',fldCharType='end')
def mark(z,key):
 n=1000+len(keys);keys.append(key);node(z._p,'bookmarkStart',id=n,name=key);node(z._p,'bookmarkEnd',id=n)
keys=[]
def para(t='',sz=12,b=False,align=3,before=0,after=6,line=1.5,new=False):
 z=d.add_paragraph();z.alignment=align
 f=z.paragraph_format;f.space_before=Pt(before);f.space_after=Pt(after);f.line_spacing=line;f.left_indent=Pt(18);f.page_break_before=new
 run(z,t,sz,b);return z
def section(s,start,fmt='decimal',cover=False):
 s.different_first_page_header_footer=cover
 n=s._sectPr.find(qn('w:pgNumType'));n.set(qn('w:fmt'),fmt);n.set(qn('w:start'),str(start))
 s.footer_distance=Inches(.4)
 s.footer.is_linked_to_previous=False
 z=s.footer.paragraphs[0];z.clear();z.alignment=1;field(z,'PAGE','1')
def grid(rows,widths=None,diagram=False,sz=11):
 m=len(rows[0]);t=d.add_table(rows=0,cols=m);t.autofit=False;t.alignment=1
 widths=widths or {1:[1],2:[.48,.52],3:[.28,.33,.39],4:[.28,.21,.22,.29],5:[.31,.16,.18,.16,.19],6:[.21,.14,.1,.15,.18,.22]}[m]
 for c,w in zip(t.columns,widths):c.width=Inches(w*5.7)
 borders=node(t._tbl.tblPr,'tblBorders')
 for k in ['top','left','bottom','right','insideH','insideV']:node(borders,k,val='single',sz='5',color='4C5966')
 for j,row in enumerate(rows):
  tr=t.add_row();node(tr._tr.get_or_add_trPr(),'cantSplit')
  for i,(c,txt) in enumerate(zip(tr.cells,row)):
   c.width=Inches(widths[i]*5.7);c.vertical_alignment=1
   if (j==0 and not diagram) or (diagram and j%2==0):node(c._tc.get_or_add_tcPr(),'shd',fill='E6EDF3')
   z=c.paragraphs[0];z.alignment=1 if diagram or j==0 or (m>3 and i>0) else 0
   f=z.paragraph_format;f.line_spacing=1.1;f.space_before=f.space_after=Pt(4 if txt!='↓' else 0)
   run(z,txt,sz,j==0 and not diagram)
 return t
def front(t,key,new=True):
 z=para(t,14,True,1,after=14,new=new);mark(z,key);return z
section(d.sections[-1],1,'upperRoman')
front('ABSTRACT','abstract',False)
for t in ['A handbook can contain a leave entitlement for all employees and approval instructions meant only for managers. A question-answering system that treats the file as a single access unit may either disclose the instructions or hide the entitlement. SecureRAG addresses this problem by carrying the permissions of individual passages through document ingestion, retrieval, answer generation and conversation history.',
'The system partitions source text at changes in access policy. PostgreSQL restricts the rows available to vector and full-text search. The application combines the resulting rankings, reranks selected passages locally and supplies authorised evidence to a language model. It checks citations before release and revalidates stored answers when their sources or permissions change.',
'The offline evaluation covers 2,968 user–passage pairs across two synthetic organisations. Of 638 permitted targets, document-level checks recovered 314, section-level checks recovered 394 and chunk-level checks recovered 614. Filtering after ranking prevented restricted results from being returned but allowed 246,980 restricted scoring operations. Filtering before scoring avoided those operations.',
'In a separate application evaluation, hybrid retrieval with reranking placed 15 of 16 permitted targets first. The selected generation configuration met the strict keyword criterion for five of eight answerable cases and had a median response time of 5.51 seconds across the thirteen test cases. These findings show the benefit of preserving passage permissions and the continuing need to improve answer quality.']:para(t)
para('Keywords — SecureRAG, retrieval-augmented generation, access control, permission-aware chunking, hybrid search, citation validation.',12,False,0)
data='\n'.join((r/f).read_text(encoding='utf8') for f in ('project.txt','end.txt'))
data+='\n[15] Chalamala Uday, Subramanyam Kunisetti, Bonamukkala Ajay, A. V. Krishnarao Padyala and Ravi Chandra Manukonda. \u201cGranularity and Timing in Permission-Aware Retrieval-Augmented Generation: A Controlled Study of the Security-Utility-Efficiency Trade-off.\u201d Project base paper, manuscript 512-CR.'
data=data.replace('An index such as FAISS supports similarity search over many vectors [5].','Johnson et al. [5] examine large-scale vector search. SecureRAG uses pgvector for its database search.').replace('Pairwise input to a reranker','Query and passage scoring').replace('Session and','Session and')
data=data.replace('Σᵦ wᵦ / (60 + rankᵦ(c))','sum over branches of weight / (60 + rank)').replace('‖','||')
chapters=data.split('#')[1:];pg=0;toc=[];fig=[];tab=[];pages=[]
for ch,chunk in enumerate(chapters,1):
 lines=chunk.strip().splitlines();name=lines.pop(0);h=sub=fi=ta=0;pg+=1;pages.append([ch,name,pg,[]]);toc.append((ch,'CHAPTER '+str(ch)+': '+name.upper(),pg,'ch'+str(ch),True))
 while lines:
  t=lines.pop(0).strip()
  if not t:continue
  k=t[0];v=t[1:];item=[k,t]
  if k=='@':pg+=1;pages.append([ch,None,pg,[]]);continue
  if k==':':
   h+=1;sub=0;label=f'{ch}.{h}  {v}';key=f'h{ch}_{h}';toc.append((ch,label,pg,key,False));item=[k,label,key]
  if k=='.':sub+=1;item=[k,f'{ch}.{h}.{sub}  {v}']
  if k in '!%~':
   if k=='!':ta+=1;num=f'{ch}.{ta}';kind='Table';target=tab
   else:fi+=1;num=f'{ch}.{fi}';kind='Figure';target=fig
   key=kind+num.replace('.','_');cap=v if k!='~' else v[3:]
   target.append([num,cap,str(pg),key]);rows=[]
   if k=='!':
    while lines and '|' in lines[0]:rows.append(lines.pop(0).split('|'))
   if k=='%':
    for _ in range({'5.1':13,'5.2':7,'5.3':9,'6.1':6}[num]):rows.append([lines.pop(0)])
   item=[k,kind+' '+num+': '+cap,key,rows,v[:2]]
  pages[-1][3].append(item)
print('pages',pg,'tables',len(tab),'figs',len(fig))
for a,bb in [(1,3),(4,6),(7,10)]:
 front('TABLE OF CONTENTS' if a==1 else 'TABLE OF CONTENTS (Contd.)','toc'+str(a))
 entries=[x for x in toc if a<=x[0]<=bb]
 if a==1:entries=[(0,n,v,k,True) for n,v,k in [('ABSTRACT','I','abstract'),('TABLE OF CONTENTS','II','toc1'),('LIST OF FIGURES','V','figures'),('LIST OF TABLES','VI','tables')]]+entries
 for c,t,pn,key,b in entries:
  z=para(t,11 if len(t)>42 else 12,b,0,before=5 if b else 0,after=5,line=1.12);f=z.paragraph_format;f.left_indent=Pt(18 if b else 33);f.tab_stops.add_tab_stop(Inches(5.94),WD_TAB_ALIGNMENT.RIGHT,WD_TAB_LEADER.DOTS);z.add_run('\t');field(z,'PAGEREF '+key+' \\h',pn)
for kind,entries in [('Figure',fig),('Table',tab)]:
 front('LIST OF '+kind.upper()+'S',kind.lower()+'s')
 t=grid([[kind+' No.',kind+' Description','Page No.']]+[x[:3] for x in entries],[.16,.69,.15],sz=11)
 for row,ent in zip(t.rows[1:],entries):
  z=row.cells[-1].paragraphs[0];z.clear();z.alignment=1;field(z,'PAGEREF '+ent[-1]+' \\h',ent[2])
for ch,name,page,items in pages:
 new=not name
 if name:
  s=d.add_section();section(s,page-1,cover=True)
  para('Chapter '+str(ch),28,True,2,235,0)
  para(name,28,True,2)
  z=para(str(ch)+'. '+name.upper(),14,True,1,after=9,new=True);mark(z,'ch'+str(ch));node(z._p.get_or_add_pPr(),'outlineLvl',val=0)
 for k,v,*args in items:
  if k in ':.':
   z=para(v,12,True,0,before=3,after=4,new=new);z.paragraph_format.keep_with_next=True
   if args:mark(z,args[0]);node(z._p.get_or_add_pPr(),'outlineLvl',val=1)
  elif k in '!%~':
   key,rows,im=args
   if k=='!':
    z=para(v,12,True,1,4,5,1.12);mark(z,key);grid(rows)
   else:
    if k=='%':grid(rows,diagram=True,sz=11)
    else:para('',line=1,align=1).add_run().add_picture(glob.glob('docs/screenshots/phase8/'+im+'*.png')[0],width=Inches(5.7))
    z=para(v,12,True,1,4,8,1.12);mark(z,key)
  elif k=='=':para(v[1:],12,False,1,0,6,1.25)
  elif k=='[':
   z=para(v,12,False,0,0,8,1.25,new);z.paragraph_format.left_indent=Pt(42);z.paragraph_format.first_line_indent=Pt(-24)
  else:para(v,new=new,before=4 if k not in ':.' else 0)
  new=False
for x in body.xpath('.//w:bookmarkStart'):
 if x.get(qn('w:name')).startswith('_'):x.getparent().remove(x)
for x in body.xpath('.//w:bookmarkEnd'):
 if int(x.get(qn('w:id')))<1000:x.getparent().remove(x)
for rid,rel in list(d.part.rels.items()):
 if rel.reltype.split('/')[-1] in ['image','hyperlink','header','footer'] and '"'+rid+'"' not in body.xml:d.part.drop_rel(rid)
cp=d.core_properties;cp.title=title;cp.subject='SecureRAG';cp.author='';cp.last_modified_by='';cp.comments='';cp.keywords='SecureRAG'
d.save('SecureRAG - Y23 Project Report.docx')
