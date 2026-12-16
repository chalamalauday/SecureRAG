import win32com.client as w,os,glob,sys
a=w.DispatchEx('Word.Application')
a.Visible=False
a.DisplayAlerts=0
try:
 d=a.Documents.Open(os.path.abspath(glob.glob(sys.argv[1])[0]),AddToRecentFiles=False,ReadOnly=True)
 d.Repaginate()
 d.Fields.Update()
 d.ExportAsFixedFormat(os.path.abspath('report_work/check.pdf'),17)
 d.Close(False)
finally:a.Quit()
