import pdfplumber, json, sys
heads=json.load(open('headings.json'))
pdf=pdfplumber.open(sys.argv[1])
texts=[[l.strip() for l in (p.extract_text() or '').split('\n')] for p in pdf.pages]
toc_pages=[i for i,t in enumerate(texts) if sum('....' in l for l in t)>5]
start=max(toc_pages)+1
res={}; cur=start
for h in heads:
    for i in range(cur,len(texts)):
        if any(l==h for l in texts[i]):
            res[h]=i+1; cur=i; break
    else: print('MISSING',h)
json.dump(res,open('toc.json','w'),indent=1)
print(len(res),'of',len(heads),'toc pages',[i+1 for i in toc_pages])
