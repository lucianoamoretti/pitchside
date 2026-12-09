# Gera o bloco de traduções do index.html a partir de strings.py.
import json,re,sys,os
sys.path.insert(0,os.path.dirname(__file__))
from strings import T,P
D={r[0]:list(r[1:]) for r in T}
assert len(D)==len(T),'chave repetida'
pat=[[p[0].replace('\\','\\\\') if False else p[0]]+list(p[1:]) for p in P]
blob='const I18N='+json.dumps(D,ensure_ascii=False,separators=(',',':'))+',I18P='+json.dumps(pat,ensure_ascii=False,separators=(',',':'))+';'
f=os.path.join(os.path.dirname(__file__),'..','index.html')
s=open(f).read()
a,b='/*I18N-DATA*/','/*/I18N-DATA*/'
s=s[:s.index(a)+len(a)]+blob+s[s.index(b):]
open(f,'w').write(s);print('ok',len(blob))
