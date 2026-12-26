"""Build the offline index. Pass ip2asn-combined.tsv.gz from iptoasn.com."""
import gzip,sys,struct,socket
from pathlib import Path
root=Path(__file__).parent
orgs={'0\t\t':0}
prev={4:0,6:0}
tables={4:bytearray(),6:bytearray()}
def emit(v,num,idx):
    tables[v].extend(num.to_bytes(4 if v==4 else 16,'big')+struct.pack('<I',idx))
with gzip.open(sys.argv[1],'rt',errors='replace') as f:
    for row in f:
        start,end,asn,cc,name=row.rstrip('\n').split('\t',4)
        v=6 if ':' in start else 4
        def ip(s):return int.from_bytes(socket.inet_pton(socket.AF_INET6 if v==6 else socket.AF_INET,s),'big')
        a,b=ip(start),ip(end)
        assert prev[v]<=a<=b,(prev[v],a,b)
        if prev[v]<a:emit(v,prev[v],0)
        prev[v]=b+1
        key=asn+'\t'+cc+'\t'+' '.join(name.split())
        emit(v,a,orgs.setdefault(key,len(orgs)) if int(asn) else 0)
for v,table in tables.items():
    if prev[v] < 1<<(32 if v==4 else 128):emit(v,prev[v],0)
    (root/f'ipv{v}.bin').write_bytes(table)
(root/'networks.tsv').write_text('\n'.join(orgs),encoding='utf8')
