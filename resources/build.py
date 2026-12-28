"""Rebuild the AMD64 resource-only COFF object with Python 3 (optional)."""
from pathlib import Path
from struct import pack
here = Path(__file__).parent
icons = {}
sizes = [16,32,48,64,128,256]
group = pack('<HHH',0,1,len(sizes))
for id,n in enumerate(sizes,1):
    icons[id] = {1033:(here/f'{n}.png').read_bytes()}
    group += pack('<BBBBHHIH',n%256,n%256,0,0,1,32,len(icons[id][1033]),id)
locked = pack('<HHH',0,1,3)
for id,n in enumerate([16,32,48],len(sizes)+1):
    icons[id] = {1033:(here/f'locked-{n}.png').read_bytes()}
    locked += pack('<BBBBHHIH',n,n,0,0,1,32,len(icons[id][1033]),id)
tree = {3:icons,14:{1:{1033:group},2:{1033:locked}},24:{1:{1033:(here/'app.manifest').read_bytes()}}}
data = bytearray()
relocs = bytearray()
def directory(node):
    pos = len(data)
    if isinstance(node,bytes):
        relocs.extend(pack('<IIH',pos,0,3))
        data.extend(pack('<IIII',pos+16,len(node),0,0))
        data.extend(node)
        data.extend(bytes(-len(data)%4))
        return pos
    data.extend(pack('<IIHHHH',0,0,0,0,0,len(node)))
    data.extend(bytes(8*len(node)))
    for i,(ident,child) in enumerate(sorted(node.items())):
        dest=directory(child)
        p=pos+16+i*8
        data[p:p+8]=pack('<II',ident,dest)
    return 0x80000000|pos
directory(tree)
header=pack('<HHIIIHH',0x8664,1,0,60+len(data)+len(relocs),1,0,0)
sect=pack('<8sIIIIIIHHI',b'.rsrc',0,0,len(data),60,60+len(data),0,len(relocs)//10,0,0x40300040)
symbol=pack('<8sIhHBBI',b'.rsrc',0,1,0,3,0,4)
(here.parent/'app_windows_amd64.syso').write_bytes(header+sect+data+relocs+symbol)
