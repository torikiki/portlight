"""Pass the flag-icons flags/4x3 folder. Requires cairosvg and Pillow."""
import io,sys,cairosvg
from pathlib import Path
from PIL import Image
with Path(__file__).with_name('flags.bin').open('wb') as out:
    for path in sorted(Path(sys.argv[1]).glob('??.svg')):
        data=cairosvg.svg2png(bytestring=path.read_bytes(),output_width=128,output_height=96)
        img=Image.open(io.BytesIO(data)).convert('RGB').resize((32,24),Image.Resampling.LANCZOS)
        out.write(path.stem.upper().encode()+img.tobytes('raw','BGRX'))
