"""Draws docs/images/signing-pipeline.png, the diagram in the README.

The pictures are code so they stay accurate: change a label here and rerun.
Needs Pillow and the Inter font.  Run from the repo root:
    python3 docs/images/make_diagrams.py docs/images
"""
import sys, os
from PIL import Image, ImageDraw, ImageFont
OUT = sys.argv[1]
S = 2  # draw at 2x for sharp text
F = "/usr/share/fonts/opentype/inter/"
def font(w, size): return ImageFont.truetype(F + {"r":"Inter-Regular.otf","m":"Inter-Medium.otf","b":"Inter-SemiBold.otf"}[w], size*S)
MONO = lambda size: ImageFont.truetype("/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf", size*S)
INK, MUTED, LINE, BG = (17,24,39), (90,100,118), (148,160,180), (255,255,255)
PAL = {"blue":((239,246,255),(59,130,246)), "green":((236,253,245),(16,185,129)), "amber":((255,251,235),(217,119,6)),
       "violet":((245,243,255),(124,58,237)), "gray":((248,250,252),(148,163,184)), "rose":((255,241,242),(225,29,72))}
def canvas(w, h):
    im = Image.new("RGB", (w*S, h*S), BG); d = ImageDraw.Draw(im); return im, d
def dashed_rect(d, xy, color, r, width):
    x0,y0,x1,y1 = xy; dash=10*S
    for x in range(int(x0+r), int(x1-r), dash*2):
        d.line([(x,y0),(min(x+dash,x1-r),y0)], fill=color, width=width); d.line([(x,y1),(min(x+dash,x1-r),y1)], fill=color, width=width)
    for y in range(int(y0+r), int(y1-r), dash*2):
        d.line([(x0,y),(x0,min(y+dash,y1-r))], fill=color, width=width); d.line([(x1,y),(x1,min(y+dash,y1-r))], fill=color, width=width)
    for (cx,cy,a0) in ((x0,y0,180),(x1-2*r,y0,270),(x1-2*r,y1-2*r,0),(x0,y1-2*r,90)):
        d.arc([cx,cy,cx+2*r,cy+2*r], a0, a0+90, fill=color, width=width)
def box(d, x, y, w, h, title, lines=(), pal="blue", tag=None, dashed=False, mono_lines=False):
    fill, edge = PAL[pal]; xy=[x*S,y*S,(x+w)*S,(y+h)*S]; r=14*S
    d.rounded_rectangle(xy, r, fill=fill)
    if dashed: dashed_rect(d, xy, edge, r, 2*S)
    else: d.rounded_rectangle(xy, r, outline=edge, width=2*S)
    ty = y+16
    if tag:
        tf=font("b",11); tw=d.textlength(tag, font=tf)/S
        d.rounded_rectangle([(x+16)*S,ty*S,(x+16+tw+16)*S,(ty+20)*S], 10*S, fill=edge)
        d.text(((x+24)*S,(ty+3)*S), tag, font=tf, fill=(255,255,255)); ty += 30
    d.text(((x+16)*S, ty*S), title, font=font("b",18), fill=INK); ty += 30
    for ln in lines:
        f = MONO(13) if (mono_lines or ln.startswith("`")) else font("r",14)
        d.text(((x+16)*S, ty*S), ln.strip("`"), font=f, fill=MUTED if not ln.startswith("`") else (55,65,81)); ty += 22
def arrow(d, pts, label=None, color=LINE, dashed=False, lpos=0.5, loff=(0,-22)):
    P=[(a*S,b*S) for a,b in pts]
    for (a,b) in zip(P,P[1:]):
        if dashed:
            import math
            L=math.dist(a,b); n=int(L/(16*S))
            for i in range(0,n,1):
                if i%2==0:
                    t0=i/n; t1=min((i+1)/n,1)
                    d.line([(a[0]+(b[0]-a[0])*t0,a[1]+(b[1]-a[1])*t0),(a[0]+(b[0]-a[0])*t1,a[1]+(b[1]-a[1])*t1)], fill=color, width=3*S)
        else: d.line([a,b], fill=color, width=3*S)
    (x0,y0),(x1,y1)=P[-2],P[-1]
    import math
    ang=math.atan2(y1-y0,x1-x0); L=14*S
    d.polygon([(x1,y1),(x1-L*math.cos(ang-0.45),y1-L*math.sin(ang-0.45)),(x1-L*math.cos(ang+0.45),y1-L*math.sin(ang+0.45))], fill=color)
    if label:
        (a,b)=pts[0],pts[1] if len(pts)==2 else (pts[len(pts)//2-1],pts[len(pts)//2])
        mx=a[0]+(b[0]-a[0])*lpos+loff[0]; my=a[1]+(b[1]-a[1])*lpos+loff[1]
        f=font("m",13); tw=d.textlength(label,font=f)/S
        d.rounded_rectangle([(mx-tw/2-8)*S,(my-3)*S,(mx+tw/2+8)*S,(my+19)*S], 8*S, fill=BG)
        d.text(((mx-tw/2)*S,my*S), label, font=f, fill=INK)
def header(d, title, sub, w):
    d.text((40*S,28*S), title, font=font("b",26), fill=INK)
    d.text((40*S,66*S), sub, font=font("r",15), fill=MUTED)
def save(im, name):
    w,h=im.size; im=im.resize((w*3//4, h*3//4), Image.LANCZOS)  # 1.5x of layout size
    im.save(os.path.join(OUT,name), optimize=True); print(name, im.size, os.path.getsize(os.path.join(OUT,name)))

# ---------- Signing pipeline ----------
W,H=1184,470
im,d=canvas(W,H)
header(d,"What happens to one file","Every upload gets its own key pair. Nothing can sign that file again later.",W)
steps=[("1","Read bytes","request.files","gray"),("2","Hash","SHA-256 of the raw bytes","blue"),
       ("3","New key pair","RSA, 2048 bits, made for this file only","violet"),("4","Sign","PKCS#1 v1.5 over SHA-256","violet"),
       ("5","Seal","SHA-256(hash + signature)","blue"),("6","Forget","private key is never stored","rose")]
x=40; bw=164; gap=24
for i,(n,t,sub,p) in enumerate(steps):
    fill,edge=PAL[p]
    d.rounded_rectangle([x*S,130*S,(x+bw)*S,260*S],14*S,fill=fill,outline=edge,width=2*S)
    d.ellipse([(x+14)*S,(144)*S,(x+42)*S,(172)*S],fill=edge); d.text(((x+23)*S,(147)*S),n,font=font("b",15),fill=(255,255,255))
    d.text(((x+14)*S,182*S),t,font=font("b",17),fill=INK)
    # wrap sub
    words=sub.split(); line=""; yy=212
    for w_ in words:
        if d.textlength(line+" "+w_,font=font("r",13))/S>bw-28: d.text(((x+14)*S,yy*S),line.strip(),font=font("r",13),fill=MUTED); yy+=19; line=w_
        else: line+=" "+w_
    d.text(((x+14)*S,yy*S),line.strip(),font=font("r",13),fill=MUTED)
    if i<len(steps)-1: arrow(d,[(x+bw+3,195),(x+bw+gap-3,195)])
    x+=bw+gap
# stored vs shipped
box(d,40,300,532,130,"Kept on the server",["`original_hash, signature (hex), post_signature_hash","`public_key_pem, public_key_hash, file text"],pal="gray")
box(d,612,300,532,130,"Shipped in the zip",["`notes.txt        the file","`notes.sig        raw signature bytes","`public_key.pem   key to check it with"],pal="green")
save(im,"signing-pipeline.png")
