#!/usr/bin/env python3
"""Fırsat takip sayfasını şifreler: AES-256-GCM, anahtar PBKDF2-SHA256 (600.000 tur) ile şifreden türetilir.
Kullanım: python3 encrypt_page.py <girdi.html> <sifre_dosyasi> <cikti/index.html>
Tarayıcıda Web Crypto ile çözülür; şifre olmadan repo veya sayfa kaynağından içerik okunamaz."""
import sys, os, base64, json
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes

src, pwfile, out = sys.argv[1:4]
pw = open(pwfile, encoding='utf-8').read().strip()
if len(pw) < 8:
    sys.exit("Şifre en az 8 karakter olmalı")
html = open(src, encoding='utf-8').read().encode('utf-8')
ITER = 600000
salt, iv = os.urandom(16), os.urandom(12)
key = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=ITER).derive(pw.encode('utf-8'))
ct = AESGCM(key).encrypt(iv, html, None)
payload = json.dumps({"s": base64.b64encode(salt).decode(), "i": base64.b64encode(iv).decode(),
                      "n": ITER, "c": base64.b64encode(ct).decode()})

page = """<!DOCTYPE html>
<html lang="tr"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex,nofollow">
<title>Tekyaz Fırsat İlerleme Takibi</title>
<style>
body{margin:0;font-family:-apple-system,Segoe UI,Roboto,Arial,sans-serif;background:#f6f7f9;color:#1d2330;display:flex;min-height:100vh;align-items:center;justify-content:center}
.box{background:#fff;border:1px solid #e3e6ec;border-radius:12px;padding:28px;width:min(360px,90vw)}
h1{font-size:18px;margin:0 0 6px}p{color:#6b7383;font-size:13px;margin:0 0 18px}
input[type=password]{width:100%;box-sizing:border-box;padding:10px 12px;border:1px solid #e3e6ec;border-radius:8px;font-size:15px}
button{width:100%;margin-top:12px;padding:10px;border:0;border-radius:8px;background:#2f5bd3;color:#fff;font-size:15px;cursor:pointer}
label{display:flex;gap:6px;align-items:center;font-size:13px;color:#6b7383;margin-top:12px}
.err{color:#c94545;font-size:13px;margin-top:10px;min-height:18px}
</style></head><body>
<form class="box" id="f"><h1>Tekyaz · Fırsat İlerleme Takibi</h1><p>Bu sayfa şifrelidir. Devam etmek için şifreyi gir.</p>
<input type="password" id="pw" placeholder="Şifre" autofocus autocomplete="current-password">
<label><input type="checkbox" id="rem"> Bu cihazda hatırla</label>
<button type="submit" id="btn">Aç</button><div class="err" id="err"></div></form>
<script>
const P=__PAYLOAD__;
const b=s=>Uint8Array.from(atob(s),c=>c.charCodeAt(0));
async function open_(pw){
  const k0=await crypto.subtle.importKey('raw',new TextEncoder().encode(pw),'PBKDF2',false,['deriveKey']);
  const k=await crypto.subtle.deriveKey({name:'PBKDF2',salt:b(P.s),iterations:P.n,hash:'SHA-256'},k0,{name:'AES-GCM',length:256},false,['decrypt']);
  const pt=await crypto.subtle.decrypt({name:'AES-GCM',iv:b(P.i)},k,b(P.c));
  return new TextDecoder().decode(pt);
}
async function go(pw,remember){
  document.getElementById('btn').textContent='Açılıyor…';
  try{const html=await open_(pw);
    try{remember?localStorage.setItem('ft_pw',pw):null}catch(e){}
    document.open();document.write(html);document.close();
  }catch(e){
    try{localStorage.removeItem('ft_pw')}catch(_){}
    document.getElementById('err').textContent='Şifre hatalı.';document.getElementById('btn').textContent='Aç';
  }
}
document.getElementById('f').onsubmit=e=>{e.preventDefault();go(document.getElementById('pw').value,document.getElementById('rem').checked)};
try{const s=localStorage.getItem('ft_pw');if(s)go(s,true)}catch(e){}
</script></body></html>
""".replace('__PAYLOAD__', payload)
os.makedirs(os.path.dirname(out) or '.', exist_ok=True)
open(out, 'w', encoding='utf-8').write(page)
print(f"OK: {out} ({len(page)//1024} KB)")
