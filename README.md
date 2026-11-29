# Tekyaz · Fırsat İlerleme Takibi

Şifreli tek sayfalık uygulama. `index.html` içeriği AES-256-GCM ile şifrelidir (anahtar PBKDF2-SHA256, 600.000 tur);
şifre olmadan repo ya da sayfa kaynağından veri okunamaz. Şifre repoda tutulmaz.

- `index.html`: şifreli sayfa (GitHub Pages)
- `encrypt_page.py`: şifreleme aracı: `python3 encrypt_page.py <girdi.html> <sifre_dosyasi> index.html`

Güncelleme, kullanıcının tetiklediği "Fırsat İlerleme Takibi – Güncelle" görevi ile yapılır.
