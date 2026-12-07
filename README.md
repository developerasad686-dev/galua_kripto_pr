# GaloisLab — Galua Maydonlari va Kriptografiya Platformasi (Django)

Ushbu dasturiy ta'minot chekli Galua maydonlari ($GF(p)$, $GF(2^n)$ va $GF(p^n)$) ustida arifmetik amallar, kriptografik analizlar va xatoliklarni tuzatuvchi kodlash algoritmlarini amalga oshiradi.

## Imkoniyatlar
1. **Arifmetik Kalkulyator:** $GF(p)$, $GF(2^n)$ va $GF(p^n)$ ustida $+, -, \times, \div, a^k, a^{-1}$ amallari (Kengaytirilgan Yevklid algoritmi qadamlari bilan).
2. **Ko'phadlar va Kayli Jadvallari:** Keltirilmaydigan (irreducible) va primitiv ko'phadlarni avtomatik topish, qo'shish va ko'paytirish matritsalari.
3. **Vizualizatsiya va Grafiklar:** Aylana sikl traektoriyasi ($g^k$), darajalar tarqalishi, elementlar tartibi va ko'paytirish Heatmap jadvali.
4. **AES-128 S-Box Tahlili:** $GF(2^8)$ da S-Box generatsiyasi, Nochiziqlilik va Strict Avalanche Criterion (SAC) bitlar lavinasi matritsasi.
5. **MixColumns / InvMixColumns:** 4×4 State matritsasining MDS matritsa bilan ko'paytirilishi.
6. **AES-128 Shifrlash va Deshifrlash (10 Raund):** `SubBytes`, `ShiftRows`, `MixColumns`, `AddRoundKey` va teskari bosqichlarning har bir raunddagi holati hamda Avalanche grafigi.
7. **Matn Shifrlagich (ECB / CBC + PKCS#7):** Istalgan uzunlikdagi UTF-8 matn yoki Hex ma'lumotlarni blokli shifrlash va deshifrlash.
8. **Reed-Solomon $RS(N, K)$:** Kanal shovqinini simulyatsiya qilish hamda Berlekamp-Massey, Chien Search va Forney algoritmlari orqali xatolarni tiklash.
9. **Elliptik Egri Chiziqlar (ECC):** $y^2 \equiv x^3 + ax + b \pmod p$ egri chizig'i nuqtalari grafigi, $P + Q$ va $k \cdot P$ amallari.
10. **ECDH Kalit Almashish:** Alice va Bob o'rtasida umumiy maxfiy nuqta va SHA-256 KDF orqali AES-128 kalitini shakllantirish.

## O'rnatish va Ishga Tushirish

```bash
cd galois_platform
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python manage.py makemigrations
python manage.py migrate
python manage.py runserver
```

Brauzerda oching: `http://127.0.0.1:8000/`

## Render'ga joylashtirish

GitHub repozitoriysini Render'ga ulang va **Blueprint** sifatida `render.yaml` faylini tanlang. Render PostgreSQL ma'lumotlar bazasi, Django sirli kaliti, statik fayllar va ishga tushirish buyrug'ini avtomatik sozlaydi.
