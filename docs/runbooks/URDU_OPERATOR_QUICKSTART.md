# Hardened Server Platform (HSP) — اردو آپریٹر کوئیک سٹارٹ گائیڈ
## (Concise Urdu Operator Quick-Start)

یہ گائیڈ سسٹم ایڈمنسٹریٹرز کے لیے HSP سرور کے روزمرہ استعمال، سکیورٹی چیک، اور بیک اپ بحالی کے اہم مراحل بیان کرتی ہے۔

### 1. سرور کی موجودہ حالت اور سکیورٹی چیک (System Status & Compliance)
سرور کی صحت، سروسز، ڈسک، اور سکیورٹی بیس لائن چیک کرنے کے لیے یہ کمانڈ چلائیں:
```bash
sudo hsp-status
sudo hsp-ctl --role gw --output /var/lib/hsp/evidence/latest-compliance.json
```
اگر کسی لازمی کنٹرول (Mandatory Control) پر `FAIL` آئے تو بلڈ یا اپڈیٹ کو پروڈکشن میں نہ لے جائیں۔

### 2. بنیادی سکیورٹی اصول (Core Security Rules)
- **Root SSH بند ہے:** ہمیشہ اپنے نام کے ایڈمن اکاؤنٹ (`hspadmin`) اور SSH Key کے ذریعے لاگ اِن کریں۔
- **AppArmor کبھی بند نہ کریں:** کسی ایرر کی صورت میں `aa-disable` یا `aa-complain` استعمال نہ کریں؛ بلکہ کم سے کم اجازت والا رول شامل کریں۔
- **AI اسسٹنٹ صرف مشورے کے لیے ہے:** `hsp-ai-bridge` خودکار تبدیلی نہیں کر سکتا۔ ہر تجویز پر *"AI-generated, verify before use"* درج ہوتا ہے اور انسانی تصدیق لازمی ہے۔

### 3. ایمرجنسی بریک گلاس اور صارف کی رسائی منسوخ کرنا (Break-Glass & Revocation)
- کسی ملازم کی رسائی فوری بند کرنے کے لیے:
  ```bash
  sudo bash /opt/hsp/scripts/hsp-breakglass.sh revoke-user <username>
  ```
- اگر SSH یا شناختی سرور دستیاب نہ ہو تو VMware کونسول پر محفوظ کردہ آف لائن `hsp-breakglass` اکاؤنٹ استعمال کریں اور بعد میں آڈٹ لازمی کریں۔

### 4. انکرپٹڈ بیک اپ اور کلین وی ایم ریسٹور (Encrypted Backup & Restore)
```bash
# بیک اپ لینا
sudo bash /opt/hsp/scripts/hsp-backup.sh gw /var/backups/hsp

# بیک اپ کی تصدیق اور بحالی
sudo bash /opt/hsp/scripts/hsp-restore.sh /var/backups/hsp/<backup-file>.tar.gz.enc --verify-only
```
بیک اپ کی خفیہ کلید (Encryption Key) ہمیشہ سرور سے الگ محفوظ مقام پر رکھیں۔
