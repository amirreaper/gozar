# منابع — چه داریم، چه اضافه شد، چه رد شد و چرا

تاریخ آخرین سنجش: **۲۰۲۶-۱۱-۱۴** · نسخه: **v2.2.0** · ۴۴ منبع

> هر عدد این‌جا از یک اجرای واقعی می‌آید: `gozar sources -t <target> --per-source 6`
> روی ۴۴ منبع (۲۶۴ نمونه). فهرست زندهٔ منابع و منشأ هر کدام بدون هیچ تستی:
> `gozar sources --list`.

---

## ۱) سه تیر، و اعداد همین سنجش

| تیر | معنی | تعداد | parsed | reached | ok | بازده / ۱۰۰۰ لینک |
|---|---|---|---|---|---|---|
| **measured** | خودِ منبع هر لینک را قبل از انتشار تست کرده | ۱۵ | ۹٬۲۸۳ | ۴۰ | ۳۹ | **۴٫۳۱** |
| **tested** | لیست اجتماعی با نتیجهٔ تست واقعی | ۲۱ | ۲۵٬۸۶۳ | ۴۲ | ۴۰ | ۱٫۶۲ |
| **bulk** | بقیه — بزرگ‌ترین آخر | ۱۰ | ۱۶٬۱۱۹ | ۱۰ | ۹ | ۰٫۶۲ |

سه نتیجه:

1. **ترتیب درست است** و حالا با عدد: measured ~۲٫۷ برابر tested و ~۷ برابر bulk
   بازده دارد.
2. **تیر اول کوچک‌ترین هم هست** (۹٬۲۸۳ در برابر ۲۵٬۸۶۳ لینک)، پس ارزان‌ترین
   چیزی است که اول fetch می‌شود — هم پرثمرترین، هم کم‌هزینه‌ترین.
3. **پنج منبع ۶ از ۶ دادند**: `noahclanman/free-xray-gcp`, `0xRadikal/fast`,
   `0xRadikal/secure`, `mrdevmohamed/All_Configs_Sub`, و بقیهٔ صدر جدول زیر.

### ۱۵ منبع برتر همین سنجش

| # | تیر | ok/tested | منبع |
|---|---|---|---|
| 1 | tested | 6/6 | `noahclanman/free-xray-gcp` |
| 2 | measured | 6/6 | `0xRadikal/Free-v2ray-Configs/fast` |
| 3 | measured | 6/6 | `0xRadikal/Free-v2ray-Configs/secure` |
| 4 | tested | 6/6 | `mrdevmohamed/v2ray-configs/All_Configs_Sub` |
| 5 | measured | 5/6 | `Diversan313/apex-parser` |
| 6 | tested | 5/6 | `mahdibland/ShadowsocksAggregator/Eternity` |
| 7 | measured | 5/6 | `F0rc3Run/F0rc3Run/Best-Results` |
| 8 | measured | 5/6 | `4n0nymou3/multi-proxy-config-fetcher` |
| 9 | tested | 5/6 | `ShatakVPN/ConfigForge-V2Ray` |
| 10 | bulk | 4/6 | `mheidari98/.proxy/ss` |
| 11 | measured | 4/6 | `0xRadikal/Free-v2ray-Configs/verified` |
| 12 | tested | 4/6 | `Argh94/Proxy-List/All_Config` |
| 13 | measured | 4/6 | `sakha1370/OpenRay/output` |
| 14 | bulk | 3/6 | `roosterkid/openproxylist` |
| 15 | tested | 3/6 | `free18/v2ray/v.txt` |

## ۲) دو منبع بازنشسته شدند (۴۰۴)

`Delta-Kronecker/V2ray-Config` دو فایل `config/tcp-pass/batch_003.txt` و
`batch_014.txt` را حمل می‌کردیم. در سنجش ۲۰۲۶-۱۱-۱۴ هر دو **HTTP 404** دادند
(با `curl` جداگانه تأیید شد). حذف شدند و یک تست قرارداد اضافه شد که دیگر منبعِ
غیرقابل‌fetch حمل نشود — «منبعی که fetch نمی‌شود، منبع نیست».

قاعدهٔ قبلی که همان repo را آورده بود پابرجاست (batch_013 یک endpoint را ۱۰٬۰۰۰
بار تکرار می‌کرد و هرگز اضافه نشد)، ولی فایل ۴۰۴ هم وارد نمی‌شود.

## ۳) چطور منابع خودت را اضافه کنی

```bash
gozar discover -i ~/my-nodes.txt -t https://example.com/   # یک‌باره، اول از همه
gozar config --set custom_configs="$HOME/my-nodes.txt"     # هر اجرا
gozar config --set custom_configs="https://example.com/sub"  # ساب خودت
gozar sources --list                                       # فهرست آفلاین + منشأ
```

## ۴) قاعده‌ای که عوض نمی‌شود

ترتیب تیرها «سنجش هدف امروز» نیست، «میزان اثبات خودِ منبع روی لینک‌هایش» است:
سنجش یک هدف، سنجشِ آن هدف هم هست (Google با ۴۲۹ و دیوار جاوااسکریپت جواب
می‌دهد) و کاسکید زود متوقف می‌شود، پس تیری که اول می‌آید تصمیم می‌گیرد چه
آدرس‌هایی اصلاً دیده شوند. اعداد بالا برای **تأیید ترتیب** هستند، نه برای
بازچینش روزانهٔ آن.
