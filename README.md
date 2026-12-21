# Oracle Web App

A web console for looking up and editing item prices in an Oracle database. Changes stay pending until you commit them, so you can review or roll back first.

<div dir="rtl">

واجهة ويب للبحث في أسعار الأصناف وتعديلها على قاعدة Oracle، مع مراجعة التغييرات قبل الحفظ النهائي (Commit / Rollback).

</div>

## Features

- Search by item ID, description (English or Arabic), product code or legacy code
- Cash prices and per-customer prices
- Edit and insert prices, with a before/after view of every pending change
- **Price chain:** closes the previous open price when a new one starts
- Commit or roll back per user session
- User accounts with hashed passwords, and an audit log of every change

## Setup

```
pip install -r requirements.txt
```

1. Copy `config.example.json` to `config.json` and enter the database user, password and DSN.
2. Run `python app.py` and open `http://127.0.0.1:5000`.
3. Create the first user on the setup page.

| Setting | Meaning |
| --- | --- |
| `SECRET_KEY` (environment) | Session key. Without it, users are signed out on every restart |
| `ORACLE_CLIENT_DIR` (environment) | Oracle Instant Client folder, for databases that need thick mode |
| `manager_config.json` (optional) | `host`, `port` and `debug` |

Run it as a single process, because pending transactions are kept in memory.

## Expected tables

The table and column names are **generic examples**. Change them in `app.py` to match your own schema.

| Table | Contents |
| --- | --- |
| `PRICING.ITEM_PRICES` | Cash prices per item |
| `PRICING.CUSTOMER_ITEM_PRICES` | Prices per customer |
| `PRICING.ITEM_MASTER` | Items and the product they belong to |
| `PRICING.PRODUCTS` | Product code and legacy code |
| `PRICING.PRODUCT_NAMES` | Descriptions (language 1 = English, 2 = Arabic) |

Use a database account that can only reach these tables.

## Author

[Abdelrahman-Elsayed-2001](https://github.com/Abdelrahman-Elsayed-2001)
