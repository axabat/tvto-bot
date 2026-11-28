"""Adrin Institute production web/API server. Configure secrets and card details via environment/admin UI."""
from __future__ import annotations
import json, os, re, secrets, sqlite3, uuid
from datetime import datetime, timezone
from pathlib import Path
from functools import wraps
from flask import Flask, jsonify, request, session, send_from_directory, abort
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename

ROOT = Path(__file__).resolve().parent
DIST = ROOT / 'dist'
DATA_DIR = Path(os.environ.get('ADRIN_DATA_DIR', ROOT / 'data')).resolve()
UPLOAD_DIR = DATA_DIR / 'private_uploads'
DB_PATH = Path(os.environ.get('ADRIN_DB_PATH', DATA_DIR / 'adrin.sqlite3'))
ALLOWED_UPLOADS = {'.pdf', '.doc', '.docx', '.png', '.jpg', '.jpeg', '.webp'}
ADMIN_USERNAME = os.environ.get('ADRIN_ADMIN_USERNAME', 'admin')
ADMIN_PASSWORD = os.environ.get('ADRIN_ADMIN_PASSWORD', '')
SECRET_KEY = os.environ.get('ADRIN_SECRET_KEY', '')
if os.environ.get('FLASK_ENV') == 'production' and not SECRET_KEY:
    raise RuntimeError('در محیط production متغیر ADRIN_SECRET_KEY باید تنظیم شود.')

app = Flask(__name__, static_folder=None)
app.config.update(SECRET_KEY=SECRET_KEY or secrets.token_hex(32), SESSION_COOKIE_HTTPONLY=True,
                 SESSION_COOKIE_SAMESITE='Lax', SESSION_COOKIE_SECURE=os.environ.get('ADRIN_HTTPS', '0') == '1',
                 MAX_CONTENT_LENGTH=10 * 1024 * 1024)

COLLECTIONS = {'products','articles','faqs','services','tariffs','slides','announcements','team','media','menus','reviews','statistics','editor_state'}

def db():
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(DB_PATH, timeout=20)
    con.row_factory = sqlite3.Row
    con.execute('PRAGMA journal_mode=WAL')
    return con

def init_db():
    with db() as con:
        con.executescript('''
        CREATE TABLE IF NOT EXISTS site_data (key TEXT PRIMARY KEY, value TEXT NOT NULL, updated_at TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL, updated_at TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS orders (
          code TEXT PRIMARY KEY, name TEXT NOT NULL, phone TEXT NOT NULL, payload TEXT NOT NULL,
          status TEXT NOT NULL DEFAULT 'در انتظار بررسی', payment_status TEXT NOT NULL DEFAULT 'پرداخت‌نشده',
          payment_last4 TEXT, proof_path TEXT, admin_note TEXT, cost TEXT, installments TEXT,
          access_url TEXT, downloads TEXT NOT NULL DEFAULT '[]', created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS login_attempts (ip TEXT PRIMARY KEY, count INTEGER NOT NULL, tried_at TEXT NOT NULL);
        ''')

def now(): return datetime.now(timezone.utc).isoformat()
def json_body(): return request.get_json(silent=True) or {}
def admin_required(fn):
    @wraps(fn)
    def wrapped(*args, **kwargs):
        if not session.get('adrin_admin'):
            return jsonify(error='برای ادامه، مدیر باید وارد سامانه شود.'), 401
        return fn(*args, **kwargs)
    return wrapped

def csrf_required(fn):
    @wraps(fn)
    def wrapped(*args, **kwargs):
        token = request.headers.get('X-CSRF-Token', '')
        if not token or not secrets.compare_digest(token, str(session.get('csrf', ''))):
            return jsonify(error='درخواست معتبر نیست؛ صفحه را تازه‌سازی کنید.'), 403
        return fn(*args, **kwargs)
    return wrapped

def order_json(row, private=False):
    payload = json.loads(row['payload'] or '{}')
    result = {'code':row['code'],'name':row['name'],'phone':row['phone'],'payload':payload,
              'title':payload.get('title') or payload.get('kind') or 'درخواست پژوهشی',
              'status':row['status'],'paymentStatus':row['payment_status'],'cost':row['cost'],
              'installments':row['installments'],'adminNote':row['admin_note'],
              'accessActive':row['payment_status']=='تأییدشده','accessUrl':row['access_url'] if row['payment_status']=='تأییدشده' else None,
              'downloads':json.loads(row['downloads'] or '[]'),'createdAt':row['created_at']}
    if private:
        result['paymentLast4'] = row['payment_last4']
        result['hasReceipt'] = bool(row['proof_path'])
        result['receiptName'] = Path(row['proof_path']).name if row['proof_path'] else None
    return result

@app.get('/api/health')
def health():
    init_db()
    return jsonify(status='ok', storage='sqlite', adminConfigured=bool(ADMIN_PASSWORD), transferConfigured=bool(get_setting('transfer_card')))

def get_setting(key, default=''):
    with db() as con:
        row=con.execute('SELECT value FROM settings WHERE key=?',(key,)).fetchone()
    return row['value'] if row else default

def set_setting(key, value):
    with db() as con:
        con.execute('INSERT INTO settings(key,value,updated_at) VALUES(?,?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value,updated_at=excluded.updated_at',(key,str(value),now()))

@app.get('/api/site')
def public_site():
    init_db()
    with db() as con:
        data={r['key']:json.loads(r['value']) for r in con.execute('SELECT key,value FROM site_data')}
    return jsonify(settings={'instituteName':'موسسه پژوهشی آدرین','transferCard':get_setting('transfer_card'),
                             'transferHolder':get_setting('transfer_holder'),'transferBank':get_setting('transfer_bank')},data=data)

@app.post('/api/admin/login')
def admin_login():
    init_db()
    # Use the direct peer address; trusting arbitrary X-Forwarded-For lets clients evade throttling.
    ip=request.remote_addr or 'unknown'
    with db() as con:
        row=con.execute('SELECT count,tried_at FROM login_attempts WHERE ip=?',(ip,)).fetchone()
        if row:
            try: still_limited=(datetime.now(timezone.utc)-datetime.fromisoformat(row['tried_at'])).total_seconds()<900
            except ValueError: still_limited=False
            if row['count']>=10 and still_limited:
                return jsonify(error='تلاش‌های ورود بیش از حد مجاز است؛ ۱۵ دقیقه بعد دوباره امتحان کنید.'),429
    body=json_body()
    username=str(body.get('username',''))
    password=str(body.get('password',''))
    if not ADMIN_PASSWORD:
        return jsonify(error='رمز مدیر روی سرور پیکربندی نشده است. متغیر ADRIN_ADMIN_PASSWORD را تنظیم کنید.'),503
    if not secrets.compare_digest(username,ADMIN_USERNAME) or not secrets.compare_digest(password,ADMIN_PASSWORD):
        prior_count=row['count'] if row and still_limited else 0
        with db() as con:
            con.execute('INSERT INTO login_attempts(ip,count,tried_at) VALUES(?,?,?) ON CONFLICT(ip) DO UPDATE SET count=excluded.count,tried_at=excluded.tried_at',(ip,prior_count+1,now()))
        return jsonify(error='نام کاربری یا گذرواژه درست نیست.'),401
    session.clear(); session['adrin_admin']=True; session['csrf']=secrets.token_urlsafe(32)
    with db() as con: con.execute('DELETE FROM login_attempts WHERE ip=?',(ip,))
    return jsonify(ok=True,csrf=session['csrf'])

@app.get('/api/admin/me')
def admin_me():
    if not session.get('adrin_admin'): return jsonify(authenticated=False),401
    if not session.get('csrf'): session['csrf']=secrets.token_urlsafe(32)
    return jsonify(authenticated=True,csrf=session['csrf'])

@app.post('/api/admin/logout')
@admin_required
@csrf_required
def admin_logout():
    session.clear(); return jsonify(ok=True)

@app.get('/api/admin/settings')
@admin_required
def admin_settings():
    with db() as con: data={r['key']:r['value'] for r in con.execute('SELECT key,value FROM settings')}
    return jsonify(data=data,csrf=session.get('csrf'))

@app.put('/api/admin/settings')
@admin_required
@csrf_required
def update_settings():
    body=json_body(); card=re.sub(r'\D','',str(body.get('transferCard','')))
    holder=str(body.get('transferHolder','')).strip(); bank=str(body.get('transferBank','')).strip()
    if card and len(card)!=16: return jsonify(error='شماره کارت باید ۱۶ رقم باشد.'),400
    if card and not holder: return jsonify(error='نام صاحب کارت را وارد کنید.'),400
    for k,v in [('transfer_card',card),('transfer_holder',holder),('transfer_bank',bank)]: set_setting(k,v)
    return jsonify(ok=True)

@app.get('/api/admin/data/<collection>')
@admin_required
def admin_get_data(collection):
    if collection not in COLLECTIONS: abort(404)
    with db() as con: row=con.execute('SELECT value FROM site_data WHERE key=?',(collection,)).fetchone()
    return jsonify(value=json.loads(row['value']) if row else None)

@app.put('/api/admin/data/<collection>')
@admin_required
@csrf_required
def admin_put_data(collection):
    if collection not in COLLECTIONS: abort(404)
    value=request.get_json(silent=True)
    if value is None: return jsonify(error='محتوای معتبر ارسال کنید.'),400
    raw=json.dumps(value,ensure_ascii=False)
    if len(raw)>2_000_000: return jsonify(error='حجم محتوا بیش از حد مجاز است.'),413
    with db() as con:
        con.execute('INSERT INTO site_data(key,value,updated_at) VALUES(?,?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value,updated_at=excluded.updated_at',(collection,raw,now()))
    return jsonify(ok=True)

@app.post('/api/orders')
def create_order():
    init_db()
    if request.content_type and request.content_type.startswith('multipart/form-data'):
        raw=request.form.get('payload','{}')
        try: payload=json.loads(raw)
        except Exception: return jsonify(error='اطلاعات سفارش قابل خواندن نیست.'),400
    else: payload=json_body()
    name=str(payload.get('name','')).strip(); phone=re.sub(r'\s+','',str(payload.get('phone','')))
    if len(name)<2 or not re.fullmatch(r'[+0-9۰-۹-]{8,16}',phone): return jsonify(error='نام و شماره همراه معتبر وارد کنید.'),400
    code='ADR-'+secrets.token_hex(4).upper()
    files=[]
    if request.files:
        UPLOAD_DIR.mkdir(parents=True,exist_ok=True)
        for file in request.files.getlist('files'):
            if not file or not file.filename: continue
            ext=Path(secure_filename(file.filename)).suffix.lower()
            if ext not in ALLOWED_UPLOADS: return jsonify(error='نوع فایل مجاز نیست.'),400
            name_on_disk=f'{code}-{uuid.uuid4().hex}{ext}'; file.save(UPLOAD_DIR/name_on_disk); files.append({'name':secure_filename(file.filename),'id':name_on_disk})
    payload['attachments']=files
    with db() as con:
        con.execute('INSERT INTO orders(code,name,phone,payload,created_at,updated_at) VALUES(?,?,?,?,?,?)',(code,name,phone,json.dumps(payload,ensure_ascii=False),now(),now()))
    return jsonify(code=code,status='در انتظار بررسی',paymentStatus='پرداخت‌نشده',message='درخواست شما در سامانه ثبت شد. کد رهگیری را نگه دارید.'),201

@app.get('/api/orders/<code>')
def get_order(code):
    phone=re.sub(r'\s+','',request.args.get('phone',''))
    with db() as con: row=con.execute('SELECT * FROM orders WHERE code=? AND phone=?',(code,phone)).fetchone()
    if not row: return jsonify(error='درخواستی با این کد و شماره همراه یافت نشد.'),404
    return jsonify(order_json(row))

@app.post('/api/orders/<code>/payment')
def submit_payment(code):
    phone=re.sub(r'\s+','',request.form.get('phone','')); last4=re.sub(r'\D','',request.form.get('last4',''))
    receipt=request.files.get('receipt')
    if len(last4)!=4: return jsonify(error='چهار رقم پایانی کارت پرداخت‌کننده را وارد کنید.'),400
    if not receipt or not receipt.filename: return jsonify(error='تصویر یا فایل رسید واریز را بارگذاری کنید.'),400
    ext=Path(secure_filename(receipt.filename)).suffix.lower()
    if ext not in {'.pdf','.png','.jpg','.jpeg','.webp'}: return jsonify(error='رسید باید PDF یا تصویر باشد.'),400
    with db() as con: row=con.execute('SELECT * FROM orders WHERE code=? AND phone=?',(code,phone)).fetchone()
    if not row: return jsonify(error='سفارش با این کد و شماره همراه یافت نشد.'),404
    if row['payment_status']=='تأییدشده': return jsonify(error='پرداخت این سفارش قبلاً تأیید شده است.'),409
    UPLOAD_DIR.mkdir(parents=True,exist_ok=True)
    filename=f'proof-{code}-{uuid.uuid4().hex}{ext}'; receipt.save(UPLOAD_DIR/filename)
    with db() as con:
        con.execute("UPDATE orders SET payment_last4=?,proof_path=?,payment_status='در انتظار بررسی',status='در انتظار بررسی پرداخت',updated_at=? WHERE code=?",(last4,filename,now(),code))
    return jsonify(ok=True,code=code,paymentStatus='در انتظار بررسی',message='رسید شما برای بررسی مدیر ثبت شد.'),201

@app.get('/api/admin/orders')
@admin_required
def admin_orders():
    with db() as con: rows=con.execute('SELECT * FROM orders ORDER BY created_at DESC').fetchall()
    return jsonify(orders=[order_json(r,True) for r in rows])

@app.patch('/api/admin/orders/<code>')
@admin_required
@csrf_required
def admin_update_order(code):
    body=json_body()
    allowed={'در انتظار بررسی','در حال هماهنگی','مشاوره انجام شد','بسته‌شده','در انتظار بررسی پرداخت','پرداخت تأیید شد','رد پرداخت'}
    status=body.get('status'); payment=body.get('paymentStatus')
    with db() as con:
        row=con.execute('SELECT * FROM orders WHERE code=?',(code,)).fetchone()
        if not row: return jsonify(error='سفارش پیدا نشد.'),404
        new_status=status if status in allowed else row['status']
        new_payment=payment if payment in {'پرداخت‌نشده','در انتظار بررسی','تأییدشده','ردشده'} else row['payment_status']
        if new_payment=='تأییدشده' and (not row['proof_path'] or not row['payment_last4']):
            return jsonify(error='برای تأیید پرداخت باید رسید و چهار رقم پایانی ثبت شده باشد.'),400
        if new_payment=='تأییدشده': new_status='پرداخت تأیید شد'
        con.execute('UPDATE orders SET status=?,payment_status=?,admin_note=?,cost=?,installments=?,access_url=?,downloads=?,updated_at=? WHERE code=?',
                    (new_status,new_payment,body.get('adminNote',row['admin_note']),body.get('cost',row['cost']),body.get('installments',row['installments']),body.get('accessUrl',row['access_url']),json.dumps(body.get('downloads',json.loads(row['downloads'] or '[]')),ensure_ascii=False),now(),code))
        updated=con.execute('SELECT * FROM orders WHERE code=?',(code,)).fetchone()
    return jsonify(order=order_json(updated,True))

@app.get('/api/admin/proof/<code>')
@admin_required
def admin_proof(code):
    with db() as con: row=con.execute('SELECT proof_path FROM orders WHERE code=?',(code,)).fetchone()
    if not row or not row['proof_path']: abort(404)
    return send_from_directory(UPLOAD_DIR,row['proof_path'],as_attachment=False)

@app.get('/api/admin/orders/<code>/download')
@admin_required
def admin_order_download(code):
    with db() as con: row=con.execute('SELECT payload FROM orders WHERE code=?',(code,)).fetchone()
    if not row: abort(404)
    payload=json.loads(row['payload']); return jsonify(attachments=payload.get('attachments',[]))

@app.get('/api/admin/files/<code>/<file_id>')
@admin_required
def admin_customer_file(code,file_id):
    with db() as con: row=con.execute('SELECT payload FROM orders WHERE code=?',(code,)).fetchone()
    if not row: abort(404)
    allowed={x.get('id') for x in json.loads(row['payload']).get('attachments',[])}
    if file_id not in allowed: abort(404)
    return send_from_directory(UPLOAD_DIR,file_id,as_attachment=True)

@app.get('/api/download/<code>/<file_id>')
def customer_download(code,file_id):
    phone=re.sub(r'\s+','',request.args.get('phone',''))
    with db() as con: row=con.execute('SELECT * FROM orders WHERE code=? AND phone=?',(code,phone)).fetchone()
    if not row or row['payment_status']!='تأییدشده': return jsonify(error='دسترسی پس از تأیید پرداخت فعال می‌شود.'),403
    payload=json.loads(row['payload']); allowed={x.get('id') for x in payload.get('attachments',[])}
    if file_id not in allowed: abort(404)
    return send_from_directory(UPLOAD_DIR,file_id,as_attachment=True)

@app.errorhandler(413)
def too_large(_): return jsonify(error='حجم فایل بیش از حد مجاز است.'),413

@app.get('/')
@app.get('/<path:path>')
def frontend(path=''):
    if not DIST.exists(): return 'نسخهٔ سایت ساخته نشده است؛ ابتدا npm run build را اجرا کنید.',503
    target=(DIST/path).resolve()
    try: target.relative_to(DIST.resolve())
    except ValueError: abort(404)
    if path and target.is_file(): return send_from_directory(DIST,path)
    return send_from_directory(DIST,'index.html')

init_db()
