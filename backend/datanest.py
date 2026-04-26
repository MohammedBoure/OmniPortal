import os
import shutil
import uuid
import json
import hashlib
import secrets
from datetime import datetime, timedelta
from functools import wraps
from flask import Flask, request, jsonify, send_from_directory, session
from flask_cors import CORS
from werkzeug.utils import secure_filename

app = Flask(__name__)
app.secret_key = secrets.token_hex(32) 

ALLOWED_ORIGINS = [
    "http://qylad-server.duckdns.org:7000",
    "http://127.0.0.1:7001",
    "http://localhost:7001",
    "http://127.0.0.1:5500", 
    "http://localhost:5500"  
]

CORS(app, resources={r"/*": {"origins": ALLOWED_ORIGINS}}, supports_credentials=True)

BASE_UPLOAD_FOLDER = os.path.abspath('uploads')
SHARE_DB_FILE      = os.path.abspath('share_links.json')
os.makedirs(BASE_UPLOAD_FOLDER, exist_ok=True)

app.config['UPLOAD_FOLDER']      = BASE_UPLOAD_FOLDER
app.config['MAX_CONTENT_LENGTH'] = 50 * 1024 * 1024

USERS = {
    "datanest": hashlib.sha256("R3QcY5l4QUQ3kx".encode()).hexdigest(),
}

ALLOWED_EXTENSIONS = {
    'txt', 'pdf', 'png', 'jpg', 'jpeg', 'gif', 'bmp', 'webp',
    'doc', 'docx', 'xls', 'xlsx', 'ppt', 'pptx',
    'zip', 'rar', '7z', 'tar', 'gz',
    'mp3', 'mp4', 'wav', 'avi', 'mkv',
    'py', 'js', 'html', 'css', 'json', 'xml', 'csv',
    'apk', 'md','sql'
}


def allowed_file(filename):
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in ALLOWED_EXTENSIONS

def get_secure_target_path(relative_path):
    if not relative_path:
        relative_path = ''
    relative_path = relative_path.lstrip('/')
    target_path = os.path.abspath(os.path.join(app.config['UPLOAD_FOLDER'], relative_path))
    if not target_path.startswith(app.config['UPLOAD_FOLDER']):
        return None
    return target_path

def load_share_db():
    if not os.path.exists(SHARE_DB_FILE):
        return {}
    with open(SHARE_DB_FILE, 'r', encoding='utf-8') as f:
        return json.load(f)

def save_share_db(db):
    with open(SHARE_DB_FILE, 'w', encoding='utf-8') as f:
        json.dump(db, f, ensure_ascii=False, indent=2)

def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if not session.get('logged_in'):
            return jsonify({'error': 'غير مصرح — يجب تسجيل الدخول أولاً'}), 401
        return f(*args, **kwargs)
    return decorated

@app.route('/auth/login', methods=['POST'])
def login():
    data = request.json or {}
    username = data.get('username', '').strip()
    password = data.get('password', '')

    if not username or not password:
        return jsonify({'error': 'اسم المستخدم وكلمة المرور مطلوبان'}), 400

    hashed = hashlib.sha256(password.encode()).hexdigest()
    if USERS.get(username) != hashed:
        return jsonify({'error': 'اسم المستخدم أو كلمة المرور غير صحيحة'}), 401

    session['logged_in'] = True
    session['username']  = username
    session.permanent    = True
    app.permanent_session_lifetime = timedelta(hours=12)

    return jsonify({'message': f'مرحباً {username}!', 'username': username}), 200

@app.route('/auth/logout', methods=['POST'])
def logout():
    session.clear()
    return jsonify({'message': 'تم تسجيل الخروج'}), 200

@app.route('/auth/me', methods=['GET'])
def me():
    if session.get('logged_in'):
        return jsonify({'logged_in': True, 'username': session['username']}), 200
    return jsonify({'logged_in': False}), 200

@app.route('/files', methods=['GET'])
@login_required
def list_files():
    req_path  = request.args.get('path', '')
    target_path = get_secure_target_path(req_path)

    if not target_path or not os.path.isdir(target_path):
        return jsonify({'error': 'المسار غير موجود أو غير مصرح به'}), 404

    share_db = load_share_db()
    items = []

    for entry in os.scandir(target_path):
        entry_rel = os.path.relpath(entry.path, app.config['UPLOAD_FOLDER'])
        share_token = None
        for token, info in share_db.items():
            if info.get('file_path') == entry_rel:
                if info.get('expires_at') is None or datetime.fromisoformat(info['expires_at']) > datetime.utcnow():
                    share_token = token
                    break

        items.append({
            'name':        entry.name,
            'is_dir':      entry.is_dir(),
            'size':        entry.stat().st_size if entry.is_file() else 0,
            'modified':    entry.stat().st_mtime,
            'share_token': share_token,
        })

    return jsonify({'current_path': req_path, 'items': items}), 200

@app.route('/create-folder', methods=['POST'])
@login_required
def create_folder():
    data        = request.json or {}
    req_path    = data.get('path', '')
    folder_name = data.get('folder_name', '')

    if not folder_name:
        return jsonify({'error': 'اسم المجلد مطلوب'}), 400

    target_path = get_secure_target_path(req_path)
    if not target_path:
        return jsonify({'error': 'مسار غير صالح'}), 400

    safe_name       = secure_filename(folder_name)
    new_folder_path = os.path.join(target_path, safe_name)

    if os.path.exists(new_folder_path):
        return jsonify({'error': 'المجلد موجود بالفعل'}), 409

    os.makedirs(new_folder_path)
    return jsonify({'message': f'تم إنشاء المجلد "{safe_name}" بنجاح'}), 201

@app.route('/upload', methods=['POST'])
@login_required
def upload_file():
    if 'file' not in request.files:
        return jsonify({'error': 'لم يتم العثور على ملف'}), 400

    file     = request.files['file']
    req_path = request.form.get('path', '')

    if file.filename == '':
        return jsonify({'error': 'لم يتم تحديد ملف'}), 400

    if not allowed_file(file.filename):
        return jsonify({'error': 'نوع الملف غير مسموح به'}), 400

    target_path = get_secure_target_path(req_path)
    if not target_path or not os.path.isdir(target_path):
        return jsonify({'error': 'المسار الهدف غير موجود'}), 400

    filename  = secure_filename(file.filename)
    save_path = os.path.join(target_path, filename)
    file.save(save_path)

    return jsonify({
        'message':    'تم الرفع بنجاح',
        'filename':   filename,
        'path_saved': req_path,
        'size_bytes': os.path.getsize(save_path),
    }), 201

@app.route('/download/<path:filepath>', methods=['GET'])
@login_required
def download_file(filepath):
    target_path = get_secure_target_path(filepath)
    if not target_path or not os.path.isfile(target_path):
        return jsonify({'error': 'الملف غير موجود'}), 404

    return send_from_directory(
        os.path.dirname(target_path),
        os.path.basename(target_path),
        as_attachment=True
    )

@app.route('/delete', methods=['DELETE'])
@login_required
def delete_item():
    data      = request.json or {}
    item_path = data.get('path', '')

    if not item_path:
        return jsonify({'error': 'المسار مطلوب'}), 400

    target_path = get_secure_target_path(item_path)
    if not target_path or target_path == app.config['UPLOAD_FOLDER']:
        return jsonify({'error': 'مسار غير صالح أو محمي'}), 400

    if not os.path.exists(target_path):
        return jsonify({'error': 'العنصر غير موجود'}), 404

    rel_path = os.path.relpath(target_path, app.config['UPLOAD_FOLDER'])
    db = load_share_db()
    to_delete = [t for t, info in db.items() if info.get('file_path') == rel_path]
    for t in to_delete:
        del db[t]
    if to_delete:
        save_share_db(db)

    if os.path.isfile(target_path):
        os.remove(target_path)
        msg = f'تم حذف الملف "{os.path.basename(target_path)}"'
    else:
        shutil.rmtree(target_path)
        msg = f'تم حذف المجلد "{os.path.basename(target_path)}"'

    return jsonify({'message': msg}), 200

@app.route('/rename', methods=['PUT'])
@login_required
def rename_item():
    data      = request.json or {}
    item_path = data.get('path', '')
    new_name  = data.get('new_name', '').strip()

    if not item_path or not new_name:
        return jsonify({'error': 'المسار والاسم الجديد مطلوبان'}), 400

    target_path = get_secure_target_path(item_path)
    if not target_path or target_path == app.config['UPLOAD_FOLDER']:
        return jsonify({'error': 'مسار غير صالح'}), 400

    if not os.path.exists(target_path):
        return jsonify({'error': 'العنصر غير موجود'}), 404

    safe_name = secure_filename(new_name)
    if not safe_name:
        return jsonify({'error': 'الاسم الجديد غير صالح'}), 400

    new_path = os.path.join(os.path.dirname(target_path), safe_name)
    if os.path.exists(new_path):
        return jsonify({'error': 'يوجد عنصر بهذا الاسم بالفعل'}), 409

    os.rename(target_path, new_path)
    return jsonify({'message': f'تمت إعادة التسمية إلى "{safe_name}"', 'new_name': safe_name}), 200

@app.route('/move', methods=['PUT'])
@login_required
def move_item():
    data             = request.json or {}
    source_path      = data.get('source_path', '')
    destination_path = data.get('destination_path', '')

    source_target = get_secure_target_path(source_path)
    dest_target   = get_secure_target_path(destination_path)

    if not source_target or source_target == app.config['UPLOAD_FOLDER']:
        return jsonify({'error': 'مسار المصدر غير صالح'}), 400
    if not dest_target or not os.path.isdir(dest_target):
        return jsonify({'error': 'مجلد الوجهة غير موجود'}), 404
    if not os.path.exists(source_target):
        return jsonify({'error': 'العنصر المصدر غير موجود'}), 404
    if os.path.isdir(source_target) and dest_target.startswith(source_target + os.sep):
        return jsonify({'error': 'لا يمكن نقل مجلد إلى داخل نفسه'}), 400

    item_name    = os.path.basename(source_target)
    new_full_path = os.path.join(dest_target, item_name)

    if os.path.exists(new_full_path):
        return jsonify({'error': f'يوجد عنصر بنفس الاسم في الوجهة'}), 409

    shutil.move(source_target, new_full_path)
    return jsonify({
        'message':  f'تم نقل "{item_name}" بنجاح',
        'new_path': os.path.relpath(new_full_path, app.config['UPLOAD_FOLDER'])
    }), 200

@app.route('/share/create', methods=['POST'])
@login_required
def create_share_link():
    data      = request.json or {}
    file_path = data.get('file_path', '')
    expires_hours = data.get('expires_hours')

    if not file_path:
        return jsonify({'error': 'مسار الملف مطلوب'}), 400

    target_path = get_secure_target_path(file_path)
    if not target_path or not os.path.isfile(target_path):
        return jsonify({'error': 'الملف غير موجود'}), 404

    rel_path = os.path.relpath(target_path, app.config['UPLOAD_FOLDER'])

    db = load_share_db()
    old_tokens = [t for t, info in db.items() if info.get('file_path') == rel_path]
    for t in old_tokens:
        del db[t]

    token      = secrets.token_urlsafe(32)
    expires_at = None
    if expires_hours:
        expires_at = (datetime.utcnow() + timedelta(hours=int(expires_hours))).isoformat()

    db[token] = {
        'file_path':  rel_path,
        'filename':   os.path.basename(target_path),
        'created_by': session.get('username'),
        'created_at': datetime.utcnow().isoformat(),
        'expires_at': expires_at,
    }
    save_share_db(db)

    host      = request.host_url.rstrip('/')
    share_url = f"{host}/share/{token}"

    return jsonify({
        'message':   'تم إنشاء رابط المشاركة بنجاح',
        'token':     token,
        'share_url': share_url,
        'expires_at': expires_at,
    }), 201

@app.route('/share/revoke', methods=['DELETE'])
@login_required
def revoke_share_link():
    data  = request.json or {}
    token = data.get('token', '')

    if not token:
        return jsonify({'error': 'التوكن مطلوب'}), 400

    db = load_share_db()
    if token not in db:
        return jsonify({'error': 'الرابط غير موجود'}), 404

    filename = db[token].get('filename', '')
    del db[token]
    save_share_db(db)

    return jsonify({'message': f'تم إلغاء رابط المشاركة لـ "{filename}"'}), 200

@app.route('/share/<token>', methods=['GET'])
def access_shared_file(token):
    db   = load_share_db()
    info = db.get(token)

    if not info:
        return jsonify({'error': 'رابط المشاركة غير صالح أو تم إلغاؤه'}), 404

    if info.get('expires_at'):
        if datetime.fromisoformat(info['expires_at']) < datetime.utcnow():
            return jsonify({'error': 'انتهت صلاحية رابط المشاركة'}), 410

    target_path = get_secure_target_path(info['file_path'])
    if not target_path or not os.path.isfile(target_path):
        return jsonify({'error': 'الملف لم يعد موجوداً على الخادم'}), 404

    return send_from_directory(
        os.path.dirname(target_path),
        os.path.basename(target_path),
        as_attachment=True
    )

@app.route('/share/<token>/info', methods=['GET'])
def shared_file_info(token):
    db   = load_share_db()
    info = db.get(token)

    if not info:
        return jsonify({'error': 'رابط غير صالح'}), 404

    if info.get('expires_at'):
        if datetime.fromisoformat(info['expires_at']) < datetime.utcnow():
            return jsonify({'error': 'انتهت صلاحية الرابط'}), 410

    target_path = get_secure_target_path(info['file_path'])
    file_size   = os.path.getsize(target_path) if target_path and os.path.isfile(target_path) else 0

    return jsonify({
        'filename':   info['filename'],
        'size_bytes': file_size,
        'created_at': info['created_at'],
        'expires_at': info.get('expires_at'),
        'shared_by':  info.get('created_by'),
    }), 200

if __name__ == '__main__':
    app.run(host='0.0.0.0', debug=True, port=7001)