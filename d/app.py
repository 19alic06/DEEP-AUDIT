from flask import Flask, render_template, request, jsonify, redirect, url_for, session
from werkzeug.security import generate_password_hash, check_password_hash
import sqlite3
import re
import os
app = Flask(__name__)
app.secret_key = 'super-secret-crypto-key-deep-audit' 

def init_db():
    conn = sqlite3.connect('deep_audit.db')
    cursor = conn.cursor()
    
    cursor.execute('''CREATE TABLE IF NOT EXISTS users (
                        user_id INTEGER PRIMARY KEY AUTOINCREMENT,
                        username TEXT UNIQUE,
                        email TEXT UNIQUE,
                        password_hash TEXT)''')
    
  
    cursor.execute('''CREATE TABLE IF NOT EXISTS risk_patterns (
                        pattern_id INTEGER PRIMARY KEY AUTOINCREMENT,
                        risk_level TEXT,
                        category TEXT,
                        keyword_phrase TEXT,
                        description TEXT)''')
    
    
    cursor.execute('''CREATE TABLE IF NOT EXISTS documents (
                        doc_id INTEGER PRIMARY KEY AUTOINCREMENT,
                        user_id INTEGER,
                        doc_name TEXT,
                        overall_score INTEGER,
                        status TEXT)''')
    
  
    try:
        cursor.execute("ALTER TABLE documents ADD COLUMN user_id INTEGER;")
        conn.commit()
    except sqlite3.OperationalError:
       
        pass

    
    cursor.execute("SELECT COUNT(*) FROM risk_patterns")
    if cursor.fetchone()[0] == 0:
        rules = [
            ('CRITICAL', 'Fikri Mülkiyet', 'tüm haklarından feragat eder', 'Şirketinizin ürettiği tüm yazılım ve fikri mülkiyet hakları elinizden alınıyor!'),
            ('CRITICAL', 'Finansal Risk', 'fiyatı değiştirme hakkı saklıdır', 'Karşı taraf size sormadan tek taraflı fiyat arttırabilir, büyük zarar riski!'),
            ('WARNING', 'Sözleşme Feshi', 'tek taraflı fesih yetkisi', 'Karşı taraf sözleşmeyi istediği an tazminatsız bitirebilir.'),
            ('WARNING', 'Gizlilik', 'üçüncü taraflarla paylaşılabilir', 'Verilerinizin dışarıya sızdırılma yasal izni bu maddede gizli.')
        ]
        cursor.executemany("INSERT INTO risk_patterns (risk_level, category, keyword_phrase, description) VALUES (?,?,?,?)", rules)
        conn.commit()
    conn.close()

def analyze_text(text):
    conn = sqlite3.connect('deep_audit.db')
    cursor = conn.cursor()
    cursor.execute("SELECT risk_level, keyword_phrase, description FROM risk_patterns")
    patterns = cursor.fetchall()
    conn.close()

    detected_risks = []
    score = 100
    clean_text = text.lower()

    for level, phrase, desc in patterns:
        if re.search(r'\b' + re.escape(phrase.lower()) + r'\b', clean_text):
            penalty = 25 if level == 'CRITICAL' else 10
            score -= penalty
            detected_risks.append({
                "phrase": phrase,
                "level": level,
                "description": desc,
                "penalty": penalty
            })
    
    score = max(0, score)
    status = "GÜVENLİ" if score >= 75 else ("RİSKLİ" if score >= 40 else "TEHLİKELİ")
    return {"score": score, "status": status, "risks": detected_risks}

@app.route('/')
def home():
    if 'user_id' not in session:
        return redirect(url_for('login'))
    return render_template('index.html', username=session['username'])

@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = request.form['username']
        email = request.form['email']
        password = request.form['password']
        hashed_password = generate_password_hash(password)
        
        try:
            conn = sqlite3.connect('deep_audit.db')
            cursor = conn.cursor()
            cursor.execute("INSERT INTO users (username, email, password_hash) VALUES (?, ?, ?)", 
                           (username, email, hashed_password))
            conn.commit()
            conn.close()
            return redirect(url_for('login'))
        except sqlite3.IntegrityError:
            return "Bu kullanıcı adı veya e-posta zaten kayıtlı! Lütfen geri dönüp başka bir tane deneyin."
            
    return render_template('register.html')

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']
        
        conn = sqlite3.connect('deep_audit.db')
        cursor = conn.cursor()
        cursor.execute("SELECT user_id, username, password_hash FROM users WHERE username = ?", (username,))
        user = cursor.fetchone()
        conn.close()
        
        if user and check_password_hash(user[2], password):
            session['user_id'] = user[0]
            session['username'] = user[1]
            return redirect(url_for('home'))
        else:
            return "Hatalı kullanıcı adı veya şifre! Lütfen geri dönüp tekrar deneyin."
            
    return render_template('login.html')

@app.route('/logout')
def logout():
    session.clear()
    return redirect(url_for('login'))

@app.route('/analyze', methods=['POST'])
def analyze():
    if 'user_id' not in session:
        return jsonify({"error": "Yetkisiz erişim. Lütfen önce giriş yapın."}), 401
        
    data = request.get_json()
    contract_text = data.get('text', '')
    doc_name = data.get('name', 'Sözleşme.txt')
    
    if not contract_text.strip():
        return jsonify({"error": "Analiz edilecek metin boş olamaz!"}), 400
        
    result = analyze_text(contract_text)
    
    
    conn = sqlite3.connect('deep_audit.db')
    cursor = conn.cursor()
    cursor.execute("INSERT INTO documents (user_id, doc_name, overall_score, status) VALUES (?, ?, ?, ?)", 
                   (session['user_id'], doc_name, result['score'], result['status']))
    conn.commit()
    conn.close()
    
    return jsonify(result)

if __name__ == '__main__':
    init_db()
    port = int(os.environ.get("PORT", 5000))
    app.run(debug=False, host='0.0.0.0', port=port)