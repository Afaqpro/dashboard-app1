from flask import Flask, render_template, request, redirect, url_for, session, jsonify
import boto3, bcrypt, os, traceback
from decimal import Decimal
from datetime import datetime
from collections import defaultdict
from werkzeug.utils import secure_filename

# Flask setup
app = Flask(__name__)
app.secret_key = "your-secret-key"  # Change in production

# AWS setup
dynamodb = boto3.resource('dynamodb', region_name='us-east-1')
users_table = dynamodb.Table('users')  # Login credentials
logs_table = dynamodb.Table('authentication_logs')  # Face recognition logs
s3 = boto3.client('s3', region_name='us-east-1')

REGISTRATION_BUCKET = "your-registration-bucket-name"  # Existing bucket for training

# ---------------- HELPER FUNCTIONS ----------------
def fetch_logs():
    try:
        items = []
        response = logs_table.scan()
        items.extend(response.get('Items', []))
        while 'LastEvaluatedKey' in response:
            response = logs_table.scan(ExclusiveStartKey=response['LastEvaluatedKey'])
            items.extend(response.get('Items', []))
    except Exception as e:
        print("[ERROR] Fetching logs:", e)
        traceback.print_exc()
        return []

    safe_items = []
    for item in items:
        result = item.get('status', 'unmatched')
        ts = item.get('timestamp', '')
        try:
            if isinstance(ts, Decimal):
                ts = int(ts)
            if isinstance(ts, (int, float)):
                ts = datetime.utcfromtimestamp(ts).strftime('%d-%m-%y %H:%M:%S')
        except:
            ts = str(ts)

        safe_items.append({
            'logId': item.get('logId', 'N/A'),
            'result': result,
            'timestamp': ts,
            'image_url': f"https://{REGISTRATION_BUCKET}.s3.amazonaws.com/{item.get('objectKey', '')}"
        })
    return safe_items


def check_credentials(username, password):
    try:
        res = users_table.get_item(Key={'username': username})
        user = res.get('Item')
        if user and bcrypt.checkpw(password.encode('utf-8'), user['password'].encode('utf-8')):
            return True
    except Exception as e:
        print("[ERROR] Credential check:", e)
    return False


# ---------------- AUTH ROUTES ----------------
@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        if check_credentials(request.form['username'], request.form['password']):
            session['logged_in'] = True
            return redirect(url_for('dashboard'))
        else:
            return render_template('login.html', error="Invalid credentials")
    return render_template('login.html')


@app.route('/logout')
def logout():
    session.pop('logged_in', None)
    return redirect(url_for('login'))


# ---------------- DASHBOARD ----------------
@app.route('/')
def dashboard():
    if not session.get('logged_in'):
        return redirect(url_for('login'))

    logs = fetch_logs()
    matched = sum(1 for l in logs if l['result'].lower() == 'matched')
    unmatched = sum(1 for l in logs if l['result'].lower() != 'matched')
    total = matched + unmatched

    match_over_time = defaultdict(int)
    for l in logs:
        if l['result'].lower() == 'matched':
            date_part = l['timestamp'].split(' ')[0]
            match_over_time[date_part] += 1

    chart_labels = sorted(match_over_time.keys())
    chart_values = [match_over_time[d] for d in chart_labels]

    def sort_key(x):
        try:
            return datetime.strptime(x['timestamp'], "%d-%m-%y %H:%M:%S")
        except:
            return datetime.min

    recent_logs = sorted(logs, key=sort_key, reverse=True)[:5]

    return render_template('dashboard.html',
                           total=total, matched=matched, unmatched=unmatched,
                           chart_labels=chart_labels, chart_values=chart_values,
                           recent_logs=recent_logs)


# ---------------- USER MANAGEMENT ----------------
@app.route('/users')
def users_page():
    if not session.get('logged_in'):
        return redirect(url_for('login'))
    try:
        res = users_table.scan()
        users = res.get('Items', [])
    except:
        users = []
    return render_template('users.html', users=users)


@app.route('/users/add', methods=['POST'])
def add_user():
    if not session.get('logged_in'):
        return redirect(url_for('login'))

    username = request.form['username']
    password = request.form['password']
    hashed_pw = bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt()).decode('utf-8')
    users_table.put_item(Item={'username': username, 'password': hashed_pw})
    return redirect(url_for('users_page'))


@app.route('/users/delete/<username>')
def delete_user(username):
    if not session.get('logged_in'):
        return redirect(url_for('login'))
    users_table.delete_item(Key={'username': username})
    return redirect(url_for('users_page'))


# ---------------- EMPLOYEE REGISTRATION ----------------
@app.route('/register_employee', methods=['POST'])
def register_employee():
    if not session.get('logged_in'):
        return redirect(url_for('login'))

    first_name = request.form['first_name'].strip()
    last_name = request.form['last_name'].strip()
    file = request.files['photo']

    if not file or file.filename == '':
        return "No file uploaded", 400

    filename = f"{first_name}_{last_name}{os.path.splitext(file.filename)[1]}"
    filename = secure_filename(filename)

    try:
        s3.upload_fileobj(file, REGISTRATION_BUCKET, filename,
                          ExtraArgs={'ContentType': file.content_type})
        print(f"[INFO] Uploaded {filename} to {REGISTRATION_BUCKET}")
    except Exception as e:
        print("[ERROR] Uploading to S3:", e)
        return "Upload failed", 500

    return redirect(url_for('users_page'))


# ---------------- MAIN ----------------
if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000)
