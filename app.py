from flask import Flask, render_template, request, redirect, url_for, session, flash
from werkzeug.security import generate_password_hash, check_password_hash
from functools import wraps
from database import get_db, init_db

app = Flask(__name__)
app.secret_key = 'hostel-secret-key-change-in-production'

# --- Auth Decorators ---

def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if 'user_id' not in session:
            flash('Please log in to continue.', 'error')
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated

def role_required(*roles):
    def decorator(f):
        @wraps(f)
        def decorated(*args, **kwargs):
            if session.get('role') not in roles:
                flash('Access denied.', 'error')
                return redirect(url_for('login'))
            return f(*args, **kwargs)
        return decorated
    return decorator

# --- Auth Routes ---

@app.route('/')
def index():
    """Homepage always shows role selection. Never auto-redirects."""
    return render_template('home.html')

@app.route('/login', methods=['GET', 'POST'])
def login():
    # Always clear session on GET so stale sessions never auto-redirect
    if request.method == 'GET':
        session.clear()

    role = request.args.get('role', '').strip().lower()
    if role not in ('admin', 'warden', 'student'):
        role = ''

    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')
        form_role = request.form.get('role', '').strip().lower()
        if form_role in ('admin', 'warden', 'student'):
            role = form_role

        if not username or not password:
            flash('All fields are required.', 'error')
            return render_template('login.html', role=role)

        db = get_db()
        user = db.execute('SELECT * FROM users WHERE username = ?', (username,)).fetchone()
        db.close()

        if user and check_password_hash(user['password_hash'], password):
            # Role mismatch — only enforce when a role was pre-selected
            if role and user['role'] != role:
                flash(f'Invalid role. This account is registered as "{user["role"]}".', 'error')
                return render_template('login.html', role=role)
            # Approval check
            if user['status'] == 'pending':
                flash('Your account is pending admin approval. Please wait.', 'error')
                return render_template('login.html', role=role)
            # Successful login — set session and redirect
            session['user_id'] = user['id']
            session['username'] = user['username']
            session['role'] = user['role']
            if user['role'] == 'admin':
                return redirect(url_for('admin_dashboard'))
            elif user['role'] == 'warden':
                return redirect(url_for('warden_dashboard'))
            else:
                return redirect(url_for('student_dashboard'))
        else:
            flash('Invalid username or password.', 'error')

    return render_template('login.html', role=role)

@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')
        name = request.form.get('name', '').strip()
        phone = request.form.get('phone', '').strip()
        course = request.form.get('course', '').strip()
        role = request.form.get('role', 'student')  # self-register is always student

        if not username or not password or not name:
            flash('Name, username and password are required.', 'error')
            return render_template('register.html')

        db = get_db()
        existing = db.execute('SELECT id FROM users WHERE username = ?', (username,)).fetchone()
        if existing:
            db.close()
            flash('Username already taken.', 'error')
            return render_template('register.html')

        try:
            pw_hash = generate_password_hash(password)
            cur = db.execute(
                'INSERT INTO users (username, password_hash, role, status) VALUES (?, ?, ?, ?)',
                (username, pw_hash, 'student', 'pending')
            )
            user_id = cur.lastrowid
            db.execute(
                'INSERT INTO students (user_id, name, phone, course) VALUES (?, ?, ?, ?)',
                (user_id, name, phone or None, course or None)
            )
            db.commit()
        except Exception:
            db.rollback()
            flash('An error occurred. Please try again.', 'error')
            return render_template('register.html')
        finally:
            db.close()
        flash('Registration submitted. Please wait for admin approval before logging in.', 'success')
        return redirect(url_for('login', role='student'))

    return render_template('register.html')

@app.route('/logout')
def logout():
    session.clear()
    return redirect(url_for('index'))


# --- DB Reset (dev utility — remove in production) ---

@app.route('/reset_db')
def reset_db():
    db = get_db()
    # Clear user-generated data, preserve table structure
    db.execute('DELETE FROM complaints')
    db.execute('DELETE FROM fees')
    db.execute('DELETE FROM students')
    db.execute('DELETE FROM users')
    db.execute('DELETE FROM rooms')
    # Reset autoincrement counters
    db.execute("DELETE FROM sqlite_sequence WHERE name IN ('users','students','rooms','fees','complaints')")
    db.commit()
    db.close()
    session.clear()
    return '''
    <html><body style="font-family:sans-serif;padding:2rem;background:#f1f5f9;">
    <h2>✅ Database reset successful</h2>
    <p>All users, students, rooms, fees and complaints have been cleared.</p>
    <a href="/" style="color:#4f46e5;">← Back to Homepage</a>
    </body></html>
    '''

# --- Shared helper: dashboard stats ---

def get_dashboard_stats(db):
    return {
        'total_students': db.execute('SELECT COUNT(*) FROM students').fetchone()[0],
        'total_rooms': db.execute('SELECT COUNT(*) FROM rooms').fetchone()[0],
        'available_rooms': db.execute('SELECT COUNT(*) FROM rooms WHERE occupied < capacity').fetchone()[0],
        'pending_fees': db.execute("SELECT COUNT(*) FROM fees WHERE status='pending'").fetchone()[0],
        'open_complaints': db.execute("SELECT COUNT(*) FROM complaints WHERE status='open'").fetchone()[0],
        'in_progress_complaints': db.execute("SELECT COUNT(*) FROM complaints WHERE status='in_progress'").fetchone()[0],
    }

# --- Dashboard Routes ---

@app.route('/admin/dashboard')
@login_required
@role_required('admin')
def admin_dashboard():
    db = get_db()
    stats = get_dashboard_stats(db)
    stats['pending_approvals'] = db.execute(
        "SELECT COUNT(*) FROM users WHERE status='pending' AND role='student'"
    ).fetchone()[0]
    recent_fees = db.execute(
        """SELECT f.*, s.name as student_name FROM fees f
           JOIN students s ON f.student_id = s.id
           ORDER BY f.id DESC LIMIT 5"""
    ).fetchall()
    recent_complaints = db.execute(
        """SELECT c.*, s.name as student_name FROM complaints c
           JOIN students s ON c.student_id = s.id
           ORDER BY c.id DESC LIMIT 5"""
    ).fetchall()
    pending_students = db.execute(
        """SELECT u.id as user_id, u.username, u.status, s.id as student_id,
                  s.name, s.phone, s.course
           FROM users u
           JOIN students s ON s.user_id = u.id
           WHERE u.status = 'pending' AND u.role = 'student'
           ORDER BY u.id DESC"""
    ).fetchall()
    available_rooms = db.execute(
        'SELECT * FROM rooms WHERE occupied < capacity ORDER BY room_number'
    ).fetchall()
    db.close()
    return render_template('admin/dashboard.html', stats=stats,
                           recent_fees=recent_fees, recent_complaints=recent_complaints,
                           pending_students=pending_students, available_rooms=available_rooms)

@app.route('/warden/dashboard')
@login_required
@role_required('warden')
def warden_dashboard():
    db = get_db()
    stats = get_dashboard_stats(db)
    recent_complaints = db.execute(
        """SELECT c.*, s.name as student_name FROM complaints c
           JOIN students s ON c.student_id = s.id
           ORDER BY c.id DESC LIMIT 5"""
    ).fetchall()
    db.close()
    return render_template('warden/dashboard.html', stats=stats,
                           recent_complaints=recent_complaints)

@app.route('/student/dashboard')
@login_required
@role_required('student')
def student_dashboard():
    db = get_db()
    student = db.execute(
        'SELECT s.*, r.room_number FROM students s LEFT JOIN rooms r ON s.room_id = r.id WHERE s.user_id = ?',
        (session['user_id'],)
    ).fetchone()
    fees = []
    complaints = []
    notifications = []
    if student:
        fees = db.execute('SELECT * FROM fees WHERE student_id = ? ORDER BY due_date DESC', (student['id'],)).fetchall()
        complaints = db.execute('SELECT * FROM complaints WHERE student_id = ? ORDER BY date DESC', (student['id'],)).fetchall()
        # Build notifications
        pending_count = sum(1 for f in fees if f['status'] == 'pending')
        if pending_count:
            notifications.append({'type': 'warning', 'icon': '💰',
                                   'msg': f'You have {pending_count} pending fee(s). Please clear dues.'})
        for c in complaints:
            if c['status'] == 'resolved':
                notifications.append({'type': 'success', 'icon': '✅',
                                       'msg': f'Your complaint has been resolved: "{c["complaint_text"][:50]}"'})
            elif c['status'] == 'in_progress':
                notifications.append({'type': 'info', 'icon': '🔄',
                                       'msg': f'Your complaint is being reviewed: "{c["complaint_text"][:50]}"'})
    db.close()
    return render_template('student/dashboard.html', student=student,
                           fees=fees, complaints=complaints, notifications=notifications)

# --- Room Management ---

@app.route('/rooms')
@login_required
@role_required('admin', 'warden')
def rooms():
    status_filter = request.args.get('filter', '')  # 'available' | 'full' | ''
    db = get_db()
    if status_filter == 'available':
        all_rooms = db.execute(
            'SELECT *, (capacity - occupied) AS available FROM rooms WHERE occupied < capacity ORDER BY room_number'
        ).fetchall()
    elif status_filter == 'full':
        all_rooms = db.execute(
            'SELECT *, (capacity - occupied) AS available FROM rooms WHERE occupied >= capacity ORDER BY room_number'
        ).fetchall()
    else:
        all_rooms = db.execute(
            'SELECT *, (capacity - occupied) AS available FROM rooms ORDER BY room_number'
        ).fetchall()
    db.close()
    return render_template('rooms.html', rooms=all_rooms, status_filter=status_filter)

@app.route('/rooms/add', methods=['POST'])
@login_required
@role_required('admin', 'warden')
def add_room():
    room_number = request.form.get('room_number', '').strip()
    capacity = request.form.get('capacity', '').strip()

    if not room_number or not capacity:
        flash('Room number and capacity are required.', 'error')
        return redirect(url_for('rooms'))

    try:
        capacity = int(capacity)
        if capacity < 1:
            raise ValueError
    except ValueError:
        flash('Capacity must be a positive number.', 'error')
        return redirect(url_for('rooms'))

    db = get_db()
    existing = db.execute('SELECT id FROM rooms WHERE room_number = ?', (room_number,)).fetchone()
    if existing:
        db.close()
        flash(f'Room {room_number} already exists.', 'error')
        return redirect(url_for('rooms'))

    db.execute('INSERT INTO rooms (room_number, capacity) VALUES (?, ?)', (room_number, capacity))
    db.commit()
    db.close()
    flash(f'Room {room_number} added successfully.', 'success')
    return redirect(url_for('rooms'))

@app.route('/rooms/edit/<int:room_id>', methods=['POST'])
@login_required
@role_required('admin', 'warden')
def edit_room(room_id):
    room_number = request.form.get('room_number', '').strip()
    capacity = request.form.get('capacity', '').strip()

    if not room_number or not capacity:
        flash('All fields are required.', 'error')
        return redirect(url_for('rooms'))

    try:
        capacity = int(capacity)
        if capacity < 1:
            raise ValueError
    except ValueError:
        flash('Capacity must be a positive number.', 'error')
        return redirect(url_for('rooms'))

    db = get_db()
    room = db.execute('SELECT * FROM rooms WHERE id = ?', (room_id,)).fetchone()
    if not room:
        db.close()
        flash('Room not found.', 'error')
        return redirect(url_for('rooms'))

    # Capacity cannot be less than current occupancy
    if capacity < room['occupied']:
        db.close()
        flash(f'Capacity cannot be less than current occupancy ({room["occupied"]}).', 'error')
        return redirect(url_for('rooms'))

    # Check duplicate room number (excluding self)
    dup = db.execute('SELECT id FROM rooms WHERE room_number = ? AND id != ?', (room_number, room_id)).fetchone()
    if dup:
        db.close()
        flash(f'Room number {room_number} is already in use.', 'error')
        return redirect(url_for('rooms'))

    db.execute('UPDATE rooms SET room_number = ?, capacity = ? WHERE id = ?', (room_number, capacity, room_id))
    db.commit()
    db.close()
    flash('Room updated successfully.', 'success')
    return redirect(url_for('rooms'))

@app.route('/rooms/delete/<int:room_id>', methods=['POST'])
@login_required
@role_required('admin', 'warden')
def delete_room(room_id):
    db = get_db()
    room = db.execute('SELECT * FROM rooms WHERE id = ?', (room_id,)).fetchone()
    if not room:
        db.close()
        flash('Room not found.', 'error')
        return redirect(url_for('rooms'))

    if room['occupied'] > 0:
        db.close()
        flash('Cannot delete a room that has students assigned to it.', 'error')
        return redirect(url_for('rooms'))

    db.execute('DELETE FROM rooms WHERE id = ?', (room_id,))
    db.commit()
    db.close()
    flash('Room deleted.', 'success')
    return redirect(url_for('rooms'))


# --- Student Management ---

@app.route('/students')
@login_required
@role_required('admin', 'warden')
def students():
    search = request.args.get('search', '').strip()
    db = get_db()
    if search:
        all_students = db.execute(
            '''SELECT s.*, r.room_number
               FROM students s LEFT JOIN rooms r ON s.room_id = r.id
               WHERE s.name LIKE ? OR r.room_number LIKE ?
               ORDER BY s.name''',
            (f'%{search}%', f'%{search}%')
        ).fetchall()
    else:
        all_students = db.execute(
            '''SELECT s.*, r.room_number
               FROM students s LEFT JOIN rooms r ON s.room_id = r.id
               ORDER BY s.name'''
        ).fetchall()
    available_rooms = db.execute(
        'SELECT * FROM rooms WHERE occupied < capacity ORDER BY room_number'
    ).fetchall()
    all_rooms = db.execute('SELECT * FROM rooms ORDER BY room_number').fetchall()
    db.close()
    return render_template('students.html', students=all_students,
                           available_rooms=available_rooms, all_rooms=all_rooms,
                           search=search)

@app.route('/students/add', methods=['POST'])
@login_required
@role_required('admin', 'warden')
def add_student():
    name = request.form.get('name', '').strip()
    username = request.form.get('username', '').strip()
    password = request.form.get('password', '').strip()
    phone = request.form.get('phone', '').strip()
    course = request.form.get('course', '').strip()
    room_id = request.form.get('room_id', '').strip()

    if not name or not course:
        flash('Name and course are required.', 'error')
        return redirect(url_for('students'))

    room_id = int(room_id) if room_id else None

    db = get_db()

    # Validate room availability
    if room_id:
        room = db.execute('SELECT * FROM rooms WHERE id = ?', (room_id,)).fetchone()
        if not room:
            db.close()
            flash('Selected room does not exist.', 'error')
            return redirect(url_for('students'))
        if room['occupied'] >= room['capacity']:
            db.close()
            flash(f'Room {room["room_number"]} is full. Please choose another room.', 'error')
            return redirect(url_for('students'))

    user_id = None
    # If username + password provided, create a login account
    if username and password:
        existing = db.execute('SELECT id FROM users WHERE username = ?', (username,)).fetchone()
        if existing:
            db.close()
            flash(f'Username "{username}" is already taken.', 'error')
            return redirect(url_for('students'))
        pw_hash = generate_password_hash(password)
        cur = db.execute(
            "INSERT INTO users (username, password_hash, role, status) VALUES (?, ?, 'student', 'approved')",
            (username, pw_hash)
        )
        user_id = cur.lastrowid

    db.execute(
        'INSERT INTO students (user_id, name, phone, course, room_id) VALUES (?, ?, ?, ?, ?)',
        (user_id, name, phone or None, course, room_id)
    )
    if room_id:
        db.execute('UPDATE rooms SET occupied = occupied + 1 WHERE id = ?', (room_id,))
    db.commit()
    db.close()
    flash(f'Student {name} added successfully.', 'success')
    return redirect(url_for('students'))

@app.route('/students/edit/<int:student_id>', methods=['POST'])
@login_required
@role_required('admin', 'warden')
def edit_student(student_id):
    name = request.form.get('name', '').strip()
    phone = request.form.get('phone', '').strip()
    course = request.form.get('course', '').strip()
    new_room_id = request.form.get('room_id', '').strip()

    if not name or not course:
        flash('Name and course are required.', 'error')
        return redirect(url_for('students'))

    new_room_id = int(new_room_id) if new_room_id else None

    db = get_db()
    student = db.execute('SELECT * FROM students WHERE id = ?', (student_id,)).fetchone()
    if not student:
        db.close()
        flash('Student not found.', 'error')
        return redirect(url_for('students'))

    old_room_id = student['room_id']

    # Validate new room if changed
    if new_room_id and new_room_id != old_room_id:
        room = db.execute('SELECT * FROM rooms WHERE id = ?', (new_room_id,)).fetchone()
        if not room:
            db.close()
            flash('Selected room does not exist.', 'error')
            return redirect(url_for('students'))
        if room['occupied'] >= room['capacity']:
            db.close()
            flash(f'Room {room["room_number"]} is full. Please choose another room.', 'error')
            return redirect(url_for('students'))

    # Update occupancy counts if room changed
    if new_room_id != old_room_id:
        if old_room_id:
            db.execute('UPDATE rooms SET occupied = MAX(0, occupied - 1) WHERE id = ?', (old_room_id,))
        if new_room_id:
            db.execute('UPDATE rooms SET occupied = occupied + 1 WHERE id = ?', (new_room_id,))

    db.execute(
        'UPDATE students SET name = ?, phone = ?, course = ?, room_id = ? WHERE id = ?',
        (name, phone, course, new_room_id, student_id)
    )
    db.commit()
    db.close()
    flash('Student updated successfully.', 'success')
    return redirect(url_for('students'))

@app.route('/students/delete/<int:student_id>', methods=['POST'])
@login_required
@role_required('admin', 'warden')
def delete_student(student_id):
    db = get_db()
    student = db.execute('SELECT * FROM students WHERE id = ?', (student_id,)).fetchone()
    if not student:
        db.close()
        flash('Student not found.', 'error')
        return redirect(url_for('students'))

    # Free up the room slot
    if student['room_id']:
        db.execute('UPDATE rooms SET occupied = MAX(0, occupied - 1) WHERE id = ?', (student['room_id'],))

    db.execute('DELETE FROM students WHERE id = ?', (student_id,))
    db.commit()
    db.close()
    flash('Student deleted.', 'success')
    return redirect(url_for('students'))



# --- Fee Management ---

@app.route('/fees')
@login_required
@role_required('admin', 'warden')
def fees():
    db = get_db()
    all_fees = db.execute(
        """SELECT f.*, s.name as student_name FROM fees f
           JOIN students s ON f.student_id = s.id
           ORDER BY f.id DESC"""
    ).fetchall()
    all_students = db.execute('SELECT id, name FROM students ORDER BY name').fetchall()
    stats = {
        'total': len(all_fees),
        'paid': sum(1 for f in all_fees if f['status'] == 'paid'),
        'pending': sum(1 for f in all_fees if f['status'] == 'pending'),
        'total_amount': sum(f['amount'] for f in all_fees if f['status'] == 'paid'),
    }
    db.close()
    return render_template('fees.html', fees=all_fees, students=all_students, stats=stats)

@app.route('/fees/add', methods=['POST'])
@login_required
@role_required('admin', 'warden')
def add_fee():
    student_id = request.form.get('student_id', '').strip()
    amount = request.form.get('amount', '').strip()
    due_date = request.form.get('due_date', '').strip()
    status = request.form.get('status', 'pending')

    if not student_id or not amount:
        flash('Student and amount are required.', 'error')
        return redirect(url_for('fees'))

    try:
        amount = float(amount)
        if amount <= 0:
            raise ValueError
    except ValueError:
        flash('Amount must be a positive number.', 'error')
        return redirect(url_for('fees'))

    if status not in ('pending', 'paid'):
        status = 'pending'

    db = get_db()
    student = db.execute('SELECT id FROM students WHERE id = ?', (student_id,)).fetchone()
    if not student:
        db.close()
        flash('Student not found.', 'error')
        return redirect(url_for('fees'))

    db.execute(
        'INSERT INTO fees (student_id, amount, status, due_date) VALUES (?, ?, ?, ?)',
        (student_id, amount, status, due_date or None)
    )
    db.commit()
    db.close()
    flash('Fee record added successfully.', 'success')
    return redirect(url_for('fees'))

@app.route('/fees/toggle/<int:fee_id>', methods=['POST'])
@login_required
@role_required('admin', 'warden')
def toggle_fee(fee_id):
    db = get_db()
    fee = db.execute('SELECT * FROM fees WHERE id = ?', (fee_id,)).fetchone()
    if not fee:
        db.close()
        flash('Fee record not found.', 'error')
        return redirect(url_for('fees'))
    new_status = 'paid' if fee['status'] == 'pending' else 'pending'
    db.execute('UPDATE fees SET status = ? WHERE id = ?', (new_status, fee_id))
    db.commit()
    db.close()
    flash(f'Fee marked as {new_status}.', 'success')
    return redirect(url_for('fees'))

@app.route('/fees/delete/<int:fee_id>', methods=['POST'])
@login_required
@role_required('admin', 'warden')
def delete_fee(fee_id):
    db = get_db()
    db.execute('DELETE FROM fees WHERE id = ?', (fee_id,))
    db.commit()
    db.close()
    flash('Fee record deleted.', 'success')
    return redirect(url_for('fees'))


# --- Complaint Management ---

@app.route('/complaints')
@login_required
@role_required('admin', 'warden')
def complaints():
    db = get_db()
    status_filter = request.args.get('status', '')
    if status_filter in ('open', 'in_progress', 'resolved'):
        all_complaints = db.execute(
            """SELECT c.*, s.name as student_name FROM complaints c
               JOIN students s ON c.student_id = s.id
               WHERE c.status = ? ORDER BY c.id DESC""", (status_filter,)
        ).fetchall()
    else:
        all_complaints = db.execute(
            """SELECT c.*, s.name as student_name FROM complaints c
               JOIN students s ON c.student_id = s.id
               ORDER BY c.id DESC"""
        ).fetchall()
    stats = {
        'total': db.execute('SELECT COUNT(*) FROM complaints').fetchone()[0],
        'open': db.execute("SELECT COUNT(*) FROM complaints WHERE status='open'").fetchone()[0],
        'in_progress': db.execute("SELECT COUNT(*) FROM complaints WHERE status='in_progress'").fetchone()[0],
        'resolved': db.execute("SELECT COUNT(*) FROM complaints WHERE status='resolved'").fetchone()[0],
    }
    db.close()
    return render_template('complaints.html', complaints=all_complaints,
                           stats=stats, status_filter=status_filter)

@app.route('/complaints/update/<int:complaint_id>', methods=['POST'])
@login_required
@role_required('admin', 'warden')
def update_complaint(complaint_id):
    new_status = request.form.get('status', '')
    if new_status not in ('open', 'in_progress', 'resolved'):
        flash('Invalid status.', 'error')
        return redirect(url_for('complaints'))
    db = get_db()
    db.execute('UPDATE complaints SET status = ? WHERE id = ?', (new_status, complaint_id))
    db.commit()
    db.close()
    flash(f'Complaint marked as {new_status.replace("_", " ")}.', 'success')
    return redirect(url_for('complaints'))

@app.route('/complaints/delete/<int:complaint_id>', methods=['POST'])
@login_required
@role_required('admin', 'warden')
def delete_complaint(complaint_id):
    db = get_db()
    db.execute('DELETE FROM complaints WHERE id = ?', (complaint_id,))
    db.commit()
    db.close()
    flash('Complaint deleted.', 'success')
    return redirect(url_for('complaints'))

# Student: raise a complaint
@app.route('/student/add_complaint', methods=['POST'])
@login_required
@role_required('student')
def student_add_complaint():
    complaint_text = request.form.get('complaint_text', '').strip()
    category = request.form.get('category', '').strip()

    if not complaint_text:
        flash('Complaint text is required.', 'error')
        return redirect(url_for('student_dashboard'))

    db = get_db()
    student = db.execute('SELECT id FROM students WHERE user_id = ?', (session['user_id'],)).fetchone()
    if not student:
        db.close()
        flash('Student profile not found. Contact admin.', 'error')
        return redirect(url_for('student_dashboard'))

    full_text = f'[{category}] {complaint_text}' if category else complaint_text
    db.execute(
        "INSERT INTO complaints (student_id, complaint_text, status, date) VALUES (?, ?, 'open', date('now'))",
        (student['id'], full_text)
    )
    db.commit()
    db.close()
    flash('Complaint submitted successfully.', 'success')
    return redirect(url_for('student_dashboard'))


@app.route('/student/upload_profile_image', methods=['POST'])
@login_required
@role_required('student')
def upload_profile_image():
    import os, uuid
    from werkzeug.utils import secure_filename

    ALLOWED = {'png', 'jpg', 'jpeg'}
    UPLOAD_FOLDER = os.path.join(app.root_path, 'static', 'uploads')
    os.makedirs(UPLOAD_FOLDER, exist_ok=True)

    file = request.files.get('profile_image')
    if not file or file.filename == '':
        flash('No file selected.', 'error')
        return redirect(url_for('student_profile'))

    ext = file.filename.rsplit('.', 1)[-1].lower()
    if ext not in ALLOWED:
        flash('Only JPG and PNG files are allowed.', 'error')
        return redirect(url_for('student_profile'))

    # Unique filename to avoid collisions
    filename = f"{uuid.uuid4().hex}.{ext}"
    file.save(os.path.join(UPLOAD_FOLDER, filename))

    db = get_db()
    # Delete old image file if one exists
    old = db.execute('SELECT profile_image FROM students WHERE user_id = ?', (session['user_id'],)).fetchone()
    if old and old['profile_image']:
        old_path = os.path.join(UPLOAD_FOLDER, old['profile_image'])
        if os.path.exists(old_path):
            os.remove(old_path)

    db.execute('UPDATE students SET profile_image = ? WHERE user_id = ?', (filename, session['user_id']))
    db.commit()
    db.close()
    flash('Profile picture updated.', 'success')
    return redirect(url_for('student_profile'))


# --- Student Sub-Pages ---

def _get_student_context():
    """Fetch the logged-in student's profile. Returns None if not found."""
    db = get_db()
    student = db.execute(
        '''SELECT s.*, r.room_number, r.capacity, r.occupied
           FROM students s LEFT JOIN rooms r ON s.room_id = r.id
           WHERE s.user_id = ?''',
        (session['user_id'],)
    ).fetchone()
    db.close()
    return student

@app.route('/student/room')
@login_required
@role_required('student')
def student_room():
    db = get_db()
    student = db.execute(
        '''SELECT s.*, r.room_number, r.capacity, r.occupied, r.id as rid
           FROM students s LEFT JOIN rooms r ON s.room_id = r.id
           WHERE s.user_id = ?''',
        (session['user_id'],)
    ).fetchone()
    roommates = []
    if student and student['room_id']:
        roommates = db.execute(
            '''SELECT name, course, phone FROM students
               WHERE room_id = ? AND user_id != ?''',
            (student['room_id'], session['user_id'])
        ).fetchall()
    db.close()
    return render_template('student/room.html', student=student, roommates=roommates)

@app.route('/student/fees')
@login_required
@role_required('student')
def student_fees():
    db = get_db()
    student = db.execute('SELECT * FROM students WHERE user_id = ?', (session['user_id'],)).fetchone()
    fees = []
    if student:
        fees = db.execute(
            'SELECT * FROM fees WHERE student_id = ? ORDER BY due_date DESC',
            (student['id'],)
        ).fetchall()
    db.close()
    paid   = sum(f['amount'] for f in fees if f['status'] == 'paid')
    pending = sum(f['amount'] for f in fees if f['status'] == 'pending')
    return render_template('student/fees.html', student=student, fees=fees,
                           paid=paid, pending=pending)

@app.route('/student/complaints')
@login_required
@role_required('student')
def student_complaints():
    db = get_db()
    student = db.execute('SELECT * FROM students WHERE user_id = ?', (session['user_id'],)).fetchone()
    complaints = []
    if student:
        complaints = db.execute(
            'SELECT * FROM complaints WHERE student_id = ? ORDER BY date DESC',
            (student['id'],)
        ).fetchall()
    db.close()
    return render_template('student/complaints.html', student=student, complaints=complaints)

@app.route('/student/profile')
@login_required
@role_required('student')
def student_profile():
    db = get_db()
    student = db.execute(
        '''SELECT s.*, r.room_number FROM students s
           LEFT JOIN rooms r ON s.room_id = r.id
           WHERE s.user_id = ?''',
        (session['user_id'],)
    ).fetchone()
    user = db.execute('SELECT username FROM users WHERE id = ?', (session['user_id'],)).fetchone()
    db.close()
    return render_template('student/profile.html', student=student, user=user)


# --- Student Sub-Pages end ---

@app.route('/students/approve/<int:user_id>', methods=['POST'])
@login_required
@role_required('admin')
def approve_student(user_id):
    room_id = request.form.get('room_id', '').strip()
    room_id = int(room_id) if room_id else None

    db = get_db()
    user = db.execute("SELECT * FROM users WHERE id = ? AND role='student'", (user_id,)).fetchone()
    if not user:
        db.close()
        flash('Student user not found.', 'error')
        return redirect(url_for('admin_dashboard'))

    if room_id:
        room = db.execute('SELECT * FROM rooms WHERE id = ?', (room_id,)).fetchone()
        if not room:
            db.close()
            flash('Selected room does not exist.', 'error')
            return redirect(url_for('admin_dashboard'))
        if room['occupied'] >= room['capacity']:
            db.close()
            flash(f'Room {room["room_number"]} is full.', 'error')
            return redirect(url_for('admin_dashboard'))
        db.execute('UPDATE students SET room_id = ? WHERE user_id = ?', (room_id, user_id))
        db.execute('UPDATE rooms SET occupied = occupied + 1 WHERE id = ?', (room_id,))

    db.execute("UPDATE users SET status = 'approved' WHERE id = ?", (user_id,))
    db.commit()
    db.close()
    flash('Student approved successfully.', 'success')
    return redirect(url_for('admin_dashboard'))

@app.route('/students/reject/<int:user_id>', methods=['POST'])
@login_required
@role_required('admin')
def reject_student(user_id):
    db = get_db()
    # Remove student profile and user account
    db.execute('DELETE FROM students WHERE user_id = ?', (user_id,))
    db.execute('DELETE FROM users WHERE id = ?', (user_id,))
    db.commit()
    db.close()
    flash('Student registration rejected and removed.', 'success')
    return redirect(url_for('admin_dashboard'))


# --- Users Management (Admin only) ---

@app.route('/users')
@login_required
@role_required('admin')
def users():
    db = get_db()
    all_users = db.execute(
        'SELECT id, username, role, status FROM users ORDER BY role, username'
    ).fetchall()
    db.close()
    return render_template('users.html', users=all_users)

@app.route('/users/delete/<int:user_id>', methods=['POST'])
@login_required
@role_required('admin')
def delete_user(user_id):
    if user_id == session['user_id']:
        flash('You cannot delete your own account.', 'error')
        return redirect(url_for('users'))
    db = get_db()
    db.execute('DELETE FROM users WHERE id = ?', (user_id,))
    db.commit()
    db.close()
    flash('User deleted.', 'success')
    return redirect(url_for('users'))


# --- Reports (Admin only) ---

@app.route('/admin/reports')
@login_required
@role_required('admin')
def reports():
    db = get_db()
    # Summary stats
    stats = get_dashboard_stats(db)
    stats['occupied_rooms'] = stats['total_rooms'] - stats['available_rooms']
    stats['paid_fees'] = db.execute("SELECT COUNT(*) FROM fees WHERE status='paid'").fetchone()[0]
    stats['resolved_complaints'] = db.execute("SELECT COUNT(*) FROM complaints WHERE status='resolved'").fetchone()[0]
    stats['total_fee_collected'] = db.execute("SELECT COALESCE(SUM(amount),0) FROM fees WHERE status='paid'").fetchone()[0]
    stats['total_fee_pending'] = db.execute("SELECT COALESCE(SUM(amount),0) FROM fees WHERE status='pending'").fetchone()[0]

    # Students per room
    students_per_room = db.execute(
        '''SELECT r.room_number, r.capacity, r.occupied,
                  GROUP_CONCAT(s.name, ', ') as student_names
           FROM rooms r
           LEFT JOIN students s ON s.room_id = r.id
           GROUP BY r.id ORDER BY r.room_number'''
    ).fetchall()

    # Course distribution
    course_dist = db.execute(
        "SELECT course, COUNT(*) as count FROM students WHERE course IS NOT NULL GROUP BY course ORDER BY count DESC"
    ).fetchall()

    # Fee breakdown per student
    fee_summary = db.execute(
        '''SELECT s.name,
                  SUM(CASE WHEN f.status='paid' THEN f.amount ELSE 0 END) as paid,
                  SUM(CASE WHEN f.status='pending' THEN f.amount ELSE 0 END) as pending
           FROM students s
           LEFT JOIN fees f ON f.student_id = s.id
           GROUP BY s.id ORDER BY s.name'''
    ).fetchall()

    db.close()
    return render_template('admin/reports.html', stats=stats,
                           students_per_room=students_per_room,
                           course_dist=course_dist,
                           fee_summary=fee_summary)


# --- Export Students CSV ---

@app.route('/export_students')
@login_required
@role_required('admin', 'warden')
def export_students():
    import csv, io
    from flask import Response
    db = get_db()
    all_students = db.execute(
        '''SELECT s.name, s.phone, s.course, r.room_number,
                  COALESCE(SUM(CASE WHEN f.status='pending' THEN f.amount ELSE 0 END), 0) as pending_fees
           FROM students s
           LEFT JOIN rooms r ON s.room_id = r.id
           LEFT JOIN fees f ON f.student_id = s.id
           GROUP BY s.id ORDER BY s.name'''
    ).fetchall()
    db.close()

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(['Name', 'Phone', 'Course', 'Room', 'Pending Fees (₹)'])
    for s in all_students:
        writer.writerow([
            s['name'], s['phone'] or '', s['course'] or '',
            s['room_number'] or 'Unassigned', f"{s['pending_fees']:.2f}"
        ])

    output.seek(0)
    return Response(
        output.getvalue(),
        mimetype='text/csv',
        headers={'Content-Disposition': 'attachment; filename=students_export.csv'}
    )


# --- Create Warden (Admin only) ---

@app.route('/admin/create_warden', methods=['GET', 'POST'])
@login_required
@role_required('admin')
def create_warden():
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '').strip()

        if not username or not password:
            flash('Username and password are required.', 'error')
            return render_template('admin/create_warden.html')

        db = get_db()
        existing = db.execute('SELECT id FROM users WHERE username = ?', (username,)).fetchone()
        if existing:
            db.close()
            flash(f'Username "{username}" already exists.', 'error')
            return render_template('admin/create_warden.html')

        pw_hash = generate_password_hash(password)
        db.execute(
            "INSERT INTO users (username, password_hash, role, status) VALUES (?, ?, 'warden', 'approved')",
            (username, pw_hash)
        )
        db.commit()
        db.close()
        flash(f'Warden "{username}" created successfully.', 'success')
        return redirect(url_for('create_warden'))

    return render_template('admin/create_warden.html')


# --- Dev utility: create default admin (REMOVE IN PRODUCTION) ---

@app.route('/create_admin')
def create_admin():
    db = get_db()
    existing = db.execute("SELECT id FROM users WHERE username = 'admin'").fetchone()
    if existing:
        db.close()
        return '<p>⚠️ Admin already exists. <a href="/login?role=admin">Login →</a></p>'
    pw_hash = generate_password_hash('1234')
    db.execute(
        "INSERT INTO users (username, password_hash, role, status) VALUES ('admin', ?, 'admin', 'approved')",
        (pw_hash,)
    )
    db.commit()
    db.close()
    return '<p>✅ Admin created successfully (username: <strong>admin</strong>, password: <strong>1234</strong>). <a href="/login?role=admin">Login →</a></p>'


if __name__ == '__main__':
    init_db()
    app.run(debug=True)
