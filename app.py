from flask import Flask, render_template, request, redirect, session, url_for, flash
from flask_mysqldb import MySQL
import re
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
app.secret_key = 'secret123'

# MySQL config
app.config['MYSQL_HOST'] = 'localhost'
app.config['MYSQL_USER'] = 'root'
app.config['MYSQL_PASSWORD'] = 'root'
app.config['MYSQL_DB'] = 'blog_db'

mysql = MySQL(app)

# ===== HELPER FUNCTIONS =====
def validate_email(email):
    """Validate email format"""
    pattern = r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$'
    return re.match(pattern, email) is not None

def validate_username(username):
    """Validate username (3-20 chars, alphanumeric and underscore)"""
    if len(username) < 3 or len(username) > 20:
        return False, "Username must be 3-20 characters long"
    if not re.match(r'^[a-zA-Z0-9_]+$', username):
        return False, "Username can only contain letters, numbers, and underscores"
    return True, "Valid"

def validate_password(password):
    """Validate password strength"""
    if len(password) < 6:
        return False, "Password must be at least 6 characters long"
    return True, "Valid"

def email_exists(email):
    """Check if email already exists"""
    cur = mysql.connection.cursor()
    cur.execute("SELECT id FROM users WHERE email=%s", (email,))
    result = cur.fetchone()
    cur.close()
    return result is not None

def username_exists(username):
    """Check if username already exists"""
    cur = mysql.connection.cursor()
    cur.execute("SELECT id FROM users WHERE username=%s", (username,))
    result = cur.fetchone()
    cur.close()
    return result is not None

# ===== LOGIN ROUTE =====
@app.route('/', methods=['GET', 'POST'])
@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        email = request.form.get('email', '').strip()
        password = request.form.get('password', '').strip()
        
        # Validation
        if not email or not password:
            flash('Email and password are required', 'error')
            return render_template('login.html')
        
        if not validate_email(email):
            flash('Invalid email format', 'error')
            return render_template('login.html')
        
        # Check credentials
        try:
            cur = mysql.connection.cursor()
            cur.execute("SELECT id, username, password FROM users WHERE email=%s", (email,))
            user = cur.fetchone()
            cur.close()
            
            if user and check_password_hash(user[2], password):
                session['user_id'] = user[0]
                session['username'] = user[1]
                flash(f'Welcome back, {user[1]}!', 'success')
                return redirect('/dashboard')
            else:
                flash('Invalid email or password', 'error')
                return render_template('login.html')
                
        except Exception as e:
            flash('An error occurred during login. Please try again.', 'error')
            return render_template('login.html')
    
    return render_template('login.html')

# ===== REGISTER ROUTE =====
@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        email = request.form.get('email', '').strip()
        password = request.form.get('password', '').strip()
        terms = request.form.get('terms')
        
        # Validation
        errors = []
        
        if not username or not email or not password:
            errors.append('All fields are required')
        
        # Validate username
        if username:
            valid, msg = validate_username(username)
            if not valid:
                errors.append(msg)
            if username_exists(username):
                errors.append('Username already taken. Please choose another.')
        
        # Validate email
        if email:
            if not validate_email(email):
                errors.append('Invalid email format')
            elif email_exists(email):
                errors.append('Email already registered. Please login or use a different email.')
        
        # Validate password
        if password:
            valid, msg = validate_password(password)
            if not valid:
                errors.append(msg)
        
        # Check terms acceptance
        if not terms:
            errors.append('You must accept the Terms & Conditions')
        
        if errors:
            for error in errors:
                flash(error, 'error')
            return render_template('register.html', 
                                 username=username, 
                                 email=email)
        
        # Create account
        try:
            hashed_password = generate_password_hash(password)
            cur = mysql.connection.cursor()
            cur.execute(
                "INSERT INTO users (username, email, password) VALUES (%s, %s, %s)",
                (username, email, hashed_password)
            )
            mysql.connection.commit()
            cur.close()
            
            flash('Account created successfully! Please login with your credentials.', 'success')
            return redirect('/login')
            
        except Exception as e:
            flash('An error occurred while creating your account. Please try again.', 'error')
            return render_template('register.html', username=username, email=email)
    
    return render_template('register.html')

# ===== DASHBOARD ROUTE =====
@app.route('/dashboard')
def dashboard():
    if 'user_id' not in session:
        return redirect('/login')
    cur = mysql.connection.cursor()
    cur.execute("SELECT * FROM posts WHERE user_id=%s", (session['user_id'],))
    posts = cur.fetchall()
    return render_template('dashboard.html', posts=posts)

# ---------------- ADD POST ----------------
@app.route('/add', methods=['GET', 'POST'])
def add_post():
    if request.method == 'POST':
        title = request.form['title']
        content = request.form['content']

        cur = mysql.connection.cursor()
        cur.execute("INSERT INTO posts (title,content,user_id) VALUES (%s,%s,%s)",
                    (title, content, session['user_id']))
        mysql.connection.commit()
        return redirect('/dashboard')

    return render_template('add_post.html')

# ---------------- EDIT POST ----------------
@app.route('/edit/<int:id>', methods=['GET', 'POST'])
def edit_post(id):
    cur = mysql.connection.cursor()

    if request.method == 'POST':
        title = request.form['title']
        content = request.form['content']

        cur.execute("UPDATE posts SET title=%s, content=%s WHERE id=%s",
                    (title, content, id))
        mysql.connection.commit()
        return redirect('/dashboard')

    cur.execute("SELECT * FROM posts WHERE id=%s", (id,))
    post = cur.fetchone()
    return render_template('edit_post.html', post=post)

# ---------------- DELETE ----------------
@app.route('/delete/<int:id>')
def delete_post(id):
    cur = mysql.connection.cursor()
    cur.execute("DELETE FROM posts WHERE id=%s", (id,))
    mysql.connection.commit()
    return redirect('/dashboard')

# ---------------- LOGOUT ----------------
@app.route('/logout')
def logout():
    session.clear()
    return redirect('/login')

if __name__ == '__main__':
    app.run(debug=True)
