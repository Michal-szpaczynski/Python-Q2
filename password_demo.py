import bcrypt, sqlite3

#Simulate the user management database
conn = sqlite3.connect(':memory:')
cursor = conn.cursor()
cursor.execute('''CREATE TABLE users (
    id INTEGER PRIMARY KEY,
    username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL)''')

def register_user(username, plaintext_password):
    #Generate unique salt and hash, plaintext is never stored
    salt   = bcrypt.gensalt(rounds=12)
    hashed = bcrypt.hashpw(plaintext_password.encode('utf-8'), salt)
    cursor.execute('INSERT INTO users (username, password_hash) VALUES (?,?)',
                   (username, hashed.decode('utf-8')))
    conn.commit()
    print(f'[REGISTER] {username} -> {hashed.decode()[:40]}...')

def verify_login(username, plaintext_password):
    cursor.execute('SELECT password_hash FROM users WHERE username=?', (username,))
    row = cursor.fetchone()
    if not row:
        print(f'[LOGIN FAILED] {username} not found'); return False
    if bcrypt.checkpw(plaintext_password.encode('utf-8'), row[0].encode('utf-8')):
        print(f'[LOGIN SUCCESS] {username}'); return True
    print(f'[LOGIN FAILED] {username} wrong password'); return False

register_user('alice@retailerx.com', 'SecurePass123!')
register_user('bob@retailerx.com',   'MyP@ssw0rd')
verify_login('alice@retailerx.com', 'SecurePass123!')   
verify_login('alice@retailerx.com', 'wrongpassword')    
verify_login('charlie@retailerx.com','anyPass')       
