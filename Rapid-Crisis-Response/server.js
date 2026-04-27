const express = require('express');
const http = require('http');
const { Server } = require('socket.io');
const cors = require('cors');
const sqlite3 = require('sqlite3').verbose();
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');

const app = express();
const server = http.createServer(app);
const io = new Server(server, { cors: { origin: "*" } });

app.use(cors());
app.use(express.json());
app.use(express.static(__dirname));

// Create SQLite database
const db = new sqlite3.Database('./crisis.db');

// Create users table
db.run(`CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  email TEXT UNIQUE NOT NULL,
  password TEXT NOT NULL,
  role TEXT DEFAULT 'user',
  created_at DATETIME DEFAULT CURRENT_TIMESTAMP
)`);

// Create incidents table
db.run(`CREATE TABLE IF NOT EXISTS incidents (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  type TEXT NOT NULL,
  location TEXT NOT NULL,
  message TEXT NOT NULL,
  severity TEXT NOT NULL,
  status TEXT DEFAULT 'ACTIVE',
  created_at DATETIME DEFAULT CURRENT_TIMESTAMP
)`);

const JWT_SECRET = 'your-secret-key-change-this-in-production';

// ============ AUTHENTICATION ENDPOINTS ============

// SIGN UP
app.post('/api/signup', async (req, res) => {
  console.log('📝 Signup attempt:', req.body.email);
  const { name, email, password } = req.body;
  
  if (!name || !email || !password) {
    return res.status(400).json({ success: false, message: 'All fields required' });
  }
  
  try {
    const hashedPassword = await bcrypt.hash(password, 10);
    
    db.run('INSERT INTO users (name, email, password) VALUES (?, ?, ?)',
      [name, email, hashedPassword],
      function(err) {
        if (err) {
          if (err.message.includes('UNIQUE')) {
            console.log('❌ Signup failed: Email already exists');
            return res.status(400).json({ success: false, message: 'Email already exists' });
          }
          console.log('❌ Signup error:', err.message);
          return res.status(500).json({ success: false, message: err.message });
        }
        console.log('✅ User created:', email);
        res.json({ success: true, message: 'User created successfully' });
      }
    );
  } catch (error) {
    console.log('❌ Signup error:', error.message);
    res.status(500).json({ success: false, message: error.message });
  }
});

// SIGN IN
app.post('/api/signin', async (req, res) => {
  console.log('🔐 Signin attempt:', req.body.email);
  const { email, password } = req.body;
  
  db.get('SELECT * FROM users WHERE email = ?', [email], async (err, user) => {
    if (err || !user) {
      console.log('❌ Signin failed: User not found');
      return res.status(401).json({ success: false, message: 'Invalid credentials' });
    }
    
    const validPassword = await bcrypt.compare(password, user.password);
    if (!validPassword) {
      console.log('❌ Signin failed: Invalid password');
      return res.status(401).json({ success: false, message: 'Invalid credentials' });
    }
    
    const token = jwt.sign(
      { id: user.id, email: user.email, name: user.name, role: user.role },
      JWT_SECRET,
      { expiresIn: '7d' }
    );
    
    console.log('✅ User signed in:', email);
    res.json({
      success: true,
      token,
      user: { id: user.id, name: user.name, email: user.email, role: user.role }
    });
  });
});

// VERIFY TOKEN
app.post('/api/verify', (req, res) => {
  const token = req.headers.authorization?.split(' ')[1];
  if (!token) {
    return res.status(401).json({ success: false, message: 'No token provided' });
  }
  
  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    res.json({ success: true, user: decoded });
  } catch (error) {
    res.status(401).json({ success: false, message: 'Invalid token' });
  }
});

// ============ INCIDENT ENDPOINTS ============

// CREATE INCIDENT (SOS)
app.post("/api/incident", (req, res) => {
  console.log('🚨 SOS TRIGGERED!');
  console.log('📢 Incident details:', req.body);
  const { type, location, message, severity } = req.body;
  
  db.run(`INSERT INTO incidents (type, location, message, severity) VALUES (?, ?, ?, ?)`,
    [type, location, message, severity],
    function(err) {
      if (err) {
        console.log('❌ Error saving incident:', err.message);
        return res.status(500).json({ success: false, error: err.message });
      }
      
      db.get('SELECT * FROM incidents WHERE id = ?', [this.lastID], (err, incident) => {
        if (incident) {
          console.log('✅ Incident saved! ID:', incident.id);
          console.log(`📍 Location: ${incident.location}, Type: ${incident.type}`);
          io.emit("new_incident", incident);
          res.status(201).json({ success: true, incident });
        }
      });
    }
  );
});

// GET ALL INCIDENTS
app.get("/api/incidents", (req, res) => {
  db.all('SELECT * FROM incidents ORDER BY created_at DESC', (err, rows) => {
    if (err) {
      return res.status(500).json({ error: err.message });
    }
    console.log(`📋 Retrieved ${rows.length} incidents`);
    res.json({ incidents: rows });
  });
});

// UPDATE INCIDENT STATUS
app.put("/api/incident/:id", (req, res) => {
  const { id } = req.params;
  const { status } = req.body;
  console.log(`📝 Updating incident ${id} to status: ${status}`);
  
  db.run('UPDATE incidents SET status = ? WHERE id = ?', [status, id], function(err) {
    if (err) {
      return res.status(500).json({ success: false, error: err.message });
    }
    
    db.get('SELECT * FROM incidents WHERE id = ?', [id], (err, incident) => {
      if (incident) io.emit("update_incident", incident);
      res.json({ success: true, incident });
    });
  });
});

// DELETE INCIDENT
app.delete("/api/incident/:id", (req, res) => {
  const { id } = req.params;
  console.log(`🗑️ Deleting incident ${id}`);
  
  db.run('DELETE FROM incidents WHERE id = ?', [id], function(err) {
    if (err) {
      return res.status(500).json({ success: false, error: err.message });
    }
    io.emit("delete_incident", id);
    res.json({ success: true });
  });
});

// ============ NEW: RESOLVE ALL ACTIVE INCIDENTS (CLEAR ALL) ============
app.put("/api/incidents/resolve-all", (req, res) => {
  console.log('🗑️ Clearing all active incidents...');
  
  db.run("UPDATE incidents SET status = 'RESOLVED' WHERE status = 'ACTIVE'", function(err) {
    if (err) {
      console.error('❌ Error clearing incidents:', err.message);
      return res.status(500).json({ success: false, error: err.message });
    }
    
    console.log(`✅ Successfully resolved ${this.changes} incidents`);
    
    // Emit socket event to update all connected clients
    io.emit("incidents_cleared");
    
    res.json({ success: true, resolvedCount: this.changes });
  });
});

// ============ SOCKET CONNECTION ============
io.on("connection", (socket) => {
  console.log("🔌 Client connected:", socket.id);
  
  // Only show ACTIVE incidents
  db.all('SELECT * FROM incidents WHERE status = "ACTIVE" ORDER BY created_at DESC LIMIT 10', (err, incidents) => {
    socket.emit("init", incidents || []);
    console.log(`📤 Sent ${incidents?.length || 0} active incidents to client`);
  });
  
  socket.on("disconnect", () => {
    console.log("🔌 Client disconnected:", socket.id);
  });
});

// ============ START SERVER ============
const PORT = 5000;
server.listen(PORT, '0.0.0.0', () => {
  console.log('='.repeat(50));
  console.log(`🚀 Server running on http://localhost:${PORT}`);
  console.log(`📡 API: http://localhost:${PORT}/api/incidents`);
  console.log(`🔐 Auth: http://localhost:${PORT}/api/signin`);
  console.log(`🗑️ Clear All: http://localhost:${PORT}/api/incidents/resolve-all`);
  console.log(`💾 Database: crisis.db (SQLite)`);
  console.log('='.repeat(50));
});