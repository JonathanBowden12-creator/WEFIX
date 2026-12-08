// server.js - WeFix Garage backend (Node.js + Express + SQLite)
const express = require('express');
const Database = require('better-sqlite3');
const crypto = require('crypto');
const path = require('path');

const app = express();
const db = new Database(path.join(__dirname, 'wefix.db'));
db.pragma('foreign_keys = ON');

app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

// ---------- Database tables ----------
db.exec(`
CREATE TABLE IF NOT EXISTS employees (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  username TEXT NOT NULL UNIQUE,
  password TEXT NOT NULL,
  role TEXT NOT NULL,
  access TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS customers (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  email TEXT NOT NULL UNIQUE,
  phone TEXT,
  address TEXT,
  password TEXT
);
CREATE TABLE IF NOT EXISTS vehicles (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  customer_id INTEGER NOT NULL REFERENCES customers(id) ON DELETE CASCADE,
  registration TEXT NOT NULL,
  model TEXT,
  year INTEGER
);
CREATE TABLE IF NOT EXISTS parts (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  part_number TEXT NOT NULL UNIQUE,
  name TEXT NOT NULL,
  price REAL NOT NULL DEFAULT 0,
  stock INTEGER NOT NULL DEFAULT 0,
  reorder_level INTEGER NOT NULL DEFAULT 2,
  substitute_for INTEGER REFERENCES parts(id),
  supplier TEXT
);
CREATE TABLE IF NOT EXISTS services (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  vehicle_id INTEGER NOT NULL REFERENCES vehicles(id) ON DELETE CASCADE,
  description TEXT NOT NULL,
  booked_date TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'Booked',
  hours REAL NOT NULL DEFAULT 0,
  labour_rate REAL NOT NULL DEFAULT 50,
  summary TEXT,
  paid INTEGER NOT NULL DEFAULT 0,
  completed_date TEXT
);
CREATE TABLE IF NOT EXISTS service_parts (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  service_id INTEGER NOT NULL REFERENCES services(id) ON DELETE CASCADE,
  part_id INTEGER NOT NULL REFERENCES parts(id),
  quantity INTEGER NOT NULL,
  stage TEXT NOT NULL,          -- 'required' (inspection) or 'fitted'
  unit_price REAL NOT NULL,
  fitted_date TEXT
);
CREATE TABLE IF NOT EXISTS purchase_orders (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  part_id INTEGER NOT NULL REFERENCES parts(id),
  quantity INTEGER NOT NULL,
  order_date TEXT NOT NULL,
  received INTEGER NOT NULL DEFAULT 0,
  paid INTEGER NOT NULL DEFAULT 0
);
`);

// ---------- Small helpers ----------
const today = () => new Date().toISOString().slice(0, 10);
// SQLite cannot store "undefined", so turn empty values into null
const v = x => (x === undefined || x === '' ? null : x);

// Passwords are stored as salt:hash, never as plain text
function hashPassword(pw) {
  const salt = crypto.randomBytes(8).toString('hex');
  return salt + ':' + crypto.scryptSync(String(pw), salt, 32).toString('hex');
}
function checkPassword(pw, stored) {
  if (!stored) return false;
  const [salt, hash] = stored.split(':');
  return crypto.scryptSync(String(pw || ''), salt, 32).toString('hex') === hash;
}

// ---------- Sample data (first run only) ----------
if (!db.prepare('SELECT COUNT(*) AS n FROM employees').get().n) {
  const add = db.prepare(
    'INSERT INTO employees (name, username, password, role, access) VALUES (?,?,?,?,?)');
  add.run('Administrator', 'admin', hashPassword('admin123'), 'admin', 'full');
  add.run('Reception Clerk', 'clerk', hashPassword('password'), 'clerk', 'update');
  add.run('Service Technician', 'tech', hashPassword('password'), 'technician', 'update');
  add.run('Inventory Clerk', 'stores', hashPassword('password'), 'inventory', 'report_update');
  add.run('Manager', 'manager', hashPassword('password'), 'admin', 'report');
}
if (!db.prepare('SELECT COUNT(*) AS n FROM parts').get().n) {
  const add = db.prepare(`INSERT INTO parts
    (part_number, name, price, stock, reorder_level, substitute_for, supplier)
    VALUES (?,?,?,?,?,?,?)`);
  const pads = add.run('BP-100', 'Brake pads (original)', 45, 5, 2, null, 'Manufacturer');
  add.run('BP-100S', 'Brake pads (substitute)', 30, 5, 2, pads.lastInsertRowid, 'PartsCo');
  const filter = add.run('OF-200', 'Oil filter (original)', 12, 0, 2, null, 'Manufacturer');
  add.run('OF-200S', 'Oil filter (substitute)', 8, 4, 2, filter.lastInsertRowid, 'PartsCo');
  add.run('SP-300', 'Spark plug (original)', 9.5, 0, 4, null, 'Manufacturer');
}

// ---------- Login sessions and permissions ----------
const sessions = new Map(); // token -> logged in user

const ROLES = ['admin', 'clerk', 'technician', 'inventory'];
const ACCESS = ['report', 'update', 'report_update', 'full'];
const STATUSES = ['Booked', 'Inspection', 'In Progress', 'On Hold',
  'Ready for Collection', 'Collected'];

// Which areas of the system each role is allowed to change
const ROLE_AREAS = {
  admin: ['customers', 'services', 'work', 'parts'],
  clerk: ['customers', 'services'],
  technician: ['work'],
  inventory: ['parts']
};

const deny = res =>
  res.status(403).json({ error: 'You do not have permission to do this' });

// Every request (except login/register) must come from a logged in user
function auth(req, res, next) {
  const user = sessions.get(req.headers.authorization);
  if (!user) return res.status(401).json({ error: 'Please log in' });
  req.user = user;
  next();
}

// True if this employee may change records in one of the given areas
function allowed(user, ...areas) {
  if (user.type !== 'employee') return false;
  if (user.access === 'full') return true;
  if (!['update', 'report_update'].includes(user.access)) return false;
  return areas.some(a => (ROLE_AREAS[user.role] || []).includes(a));
}
const need = (...areas) => (req, res, next) =>
  allowed(req.user, ...areas) ? next() : deny(res);
const staff = (req, res, next) =>
  req.user.type === 'employee' ? next() : deny(res);
const needReport = (req, res, next) =>
  req.user.type === 'employee' &&
  ['report', 'report_update', 'full'].includes(req.user.access) ? next() : deny(res);
const needFull = (req, res, next) =>
  req.user.type === 'employee' && req.user.access === 'full' ? next() : deny(res);

// ---------- Login, logout, customer registration ----------
app.post('/api/login', (req, res) => {
  const { username, password } = req.body;
  let user = null;
  const emp = db.prepare('SELECT * FROM employees WHERE username = ?').get(v(username));
  if (emp && checkPassword(password, emp.password)) {
    user = { type: 'employee', id: emp.id, name: emp.name,
      role: emp.role, access: emp.access };
  } else {
    const cust = db.prepare('SELECT * FROM customers WHERE email = ?').get(v(username));
    if (cust && checkPassword(password, cust.password)) {
      user = { type: 'customer', id: cust.id, name: cust.name };
    }
  }
  if (!user) return res.status(401).json({ error: 'Wrong username or password' });
  const token = crypto.randomBytes(16).toString('hex');
  sessions.set(token, user);
  res.json({ token, user });
});

app.post('/api/logout', (req, res) => {
  sessions.delete(req.headers.authorization);
  res.json({ message: 'Logged out' });
});

app.get('/api/me', auth, (req, res) => res.json(req.user));

// Customers register themselves for online booking
app.post('/api/register', (req, res) => {
  const { name, email, phone, address, password } = req.body;
  if (!name || !email || !password) {
    return res.status(400).json({ error: 'Name, email and password are required' });
  }
  db.prepare('INSERT INTO customers (name, email, phone, address, password) VALUES (?,?,?,?,?)')
    .run(name, email, v(phone), v(address), hashPassword(password));
  res.json({ message: 'Registered. You can now log in with your email.' });
});

// ---------- Employees (complete system access only) ----------
app.get('/api/employees', auth, needFull, (req, res) => {
  res.json(db.prepare('SELECT id, name, username, role, access FROM employees').all());
});

app.post('/api/employees', auth, needFull, (req, res) => {
  const { name, username, password, role, access } = req.body;
  if (!name || !username || !password || !ROLES.includes(role) || !ACCESS.includes(access)) {
    return res.status(400).json({ error: 'Please fill in every field' });
  }
  db.prepare('INSERT INTO employees (name, username, password, role, access) VALUES (?,?,?,?,?)')
    .run(name, username, hashPassword(password), role, access);
  res.json({ message: 'Employee registered' });
});

app.delete('/api/employees/:id', auth, needFull, (req, res) => {
  if (Number(req.params.id) === req.user.id) {
    return res.status(400).json({ error: 'You cannot delete your own account' });
  }
  db.prepare('DELETE FROM employees WHERE id = ?').run(req.params.id);
  res.json({ message: 'Employee deleted' });
});

// ---------- Customers ----------
app.get('/api/customers', auth, (req, res) => {
  const sql = 'SELECT id, name, email, phone, address FROM customers';
  // A customer only ever sees their own record
  if (req.user.type === 'customer') {
    return res.json(db.prepare(sql + ' WHERE id = ?').all(req.user.id));
  }
  res.json(db.prepare(sql + ' ORDER BY name').all());
});

app.post('/api/customers', auth, need('customers'), (req, res) => {
  const { name, email, phone, address, password } = req.body;
  db.prepare('INSERT INTO customers (name, email, phone, address, password) VALUES (?,?,?,?,?)')
    .run(v(name), v(email), v(phone), v(address), password ? hashPassword(password) : null);
  res.json({ message: 'Customer added' });
});

app.put('/api/customers/:id', auth, (req, res) => {
  const id = Number(req.params.id);
  const self = req.user.type === 'customer' && req.user.id === id;
  if (!self && !allowed(req.user, 'customers')) return deny(res);
  const { name, email, phone, address, password } = req.body;
  db.prepare('UPDATE customers SET name = ?, email = ?, phone = ?, address = ? WHERE id = ?')
    .run(v(name), v(email), v(phone), v(address), id);
  if (password) {
    db.prepare('UPDATE customers SET password = ? WHERE id = ?').run(hashPassword(password), id);
  }
  res.json({ message: 'Details updated' });
});

app.delete('/api/customers/:id', auth, need('customers'), (req, res) => {
  db.prepare('DELETE FROM customers WHERE id = ?').run(req.params.id);
  res.json({ message: 'Customer deleted' });
});

// ---------- Vehicles ----------
app.get('/api/vehicles', auth, (req, res) => {
  const sql = `SELECT v.*, c.name AS customer FROM vehicles v
    JOIN customers c ON c.id = v.customer_id`;
  if (req.user.type === 'customer') {
    return res.json(db.prepare(sql + ' WHERE v.customer_id = ?').all(req.user.id));
  }
  res.json(db.prepare(sql + ' ORDER BY v.registration').all());
});

app.post('/api/vehicles', auth, (req, res) => {
  const isCustomer = req.user.type === 'customer';
  if (!isCustomer && !allowed(req.user, 'customers')) return deny(res);
  // Customers can only add vehicles to their own account
  const customerId = isCustomer ? req.user.id : req.body.customer_id;
  db.prepare('INSERT INTO vehicles (customer_id, registration, model, year) VALUES (?,?,?,?)')
    .run(v(customerId), v(req.body.registration), v(req.body.model), v(req.body.year));
  res.json({ message: 'Vehicle added' });
});

app.put('/api/vehicles/:id', auth, (req, res) => {
  const vehicle = db.prepare('SELECT * FROM vehicles WHERE id = ?').get(req.params.id);
  if (!vehicle) return res.status(404).json({ error: 'Vehicle not found' });
  const own = req.user.type === 'customer' && vehicle.customer_id === req.user.id;
  if (!own && !allowed(req.user, 'customers')) return deny(res);
  const customerId = own ? vehicle.customer_id : req.body.customer_id;
  db.prepare('UPDATE vehicles SET customer_id = ?, registration = ?, model = ?, year = ? WHERE id = ?')
    .run(v(customerId), v(req.body.registration), v(req.body.model), v(req.body.year), vehicle.id);
  res.json({ message: 'Vehicle updated' });
});

app.delete('/api/vehicles/:id', auth, need('customers'), (req, res) => {
  db.prepare('DELETE FROM vehicles WHERE id = ?').run(req.params.id);
  res.json({ message: 'Vehicle deleted' });
});

// ---------- Services (bookings) ----------
// Get one service together with the id of the customer who owns the vehicle
function getService(id) {
  return db.prepare(`SELECT s.*, v.customer_id FROM services s
    JOIN vehicles v ON v.id = s.vehicle_id WHERE s.id = ?`).get(id);
}

app.get('/api/services', auth, (req, res) => {
  const sql = `SELECT s.*, v.registration, v.model, c.name AS customer, c.phone
    FROM services s
    JOIN vehicles v ON v.id = s.vehicle_id
    JOIN customers c ON c.id = v.customer_id`;
  if (req.user.type === 'customer') {
    return res.json(db.prepare(sql + ' WHERE c.id = ? ORDER BY s.id DESC').all(req.user.id));
  }
  res.json(db.prepare(sql + ' ORDER BY s.id DESC').all());
});

// Booked by the front desk clerk, or online by the customer
app.post('/api/services', auth, (req, res) => {
  const { vehicle_id, description, booked_date } = req.body;
  const vehicle = db.prepare('SELECT * FROM vehicles WHERE id = ?').get(v(vehicle_id));
  if (!vehicle) return res.status(400).json({ error: 'Please choose a vehicle' });
  const own = req.user.type === 'customer' && vehicle.customer_id === req.user.id;
  if (!own && !allowed(req.user, 'services')) return deny(res);
  db.prepare('INSERT INTO services (vehicle_id, description, booked_date) VALUES (?,?,?)')
    .run(vehicle.id, v(description), v(booked_date));
  res.json({ message: 'Service booked' });
});

// Amend a request. Customers can only amend their own while it is still "Booked"
app.put('/api/services/:id', auth, (req, res) => {
  const s = getService(req.params.id);
  if (!s) return res.status(404).json({ error: 'Service not found' });
  const ownBooked = req.user.type === 'customer' &&
    s.customer_id === req.user.id && s.status === 'Booked';
  if (!ownBooked && !allowed(req.user, 'services')) return deny(res);
  db.prepare('UPDATE services SET description = ?, booked_date = ? WHERE id = ?')
    .run(v(req.body.description), v(req.body.booked_date), s.id);
  res.json({ message: 'Service updated' });
});

app.delete('/api/services/:id', auth, need('services'), (req, res) => {
  db.prepare('DELETE FROM services WHERE id = ?').run(req.params.id);
  res.json({ message: 'Service deleted' });
});

// Technician updates progress, man-hours, rate and summary of work
app.put('/api/services/:id/progress', auth, need('work', 'services'), (req, res) => {
  const s = getService(req.params.id);
  if (!s) return res.status(404).json({ error: 'Service not found' });
  const { status, hours, labour_rate, summary } = req.body;
  if (!STATUSES.includes(status)) return res.status(400).json({ error: 'Unknown status' });
  // The completion date is set the first time the work is marked as finished
  const completed = s.completed_date || (status === 'Ready for Collection' ? today() : null);
  db.prepare(`UPDATE services SET status = ?, hours = ?, labour_rate = ?, summary = ?,
    completed_date = ? WHERE id = ?`)
    .run(status, Number(hours) || 0, Number(labour_rate) || 0, v(summary), completed, s.id);
  res.json({ message: 'Progress saved' });
});

// Reception clerk collects payment when the customer collects the vehicle
app.put('/api/services/:id/pay', auth, need('services'), (req, res) => {
  db.prepare(`UPDATE services SET paid = 1, status = 'Collected',
    completed_date = COALESCE(completed_date, ?) WHERE id = ?`).run(today(), req.params.id);
  res.json({ message: 'Payment recorded' });
});

// ---------- Parts on a service ----------
app.get('/api/services/:id/parts', auth, staff, (req, res) => {
  res.json(db.prepare(`SELECT sp.*, p.part_number, p.name FROM service_parts sp
    JOIN parts p ON p.id = sp.part_id WHERE sp.service_id = ? ORDER BY sp.id`)
    .all(req.params.id));
});

app.post('/api/services/:id/parts', auth, need('work'), (req, res) => {
  const serviceId = req.params.id;
  const qty = Number(req.body.quantity) || 1;
  let part = db.prepare('SELECT * FROM parts WHERE id = ?').get(v(req.body.part_id));
  if (!part) return res.status(400).json({ error: 'Please choose a part' });
  const insert = db.prepare(`INSERT INTO service_parts
    (service_id, part_id, quantity, stage, unit_price, fitted_date) VALUES (?,?,?,?,?,?)`);

  // Parts actually fitted: take them out of stock
  if (req.body.stage === 'fitted') {
    if (part.stock < qty) {
      return res.status(400).json({ error: 'Not enough stock to fit this part' });
    }
    db.prepare('UPDATE parts SET stock = stock - ? WHERE id = ?').run(qty, part.id);
    insert.run(serviceId, part.id, qty, 'fitted', part.price, today());
    return res.json({ message: 'Fitted part recorded' });
  }

  // Parts required (inspection): check stock, then look for an equivalent part
  let message = 'Required part recorded';
  if (part.stock < qty) {
    const originalId = part.substitute_for || part.id;
    const substitute = db.prepare(`SELECT * FROM parts
      WHERE (substitute_for = ? OR id = ?) AND id != ? AND stock >= ? LIMIT 1`)
      .get(originalId, originalId, part.id, qty);
    if (substitute) {
      message = part.part_number + ' is out of stock. Equivalent part ' +
        substitute.part_number + ' has been listed instead.';
      part = substitute;
    } else {
      // Neither original nor substitute available: put the job on hold
      db.prepare("UPDATE services SET status = 'On Hold' WHERE id = ?").run(serviceId);
      message = 'No original or substitute part in stock. Service put ON HOLD. ' +
        'Reception must advise the customer.';
    }
  }
  insert.run(serviceId, part.id, qty, 'required', part.price, null);
  res.json({ message });
});

app.delete('/api/service-parts/:id', auth, need('work'), (req, res) => {
  const line = db.prepare('SELECT * FROM service_parts WHERE id = ?').get(req.params.id);
  // Removing a fitted part puts it back into stock
  if (line && line.stage === 'fitted') {
    db.prepare('UPDATE parts SET stock = stock + ? WHERE id = ?').run(line.quantity, line.part_id);
  }
  db.prepare('DELETE FROM service_parts WHERE id = ?').run(req.params.id);
  res.json({ message: 'Part removed' });
});

// ---------- Guarantee and invoices ----------
// True if the same part was fitted to the same vehicle by WeFix on an
// earlier service less than six months before this fitting date
function underGuarantee(vehicleId, partId, serviceId, fittedDate) {
  return !!db.prepare(`SELECT 1 FROM service_parts sp
    JOIN services s ON s.id = sp.service_id
    WHERE s.vehicle_id = ? AND sp.part_id = ? AND sp.stage = 'fitted'
      AND sp.service_id < ? AND sp.fitted_date >= date(?, '-6 months')`)
    .get(vehicleId, partId, serviceId, fittedDate);
}

function buildInvoice(serviceId) {
  const service = db.prepare(`SELECT s.*, v.registration, v.model,
      c.id AS customer_id, c.name AS customer, c.address
    FROM services s
    JOIN vehicles v ON v.id = s.vehicle_id
    JOIN customers c ON c.id = v.customer_id
    WHERE s.id = ?`).get(serviceId);
  if (!service) return null;
  const lines = db.prepare(`SELECT sp.*, p.part_number, p.name FROM service_parts sp
    JOIN parts p ON p.id = sp.part_id
    WHERE sp.service_id = ? AND sp.stage = 'fitted'`).all(serviceId)
    .map(line => {
      const guarantee = underGuarantee(service.vehicle_id, line.part_id,
        service.id, line.fitted_date);
      // Guarantee parts stay on the invoice but the sub-total is zero
      const subtotal = guarantee ? 0 : line.unit_price * line.quantity;
      return { ...line, guarantee, subtotal };
    });
  const partsTotal = lines.reduce((sum, line) => sum + line.subtotal, 0);
  const labour = service.hours * service.labour_rate;
  return { service, lines, partsTotal, labour, total: partsTotal + labour };
}

app.get('/api/services/:id/invoice', auth, (req, res) => {
  const invoice = buildInvoice(req.params.id);
  if (!invoice) return res.status(404).json({ error: 'Service not found' });
  if (req.user.type === 'customer' && invoice.service.customer_id !== req.user.id) {
    return deny(res);
  }
  res.json(invoice);
});

// ---------- Parts / inventory ----------
app.get('/api/parts', auth, staff, (req, res) => {
  res.json(db.prepare(`SELECT p.*, o.part_number AS original_number FROM parts p
    LEFT JOIN parts o ON o.id = p.substitute_for ORDER BY p.part_number`).all());
});

// Turn the form into the list of values for the parts table
const partValues = b => [v(b.part_number), v(b.name), Number(b.price) || 0,
  Number(b.stock) || 0, Number(b.reorder_level) || 0, v(b.substitute_for), v(b.supplier)];

app.post('/api/parts', auth, need('parts'), (req, res) => {
  db.prepare(`INSERT INTO parts
    (part_number, name, price, stock, reorder_level, substitute_for, supplier)
    VALUES (?,?,?,?,?,?,?)`).run(...partValues(req.body));
  res.json({ message: 'Part added' });
});

app.put('/api/parts/:id', auth, need('parts'), (req, res) => {
  db.prepare(`UPDATE parts SET part_number = ?, name = ?, price = ?, stock = ?,
    reorder_level = ?, substitute_for = ?, supplier = ? WHERE id = ?`)
    .run(...partValues(req.body), req.params.id);
  res.json({ message: 'Part updated' });
});

// ---------- Re-ordering stock and paying suppliers ----------
app.get('/api/orders', auth, staff, (req, res) => {
  res.json(db.prepare(`SELECT o.*, p.part_number, p.name, p.supplier
    FROM purchase_orders o JOIN parts p ON p.id = o.part_id ORDER BY o.id DESC`).all());
});

app.post('/api/orders', auth, need('parts'), (req, res) => {
  db.prepare('INSERT INTO purchase_orders (part_id, quantity, order_date) VALUES (?,?,?)')
    .run(v(req.body.part_id), Number(req.body.quantity) || 1, today());
  res.json({ message: 'Order placed' });
});

app.put('/api/orders/:id/receive', auth, need('parts'), (req, res) => {
  const order = db.prepare('SELECT * FROM purchase_orders WHERE id = ?').get(req.params.id);
  if (!order || order.received) {
    return res.status(400).json({ error: 'Order already received' });
  }
  // Receiving an order adds the items to stock
  db.prepare('UPDATE parts SET stock = stock + ? WHERE id = ?').run(order.quantity, order.part_id);
  db.prepare('UPDATE purchase_orders SET received = 1 WHERE id = ?').run(order.id);
  res.json({ message: 'Order received and stock updated' });
});

app.put('/api/orders/:id/pay', auth, need('parts'), (req, res) => {
  db.prepare('UPDATE purchase_orders SET paid = 1 WHERE id = ?').run(req.params.id);
  res.json({ message: 'Supplier payment recorded' });
});

// ---------- Dashboard ----------
app.get('/api/dashboard', auth, staff, (req, res) => {
  res.json({
    statuses: db.prepare('SELECT status, COUNT(*) AS n FROM services GROUP BY status').all(),
    lowStock: db.prepare(`SELECT part_number, name, stock, reorder_level
      FROM parts WHERE stock <= reorder_level`).all()
  });
});

// ---------- Reports ----------
// Weekly report: work carried out and man-hours for 7 days from the given date
app.get('/api/reports/weekly', auth, needReport, (req, res) => {
  const from = req.query.from ||
    new Date(Date.now() - 6 * 86400000).toISOString().slice(0, 10);
  const rows = db.prepare(`SELECT s.id, s.completed_date, s.description, s.summary,
      s.hours, v.registration
    FROM services s JOIN vehicles v ON v.id = s.vehicle_id
    WHERE s.completed_date >= ? AND s.completed_date < date(?, '+7 days')
    ORDER BY s.completed_date`).all(from, from);
  const totalHours = rows.reduce((sum, r) => sum + r.hours, 0);
  res.json({ from, rows, totalHours });
});

// Monthly report: parts fitted under guarantee in the given month (YYYY-MM)
app.get('/api/reports/guarantee', auth, needReport, (req, res) => {
  const month = req.query.month || today().slice(0, 7);
  const rows = db.prepare(`SELECT sp.*, p.part_number, p.name, s.vehicle_id, v.registration
    FROM service_parts sp
    JOIN parts p ON p.id = sp.part_id
    JOIN services s ON s.id = sp.service_id
    JOIN vehicles v ON v.id = s.vehicle_id
    WHERE sp.stage = 'fitted' AND substr(sp.fitted_date, 1, 7) = ?`).all(month)
    .filter(r => underGuarantee(r.vehicle_id, r.part_id, r.service_id, r.fitted_date));
  res.json({ month, rows });
});

// ---------- Errors (e.g. duplicate email) are sent back as a message ----------
app.use((err, req, res, next) => {
  res.status(400).json({ error: err.message });
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log('WeFix running on http://localhost:' + PORT));