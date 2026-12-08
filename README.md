# WeFix Garage

Simple service request and tracking system for WeFix Garage.

- Frontend: HTML + Vue 3 (public/index.html, public/app.js)
- Backend: Node.js + Express (server.js)
- Database: SQLite (wefix.db, created automatically on first run)

## Install and run

1. Install Node.js (LTS version).
2. In this folder run:

```
npm install express better-sqlite3
npm start
```

3. Open http://localhost:3000

## Sample logins (created on first run)

| Username | Password | Role | Access level |
| --- | --- | --- | --- |
| admin | admin123 | admin | Complete system access |
| clerk | password | clerk | Update only |
| tech | password | technician | Update only |
| stores | password | inventory | Report and update |
| manager | password | admin | Report only (view) |

Customers register on the login page and log in with their email.

To reset the system, stop the server and delete wefix.db.