# CyberSec Tracker

A cybersecurity-awareness website with illustrative alerts, a map image and local account registration and credential verification. The examples are static. Signing in verifies the submitted credentials and returns a status message.

## Run and deploy

Use Node.js 24 or newer. The application uses Node’s built-in HTTP, SQLite and cryptography modules.

```sh
npm start
```

Open http://localhost:3000. For hosting, set `PORT` to the host-assigned port and `DATABASE_PATH` to a writable file on persistent storage. Run one application instance per database and terminate HTTPS at the host. The server exposes only the listed public assets. Passwords are stored as salted scrypt hashes. Existing plaintext rows in a local legacy database are upgraded before startup.
