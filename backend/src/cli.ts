// SOP-Hub commands run on the machine itself (AoN Sign-In S-SETUP-7).
//
//   docker exec <container> sop-hub reset-password [username or email]
//   (outside Docker, in backend/: npm run reset-password -- [username or email])
//
// reset-password clears the account's password and ends all of its sessions and extension tokens. It also
// removes the account's second step (authenticator secret and backup codes) and its single sign-on link, so
// the setup code is the one way back in (AoN Sign-In S-SETUP-7). Single sign-on accounts have no password
// here and are refused.
// It cannot print a setup code: the code lives only in the running server's memory. The server
// notices the cleared password (on its next health check, within 30 seconds, or sign-in page request)
// and prints a new setup code to its log. Without a name it resets the first account (AUTH_USERNAME,
// else the oldest admin).
import "dotenv/config";

function usage(): never {
  console.log("Usage: sop-hub reset-password [username or email]");
  process.exit(2);
}

const [cmd, name] = process.argv.slice(2);
if (cmd !== "reset-password") usage();

// Inside the image DATABASE_URL exists only in the entrypoint's shell: build the same one from the
// container's POSTGRES_* settings (the embedded Postgres listens on 127.0.0.1).
if (!process.env.DATABASE_URL) {
  const user = encodeURIComponent(process.env.POSTGRES_USER || "sophub");
  const pass = encodeURIComponent(process.env.POSTGRES_PASSWORD || "sophub");
  const db = encodeURIComponent(process.env.POSTGRES_DB || "sophub");
  process.env.DATABASE_URL = `postgres://${user}:${pass}@127.0.0.1:5432/${db}`;
}

const { pool } = await import("./db/pool.js");
const { findUser, firstAccount } = await import("./services/signin.js");

try {
  const user = name ? await findUser(name) : await firstAccount();
  if (!user) {
    console.error(name ? `No account named "${name}".` : "No admin account found.");
    process.exitCode = 1;
  } else if (user.source === "sso") {
    console.error(`"${user.username ?? user.email}" signs in with single sign-on and has no password here.`);
    process.exitCode = 1;
  } else {
    const client = await pool.connect();
    try {
      await client.query("BEGIN");
      await client.query(
        `UPDATE users SET password_hash = '', totp_secret = NULL, totp_pending = NULL, totp_last_step = 0,
                backup_codes = NULL, oidc_key = NULL
          WHERE id = $1`,
        [user.id]
      );
      await client.query("DELETE FROM sessions WHERE user_id = $1", [user.id]);
      await client.query("DELETE FROM api_tokens WHERE user_id = $1", [user.id]);
      await client.query("COMMIT");
    } catch (err) {
      await client.query("ROLLBACK");
      throw err;
    } finally {
      client.release();
    }
    const login = user.username ?? user.email;
    console.log(`The password of "${login}" is cleared, its second step and single sign-on link are removed,`);
    console.log("and its sessions and extension tokens are ended.");
    console.log("The server log shows a new setup code within a minute (Unraid: Docker > SOP-Hub > Logs).");
    console.log('Open the sign-in page from your local network, choose "Set a password with a setup code",');
    console.log(`and enter "${login}", the code and a new password.`);
  }
} finally {
  await pool.end();
}
