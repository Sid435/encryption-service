# Encryption Service

A Spring Boot REST API for sending files that only the intended person can read.

Each user gets an RSA key pair when they sign up. To send a file, you upload it with the
receiver's email address. The service encrypts it for that receiver and emails them the result.
The receiver logs in and uploads the encrypted file to get the original back.

> **Trust model:** this is not end-to-end encryption. Files are encrypted and decrypted on the
> server, and the server stores users' private keys (encrypted). Whoever controls the server and
> its AES key can read users' files.

## How it works

**Encrypting.** Each file is encrypted with a new, random AES-256 key using AES-GCM, which also
detects tampering. That AES key is then encrypted with the receiver's RSA-2048 public key
(OAEP, SHA-256). The result is one self-contained file:

| Bytes    | Content                                     |
|----------|---------------------------------------------|
| 4        | Format marker, `ENC2`                       |
| 4        | Length of the encrypted AES key, big-endian |
| variable | Encrypted AES key                           |
| 12       | Random IV                                   |
| rest     | Encrypted content and 16-byte GCM tag       |

Files made before this format existed (no `ENC2` marker) can still be decrypted, but have no
tamper detection. Encrypt them again if that matters to you.

**Storing.** The service does not keep files. It stores:

| Data             | Protection                            |
|------------------|---------------------------------------|
| Passwords        | BCrypt hash, then AES-GCM             |
| RSA private keys | AES-GCM, using the service's AES key  |
| Session tokens   | SHA3-256 hash only                    |
| Email addresses  | Plain text                            |

**Authenticating.** Login returns two signed JWTs: an access token (15 minutes) and a refresh
token (7 days). Tokens are also checked against the database, so logout takes effect immediately.
Each refresh token works once.

## Run it locally

You need Java 21, OpenSSL and MySQL 8. Docker is an easy way to get MySQL:

```bash
docker run -d --name encryption-mysql -p 127.0.0.1:3306:3306 \
  -e MYSQL_ROOT_PASSWORD=choose-a-password -e MYSQL_DATABASE=encryption_service mysql:8.4
```

**1. Generate the keys.** Git ignores this folder; never commit it.

```bash
mkdir -p keys
for t in access refresh; do
  openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out keys/$t-private.pem
  openssl rsa -pubout -in keys/$t-private.pem -out keys/$t-public.pem
done
openssl rand -base64 32 > keys/aes-key.key
chmod 600 keys/*
```

> **Back up `aes-key.key`.** If you lose or replace it, every stored private key becomes
> unreadable, so nobody can log in or decrypt their files.

**2. Set the configuration and start the service.**

```bash
export KEYS_DIR="file:$PWD/keys"
export DB_USERNAME=root
export DB_PASSWORD=choose-a-password
export MAIL_USERNAME=you@gmail.com
export MAIL_PASSWORD=your-gmail-app-password
./mvnw spring-boot:run
```

The API is now at `http://localhost:8080/api/encrypto`. The service will not start if a key or a
required setting is missing. If email is not working, encryption still succeeds and the response
says `"emailSent": false`.

**Run the tests** with `./mvnw test`. They need no database, keys or configuration.

## Configuration

| Variable               | Default                                             | Purpose |
|------------------------|-----------------------------------------------------|---------|
| `DB_USERNAME`          | required                                            | Database user |
| `DB_PASSWORD`          | required                                            | Database password |
| `DB_URL`               | `jdbc:mysql://127.0.0.1:3306/encryption_service`    | JDBC URL |
| `DB_DDL_AUTO`          | `update`                                            | Hibernate schema handling |
| `MAIL_USERNAME`        | required                                            | SMTP user, also the sender address |
| `MAIL_PASSWORD`        | required                                            | SMTP password |
| `MAIL_HOST`            | `smtp.gmail.com`                                    | SMTP server; must support STARTTLS |
| `MAIL_PORT`            | `587`                                               | SMTP port |
| `KEYS_DIR`             | `classpath:keys`                                    | Folder holding the five key files |
| `CORS_ALLOWED_ORIGINS` | none                                                | Comma-separated browser origins allowed to call the API |
| `MAX_FILE_SIZE`        | `10MB`                                              | Largest upload |
| `MAX_REQUEST_SIZE`     | `11MB`                                              | Largest request; keep it above `MAX_FILE_SIZE` |

## API

Paths are relative to `/api/encrypto`. Except where marked public, send
`Authorization: Bearer <accessToken>`.

| Method | Path                   | Access | Input | Purpose |
|--------|------------------------|--------|-------|---------|
| POST   | `/user/signup`         | Public | JSON `email`, `password`, `name` (ignored) | Create an account and log in |
| POST   | `/user/login`          | Public | JSON `email`, `password` | Log in |
| POST   | `/user/refresh`        | Public | JSON `token` (a refresh token) | Get a new pair of tokens |
| POST   | `/user/logout`         | User   | | End the current session |
| POST   | `/user/token/validate` | User   | JSON `token` (an access token) | Check whether a token is still valid |
| DELETE | `/user/delete`         | User   | | Delete your own account and keys |
| GET    | `/user/`               | Admin  | | List all users |
| POST   | `/file/encode`         | User   | Form `file`, `receiverEmail` | Encrypt a file and email it to the receiver |
| POST   | `/file/decrypt`        | User   | Form `file` | Decrypt a file that was sent to you |

Passwords must be 12 to 72 characters, and at most 72 bytes. Deleting an account is permanent:
files encrypted for it can never be decrypted again.

Every response has the same shape. `data` is filled on success, `error` on failure:

```json
{ "requestUri": null, "data": { }, "status": 200, "error": null }
```

### Example

```bash
API=http://localhost:8080/api/encrypto

# Sign up. Copy accessToken from the response.
curl -X POST $API/user/signup -H 'Content-Type: application/json' \
  -d '{"email":"asha@example.com","password":"a-long-passphrase","name":"Asha"}'
TOKEN=...

# Encrypt a file for a registered user. data.fileEncode is the encrypted file in base64.
curl -X POST $API/file/encode -H "Authorization: Bearer $TOKEN" \
  -F file=@notes.txt -F receiverEmail=asha@example.com

# Decrypt the emailed attachment. data.decodeFile is the original file in base64.
curl -X POST $API/file/decrypt -H "Authorization: Bearer $TOKEN" -F file=@notes.txt.pdf
```

The attachment is always named `.pdf`, but it is encrypted data and will not open in a PDF viewer.

### Making someone an admin

There is no API for this. Update the database:

```sql
UPDATE user SET role = 'ADMIN' WHERE email = 'asha@example.com';
```

## Deploying

- **Use HTTPS.** The service speaks plain HTTP, so put it behind a proxy that handles TLS.
  Passwords, tokens and decrypted files all pass through it.
- **Limit login attempts** at the proxy. The service has no rate limiting of its own.
- **Keep keys out of the jar.** Point `KEYS_DIR` at a `file:` location. Keys placed in
  `src/main/resources/keys` are packaged into the build.
- **Use a dedicated database user**, not `root`.

### Upgrading a database from an earlier version

Hibernate adds the new `role` column by itself, but does not add a unique constraint to an existing
table. Add it yourself, after resolving any duplicate emails the first query finds:

```sql
SELECT email, COUNT(*) FROM user GROUP BY email HAVING COUNT(*) > 1;
ALTER TABLE user ADD CONSTRAINT uk_user_email UNIQUE (email);
```

## Code layout

Under `src/main/java/com/encrypt/encryption_service`:

| Package       | Contents |
|---------------|----------|
| `config`      | Key loading, security rules, JWT filter |
| `controller`  | HTTP endpoints |
| `service`     | Accounts, sessions, tokens, file encryption (`CryptImpl`), email |
| `converter`   | Encrypts database columns |
| `db`, `repository` | Entities and queries |
| `exception`   | Error responses |

## License

See [LICENSE](LICENSE).
