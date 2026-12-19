# Exporting realms

Checked with Keycloak 26.8. Labels may differ slightly in other versions and in translated consoles.

## Admin Console

Preferred: it masks known secrets with `**********` and leaves out users and signing keys. No server access or restart is needed.

Repeat for **every** realm, including `master`:

1. Sign in to the Admin Console as an administrator. **Manage realms** in the menu lists all realms. In older versions, the list is at the top left.
2. Select the realm.
3. Open **Realm settings**.
4. At the top right, open **Action** and choose **Partial export**.
5. Turn on **Include groups and roles** and **Include clients**. Both are off at first.
6. Click **Export**. The browser saves `realm-export.json`.
7. Rename the file after the realm, for example `master.json`, because every export has the same name.

Put all files into one folder that is not in version control.

Good to know:

- With many clients, groups or roles, the export can slow the server down for a while. Choose a quiet time in production.
- An administrator of the server can export all realms. For one realm, the roles `manage-realm`, `manage-clients` and `manage-users` of the client `realm-management` are needed; `realm-admin` includes them. `view-realm` is not enough.
- The file still needs care. Keycloak masks only the fields it knows. Custom attributes of realms and clients, and fixed values in mappers, are exported **in plain text**. The export also shows internal addresses and names. Do not share it publicly.

## Command line

Only if the Admin Console is not an option. This export contains **client secrets, private signing keys, the LDAP and mail passwords, and users with their password hashes** in plain text. `--users skip` leaves out the users, but not the secrets.

```text
bin/kc.sh export --dir <folder> --users skip
```

On Windows, use `bin\kc.bat`. Without `--realm`, it exports all realms. The server should be stopped, and the command needs the same database settings as the server. Treat the files like a password list, and delete them after the review.

## What is missing

| Not in an Admin Console export | Consequence for the review |
| --- | --- |
| Users, except service accounts | Who has admin roles and who has set up a second factor is not verifiable. Ask for both. |
| Values of secrets and keys | Not needed. Whether a secret is strong or reused is not verifiable. |
| Age of signing keys | Not verifiable, also not from the command line. Ask when keys were last changed. |
| Organizations | Only in a command line export. Ask if `organizationsEnabled` is `true`. |
| Events and sessions | In neither export. |

Neither export contains the **server configuration**: hostname, HTTPS and proxy headers, database, enabled features, argon2 parameters, log destination, and whether the Admin Console can be reached from the internet. List what matters as not verifiable. If the user wants it checked, ask for `keycloak.conf`, the start command and the proxy configuration without secrets.
