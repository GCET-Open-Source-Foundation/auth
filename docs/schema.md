The spaces table has the following schema

It has the space name of course
and it has the authority level, the more the number the bigger the authority is.

So a string and an int
Note that the authority values are not unique, but each space name must be unique.

```sql
CREATE TABLE IF NOT EXISTS spaces (
        spaceName TEXT PRIMARY KEY,
        authority INTEGER NOT NULL
);
```

This way the space table exists now and stores the spaces, these spaces should be carefully planned before giving the permission numbers if that is what the application depends on completely.

Coming to the users table, it stores a user's unique ID, password hash, and salt.

The user_id can be an email address, phone number, or any other unique identifier, depending on what is required by the application. This can be further complemented by the Register/Login API itself.

This library does not enforce a particular user_id format because different applications have different preferences, and the library is designed to accommodate them.

The password is hashed using Argon2. We choose Argon2 because it is tried and tested and has the best outcome so far.

The password_hash column contains the Argon2-hashed version of a user's password, while the salt column contains the relevant salt.

We store no other user information because it just slows things down.

```sql
CREATE TABLE IF NOT EXISTS users (
        user_id TEXT PRIMARY KEY,
        password_hash TEXT NOT NULL,
        salt TEXT NOT NULL
);
```

Once the users are here there are few more things we should handle.
Roles and permissions are the two things we should handle now.

roles table is something which has all the roles. Now this table only needs a unique string that's it, and has no need of any other data.

```sql
CREATE TABLE IF NOT EXISTS roles (
        role TEXT PRIMARY KEY
);
```

Now this role can be anything, say super admin.

Now these roles in itself do not mean anything unless the user adds all of these in permissions.

The permissions table has, user_id, spaces and role.

Only the user which has a role in that space is entered in the permissions table.

```sql
CREATE TABLE IF NOT EXISTS permissions (
    user_id TEXT NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
    spaceName TEXT NOT NULL REFERENCES spaces(spaceName) ON DELETE CASCADE,
    role TEXT NOT NULL REFERENCES roles(role) ON DELETE CASCADE,
    PRIMARY KEY (user_id, spaceName, role)
);
```
The permissions table uses ON DELETE CASCADE to maintain consistency when a referenced user, space, or role is deleted.

The `otps` table stores one pending verification code for each email address.

```sql
CREATE TABLE IF NOT EXISTS otps (
    email TEXT PRIMARY KEY,
    code TEXT NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL
);
```
The `refresh_tokens` table stores refresh tokens associated with users. The `revoked` column indicates whether a token is no longer valid.

```sql
CREATE TABLE IF NOT EXISTS refresh_tokens (
    token TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
    expires_at TIMESTAMPTZ NOT NULL,
    revoked BOOLEAN NOT NULL DEFAULT false,
    created_at TIMESTAMP NOT NULL DEFAULT NOW()
);
```

The `expires_at` columns use `TIMESTAMPTZ` (timestamp with time zone) to ensure expiration times are handled consistently in UTC, regardless of the database server's local time zone. For more details, see [Database Migrations](migrations.md).

The table permission can be sharded too again if you reach at good enough volumes you probably can contact us, again it's flexible enough for the API user to use this library in ways which can help the permissions table shard,
the most important table here would be the permissions table.