// Secrets that everyone can look up (slice 63, D-510): from tutorials, from the documentation of libraries and
// frameworks, and the words that people write in their place. A token that one of them signed can be written by anyone.
// None is a secret of ours or of a customer: each has been public for years.

/** What stands there when no secret was set: nothing, or the word that a program writes for nothing. */
const MISSING = ["", "undefined", "null", "None", "nil", "false"];

/** Of documentation, examples and templates, as they stand there. */
const DOCUMENTED = [
  // jwt.io, today and before
  "a-string-secret-at-least-256-bits-long",
  "a-valid-string-secret-that-is-at-least-384-bits-long",
  "a-valid-string-secret-that-is-at-least-512-bits-long-which-is-very-long",
  "your-256-bit-secret",
  "your-384-bit-secret",
  "your-512-bit-secret",
  // Libraries for Node.js, Go and Python
  "shhhhh",
  "shhhhhhared-secret",
  "AllYourBase",
  "my_secret_key",
  "hmacSampleSecret",
  "super-secret",
  "keyboard cat",
  // Frameworks, templates and well-known tutorials
  "your-super-secret-jwt-token-with-at-least-32-characters-long",
  "super-secret-jwt-token-with-at-least-32-characters-long",
  "09d25e094faa6ca2556c818166b7a9563b93f7099f6f0f4caa6cf63b88e8d3e7",
  "404E635266556A586E3272357538782F413F4428472B4B6250645367566B5970",
  "DO NOT USE THIS VALUE. INSTEAD, CREATE A COMPLEX SECRET AND KEEP IT SAFE OUTSIDE OF THE SOURCE CODE.",
  "this is my custom Secret key for authentication",
  "ThisIsASecretKeyForJWTAuthentication",
  "THIS IS USED TO SIGN AND VERIFY JWT TOKENS, REPLACE IT WITH YOUR OWN SECRET, IT CAN BE ANY STRING",
  "hard to guess string",
  "gcp-secret",
  "ilovecookies",
];

/** Words in place of a secret. */
const WORDS = [
  ...["secret", "Secret", "SECRET", "secret1", "secret123", "secret-key", "secret_key", "secretkey", "secretKey"],
  ...["SecretKey", "SECRET_KEY", "s3cr3t", "s3cret", "S3cr3t", "mysecret", "my-secret", "my_secret", "mySecret"],
  ...["mysecretkey", "my-secret-key", "mySecretKey", "my-super-secret-key", "mysupersecretkey", "supersecret"],
  ...["super_secret", "superSecret", "supersecretkey", "super-secret-key", "super_secret_key", "super secret key"],
  ...["supersecretpassword", "topsecret", "top-secret", "top_secret", "verysecret", "very-secret", "verysecretkey"],
  ...["your-secret", "your_secret", "yoursecret", "your-secret-key", "your_secret_key", "yourSecretKey"],
  ...["yoursecretkey", "YOUR_SECRET_KEY", "your-secret-key-here", "your-super-secret-key", "your-jwt-secret"],
  ...["your_jwt_secret", "your_jwt_secret_key", "jwt", "jwtsecret", "jwt-secret", "jwt_secret", "JWT_SECRET"],
  ...["jwtSecret", "JWTSecret", "jwtsecretkey", "jwt-secret-key", "jwt_secret_key", "jwtSecretKey", "JWT_SECRET_KEY"],
  ...["jwtkey", "jwt-key", "jwt_key", "myjwtsecret", "my-jwt-secret", "my_jwt_secret", "token", "tokensecret"],
  ...["token-secret", "token_secret", "TOKEN_SECRET", "accesstokensecret", "access_token_secret"],
  ...["ACCESS_TOKEN_SECRET", "authsecret", "auth-secret", "app_secret", "APP_SECRET", "key", "mykey", "my_key"],
  ...["private", "privatekey", "private_key", "password", "Password", "password123", "passw0rd", "changeme"],
  ...["change-me", "change_me", "changeit", "CHANGEME", "changethis", "change-this-secret", "please-change-me"],
  ...["default", "default-secret", "default_secret", "admin", "test", "testing", "testsecret", "test-secret"],
  ...["test_secret", "dev", "dev-secret", "dev_secret", "development", "example", "example_key", "demo", "foo"],
  ...["bar", "foobar", "123456", "12345678", "123456789", "1234567890", "12345678901234567890123456789012"],
  ...["qwerty", "abc123", "abcdef", "thisisasecret", "this-is-a-secret", "this_is_a_secret", "this is a secret"],
  ...["thisismysecret", "thisisasecretkey"],
];

export const KNOWN_SECRETS: readonly string[] = Object.freeze([...MISSING, ...DOCUMENTED, ...WORDS]);
