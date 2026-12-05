# Carbon.SecureBackendLogin

Protect Neos backend accounts with a passkey or an authenticator app. Users can
verify their identity after entering their password or sign in directly with a
registered passkey.

## Requirements

- Neos and PHP 8.3 or later in the PHP 8 series, with the JSON, OpenSSL and
  sodium extensions.
- A compatible browser and HTTPS for passkeys; localhost also works for local
  development.
- An authenticator app such as Google Authenticator, Apple Passwords, Microsoft
  Authenticator, 1Password or Aegis for one-time codes.

## Installation

From your Neos project directory:

```bash
composer require carbon/secure-backend-login
./flow doctrine:migrate
./flow flow:cache:flush
```

By default, two-step verification is **optional**. To require it for everyone,
change the policy under **Administration → Secure Login** or use the command
line described below.

## Set up your account

1. Sign in to the Neos backend and open **User → Secure Login**. You can also
   follow **Manage passkeys and authenticator app** from your user settings.
2. Add a passkey, or scan the QR code with your authenticator app and enter
   the code it displays. You can enter the setup key manually if needed.
3. Add more passkeys or an authenticator app as a backup.

If verification is required and you have not set up a method, you will be
guided through setup after signing in with your password. When verification is
required, add a replacement before removing your last available method.

## Sign in

- **With a password:** Enter your username and password. If your account has a
  second factor and the policy is active, confirm with a registered passkey or
  an authenticator code.
- **With a passkey:** Choose **Sign in with a passkey** on the login page and
  confirm on your device. A verified passkey replaces both the password and
  the separate second-factor prompt.

Passkey sign-in can be disabled independently of passkey verification after a
password. When the two-step verification policy is disabled, existing passkeys
can still be used for passwordless sign-in if that feature is enabled.

## Manage users and policy

Administrators can open **Administration → Secure Login** to view users'
enrolled methods, change the policy and recover accounts:

| Policy     | Behavior                                                                                                                               |
| ---------- | -------------------------------------------------------------------------------------------------------------------------------------- |
| `optional` | Users may enroll a method. Once enrolled, they must use it after password sign-in. A user reset by an administrator must enroll again. |
| `required` | Users must enroll a method before accessing the backend and use it after password sign-in.                                             |
| `disabled` | No second factor is requested after password sign-in. Enrolled methods are retained for when the policy is enabled again.              |

- **Reset** removes the user's authenticator app and all passkeys, ends their
  other sessions and requires them to enroll again at their next sign-in, even
  under the optional policy. When the policy is disabled, enrollment is
  deferred until it is active again.
- **Turn off** removes the user's authenticator app and all passkeys. The
  policy determines whether the user must enroll again. This does not sign out
  their existing sessions.

## Configuration

Override the defaults in your project's `Configuration/Settings.yaml`:

```yaml
Carbon:
  SecureBackendLogin:
    defaultPolicy: optional
    authenticationProviders:
      - "Neos.Neos:Backend"
    totp:
      issuer: ""
      window: 1
    passkeys:
      enabled: true
      passwordlessLogin: true
      name: ""
      domain: ""
    maximumAttempts: 5
```

- `defaultPolicy` applies until a policy is saved in the backend or with the
  command line. The saved policy then takes precedence.
- `authenticationProviders` identifies the accounts covered by the package.
- `totp.issuer` is the account issuer shown by authenticator apps; an empty
  value uses the site's host. `totp.window` controls the accepted clock drift
  in 30-second steps on either side of the current time, from 0 to 4.
- `passkeys.enabled` enables passkeys. Set `passwordlessLogin` to `false` to
  allow them only after a password. An empty `name` or `domain` uses the request
  host.
- `maximumAttempts` limits incorrect second-factor attempts per sign-in.
  Once the limit is reached, the user must sign in again.

Set the passkey domain before users register passkeys, especially if the
backend is accessible through multiple hostnames. Changing it later can make
existing passkeys unusable. Keep the Flow encryption key safe and stable:
changing it makes existing authenticator-app secrets unreadable, so users must
pair their apps again.

See [Settings.Package.yaml](Configuration/Settings.Package.yaml) for the
default settings.

## Command-line recovery

Run these commands from the Neos project directory:

```bash
# Show the current policy or change it
./flow securelogin:policy
./flow securelogin:policy --policy required

# List accounts with enrolled methods or a pending setup
./flow securelogin:list

# Remove all methods, end sessions and require a new setup
./flow securelogin:reset username

# Remove all methods and let the current policy decide what happens next
./flow securelogin:reset username --disable
```

The reset command uses the `Neos.Neos:Backend` authentication provider by
default. Specify another provider with `--provider` when needed.

## Attribution

Parts of the server side are adapted from
[calmfox/neos-two-factor-package](https://github.com/calmfoxpl/neos-two-factor-package)
(MIT license, © Calmfox).
