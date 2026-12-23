# Getting started

From nothing to your first protected request, then Guard in the browser and Harden in your build. Each step links to its own page for the details.

> Airverse is a pre-release: you run it yourself, and nobody has proven it in production. These steps run it on your own machine. The [README](../README.md#what-is-deliberately-missing) lists what is missing.

## What you need

- Node.js 22.12 or newer, and npm. No Docker, no database to install.
- A clone of this repository, to run the Airverse API and Console: they are not on a registry and there is no hosted service. Inside the repository the packages are workspace packages, linked by `npm install`, and the commands of this page run there.
- For a project of your own, the three packages are on npm (`@antireverse/protocol` is not; nothing needs it). Install them at an exact version: `npm install --save-exact @antireverse/shield-node@0.2.0`, `npm install --save-exact @antireverse/guard@0.2.0`, `npm install --save-dev --save-exact @antireverse/harden@0.2.0`. They are plain JavaScript. Alternatives: `npm run sdk:pack` in the clone writes installable tarballs to `dist/sdk` (`npm install --ignore-scripts <tarball>`; the README's "SDK packages" section says what comes with them), or use the clone's folders directly, keeping the clone beside your project, not inside it.
- The `@antireverse` scope on npm belongs to the project owner (since 2026-11-28). The README says how to compare a published package with the record of its release in `releases/`.
- In the clone, Harden runs as `npx --no-install antireverse …` on Node 22.23 or newer. On Node 22.12 that fails with `ERR_UNKNOWN_FILE_EXTENSION`; use `npx tsx packages/harden/src/cli.ts …` instead, as the commands below do. Installed from npm or from its tarball, `npx --no-install antireverse …` works on every supported Node. Always keep `--no-install`: it never downloads or runs a package named `antireverse` from the registry. See [Harden](harden.md#running-it).

## 1. Start Airverse

```bash
npm install
```

```bash
AR_AUTH_DEV_CODES=1 npm run dev
```

This starts the API on `http://127.0.0.1:8787` and the Console on `http://127.0.0.1:3000`. `AR_AUTH_DEV_CODES=1` prints the codes that people sign in with in this terminal. Without it, and without the mail settings (`AR_SMTP_*`, see the [README](../README.md#configuration)), nobody can sign in. In PowerShell write `$env:AR_AUTH_DEV_CODES = "1"` on a line of its own, then `npm run dev`.

## 2. Sign in and create an Organization

Open `http://127.0.0.1:3000`. Enter your **Email address** and press **Send code**. Enter the six digits from the API's terminal as **Code** and press **Sign in**.

Under **Create an organization**, enter an **Organization name** and press **Create organization**. You are its **Owner**.

The Console shows **Admin key — shown once**. Save it now: Harden registers Builds with it, and scripts and CI use it. It cannot be shown again, and nobody signs in with it. Then press **Continue**.

## 3. Create an App

On the page **Apps**, press **New App**. Under **Create an App**, enter an **App name**, choose the **Environment** (Production, Staging or Development) and press **Create App**.

The Console shows **Shield key — shown once**. Save it now: it cannot be shown again. The key is tied to the Environment you chose; remember which one, because Harden must register Builds for the same Environment (step 8).

Below the key, the same screen shows the three set-up steps with your App's real values filled in: **Add Shield**, **Add Guard** and **Harden your build**. Each step has copyable code, the **Policy public key**, and a **Having trouble?** list of common causes. Press **Open the Set up page** to come back to these steps later: the App's **Set up** page shows the same steps (without the Shield key) and marks each one **Done** by itself, live, when Airverse sees it work. The **Apps** list shows **Set up: n of 3** for each App until all three are done.

The steps below follow the same order.

## 4. Add Shield to your server

Try it first on the reference target that ships with the repository. In a second terminal:

```bash
AR_SHIELD_KEY="<the Shield key>" AR_POLICY_PUBLIC_KEY="<the policy public key>" npm run dev:range
```

The startup line says whether Shield is active; neither key is ever printed.

To protect your own Express server instead, add the middleware before your routes:

```ts
import { createShield } from "@antireverse/shield-node";

const shield = createShield({
  key: process.env.AR_SHIELD_KEY,
  endpoint: "http://127.0.0.1:8787",
  policyPublicKey: process.env.AR_POLICY_PUBLIC_KEY, // without it Shield observes only
});
app.use(shield.express());
```

[Shield](shield.md) covers the options, the environment variables, and monitor and enforce.

## 5. See the first protected request

Keep the App's **Set up** page (or its **Live** page) open. It says "Waiting for the first event from <App>…" until Shield sends one. Then make a request:

```bash
curl http://127.0.0.1:4010/api/products/7
```

Within seconds the Set up page says **First protected request received**, without a reload, and the request appears in the live feed as `GET /api/products/:id`, Decision *Allowed*, mode *Monitor*. That is your first protected request: Shield sees it and would apply your Policy to it.

## 6. Block something

Open the App's **Policy** page. Under **Add a Rule**, enter a **Rule name** such as `Admin area` and a **Path pattern** such as `/api/admin/**`, and press **Add Rule**. A new Rule starts in monitor mode: it marks matching requests and blocks nothing.

Press **Promote to enforce**, enter a **Reason** (the audit log keeps it) and press **Promote to enforce** below it. The first time, the Console asks for more: **Confirm it is you**. Press **Email me a code**, enter the six digits from the API's terminal as **Code of six digits** and press **Confirm**. That holds for ten minutes and brings you back to the Policy page, where nothing has changed yet: press **Promote to enforce** again, enter the **Reason** and press **Promote to enforce** below it.

The page now says **Version 2**, and the Rule is marked **Enforce**. Shields with the policy public key apply the new version within 15 seconds:

```bash
curl -i http://127.0.0.1:4010/api/admin/reports
```

The answer is `403 {"error":"request_blocked"}`, and the request appears as *Blocked* in the feed. **Roll back** under **History** undoes it in one action.

## 7. Add Guard to your frontend

Guard is a small browser library that gets a short-lived Attestation Token and sends it with your API calls. Shield then records, for every request, whether a valid token came with it and what Guard's signals earned (**Trusted**, **Suspect**, **Hostile**, **No token**, **Invalid**, **Expired**). The **Client** column of the live feed shows it.

```html
<script type="module">
  import { createGuard } from "/guard/index.js";
  const guard = createGuard({ appId: "app_…", endpoint: "http://127.0.0.1:8787" });
  await guard.attest();
  await fetch("/api/orders", { headers: { ...guard.headers() } });
</script>
```

The **Add Guard** step turns done, with **First request with a Guard token received**, when Shield records a request carrying a Guard token it verified. [Guard](guard.md) covers serving the files, the options, and signed requests.

## 8. Harden your bundle

Harden is a build-time step for a web bundle you own. It scans for leaks, protects the code without changing its behaviour, and registers the Build with Airverse. Run it from the root of this repository.

First, try it without Airverse: print the options, then harden a bundle into a new folder. Nothing is sent anywhere.

```bash
npx tsx packages/harden/src/cli.ts --help
```

```bash
npx tsx packages/harden/src/cli.ts harden <bundle-dir> --out <out-dir>
```

Then register the Build. Set the admin key in the shell first:

```bash
export AR_ADMIN_KEY="<the admin key>"
```

```bash
npx tsx packages/harden/src/cli.ts harden <bundle-dir> --out <out-dir> \
  --register --endpoint http://127.0.0.1:8787 --key-env AR_ADMIN_KEY \
  --app <appId> --environment <environment> --build-version <app-version>
```

- `<environment>` is the App's Environment from step 3, in lower case: `production`, `staging` or `development`. It must match, or the **Harden your build** step never turns done.
- `<app-version>` is the version of the app you are hardening, for example its `package.json` version or its own commit (`git -C <your-app> rev-parse --short HEAD`), not a commit of this repository.

The Set up page then says **First Build registered**, and the Build appears on the App's **Builds** page. [Harden](harden.md) covers every option and the CI gate; [Reverse Assessment](reverse-assessment.md) explains the score you get with `--assess`.

## Next

- [Shield](shield.md): Express set-up, environment variables, monitor and enforce, the policy key.
- [Guard](guard.md): the script tag and its options.
- [Harden](harden.md): the commands, registration, the Reverse Assessment flags and the CI gate.
- [Reverse Assessment](reverse-assessment.md): what the score means and its honest limits.
