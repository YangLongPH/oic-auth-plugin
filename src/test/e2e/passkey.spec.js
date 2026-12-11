// Passkey registration and login in a real browser, with the virtual authenticator of Chrome (CDP WebAuthn).
// Jenkins is set up by init.groovy: SSO down, alice has an offline password.
import { expect, test } from "@playwright/test";

const PASSWORD = "offline-password-123";

async function addAuthenticator(context, page) {
  const cdp = await context.newCDPSession(page);
  await cdp.send("WebAuthn.enable");
  const { authenticatorId } = await cdp.send("WebAuthn.addVirtualAuthenticator", {
    options: {
      protocol: "ctap2",
      transport: "internal",
      hasResidentKey: true,
      hasUserVerification: true,
      isUserVerified: true,
      automaticPresenceSimulation: true,
    },
  });
  return { cdp, authenticatorId };
}

async function whoAmI(page) {
  const rsp = await page.request.get("whoAmI/api/json");
  return (await rsp.json()).name;
}

async function logInWithPassword(page) {
  await page.goto("login");
  await page.locator("#j_username").fill("alice");
  await page.locator("input[name=j_password]").fill(PASSWORD);
  await page.locator("button[name=Submit], input[name=Submit]").first().click();
  await page.waitForURL((url) => !url.pathname.endsWith("/login"));
}

test("register a passkey, log in with it, delete it", async ({ browser }) => {
  const context = await browser.newContext();
  const page = await context.newPage();
  const errors = [];
  page.on("pageerror", (e) => errors.push(e.message));
  const { cdp, authenticatorId } = await addAuthenticator(context, page);

  await test.step("register on the account page", async () => {
    await logInWithPassword(page);
    expect(await whoAmI(page)).toBe("alice");
    await page.goto("user/alice/account/");
    await page.locator(".oic-passkey-name").fill("E2E key");
    await page.locator(".oic-passkey-add").click();
    await expect(page.locator("tr.oic-passkey")).toContainText("E2E key");
    const { credentials } = await cdp.send("WebAuthn.getCredentials", { authenticatorId });
    expect(credentials).toHaveLength(1);
    expect(credentials[0].isResidentCredential).toBe(true);
  });

  await test.step("log in with the passkey offered in the username autofill (conditional UI)", async () => {
    await context.clearCookies();
    // the virtual authenticator picks the passkey of the autofill by itself
    await page.goto("login?from=%2Fjenkins%2Fmanage%2F");
    await page.waitForURL(/\/jenkins\/manage\/$/);
    expect(await whoAmI(page)).toBe("alice");
  });

  await test.step("log in with the passkey button, no username typed", async () => {
    await context.clearCookies();
    const buttonOnly = await context.newPage();
    buttonOnly.on("pageerror", (e) => errors.push(e.message));
    await addAuthenticator(context, buttonOnly).then(({ cdp: other, authenticatorId: id }) =>
      // same passkey in the authenticator of the new tab
      cdp.send("WebAuthn.getCredentials", { authenticatorId }).then(({ credentials }) =>
        other.send("WebAuthn.addCredential", { authenticatorId: id, credential: credentials[0] }),
      ),
    );
    // a browser without autofill support: only the button is left
    await buttonOnly.addInitScript(() => {
      PublicKeyCredential.isConditionalMediationAvailable = () => Promise.resolve(false);
    });
    await buttonOnly.goto("login");
    expect(await whoAmI(buttonOnly)).toBe("anonymous");
    await expect(buttonOnly.locator("#j_username")).not.toHaveAttribute("autocomplete", /webauthn/);
    await buttonOnly.locator("#oic-passkey-login").click();
    await buttonOnly.waitForURL((url) => !url.pathname.endsWith("/login"));
    expect(await whoAmI(buttonOnly)).toBe("alice");
    await buttonOnly.close();
  });

  await test.step("delete it on the account page", async () => {
    await page.goto("user/alice/account/");
    page.once("dialog", (dialog) => dialog.accept());
    await page.locator(".oic-passkey-delete").click();
    await expect(page.locator("tr.oic-passkey")).toHaveCount(0);
  });

  await test.step("the deleted passkey no longer logs in", async () => {
    await context.clearCookies();
    await page.goto("login");
    await page.locator("#oic-passkey-login").click();
    await expect(page.locator(".oic-passkey-error")).toBeVisible();
    expect(await whoAmI(page)).toBe("anonymous");
  });

  expect(errors).toEqual([]);
  await context.close();
});
