// Two-factor authentication (TOTP) in a real browser: set up from the account page, two-step login, turn off.
// Also takes the screenshots reviewed for the UI (src/test/e2e/screenshots/, E2E_SCREENSHOTS=1).
// Jenkins is set up by init.groovy: SSO down, alice has an offline password.
import { createHmac } from "node:crypto";
import { expect, test } from "@playwright/test";

const PASSWORD = "offline-password-123";
const SHOTS = process.env.E2E_SCREENSHOTS ? "screenshots/" : null;

function base32(text) {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  let bits = 0;
  let buffer = 0;
  const bytes = [];
  for (const c of text.replace(/[\s=-]/g, "").toUpperCase()) {
    buffer = (buffer << 5) | alphabet.indexOf(c);
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      bytes.push((buffer >> bits) & 0xff);
    }
  }
  return Buffer.from(bytes);
}

function totp(secret, stepOffset = 0) {
  const counter = Math.floor(Date.now() / 1000 / 30) + stepOffset;
  const msg = Buffer.alloc(8);
  msg.writeBigUInt64BE(BigInt(counter));
  const hash = createHmac("sha1", base32(secret)).update(msg).digest();
  const offset = hash[hash.length - 1] & 0x0f;
  const binary = ((hash[offset] & 0x7f) << 24) | (hash[offset + 1] << 16) | (hash[offset + 2] << 8) | hash[offset + 3];
  return String(binary % 1_000_000).padStart(6, "0");
}

async function whoAmI(page) {
  const rsp = await page.request.get("whoAmI/api/json");
  return (await rsp.json()).name;
}

async function shot(page, name) {
  if (SHOTS) {
    await page.screenshot({ path: SHOTS + name + ".png", fullPage: true });
  }
}

async function submitPassword(page) {
  await page.goto("login");
  await page.locator("#j_username").fill("alice");
  await page.locator("input[name=j_password]").fill(PASSWORD);
  await page.locator("button[name=Submit]").click();
}

test("set up two-factor authentication, log in in two steps, turn it off", async ({ page }) => {
  const errors = [];
  page.on("pageerror", (e) => errors.push(e.message));

  // password only: no code field, no code page
  await page.goto("login");
  await expect(page.locator("input[name=j_otp]")).toHaveCount(0);
  await shot(page, "01-login");
  await submitPassword(page);
  await page.waitForURL((url) => !url.pathname.endsWith("/login"));
  expect(await whoAmI(page)).toBe("alice");

  // account page: set up
  await page.goto("user/alice/security/");
  const section = page.locator("#oic-totp");
  await expect(section).toBeVisible();
  await shot(page, "02-account-off");
  await section.locator(".oic-totp-setup").click();
  await expect(section.locator(".oic-totp__qr svg")).toBeVisible();
  const secret = (await section.locator(".oic-totp__secret").textContent()).replace(/\s/g, "");
  expect(secret).toHaveLength(32);
  await shot(page, "03-account-setup");

  // wrong code first
  await section.locator(".oic-totp-code").fill(totp(secret, -5));
  await section.locator(".oic-totp-enable").click();
  await expect(section.locator(".oic-totp-error")).toContainText("Wrong code");
  await shot(page, "04-account-setup-wrong-code");

  await section.locator(".oic-totp-code").fill(totp(secret));
  await section.locator(".oic-totp-enable").click();
  await expect(section.locator(".oic-totp__codes")).toBeVisible();
  const codes = await section.locator(".oic-totp__code-list li").allTextContents();
  expect(codes).toHaveLength(8);
  await shot(page, "05-account-recovery-codes");
  await section.locator(".oic-totp-done").click();
  await expect(section.locator(".oic-totp__badge--on")).toBeVisible();
  await shot(page, "06-account-on");

  // log out, log in again: the code page follows the password
  await page.goto("logout");
  await submitPassword(page);
  await page.waitForURL(/oic-login\/twoFactor/);
  expect(await whoAmI(page)).toBe("anonymous");
  await shot(page, "07-code-page");
  await page.locator("#code").fill(totp(secret, -5));
  await page.locator("button[name=Submit]").click();
  await expect(page.locator(".app-sign-in-register__error")).toContainText("Wrong code");
  await shot(page, "08-code-page-wrong");
  await page.locator("#code").fill(totp(secret, 1)); // the setup used the current step
  await page.locator("button[name=Submit]").click();
  await page.waitForURL((url) => !url.pathname.includes("oic-login"));
  expect(await whoAmI(page)).toBe("alice");

  // a recovery code works once
  await page.goto("logout");
  await submitPassword(page);
  await page.waitForURL(/oic-login\/twoFactor/);
  await page.locator("#code").fill(codes[0]);
  await page.locator("button[name=Submit]").click();
  await page.waitForURL((url) => !url.pathname.includes("oic-login"));
  expect(await whoAmI(page)).toBe("alice");
  await page.goto("user/alice/security/");
  await expect(section.locator(".oic-totp__summary")).toContainText("7 recovery codes left");

  // turn off with a recovery code
  page.on("dialog", (d) => d.accept());
  await section.locator(".oic-totp-code").fill(codes[1]);
  await section.locator(".oic-totp-disable").click();
  await expect(section.locator(".oic-totp-setup")).toBeVisible();

  await page.goto("logout");
  await submitPassword(page);
  await page.waitForURL((url) => !url.pathname.endsWith("/login") && !url.pathname.includes("oic-login"));
  expect(await whoAmI(page)).toBe("alice");

  expect(errors).toEqual([]);
});
