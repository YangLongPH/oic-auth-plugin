/*
 * Two-factor code field of the login page (OicLoginFragment).
 * The fragment is rendered under the login form, the only place a plugin can add to that page:
 * the field is moved into the form, after the password, so it is posted with the credentials.
 */
(function () {
  "use strict";

  function init() {
    var otp = document.getElementById("oic-otp");
    var form = document.forms.login;
    if (!otp || !form) {
      return;
    }
    var password = form.querySelector("#j_password");
    var field = otp.firstElementChild;
    if (password && field) {
      var passwordBlock = password.parentNode;
      passwordBlock.parentNode.insertBefore(field, passwordBlock.nextSibling);
    }
    // reason of the rejected login instead of the generic "Invalid username or password"
    var message = otp.dataset.error;
    var error = form.querySelector(".app-sign-in-register__error");
    if (message && error) {
      error.textContent = message;
    }
    otp.remove();
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
