/*
 * Login page (OicLoginFragment): shows why an offline password login was rejected
 * instead of the generic "Invalid username or password" of the core form.
 */
(function () {
  "use strict";

  function init() {
    var holder = document.getElementById("oic-login-error");
    var form = document.forms.login;
    if (!holder || !form) {
      return;
    }
    var error = form.querySelector(".app-sign-in-register__error");
    if (holder.dataset.error && error) {
      error.textContent = holder.dataset.error;
    }
    holder.remove();
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
