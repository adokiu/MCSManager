import Router from "@koa/router";
import Koa from "koa";
import { ROLE } from "../entity/user";
import { $t } from "../i18n";
import permission from "../middleware/permission";
import validator from "../middleware/validator";
import { logger } from "../service/log";
import { getOperationLoggerOperator, operationLogger } from "../service/operation_logger";
import { canManageUser } from "../service/permission_service";
import { checkBanIp, getUserUuid, loginSuccess } from "../service/passport_service";
import {
  buildAuthorizationUrl,
  generateCodeVerifier,
  generateNonce,
  generateState,
  getCallbackUrl,
  getPublicSsoConfig,
  handleOAuth2Callback,
  handleOIDCCallback
} from "../service/sso_service";
import userSystem, { TwoFactorError } from "../service/user_service";
import { systemConfig } from "../setting";

const router = new Router({ prefix: "/auth/sso" });

const SSO_BIND_SESSION_TTL = 10 * 60 * 1000;

// Redirect to a frontend page. The frontend uses hash routing, so the path looks
// like /#/login. When the panel is served under a `prefix` (e.g. /mcsm/), the
// prefix must be prepended; otherwise the browser resolves the absolute path
// against the site root and lands on a different service instead of the panel UI.
function redirectToFrontend(ctx: Koa.ParameterizedContext, hashPath: string): void {
  const prefix = (systemConfig?.prefix || "").replace(/\/+$/, "");
  ctx.redirect(`${prefix}/${hashPath.replace(/^\/+/, "")}`);
}

function hasPendingSsoBind(ctx: Koa.ParameterizedContext): boolean {
  const ssoSub = ctx.session?.["ssoBindSub"];
  const ssoBindTimestamp = ctx.session?.["ssoBindTimestamp"];
  if (!ssoSub || !ssoBindTimestamp) return false;
  if (Date.now() - ssoBindTimestamp > SSO_BIND_SESSION_TTL) return false;
  return !userSystem.getUserBySsoSub(ssoSub);
}

// The SSO username is the IdP username (`name` / `preferred_username`), never
// the subject identifier. The subject is still kept separately for binding.
function getSsoUserName(claims: Record<string, unknown>): string {
  for (const key of ["name", "preferred_username", "username"]) {
    const value = claims[key];
    if (typeof value === "string" && value.trim() !== "") {
      return value.trim();
    }
  }
  return "";
}

// [Public] Return SSO configuration (no secrets)
router.get(
  "/config",
  permission({ token: false, level: null, speedLimit: false }),
  async (ctx: Koa.ParameterizedContext) => {
    ctx.body = getPublicSsoConfig();
  }
);

// [Public] Initiate SSO authorization - redirects to IdP
router.get(
  "/authorize",
  permission({ token: false, level: null }),
  async (ctx: Koa.ParameterizedContext) => {
    if (!systemConfig?.ssoEnabled) {
      ctx.status = 403;
      ctx.body = "SSO is not enabled";
      return;
    }

    if (!checkBanIp(ctx)) {
      ctx.status = 403;
      ctx.body = $t("TXT_CODE_router.login.ban");
      return;
    }

    try {
      const state = generateState();
      const nonce = generateNonce();
      const codeVerifier = generateCodeVerifier();
      // Resolve the redirect_uri ONCE, from trusted config only, and persist it
      // in the session. The callback stage reuses this exact value for the token
      // exchange so the two stages can never disagree.
      const callbackUrl = getCallbackUrl(ctx);

      if (!ctx.session) throw new Error("Session is null");
      ctx.session["ssoState"] = state;
      ctx.session["ssoNonce"] = nonce;
      ctx.session["ssoCodeVerifier"] = codeVerifier;
      ctx.session["ssoTimestamp"] = Date.now();
      ctx.session["ssoRedirectUri"] = callbackUrl;
      ctx.session.save();

      const url = await buildAuthorizationUrl(state, nonce, codeVerifier, callbackUrl);
      ctx.redirect(url);
    } catch (err: any) {
      const oauthDesc = err.error_description || err.message || "Authorization redirect failed";
      logger.error("[SSO] Authorization redirect failed: " + oauthDesc);
      const params = new URLSearchParams({
        sso_error: err.error || "sso_init_failed",
        sso_error_desc: oauthDesc
      });
      redirectToFrontend(ctx, `#/login?${params.toString()}`);
    }
  }
);

// [Public] SSO callback from IdP
router.get(
  "/callback",
  permission({ token: false, level: null }),
  async (ctx: Koa.ParameterizedContext) => {
    if (!systemConfig?.ssoEnabled) {
      ctx.status = 403;
      ctx.body = "SSO is not enabled";
      return;
    }

    if (!ctx.session) {
      redirectToFrontend(ctx, "#/login?sso_error=session_expired");
      return;
    }

    const expectedState = ctx.session["ssoState"];
    const expectedNonce = ctx.session["ssoNonce"];
    const codeVerifier = ctx.session["ssoCodeVerifier"];
    const ssoTimestamp = ctx.session["ssoTimestamp"];
    // The redirect_uri pinned by /authorize. Reusing it (instead of deriving a
    // fresh one from this request's headers) prevents an attacker from pointing
    // the token exchange at a different origin between the two stages.
    const ssoRedirectUri = ctx.session["ssoRedirectUri"];

    // Clean up session SSO data immediately
    delete ctx.session["ssoState"];
    delete ctx.session["ssoNonce"];
    delete ctx.session["ssoCodeVerifier"];
    delete ctx.session["ssoTimestamp"];
    delete ctx.session["ssoRedirectUri"];
    ctx.session.save();

    const isOAuth2 = systemConfig?.ssoType === "oauth2";
    if (!expectedState || !codeVerifier || !ssoRedirectUri || (!isOAuth2 && !expectedNonce)) {
      redirectToFrontend(ctx, "#/login?sso_error=invalid_sso_session");
      return;
    }

    // Reject if the SSO flow took longer than 10 minutes
    if (!ssoTimestamp || Date.now() - ssoTimestamp > 10 * 60 * 1000) {
      redirectToFrontend(ctx, "#/login?sso_error=sso_session_expired");
      return;
    }

    const callbackUrl = new URL(ctx.href);

    // Check if the IdP returned an error directly (e.g. user denied consent)
    const idpError = callbackUrl.searchParams.get("error");
    if (idpError) {
      const idpDesc = callbackUrl.searchParams.get("error_description") || "";
      logger.error(`[SSO] IdP returned error: ${idpError} - ${idpDesc}`);
      const params = new URLSearchParams({ sso_error: idpError });
      if (idpDesc) params.set("sso_error_desc", idpDesc);
      redirectToFrontend(ctx, `#/login?${params.toString()}`);
      return;
    }

    try {
      let sub: string;
      let claims: Record<string, unknown> = {};

      if (isOAuth2) {
        const code = callbackUrl.searchParams.get("code");
        if (!code) throw new Error("OAuth 2.0 callback missing code parameter");
        const stateParam = callbackUrl.searchParams.get("state");
        if (stateParam !== expectedState) throw new Error("OAuth 2.0 state mismatch");
        ({ sub, claims } = await handleOAuth2Callback(code, codeVerifier, ssoRedirectUri));
      } else {
        // Rebuild the callback URL from the session-pinned redirect_uri (trusted)
        // plus THIS request's query string (code/state), matching the exact
        // redirect_uri the IdP saw during /authorize.
        const reconstructedUrl = new URL(ssoRedirectUri);
        reconstructedUrl.search = callbackUrl.search;
        ({ sub, claims } = await handleOIDCCallback(
          reconstructedUrl,
          expectedState,
          expectedNonce,
          codeVerifier
        ));
      }

      const ssoUserName = getSsoUserName(claims);
      logger.info(`[SSO] Callback received for sub: ${sub}, user: ${ssoUserName}`);

      // Check if user is already bound
      const existingUser = userSystem.getUserBySsoSub(sub);
      if (existingUser) {
        loginSuccess(ctx, existingUser.userName);
        operationLogger.info("user_login", {
          operator_ip: ctx.ip,
          operator_name: existingUser.userName,
          login_result: true,
          login_method: "sso"
        });
        redirectToFrontend(ctx, "#/sso/callback");
        return;
      }

      // Not bound yet - redirect to bind page
      ctx.session!["ssoBindSub"] = sub;
      ctx.session!["ssoBindUserName"] = ssoUserName;
      ctx.session!["ssoBindTimestamp"] = Date.now();
      ctx.session!.save();

      redirectToFrontend(ctx, "#/sso/bind");
    } catch (err: any) {
      const oauthError = err.error || "";
      const oauthDesc = err.error_description || "";
      const errDetail = oauthDesc || oauthError || err.message || "Unknown error";
      logger.error(`[SSO] Callback processing failed: ${oauthError || err.message} - ${oauthDesc}`);
      const params = new URLSearchParams({
        sso_error: oauthError || "sso_auth_failed",
        sso_error_desc: errDetail
      });
      redirectToFrontend(ctx, `#/login?${params.toString()}`);
    }
  }
);

router.get(
  "/bind-status",
  permission({ token: false, level: null, speedLimit: false }),
  async (ctx: Koa.ParameterizedContext) => {
    ctx.body = { pending: Boolean(systemConfig?.ssoEnabled) && hasPendingSsoBind(ctx) };
  }
);

// [Public] Bind SSO to existing MCSManager account
router.post(
  "/bind",
  permission({ token: false, level: null }),
  validator({ body: { username: String, password: String } }),
  async (ctx: Koa.ParameterizedContext) => {
    if (!systemConfig?.ssoEnabled) {
      ctx.status = 403;
      ctx.body = "SSO is not enabled";
      return;
    }

    if (!checkBanIp(ctx)) throw new Error($t("TXT_CODE_router.login.ban"));

    if (!ctx.session) throw new Error("Session is null");

    const ssoSub = ctx.session["ssoBindSub"];
    const ssoBindTimestamp = ctx.session["ssoBindTimestamp"];

    if (!ssoSub) {
      throw new Error("No pending SSO binding session");
    }

    // Reject if the bind session is older than 10 minutes
    if (!ssoBindTimestamp || Date.now() - ssoBindTimestamp > SSO_BIND_SESSION_TTL) {
      delete ctx.session["ssoBindSub"];
      delete ctx.session["ssoBindTimestamp"];
      ctx.session.save();
      throw new Error("SSO binding session expired");
    }

    // Check if this SSO sub is already bound to another account
    const alreadyBound = userSystem.getUserBySsoSub(ssoSub);
    if (alreadyBound) {
      delete ctx.session["ssoBindSub"];
      delete ctx.session["ssoBindTimestamp"];
      ctx.session.save();
      throw new Error("This SSO account is already bound to another user");
    }

    const userName = String(ctx.request.body.username);
    const passWord = String(ctx.request.body.password);
    const code = String(ctx.request.body.code || "");

    try {
      const totpDrift = systemConfig?.totpDriftToleranceSteps || 0;
      userSystem.checkUser({ userName, passWord }, code || undefined, totpDrift);
    } catch (err) {
      if (err instanceof TwoFactorError && !code) {
        ctx.body = "NEED_2FA";
        return;
      }
      throw err;
    }

    const user = userSystem.getUserByUserName(userName);
    if (!user) throw new Error("User not found");

    if (user.ssoBound && user.ssoSub) {
      throw new Error("This account is already bound to another SSO provider");
    }

    await userSystem.bindSso(user.uuid, ssoSub, true);

    // Clean up session
    delete ctx.session["ssoBindSub"];
    delete ctx.session["ssoBindTimestamp"];

    const token = loginSuccess(ctx, userName);

    operationLogger.info("user_login", {
      operator_ip: ctx.ip,
      operator_name: userName,
      login_result: true,
      login_method: "sso_bind"
    });

    logger.info(`[SSO] User ${userName} bound to SSO sub: ${ssoSub}`);
    ctx.body = token;
  }
);

// [Public] Create a new MCSManager account from the pending SSO identity.
// The username is the IdP username (name/preferred_username), the user chooses
// the password, and the account is always a regular user. The subject (sub) is
// kept separately for SSO binding.
router.post(
  "/create",
  permission({ token: false, level: null }),
  validator({ body: { password: String } }),
  async (ctx: Koa.ParameterizedContext) => {
    if (!systemConfig?.ssoEnabled) {
      ctx.status = 403;
      ctx.body = "SSO is not enabled";
      return;
    }

    if (!checkBanIp(ctx)) throw new Error($t("TXT_CODE_router.login.ban"));

    if (!ctx.session) throw new Error("Session is null");

    const ssoSub = ctx.session["ssoBindSub"];
    const ssoUserName = String(ctx.session["ssoBindUserName"] || "").trim();
    const ssoBindTimestamp = ctx.session["ssoBindTimestamp"];

    if (!ssoSub) {
      throw new Error("No pending SSO binding session");
    }

    if (!ssoBindTimestamp || Date.now() - ssoBindTimestamp > SSO_BIND_SESSION_TTL) {
      delete ctx.session["ssoBindSub"];
      delete ctx.session["ssoBindUserName"];
      delete ctx.session["ssoBindTimestamp"];
      ctx.session.save();
      throw new Error("SSO binding session expired");
    }

    const alreadyBound = userSystem.getUserBySsoSub(ssoSub);
    if (alreadyBound) {
      delete ctx.session["ssoBindSub"];
      delete ctx.session["ssoBindUserName"];
      delete ctx.session["ssoBindTimestamp"];
      ctx.session.save();
      throw new Error("This SSO account is already bound to another user");
    }

    if (!ssoUserName) {
      throw new Error("The SSO provider did not return a user name");
    }

    const passWord = String(ctx.request.body.password);
    if (!userSystem.validatePassword(passWord)) {
      throw new Error($t("TXT_CODE_router.user.passwordCheck"));
    }

    const userName = ssoUserName;
    if (!userSystem.validateUserName(userName)) {
      throw new Error("Invalid SSO user name");
    }
    if (userSystem.existUserName(userName)) {
      throw new Error("This SSO user name already exists");
    }

    const user = await userSystem.create({
      uuid: userSystem.validateUuid(ssoSub) ? ssoSub : undefined,
      userName,
      passWord,
      permission: ROLE.USER,
      ssoSub,
      ssoBound: true
    } as any);

    delete ctx.session["ssoBindSub"];
    delete ctx.session["ssoBindUserName"];
    delete ctx.session["ssoBindTimestamp"];

    const token = loginSuccess(ctx, user.userName);

    operationLogger.info("user_login", {
      operator_ip: ctx.ip,
      operator_name: user.userName,
      login_result: true,
      login_method: "sso_create"
    });

    logger.info(`[SSO] Created user ${user.userName} for sub: ${ssoSub}`);
    ctx.body = token;
  }
);

// [Logged-in user] Bind SSO to current session account (no password needed)
router.post(
  "/bind-current",
  permission({ level: ROLE.USER }),
  async (ctx: Koa.ParameterizedContext) => {
    if (!systemConfig?.ssoEnabled) {
      ctx.status = 403;
      ctx.body = "SSO is not enabled";
      return;
    }

    if (!ctx.session) throw new Error("Session is null");

    const ssoSub = ctx.session["ssoBindSub"];
    const ssoBindTimestamp = ctx.session["ssoBindTimestamp"];

    if (!ssoSub) {
      throw new Error("No pending SSO binding session");
    }

    if (!ssoBindTimestamp || Date.now() - ssoBindTimestamp > SSO_BIND_SESSION_TTL) {
      delete ctx.session["ssoBindSub"];
      delete ctx.session["ssoBindTimestamp"];
      ctx.session.save();
      throw new Error("SSO binding session expired");
    }

    const alreadyBound = userSystem.getUserBySsoSub(ssoSub);
    if (alreadyBound) {
      delete ctx.session["ssoBindSub"];
      delete ctx.session["ssoBindTimestamp"];
      ctx.session.save();
      throw new Error("This SSO account is already bound to another user");
    }

    const userName = ctx.session["userName"];
    if (!userName) throw new Error("No logged-in user in session");

    const user = userSystem.getUserByUserName(userName);
    if (!user) throw new Error("User not found");

    if (user.ssoBound && user.ssoSub) {
      throw new Error("This account is already bound to another SSO provider");
    }

    await userSystem.bindSso(user.uuid, ssoSub, true);

    delete ctx.session["ssoBindSub"];
    delete ctx.session["ssoBindTimestamp"];
    ctx.session.save();

    operationLogger.info("user_login", {
      operator_ip: ctx.ip,
      operator_name: userName,
      login_result: true,
      login_method: "sso_bind_current"
    });

    logger.info(`[SSO] User ${userName} bound to SSO sub (current session): ${ssoSub}`);
    ctx.body = true;
  }
);

// [Admin] Unbind SSO from a user
router.put(
  "/unbind",
  permission({ level: ROLE.ADMIN }),
  validator({ body: { uuid: String } }),
  async (ctx: Koa.ParameterizedContext) => {
    const uuid = String(ctx.request.body.uuid);
    const user = userSystem.getUserByUuid(uuid);
    if (!user) throw new Error("User not found");
    const actor = userSystem.getInstance(getUserUuid(ctx));
    if (!canManageUser(actor, user)) ctx.throw(403, $t("TXT_CODE_permission.forbidden") as string);

    await userSystem.unbindSso(uuid);

    operationLogger.log(
      "sso_unbind",
      {
        ...getOperationLoggerOperator(ctx),
        target_user_name: user.userName
      },
      "warning"
    );

    logger.info(`[SSO] Admin unbound SSO for user ${user.userName}`);
    ctx.body = true;
  }
);

export default router;
