"""One exact Staging Auth config GET; allowlisted metadata only, no writes."""
import hashlib
import json
import os
import re
import subprocess
import sys
import urllib.request
import urllib.error

PROJECT = "pal-safety-hub-staging"
ACCOUNT = "jvpanettiere@gmail.com"
URL = "https://identitytoolkit.googleapis.com/admin/v2/projects/" + PROJECT + "/config"
LIMIT = 2097152

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        raise ValueError("redirect")


def bounded_gcloud(args, limit):
    # timeout bounds the child; only a bounded stdout prefix enters Python.
    with subprocess.Popen(["timeout", "--signal=TERM", "--kill-after=5s", "30s", "gcloud", *args], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as process:
        value = process.stdout.read(limit + 1)
        if len(value) > limit:
            process.terminate()
            raise ValueError("process cap")
        if process.wait(timeout=35) != 0:
            raise ValueError("process")
        return value


def get_json(opener, token):
    url = URL
    req = urllib.request.Request(url, method="GET", headers={"Authorization": "Bearer " + token, "Accept-Encoding": "identity"})
    with opener.open(req, timeout=20) as response:
        if response.status != 200:
            raise ValueError("response status")
        if response.geturl() != url:
            raise ValueError("response url")
        if response.headers.get("Content-Encoding", "identity") != "identity":
            raise ValueError("encoding")
        if response.headers.get("Content-Type", "").split(";", 1)[0].strip().lower() != "application/json":
            raise ValueError("content type")
        raw = response.read(LIMIT + 1)
        if not raw:
            raise ValueError("response empty")
        if len(raw) > LIMIT:
            raise ValueError("response cap")
        try:
            value = json.loads(raw)
        except (ValueError, UnicodeError):
            raise ValueError("json invalid") from None
        if not isinstance(value, dict):
            raise ValueError("schema")
        return value



def object_field(value, key):
    if key not in value:
        return {}
    if not isinstance(value[key], dict):
        raise ValueError("object")
    return value[key]


def boolean(value, key):
    if key not in value:
        return "ABSENT"
    if type(value[key]) is not bool:
        raise ValueError("boolean")
    return "TRUE" if value[key] else "FALSE"


def state(value, key, choices):
    if key not in value:
        return "ABSENT"
    if value[key] not in choices:
        raise ValueError("state")
    return value[key]


def project(value):
    # Numeric project identity is pinned by assets/js/config/pal-firebase.js.
    if value.get("name") not in ("projects/" + PROJECT + "/config", "projects/353920863212/config"):
        raise ValueError("project")
    signin = object_field(value, "signIn")
    email = object_field(signin, "email")
    anon = object_field(signin, "anonymous")
    phone = object_field(signin, "phoneNumber")
    mfa = object_field(value, "mfa")
    if set(mfa) - {"state", "enabledProviders", "providerConfigs"}:
        raise ValueError("unknown mfa semantics")
    providers = mfa.get("enabledProviders", [])
    if not isinstance(providers, list) or len(providers) > 1 or any(x != "PHONE_SMS" for x in providers):
        raise ValueError("providers")
    configs = mfa.get("providerConfigs", [])
    if not isinstance(configs, list) or len(configs) > 1:
        raise ValueError("configs")
    totp = "ABSENT"
    if configs:
        c = configs[0]
        if not isinstance(c, dict) or set(c) - {"state", "totpProviderConfig"} or not isinstance(c.get("totpProviderConfig"), dict):
            raise ValueError("totp")
        totp = state(c, "state", ("MFA_STATE_UNSPECIFIED", "DISABLED", "ENABLED", "MANDATORY"))
    privacy = object_field(value, "emailPrivacyConfig")
    if set(privacy) - {"enableImprovedEmailPrivacy"}:
        raise ValueError("unknown privacy semantics")
    result = {
        "EMAIL_ENABLED": boolean(email, "enabled"),
        "PASSWORD_REQUIRED": boolean(email, "passwordRequired"),
        "ANONYMOUS_ENABLED": boolean(anon, "enabled"),
        "PHONE_ENABLED": boolean(phone, "enabled"),
        "DUPLICATE_EMAILS": boolean(signin, "allowDuplicateEmails"),
        "MFA_STATE": state(mfa, "state", ("STATE_UNSPECIFIED", "DISABLED", "ENABLED", "MANDATORY")),
        "MFA_SMS": "ABSENT" if "enabledProviders" not in mfa else ("PHONE_SMS" if providers else "EMPTY"),
        "MFA_TOTP_STATE": totp,
        "EMAIL_PRIVACY": boolean(privacy, "enableImprovedEmailPrivacy"),
        "DOMAINS_COUNT": "ABSENT", "DOMAINS_SHA": "ABSENT"
    }
    if "authorizedDomains" in value:
        domains = value["authorizedDomains"]
        if not isinstance(domains, list) or len(domains) > 256 or any(not isinstance(x, str) or not re.fullmatch(r"[A-Za-z0-9.-]{1,253}", x) for x in domains) or len(set(domains)) != len(domains):
            raise ValueError("domains")
        result["DOMAINS_COUNT"] = str(len(domains))
        result["DOMAINS_SHA"] = hashlib.sha256((json.dumps(sorted(domains), separators=(",", ":")) + "\n").encode()).hexdigest()
    return result


def classify_forbidden(error):
    # This is the body of the same failed GET, never a follow-up request.
    try:
        if error.headers.get("Content-Encoding", "identity") != "identity" or error.headers.get("Content-Type", "").split(";", 1)[0].strip().lower() != "application/json":
            return "HTTP_403_OTHER"
        raw = error.read(65537)
        if not raw or len(raw) > 65536:
            return "HTTP_403_OTHER"
        envelope = json.loads(raw)
        if not isinstance(envelope, dict) or set(envelope) != {"error"}:
            return "HTTP_403_OTHER"
        value = envelope["error"]
        if not isinstance(value, dict) or set(value) - {"code", "message", "status", "details"} or type(value.get("code")) is not int or value["code"] != 403 or value.get("status") != "PERMISSION_DENIED":
            return "HTTP_403_OTHER"
        details = value.get("details")
        if not isinstance(details, list) or len(details) > 16 or any(not isinstance(x, dict) or not isinstance(x.get("@type"), str) for x in details):
            return "HTTP_403_OTHER"
        infos = [x for x in details if x["@type"] == "type.googleapis.com/google.rpc.ErrorInfo"]
        if len(infos) != 1:
            return "HTTP_403_OTHER"
        info = infos[0]
        if set(info) - {"@type", "reason", "domain", "metadata"} or info.get("domain") != "googleapis.com" or ("metadata" in info and not isinstance(info["metadata"], dict)):
            return "HTTP_403_OTHER"
        mapping = {"ACCESS_TOKEN_SCOPE_INSUFFICIENT": "HTTP_403_SCOPE_INSUFFICIENT", "SERVICE_DISABLED": "HTTP_403_SERVICE_DISABLED", "IAM_PERMISSION_DENIED": "HTTP_403_IAM_DENIED", "USER_PROJECT_DENIED": "HTTP_403_USER_PROJECT_DENIED"}
        reason = info.get("reason")
        return mapping.get(reason, "HTTP_403_OTHER") if isinstance(reason, str) else "HTTP_403_OTHER"
    except Exception:
        return "HTTP_403_OTHER"


def main():
    stage = "PREFLIGHT"
    token = raw_token = None
    try:
        if len(sys.argv) != 1 or os.environ.get("CLOUDSDK_CORE_PROJECT") != PROJECT:
            raise ValueError("arguments")
        stage = "ACCOUNT"
        if bounded_gcloud(["auth", "list", "--filter=status:ACTIVE", "--format=value(account)"], 256) != (ACCOUNT + "\n").encode():
            raise ValueError("account")
        stage = "TOKEN"
        raw_token = bounded_gcloud(["auth", "print-access-token", "--account=" + ACCOUNT], 4096)
        if not re.fullmatch(rb"[A-Za-z0-9._~+/-]{20,4095}\n", raw_token):
            raise ValueError("token")
        token = raw_token[:-1].decode("ascii")
        raw_token = None
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
        stage = "GET"
        value = get_json(opener, token)
        stage = "PROJECTION"
        record = project(value)
        token = None
        for key in sorted(record):
            print("P8_AUTH_CONFIG_V3|" + key + "|" + record[key])
        digest = hashlib.sha256((json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n").encode()).hexdigest()
        print("P8_AUTH_CONFIG_V3_SHA|" + digest)
        print("P8_AUTH_CONFIG_V3_PASS")
        return 0
    except Exception as error:
        reason = "OTHER"
        if isinstance(error, urllib.error.HTTPError):
            reason = {400: "HTTP_400", 401: "HTTP_401", 403: "HTTP_403", 404: "HTTP_404", 429: "HTTP_429", 500: "HTTP_500", 503: "HTTP_503"}.get(error.code, "HTTP_OTHER")
            if error.code == 403:
                reason = classify_forbidden(error)
        elif isinstance(error, ValueError):
            reasons = {"project": "PROJECT_NAME", "object": "OBJECT_TYPE", "boolean": "BOOL_TYPE", "state": "ENUM", "unknown mfa semantics": "MFA_FIELDS", "providers": "MFA_PROVIDERS", "configs": "MFA_CONFIGS", "totp": "TOTP_SHAPE", "unknown privacy semantics": "PRIVACY_FIELDS", "domains": "DOMAIN_SCHEMA", "response status": "HTTP_STATUS", "response url": "URL", "content type": "CONTENT_TYPE", "response empty": "EMPTY", "json invalid": "JSON", "encoding": "ENCODING", "response cap": "RESPONSE_CAP", "schema": "JSON_OBJECT", "account": "ACCOUNT", "token": "TOKEN", "arguments": "ARGUMENTS", "process cap": "CHILD_CAP", "process": "CHILD_EXIT", "redirect": "REDIRECT"}
            reason = reasons.get(str(error), "OTHER")
        print("P8_AUTH_CONFIG_V3_FAIL|" + stage + "|" + reason)
        return 1
    finally:
        token = raw_token = None


if __name__ == "__main__":
    sys.exit(main())
