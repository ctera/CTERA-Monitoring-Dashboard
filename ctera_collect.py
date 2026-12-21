#!/usr/bin/env python3
# t2_singlec.py  — filers + servers + storage nodes + server tasks
# Modes:
#   --mode filers    → filer_status_min.csv-style export
#   --mode servers   → portal servers
#   --mode storage   → storage nodes (buckets) with Driver + DirectIO
#   --mode infra     → unified CSV with both servers + storage nodes
#   --mode tasks     → background tasks per server to CSV
#   --mode global_admins → portal Global Administrators (name + access role)
#
# Notes:
# - In "tasks" mode, default outfile becomes "tasks.csv" if the default "output.csv" wasn't overridden.
# - Tasks are gathered per server via admin.servers.tasks.background(<server_name>).

import argparse
import asyncio
import ast
import csv
import json
import logging
import os
import re
import xml.sax.saxutils as xml_escape
import socket
import ssl
import subprocess
import sys
import psycopg2
from urllib.parse import urlparse
from cryptography import x509
from cryptography.x509.oid import NameOID

from cterasdk.exceptions import CTERAException
from cterasdk import GlobalAdmin, ServicesPortal
import cterasdk.settings
import time

try:
    from cterasdk.edge.enum import Interval as EdgeStatsInterval
except ImportError:
    EdgeStatsInterval = None


# -------------------- Filer helpers --------------------
def get_filer(self, device=None, tenant=None):
    try:
        return self.devices.device(device, tenant)
    except CTERAException as error:
        logging.debug(error)
        logging.error("Device not found.")
        return None

# --- helpers (put once near the top of your file) ---
from datetime import datetime, timezone

def _g(obj, *names, default=""):
    """get first existing attribute from names"""
    for n in names:
        if hasattr(obj, n):
            v = getattr(obj, n)
            if v is not None:
                return v
    return default

def _to_iso(v):
    if not v:
        return ""
    # already ISO?
    if isinstance(v, str):
        return v
    if isinstance(v, datetime):
        if v.tzinfo is None:
            v = v.replace(tzinfo=timezone.utc)
        return v.isoformat()
    return str(v)  # last-resort
# ----------------------------------------------------


def _ensure_asyncio_event_loop():
    try:
        asyncio.get_running_loop()
        return
    except RuntimeError:
        pass
    try:
        asyncio.get_event_loop()
    except RuntimeError:
        asyncio.set_event_loop(asyncio.new_event_loop())

def _with_timeout(timeout_sec, label, fn):
    """Run fn on the current thread; warn if it exceeds timeout_sec.

    cterasdk binds asyncio Futures to the loop used at login. Running SDK calls
    in a worker thread causes: "Future attached to a different loop" and every
    filer becomes a stub row. SIGALRM is also unsafe here — it can interrupt
    asyncio callbacks and wedge the collector.

    Hard abort of a hung call is handled by filer_jobs.sh process timeout and
    dashboard stale-job recovery, not by preempting the SDK mid-call.
    """
    start = time.monotonic()
    try:
        return fn()
    finally:
        elapsed = time.monotonic() - start
        if elapsed > timeout_sec:
            logging.warning(
                "%s took %.1fs (soft budget %ss); continuing on same event loop",
                label,
                elapsed,
                timeout_sec,
            )


class PortalLoginBlocked(BaseException):
    """Portal refused another login. Not an Exception, so filer loops cannot keep going."""


def _abort_if_max_sessions(detail):
    text = str(detail or "").lower()
    if "maxsessionsreached" in text:
        logging.error(
            "maxSessionsReached. Stopping this collect now. No further portal logins will be attempted."
        )
        raise PortalLoginBlocked("maxSessionsReached")
    if "locked=true" in text:
        logging.error(
            "Portal locked the monitoring account. Stopping this collect now. No further portal logins will be attempted."
        )
        raise PortalLoginBlocked("account locked")


# --- helpers (put near the top of the file once) ---
def _reauth(sess):
    user = getattr(sess, "_featherdash_user", None)
    password = getattr(sess, "_featherdash_password", None)
    global_admin = getattr(sess, "_featherdash_global_admin", False)
    if not user or password is None:
        logging.warning("Re-auth failed: original login credentials are not available.")
        return False
    try:
        _ensure_asyncio_event_loop()
        verify_ssl = bool(getattr(sess, "_featherdash_verify_ssl", False))
        # Close the session we are about to replace. A new login does not close the old one.
        try:
            sess.logout()
            logging.info("Logged out the previous portal session before re-login.")
        except Exception as logout_exc:
            logging.info("Previous portal session was already closed (%s).", logout_exc)
        portal_login(sess, user, password, verify_ssl=verify_ssl)
        if global_admin and not _filer_jsonext_force_enabled():
            # One attempt. KBRA returns HTTP 500 on currentPortal; repeating it
            # burns the new session before CPU/memory can be retried.
            _browse_global_admin_safe(sess, attempts=1)
        logging.info("Re-authenticated.")
        return True
    except Exception as e2:
        _abort_if_max_sessions(e2)
        logging.warning("Re-auth failed: %s", e2)
        return False


def _browse_global_admin_safe(sess, *, attempts=3):
    """Switch to Global Admin. Some portals 500 on first PUT /currentPortal after login."""
    last_err = None
    for attempt in range(attempts):
        if attempt:
            time.sleep(min(1.5 * attempt, 4.0))
        try:
            sess.portals.browse_global_admin()
            if attempt:
                logging.info("browse_global_admin succeeded on retry %s", attempt + 1)
            return True
        except Exception as e:
            last_err = e
            logging.warning(
                "browse_global_admin (empty currentPortal) attempt %s failed: %s",
                attempt + 1,
                _format_collect_error(e),
            )
        try:
            sess.api.put("/currentPortal", "Administration")
            try:
                sess.session().update_current_tenant("Administration")
            except Exception:
                pass
            logging.info(
                "Browsed Global Admin via currentPortal=Administration (attempt %s)",
                attempt + 1,
            )
            return True
        except Exception as e2:
            last_err = e2
            logging.warning(
                "currentPortal=Administration attempt %s failed: %s",
                attempt + 1,
                _format_collect_error(e2),
            )
    logging.warning(
        "Could not switch to Global Admin after %s attempts (%s); continuing with session as-is",
        attempts,
        _format_collect_error(last_err) if last_err else "unknown",
    )
    try:
        sess.session().update_current_tenant("Administration")
    except Exception:
        pass
    return False


def _filer_jsonext_force_enabled():
    """Opt-in: use jsonext device query first (skip classic SDK list). Default is classic-first + fallback."""
    return os.environ.get("CTERA_FILER_JSONEXT_QUERY", "").strip().lower() in (
        "1",
        "true",
        "yes",
    )


def _filer_jsonext_query_enabled():
    """Backward-compatible alias for force mode."""
    return _filer_jsonext_force_enabled()


def _ensure_jsonext_admin_session(sess):
    """Prime x-ctera-token and patch SDK HTTP (React-style admin APIs)."""
    if getattr(sess, "_featherdash_ctera_token", None):
        _patch_sdk_http_token(sess)
        return True
    # After j_security_check fails to bind, the urllib jar is a different session
    # from SDK login. Do not prime a token from it.
    if getattr(sess, "_featherdash_opener", None) and not getattr(sess, "_featherdash_skip_urllib_token", False):
        if _bootstrap_ctera_token_urllib(sess):
            return True
    return bool(_ensure_ctera_admin_token(sess))


def _admin_api_http(sess):
    """Return (aiohttp session, event loop, baseurl) for raw admin API calls."""
    api = getattr(sess, "api", None)
    if api is None:
        return None, None, ""
    raw_wrapper = getattr(api, "_session", None)
    raw_session = getattr(raw_wrapper, "session", None)
    raw_loop = getattr(raw_session, "_loop", None)
    baseurl = getattr(api, "baseurl", "").rstrip("/")
    if raw_session is None or raw_loop is None or not baseurl:
        return None, None, ""
    return raw_session, raw_loop, baseurl


def _admin_verify_ssl(sess) -> bool:
    return bool(getattr(sess, "_featherdash_verify_ssl", False))


_ADMIN_GET_MULTI_XML = (
    '<obj ><att id="type"><val>db</val></att><att id="name"><val>get-multi</val></att>'
    '<att id="param"><list><val>/currentSession</val><val>/version</val><val>/userType</val>'
    "<val>/currentPortal</val><val>/general</val></list></att></obj>"
)


def _store_ctera_token(sess, headers):
    if not headers:
        return
    token = headers.get("x-ctera-token") or headers.get("X-Ctera-Token")
    if token:
        sess._featherdash_ctera_token = str(token).strip()


def _patch_sdk_http_token(sess):
    """cterasdk does not send x-ctera-token; React admin (8.4) requires it on all API calls.

    Read the token from the session on every request. A closed-over value goes stale
    after re-auth, and devicecmd then 500s with the old header.
    """
    if not getattr(sess, "_featherdash_ctera_token", None):
        return
    raw_session, _, _ = _admin_api_http(sess)
    if raw_session is None:
        return
    if getattr(raw_session, "_featherdash_token_wrapper", None) is getattr(raw_session, "_request", None):
        return
    orig_request = raw_session._request

    async def _request_with_token(method, url, **kwargs):
        headers = dict(kwargs.get("headers") or {})
        current = getattr(sess, "_featherdash_ctera_token", None)
        if current:
            headers["x-ctera-token"] = current
        kwargs["headers"] = headers
        response = await orig_request(method, url, **kwargs)
        _store_ctera_token(sess, response.headers)
        return response

    raw_session._request = _request_with_token
    raw_session._featherdash_token_wrapper = _request_with_token
    logging.debug("Patched SDK aiohttp session to send the current x-ctera-token.")


def _urllib_admin_jsonext(sess, method, path, body=None):
    """Use the same urllib cookie jar as j_security_check (matches browser session)."""
    import urllib.error
    import urllib.request

    opener = getattr(sess, "_featherdash_opener", None)
    base = getattr(sess, "_featherdash_base", None)
    if not opener or not base:
        return None
    if path in (None, "", "/"):
        url = f"{base}api?format=jsonext"
    else:
        sub = path if str(path).startswith("/") else f"/{path}"
        url = f"{base}api{sub}?format=jsonext"
    headers = {"Content-Type": "text/xml; charset=UTF-8", "Accept": "*/*"}
    token = getattr(sess, "_featherdash_ctera_token", None)
    if token:
        headers["x-ctera-token"] = token
    data = body.encode("utf-8") if body is not None else None
    req = urllib.request.Request(url, data=data, method=method.upper(), headers=headers)
    try:
        with opener.open(req, timeout=90) as resp:
            _store_ctera_token(sess, resp.headers)
            return resp.read().decode(errors="replace")
    except urllib.error.HTTPError as e:
        err_body = e.read().decode(errors="replace") if e.fp else ""
        raise RuntimeError(f"HTTP {e.code} {url}: {err_body[:240]}") from e


def _bootstrap_ctera_token_urllib(sess):
    """Obtain x-ctera-token after j_security_check (React admin 8.4).

    Browser issues GET .../reports/portalsStatisticsReport?format=jsonext first;
    response headers include x-ctera-token even when the request had no token.
    """
    import urllib.request

    opener = getattr(sess, "_featherdash_opener", None)
    base = getattr(sess, "_featherdash_base", None)
    if not opener or not base:
        return None
    host = (getattr(sess, "host", None) and sess.host()) or ""
    if not host and base.startswith("https://"):
        host = base.split("/")[2]
    if getattr(sess, "_featherdash_ctera_token", None):
        return sess._featherdash_ctera_token
    token_urls = [
        f"https://{host}/admin/api/reports/portalsStatisticsReport?format=jsonext",
        f"https://{host}/admin/api/currentTime?format=jsonext",
    ]
    for url in token_urls:
        if getattr(sess, "_featherdash_ctera_token", None):
            break
        try:
            req = urllib.request.Request(url, headers={"Accept": "*/*"})
            with opener.open(req, timeout=30) as resp:
                _store_ctera_token(sess, resp.headers)
        except Exception as exc:
            logging.debug("Token priming GET %s failed: %s", url, exc)
    if getattr(sess, "_featherdash_ctera_token", None):
        logging.info("Primed x-ctera-token via admin jsonext GET.")
        _patch_sdk_http_token(sess)
        try:
            _urllib_admin_jsonext(sess, "POST", "", _ADMIN_GET_MULTI_XML)
        except Exception as exc:
            logging.debug("get-multi after token prime failed (non-fatal): %s", exc)
        return sess._featherdash_ctera_token
    logging.warning("Could not obtain x-ctera-token from admin jsonext GET priming.")
    return None


def _ensure_ctera_admin_token(sess):
    """React admin requires x-ctera-token on API calls (see browser HAR)."""
    token = getattr(sess, "_featherdash_ctera_token", None)
    if token:
        return token
    if getattr(sess, "_featherdash_opener", None) and not getattr(sess, "_featherdash_skip_urllib_token", False):
        token = _bootstrap_ctera_token_urllib(sess)
        if token:
            return token
    raw_session, raw_loop, baseurl = _admin_api_http(sess)
    if raw_session is None:
        return None
    ssl_ctx = None if _admin_verify_ssl(sess) else False
    url = f"{baseurl}?format=jsonext"
    headers = {"Content-Type": "text/xml; charset=UTF-8", "Accept": "*/*"}

    async def _bootstrap():
        async with raw_session.post(
            url,
            data=_ADMIN_GET_MULTI_XML.encode("utf-8"),
            headers=headers,
            ssl=ssl_ctx,
        ) as response:
            _store_ctera_token(sess, response.headers)
            text = await response.text()
            if response.status >= 400:
                raise RuntimeError(f"HTTP {response.status} {url}: {text[:240]}")
            return text

    try:
        raw_loop.run_until_complete(_bootstrap())
    except Exception as exc:
        logging.warning("Admin API token bootstrap (get-multi) failed: %s", exc)
    return getattr(sess, "_featherdash_ctera_token", None)


def _admin_jsonext_request(sess, method, path, body=None):
    """Call /admin/api/...?format=jsonext with UI-style XML bodies when needed."""
    if getattr(sess, "_featherdash_opener", None):
        _ensure_ctera_admin_token(sess)
        try:
            text = _urllib_admin_jsonext(sess, method, path, body)
            if text is not None:
                if not (text or "").strip():
                    return {}
                try:
                    return json.loads(text)
                except json.JSONDecodeError:
                    return {"raw": text}
        except Exception as exc:
            logging.debug("urllib jsonext %s %s failed: %s", method, path, exc)
            raise
    _ensure_ctera_admin_token(sess)
    raw_session, raw_loop, baseurl = _admin_api_http(sess)
    if raw_session is None:
        raise RuntimeError("admin API HTTP session unavailable")
    url = f"{baseurl}{path}"
    if "format=" not in url:
        sep = "&" if "?" in url else "?"
        url = f"{url}{sep}format=jsonext"
    headers = {"Content-Type": "text/xml; charset=UTF-8", "Accept": "*/*"}
    token = getattr(sess, "_featherdash_ctera_token", None)
    if token:
        headers["x-ctera-token"] = token
    ssl_ctx = None if _admin_verify_ssl(sess) else False
    data = body.encode("utf-8") if body is not None else None
    m = method.upper()

    async def _call():
        async with raw_session.request(m, url, data=data, headers=headers, ssl=ssl_ctx) as response:
            _store_ctera_token(sess, response.headers)
            _patch_sdk_http_token(sess)
            text = await response.text()
            if response.status >= 400:
                raise RuntimeError(f"HTTP {response.status} {url}: {text[:240]}")
            return text

    text = raw_loop.run_until_complete(_call())
    if not (text or "").strip():
        return {}
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        return {"raw": text}


def _api_get_current_portal(sess):
    try:
        value = sess.api.get("/currentPortal")
        if value is None:
            return ""
        return str(value).strip()
    except Exception:
        return ""


def _put_current_portal_xml(sess, portal_name):
    """Match admin UI: PUT currentPortal?format=jsonext with <val>tenant</val>."""
    safe = xml_escape.escape(str(portal_name or ""), {'"': '&quot;', "'": '&apos;'})
    body = f"<val>{safe}</val>"
    _admin_jsonext_request(sess, "PUT", "/currentPortal", body)
    try:
        sess.session().update_current_tenant(portal_name)
    except Exception:
        pass


def _devices_db_query_xml(*, all_portals=False, count_limit=500):
    all_p = '<att id="allPortals"><val>true</val></att>' if all_portals else ""
    return (
        '<obj ><att id="type"><val>db</val></att><att id="name"><val>query</val></att>'
        '<att id="param"><obj class="QueryParams">'
        f'<att id="startFrom"><val>0</val></att><att id="countLimit"><val>{int(count_limit)}</val></att>'
        '<att id="sortBy"></att><att id="includeDeleted"><val>false</val></att>'
        '<att id="dereference"><list><val>ManagedDevice.owner</val><val>ManagedDevice.backup</val>'
        "</list></att>"
        f'<att id="ownedBy"></att>{all_p}</obj></att></obj>'
    )


def _connected_from_device_json(rec):
    if not isinstance(rec, dict):
        return False
    dcs = rec.get("deviceConnectionStatus")
    if isinstance(dcs, dict):
        val = dcs.get("connected")
        if isinstance(val, str):
            return val.strip().lower() == "true"
        return bool(val)
    return False


def _bind_filer_device(sess, rec):
    """Resolve SDK device from jsonext query row; stamp _md_connected from portal."""
    name = str((rec or {}).get("name") or "").strip()
    if not name:
        return None
    tenant = _parse_portal_name((rec or {}).get("portal"))
    connected = _connected_from_device_json(rec)
    try:
        if tenant:
            dev = sess.devices.device(name, tenant)
        else:
            dev = sess.devices.device(name)
        dev._md_connected = connected
        return dev
    except Exception as exc:
        logging.debug("SDK device(%s, %s) bind failed: %s", name, tenant or "?", exc)
        from types import SimpleNamespace

        portal_attr = tenant or "Unknown"
        stub = SimpleNamespace(
            name=name,
            portal=portal_attr,
            deviceConnectionStatus=SimpleNamespace(connected=connected),
            _md_connected=connected,
            _jsonext_stub=True,
            _jsonext_ref=(rec or {}).get("baseObjectRef"),
        )
        return stub


def _resolve_filer_sdk_handle(sess, filer):
    """jsonext discovery may return a stub; upgrade to SDK device for metrics/API."""
    if not getattr(filer, "_jsonext_stub", False):
        return filer
    name = getattr(filer, "name", None)
    tenant = getattr(filer, "portal", None)
    tenant_name = tenant if isinstance(tenant, str) else _parse_portal_name(tenant)
    _ensure_jsonext_admin_session(sess)
    candidates = []
    if tenant_name:
        candidates.append(lambda: get_filer(sess, device=name, tenant=tenant_name))
        candidates.append(
            lambda: (
                _browse_tenant_for_filers(sess, tenant_name) or sess.devices.device(name)
            )
        )
    candidates.append(lambda: get_filer(sess, device=name))
    candidates.append(lambda: sess.devices.device(name))
    for pick in candidates:
        try:
            dev = pick()
            if dev:
                dev._md_connected = getattr(filer, "_md_connected", _filer_is_connected(dev))
                return dev
        except Exception as exc:
            logging.debug("SDK device resolve attempt for %s: %s", name, exc)
    logging.warning(
        "Could not resolve SDK device handle for %s (tenant=%s) after jsonext discovery",
        name,
        tenant_name or "?",
    )
    return filer


def _list_filers_via_jsonext_query(sess, *, all_portals=False):
    """Admin UI device list (POST /devices db query). Used when SDK list returns 500."""
    xml_body = _devices_db_query_xml(all_portals=all_portals)
    logging.info(
        "Listing filers via jsonext POST /devices (allPortals=%s)",
        all_portals,
    )
    payload = _admin_jsonext_request(sess, "POST", "/devices", xml_body)
    rows = _extract_query_objects(payload)
    out = []
    for rec in rows:
        dev = _bind_filer_device(sess, rec)
        if dev is not None:
            out.append(dev)
    logging.info("jsonext device query returned %s filer(s)", len(out))
    return out


def _prepare_filer_discovery_session(sess, all_tenants, *, jsonext_mode=False):
    if not all_tenants:
        return
    if jsonext_mode or _filer_jsonext_force_enabled():
        current = _api_get_current_portal(sess)
        if current and current.lower() not in ("administration", ""):
            logging.info(
                "jsonext filer discovery: using currentPortal=%s (skip browse_global_admin)",
                current,
            )
            return
    _browse_global_admin_safe(sess)


def _tenant_names_from_csv():
    """Fallback tenant list when SDK portals.tenants() fails (React admin labs)."""
    data_dir = str(os.environ.get("FEATHERDASH_DATA_DIR") or "").strip()
    if not data_dir:
        return []
    path = os.path.join(data_dir, "tenants.csv")
    if not os.path.isfile(path):
        return []
    names = []
    try:
        with open(path, newline="", encoding="utf-8-sig") as f:
            for row in csv.DictReader(f):
                name = str(row.get("name") or row.get("Name") or "").strip()
                if name:
                    names.append(name)
    except Exception as exc:
        logging.debug("Could not read tenants.csv: %s", exc)
    return names


def _browse_tenant_for_filers(sess, tenant_name, *, use_jsonext=False):
    if use_jsonext or _filer_jsonext_force_enabled():
        current = _api_get_current_portal(sess)
        if current and current == tenant_name:
            return
        _ensure_jsonext_admin_session(sess)
        _put_current_portal_xml(sess, tenant_name)
    else:
        sess.portals.browse(tenant_name)


def _try_classic_filers_all_portals(sess):
    try:
        filers = _with_reauth(
            sess,
            lambda: list(
                sess.devices.filers(
                    include=FILER_DISCOVERY_INCLUDE,
                    allPortals=True,
                )
            ),
            retries=3,
            label="list_filers_allPortals",
        )
        return filers or [], None
    except Exception as exc:
        return None, exc


def _try_jsonext_filers_all_portals(sess):
    found = []
    for all_p, label in ((True, "allPortals"), (False, "currentPortal")):
        if found:
            break
        try:
            batch = _with_reauth(
                sess,
                lambda ap=all_p: _list_filers_via_jsonext_query(sess, all_portals=ap),
                retries=2,
                label=f"list_filers_jsonext_{label}",
            )
            if batch:
                found = batch
        except Exception as jsonext_err:
            logging.warning(
                "jsonext filer list (%s) failed (%s)",
                label,
                _format_collect_error(jsonext_err),
            )
    return found


def _discover_filers_per_tenant(sess, *, use_jsonext):
    discovered = []
    tenants = []
    try:
        tenants = _with_reauth(
            sess,
            lambda: list(sess.portals.tenants()),
            retries=2,
            label="list_tenants",
        )
    except Exception as tenants_err:
        logging.warning(
            "portals.tenants() failed (%s); using tenants.csv / currentPortal",
            _format_collect_error(tenants_err),
        )
        from types import SimpleNamespace

        names = _tenant_names_from_csv()
        current = _api_get_current_portal(sess)
        if current and current not in names:
            names.insert(0, current)
        if not names and current:
            names = [current]
        tenants = [SimpleNamespace(name=n) for n in names]
    for t in tenants:
        tenant_name = getattr(t, "name", "")
        try:
            _with_reauth(
                sess,
                lambda tn=tenant_name: _browse_tenant_for_filers(
                    sess, tn, use_jsonext=use_jsonext
                ),
                retries=2,
                label=f"browse_tenant:{tenant_name}",
            )
            if use_jsonext or _filer_jsonext_force_enabled():
                tenant_filers = _list_filers_via_jsonext_query(sess, all_portals=False)
            else:
                tenant_filers = _with_reauth(
                    sess,
                    lambda: list(sess.devices.filers(include=FILER_DISCOVERY_INCLUDE)),
                    retries=2,
                    label=f"list_filers:{tenant_name}",
                )
            batch = _annotate_filers(tenant_filers)
            discovered.extend(batch)
            conn_n = sum(1 for f in batch if getattr(f, "_md_connected", False))
            logging.info(
                "Tenant %s: collected %s filers (%s connected, %s offline)",
                tenant_name,
                len(batch),
                conn_n,
                len(batch) - conn_n,
            )
        except Exception as tenant_error:
            logging.warning(
                "Skipping tenant %s during filer discovery: %s",
                tenant_name or "Unknown",
                tenant_error,
            )
            _reauth(sess)
            continue
    return discovered


def _discover_filers_with_retry(sess, all_tenants, *, attempts=3):
    """EMEA often 500s on the first currentPortal/list call; retry with re-auth."""
    last = None
    for attempt in range(attempts):
        if attempt:
            logging.info(
                "Retrying filer discovery (attempt %s/%s) after re-auth...",
                attempt + 1,
                attempts,
            )
            _reauth(sess)
            time.sleep(min(2.0 * attempt, 5.0))
        discovered = get_filers(sess, all_tenants)
        if discovered is not None:
            if attempt:
                logging.info("Filer discovery succeeded on attempt %s", attempt + 1)
            return discovered
        last = attempt + 1
        logging.warning("Filer discovery attempt %s/%s failed", attempt + 1, attempts)
    logging.error("Filer discovery failed after %s attempts", last or attempts)
    return None


def _is_device_command_error(exc):
    """Portal device-cmd / CLI failures are often permission or filer-side, not a dead session."""
    msg = str(exc or "").lower()
    return any(
        token in msg
        for token in (
            "devicecmd",
            "/admin/devicecmd",
            "cli_command",
            "starttelnetd",
            "stoptelnetd",
        )
    )


def _is_retriable_filer_error(exc):
    msg = str(exc or "")
    low = msg.lower()
    if _is_device_command_error(exc) and "session expired" not in msg:
        return False
    # Edge SSO 401 is that filer rejecting remote access, not a dead portal session.
    # Re-login here expires the portal session the next filer still needs.
    if ("auth/user" in low or "migration/rest" in low) and "session expired" not in low:
        return False
    if "Session expired" in msg:
        return True
    return any(
        token in low
        for token in (
            "connect call failed",
            "cannot connect to host",
            "server disconnected",
            "connection reset",
            "connection aborted",
            "broken pipe",
            "timed out",
            "timeout",
            "temporarily unavailable",
            "not logged in",
            "not authenticated",
            "session expired",
            "401",
            "currentportal",
        )
    )


def _with_reauth(sess, op, *, retries=1, label=""):
    for attempt in range(retries + 1):
        try:
            return op()
        except Exception as e:
            if attempt < retries and _is_retriable_filer_error(e):
                logging.info(
                    "Retriable error during %s (%s). Re-authenticating and retrying...",
                    label or getattr(op, "__name__", "op"),
                    e,
                )
                _reauth(sess)
                time.sleep(min(1.5 * (attempt + 1), 4.0))
                continue
            raise

def _ensure_session_alive(sess):
    try:
        _ = sess.users.session().current_tenant()
    except Exception:
        _reauth(sess)
# --- end helpers ---


def _filer_is_connected(filer) -> bool:
    """Portal deviceConnectionStatus.connected (missing/false => offline)."""
    return bool(getattr(getattr(filer, "deviceConnectionStatus", None), "connected", False))


def _annotate_filers(filers):
    """Keep all filers (online + offline); stamp connection flag for write_status."""
    out = []
    for f in (filers or []):
        if getattr(f, "_md_connected", None) is not None:
            out.append(f)
            continue
        try:
            f._md_connected = _filer_is_connected(f)
        except Exception:
            f._md_connected = False
        out.append(f)
    return out


FILER_DISCOVERY_INCLUDE = [
    "deviceConnectionStatus.connected",
    "deviceReportedStatus.config.hostname",
]


def get_filers(self, all_tenants=False, tenant=None):
    """
    Return ALL edge filers in scope (connected and offline).

    Offline filers must remain in filer.csv so the dashboard can show Offline
    and alert critical. Do not filter to connected-only.
    """
    try:
        discovered = []
        if all_tenants:
            logging.info("Getting all Filers (allPortals=True, including offline)")
            force_jsonext = _filer_jsonext_force_enabled()
            use_jsonext = force_jsonext
            all_filers = []
            classic_err = None

            if force_jsonext:
                _prepare_filer_discovery_session(self, True, jsonext_mode=True)
                _ensure_jsonext_admin_session(self)
                all_filers = _try_jsonext_filers_all_portals(self)
            else:
                _prepare_filer_discovery_session(self, True, jsonext_mode=False)
                classic_result, classic_err = _try_classic_filers_all_portals(self)
                if classic_result is not None:
                    all_filers = classic_result
                if not all_filers:
                    if classic_err is not None:
                        logging.warning(
                            "Classic allPortals filer list failed (%s); trying jsonext fallback.",
                            _format_collect_error(classic_err),
                        )
                    else:
                        logging.info(
                            "Classic allPortals filer list returned no filers; trying jsonext fallback."
                        )
                    use_jsonext = True
                    _prepare_filer_discovery_session(self, True, jsonext_mode=True)
                    _ensure_jsonext_admin_session(self)
                    all_filers = _try_jsonext_filers_all_portals(self)

            if all_filers:
                discovered.extend(_annotate_filers(all_filers))
            else:
                logging.warning(
                    "allPortals filer list empty; falling back to per-tenant discovery"
                )
                if not use_jsonext:
                    _browse_global_admin_safe(self)
                elif not _ensure_jsonext_admin_session(self):
                    logging.warning(
                        "jsonext per-tenant discovery may fail: could not prime x-ctera-token"
                    )
                discovered.extend(
                    _discover_filers_per_tenant(
                        self, use_jsonext=use_jsonext or force_jsonext
                    )
                )
        elif tenant is not None:
            logging.info("Getting all Filers for tenant %s (including offline)", tenant)
            _with_reauth(
                self,
                lambda: _browse_tenant_for_filers(self, tenant),
                retries=2,
                label=f"browse_tenant:{tenant}",
            )
            tenant_filers = _with_reauth(
                self,
                lambda: list(self.devices.filers(include=FILER_DISCOVERY_INCLUDE)),
                retries=2,
                label=f"list_filers:{tenant}"
            )
            discovered.extend(_annotate_filers(tenant_filers))
        else:
            try:
                current_tenant = self.users.session().current_tenant()
            except Exception:
                current_tenant = None
            logging.info(
                "Getting all Filers%s (including offline)",
                f" for {current_tenant}" if current_tenant else "",
            )
            tenant_filers = _with_reauth(
                self,
                lambda: list(self.devices.filers(include=FILER_DISCOVERY_INCLUDE)),
                retries=2,
                label="list_filers_current_tenant"
            )
            discovered.extend(_annotate_filers(tenant_filers))
        conn_n = sum(1 for f in discovered if getattr(f, "_md_connected", False))
        logging.info(
            "Discovered %s filers total (%s connected, %s offline)",
            len(discovered),
            conn_n,
            len(discovered) - conn_n,
        )
        return discovered
    except CTERAException as error:
        logging.error("Error getting Filers: %s", _format_collect_error(error))
        logging.debug("Filer discovery CTERAException", exc_info=True)
        return None
    except Exception as error:
        logging.error("Unexpected error getting Filers: %s", _format_collect_error(error))
        logging.debug("Filer discovery traceback", exc_info=True)
        return None


# -------------------- Filers CSV --------------------
FILER_CSV_HEADER = [
    'Tenant',
    'Filer Name',
    'Connected',  # portal deviceConnectionStatus.connected: true/false
    'CloudSync Status',
    'selfScanIntervalInHours',
    'uploadingFiles',
    'scanningFiles',
    'selfVerificationscanningFiles',
    'MetaLogsSetting',
    'AuditLogsStatus',
    'DeviceLocation',
    'AuditLogsPath',
    'MetaLogMaxSize',
    'MetaLogMaxFiles',
    'CurrentFirmware',
    'License',
    'EvictionPercentage',
    'CurrentVolumeStorage',
    'SN',
    'MAC',
    'IP Config',
    'DNS Server1',
    'DNS Server2',
    'AD Domain Status',
    'AD Mapping',
    'Alerts',
    'TimeServer',
    'uptime',
    'Current Performance',
    'Max CPU',
    'Max Memory',
    'RansomProtect ongoingIncidents',
    'RansomProtect excludedUsersCount',
    'RansomProtect blockedUsersCount',
    'RansomProtect enabledState',
    'RansomProtect activeState',
    'RansomProtect errorState',
    'AV config mode',
    'AV runtime isAVEnabled',
    'AV enabledState',
    'AV activeState',
    'AV errorState',
    'AV warningState',
    'AV DATVersion',
    'AV DATDate',
]


def _filer_connected_csv(connected: bool) -> str:
    return "true" if connected else "false"


def _filer_stub_row(tenant, name, connected: bool):
    """Keep filer on dashboard when offline or metrics unavailable."""
    empties = [""] * (len(FILER_CSV_HEADER) - 3)
    return [tenant or "Unknown", name or "?", _filer_connected_csv(connected)] + empties


def _format_collect_error(exc):
    parts = [type(exc).__name__]
    msg = str(exc or "").strip()
    if msg:
        parts.append(msg)
    for attr in ("status", "code", "errno"):
        val = getattr(exc, attr, None)
        if val not in (None, ""):
            parts.append(f"{attr}={val}")
    return " | ".join(parts)


def _config_is_true(val):
    if isinstance(val, bool):
        return val
    if val is None:
        return False
    return str(val).strip().lower() in ("true", "1", "yes", "y", "on")


def _coerce_stat_float(value):
    if value is None:
        return None
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return float(value)
    text = str(value).strip().rstrip("%")
    if not text or text.upper() in ("N/A", "NA", "UNSUPPORTED"):
        return None
    try:
        return float(text)
    except (TypeError, ValueError):
        return None


def _stats_direct_current(obj):
    for key in ("current", "value", "usage", "percent", "cpu", "memory", "memUsage"):
        if isinstance(obj, dict) and key in obj:
            val = _coerce_stat_float(obj.get(key))
            if val is not None:
                return val
        if hasattr(obj, key):
            val = _coerce_stat_float(getattr(obj, key))
            if val is not None:
                return val
    return None


def _plausible_util_pct(value):
    """CPU/memory utilization percentages only (ignore timestamps / byte counters)."""
    val = _coerce_stat_float(value)
    if val is None:
        return None
    if val < 0 or val > 100:
        return None
    return val


def _stats_data_rows(obj):
    """Rows from edge /stats payload (`data` is a list of per-bucket arrays)."""
    if obj is None:
        return []
    data = obj.get("data") if isinstance(obj, dict) else getattr(obj, "data", None)
    if not data:
        return []
    rows = []
    for item in data:
        if item is None:
            continue
        try:
            row = list(item)
        except TypeError:
            continue
        if not row or all(x is None for x in row):
            continue
        rows.append(row)
    return rows


def _cpu_pct_from_stats_row(row):
    """CTERA CPU buckets: indices 3/4 are user + system utilization (%)."""
    if not row or len(row) < 5:
        return None
    user = _coerce_stat_float(row[3])
    sys = _coerce_stat_float(row[4])
    if user is None and sys is None:
        return None
    total = (user or 0.0) + (sys or 0.0)
    if total <= 0:
        return None
    if total <= 1.0:
        total *= 100.0
    return _plausible_util_pct(total)


def _mem_pct_from_stats_row(row):
    """CTERA memory buckets: index 0 is used memory (%)."""
    if not row:
        return None
    return _plausible_util_pct(_coerce_stat_float(row[0]))


def _structured_stats_util_series(obj, metric):
    rows = _stats_data_rows(obj)
    out = []
    parser = _cpu_pct_from_stats_row if metric == "cpu" else _mem_pct_from_stats_row
    for row in rows:
        val = parser(row)
        if val is not None:
            out.append(val)
    return out


def _stats_numeric_series(obj):
    """Collect numeric points from an SDK /stats payload (shape varies by firmware)."""
    values = []

    def walk(node, depth=0):
        if node is None or depth > 8:
            return
        direct = _stats_direct_current(node)
        if direct is not None and not isinstance(node, (list, tuple)):
            pct = _plausible_util_pct(direct)
            if pct is not None:
                values.append(pct)
        if isinstance(node, (int, float)) and not isinstance(node, bool):
            pct = _plausible_util_pct(node)
            if pct is not None:
                values.append(pct)
            return
        if isinstance(node, str):
            pct = _plausible_util_pct(node)
            if pct is not None:
                values.append(pct)
            return
        if isinstance(node, dict):
            for key, child in node.items():
                key_l = str(key).lower()
                if key_l in ("timestamp", "time", "date", "samples"):
                    if key_l == "samples":
                        walk(child, depth + 1)
                    continue
                walk(child, depth + 1)
            return
        if hasattr(node, "__dict__") and not isinstance(node, (str, bytes)):
            for key in ("samples", "data", "points", "values", "history"):
                if hasattr(node, key):
                    walk(getattr(node, key), depth + 1)
            for key, child in vars(node).items():
                if key.startswith("_"):
                    continue
                key_l = str(key).lower()
                if key_l in ("timestamp", "time", "date"):
                    continue
                walk(child, depth + 1)
            return
        if isinstance(node, (list, tuple)):
            for item in node:
                walk(item, depth + 1)

    walk(obj)
    return values


def _stats_last_value(obj):
    current = _plausible_util_pct(_stats_direct_current(obj))
    if current is not None:
        return current
    series = _stats_numeric_series(obj)
    return series[-1] if series else None


def _stats_peak_value(obj):
    series = _stats_numeric_series(obj)
    return max(series) if series else None


def _format_util_pct(value):
    """Human-readable utilization: up to 2 decimal places + % suffix."""
    val = _coerce_stat_float(value)
    if val is None:
        text = str(value or "").strip()
        if not text or text.upper() == "N/A":
            return "N/A"
        if text.lower() == "unsupported":
            return "Unsupported"
        return text if "%" in text else f"{text}%"
    compact = f"{val:.2f}".rstrip("0").rstrip(".")
    return f"{compact}%"


def _display_pct(value):
    return _format_util_pct(value)


def _format_max_pct(value):
    return _format_util_pct(value)


def _legacy_perf_monitor_metrics(info):
    curr_cpu = curr_mem = "N/A"
    max_cpu = max_mem = "N/A"
    try:
        curr_cpu = safe_attr(info, "proc.perfMonitor.current.cpu", default="N/A")
        curr_mem = safe_attr(info, "proc.perfMonitor.current.memUsage", default="N/A")
    except Exception:
        curr_cpu = curr_mem = "N/A"
    try:
        samples = safe_attr(info, "proc.perfMonitor.samples", default=None)
        if samples not in (None, "N/A", ""):
            cpu_hist = []
            mem_hist = []
            for sample in samples:
                cpu_hist.append(_coerce_stat_float(getattr(sample, "cpu", None)))
                mem_hist.append(_coerce_stat_float(getattr(sample, "memUsage", None)))
            cpu_hist = [x for x in cpu_hist if x is not None]
            mem_hist = [x for x in mem_hist if x is not None]
            if cpu_hist:
                max_cpu = f"{max(cpu_hist):g}%"
            if mem_hist:
                max_mem = f"{max(mem_hist):g}%"
    except Exception:
        pass
    return curr_cpu, curr_mem, max_cpu, max_mem


_STATS_POOL_MAX = 4


def _stats_admin_cookies(sess):
    """Portal cookies for filer sign-on, including load-balancer stickiness cookies."""
    cookies = {}
    try:
        jar = sess._default.cookie_jar._session.cookie_jar  # pylint: disable=protected-access
        cookies = {morsel.key: morsel.value for morsel in jar}
    except Exception as exc:
        logging.info("Could not read the full admin cookie jar (%s).", exc)
    try:
        jsession = sess.get_session_id()
        if jsession:
            cookies["JSESSIONID"] = jsession
    except Exception:
        pass
    return cookies


def _close_edge_client(edge):
    """Drop the filer client without logging out through the shared portal session."""
    try:
        edge._default.close()  # pylint: disable=protected-access
    except Exception:
        pass


def _stats_remote_access(sess, filer):
    """Sign on for /stats with every admin cookie, and skip the migration-service login."""
    from cterasdk.common import parse_base_object_ref
    from cterasdk.edge import remote as edge_remote

    tenant = parse_base_object_ref(filer.portal).name
    ticket = edge_remote.authn_token(sess, tenant, filer.name)
    edge = edge_remote.create_device_object(filer)
    try:
        edge.default.cookie_jar.update_cookies(_stats_admin_cookies(sess), edge.default.baseurl)
        edge.api.get("/ssologin", params={"ticket": ticket})
        edge.session().start_session(edge)
        return edge
    except Exception:
        _close_edge_client(edge)
        raise


def _read_edge_cpu_memory(edge):
    stats = edge.statistics
    cpu_hour = stats.cpu(EdgeStatsInterval.Hour)
    mem_hour = stats.memory(EdgeStatsInterval.Hour)
    cpu_day = stats.cpu(EdgeStatsInterval.Day)
    mem_day = stats.memory(EdgeStatsInterval.Day)
    cpu_h = _structured_stats_util_series(cpu_hour, "cpu")
    mem_h = _structured_stats_util_series(mem_hour, "memory")
    cpu_d = _structured_stats_util_series(cpu_day, "cpu")
    mem_d = _structured_stats_util_series(mem_day, "memory")
    curr_cpu = cpu_h[-1] if cpu_h else _stats_last_value(cpu_hour)
    curr_mem = mem_h[-1] if mem_h else _stats_last_value(mem_hour)
    max_cpu = max(cpu_d) if cpu_d else None
    if max_cpu is None and cpu_h:
        max_cpu = max(cpu_h)
    if max_cpu is None:
        max_cpu = _stats_peak_value(cpu_day) or _stats_peak_value(cpu_hour)
    max_mem = max(mem_d) if mem_d else None
    if max_mem is None and mem_h:
        max_mem = max(mem_h)
    if max_mem is None:
        max_mem = _stats_peak_value(mem_day) or _stats_peak_value(mem_hour)
    return curr_cpu, curr_mem, max_cpu, max_mem


def _stats_session_pool(portal_sess):
    pool = getattr(portal_sess, "_featherdash_stats_pool", None)
    if pool is None:
        pool = [portal_sess]
        portal_sess._featherdash_stats_pool = pool
    return pool


def _open_bound_stats_session(portal_sess):
    """Open another portal login that bound j_security_check. SDK-only logins are closed."""
    user = getattr(portal_sess, "_featherdash_user", None)
    password = getattr(portal_sess, "_featherdash_password", None)
    host = portal_sess.host() if callable(getattr(portal_sess, "host", None)) else None
    if not user or password is None or not host:
        logging.info("Cannot open another stats session: portal login details are missing.")
        return None
    verify_ssl = bool(getattr(portal_sess, "_featherdash_verify_ssl", False))
    for _attempt in range(3):
        extra = GlobalAdmin(host)
        try:
            portal_login(extra, user, password, verify_ssl=verify_ssl)
        except PortalLoginBlocked:
            raise
        except Exception as exc:
            logging.info("Additional stats login failed (%s).", exc)
            try:
                extra.logout()
            except Exception:
                pass
            continue
        extra._featherdash_user = user
        extra._featherdash_password = password
        extra._featherdash_verify_ssl = verify_ssl
        extra._featherdash_global_admin = bool(getattr(portal_sess, "_featherdash_global_admin", False))
        if getattr(extra, "_featherdash_sdk_login_only", False):
            logging.info("Additional stats login did not bind j_security_check; closing it.")
            try:
                extra.logout()
            except Exception:
                pass
            continue
        logging.info("Opened an additional portal session for stats.")
        return extra
    return None


def _release_stats_pool(portal_sess):
    """Log out portal sessions opened only so stats can reach another portal server."""
    pool = getattr(portal_sess, "_featherdash_stats_pool", None) or []
    for extra in pool:
        if extra is portal_sess:
            continue
        try:
            extra.logout()
            logging.info("Logged out additional stats portal session.")
        except Exception:
            pass
    if hasattr(portal_sess, "_featherdash_stats_pool"):
        portal_sess._featherdash_stats_pool = None


def _sdk_statistics_metrics(portal_sess, filer, timeout_sec, label):
    """CPU/memory via a portal session that can sign on to this filer, then /stats."""
    if EdgeStatsInterval is None:
        return None, None, None, None
    if not getattr(filer, "remoteAccessUrl", None):
        logging.debug("Skipping SDK statistics for %s: missing remoteAccessUrl", label)
        return None, None, None, None

    pool = _stats_session_pool(portal_sess)
    last_exc = None
    tried = 0
    while True:
        if tried >= len(pool):
            if len(pool) >= _STATS_POOL_MAX:
                break
            extra = _open_bound_stats_session(portal_sess)
            if extra is None:
                break
            pool.append(extra)
        current = pool[tried]
        session_no = tried
        tried += 1
        edge = None
        try:
            edge = _stats_remote_access(current, filer)
            values = _read_edge_cpu_memory(edge)
            logging.info("Stats for %s succeeded on portal session %s.", label, session_no)
            return values
        except Exception as exc:
            last_exc = exc
            logging.info(
                "Stats for %s failed on portal session %s (%s).",
                label,
                session_no,
                _format_collect_error(exc),
            )
        finally:
            if edge is not None:
                _close_edge_client(edge)
    logging.warning(
        "SDK statistics unavailable for %s (%s)",
        label,
        _format_collect_error(last_exc) if last_exc else "no portal session could sign on",
    )
    return None, None, None, None


def _collect_filer_cpu_memory_metrics(portal_sess, filer, info, *, timeout_stats, name):
    legacy_cpu, legacy_mem, legacy_max_cpu, legacy_max_mem = _legacy_perf_monitor_metrics(info)
    sdk_curr_cpu, sdk_curr_mem, sdk_max_cpu, sdk_max_mem = _sdk_statistics_metrics(
        portal_sess, filer, timeout_stats, name
    )
    # Prefer edge /stats for current + peaks on modern firmware. proc/perfMonitor.current
    # is a single coarse snapshot and often shows the same low % across many idle edges.
    curr_cpu = legacy_cpu
    curr_mem = legacy_mem
    if sdk_curr_cpu is not None:
        curr_cpu = sdk_curr_cpu
    elif curr_cpu in ("N/A", "", None):
        curr_cpu = legacy_cpu
    if sdk_curr_mem is not None:
        curr_mem = sdk_curr_mem
    elif curr_mem in ("N/A", "", None):
        curr_mem = legacy_mem
    max_cpu = legacy_max_cpu
    max_mem = legacy_max_mem
    if sdk_max_cpu is not None:
        max_cpu = _format_max_pct(sdk_max_cpu)
    elif max_cpu == "N/A" and legacy_max_cpu != "N/A":
        max_cpu = legacy_max_cpu
    if sdk_max_mem is not None:
        max_mem = _format_max_pct(sdk_max_mem)
    elif max_mem == "N/A" and legacy_max_mem != "N/A":
        max_mem = legacy_max_mem
    current_perf = f"CPU: {_display_pct(curr_cpu)} Mem: {_display_pct(curr_mem)}"
    logging.info(
        "Filer perf for %s: %s max_cpu=%s max_mem=%s",
        name,
        current_perf,
        max_cpu,
        max_mem,
    )
    return current_perf, max_cpu, max_mem


def _parse_filer_cli_json(raw):
    """Parse JSON (or scalar) from filer CLI `show /path` output."""
    if raw is None:
        return None
    text = str(raw).strip()
    if not text or text in ("Not Applicable", "N/A"):
        return None
    for line in text.splitlines():
        line = line.strip()
        if not line or line.lower().startswith("picked up _java_options"):
            continue
        if line.startswith("{") or line.startswith("["):
            try:
                return json.loads(line)
            except json.JSONDecodeError:
                pass
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        return {"value": text}


def _cli_json_field(obj, key, default="N/A"):
    if not isinstance(obj, dict):
        return default
    if key not in obj:
        return default
    val = obj.get(key)
    if val is None:
        return default
    if isinstance(val, bool):
        return "true" if val else "false"
    return str(val).strip() or default


def _cli_show_scalar(cli_safe_fn, filer, path, default="N/A"):
    raw = cli_safe_fn(filer, f"show {path}")
    if raw is None or str(raw).strip() in ("", "Not Applicable", "N/A"):
        return default
    text = str(raw).strip()
    for line in text.splitlines():
        line = line.strip()
        if line and not line.lower().startswith("picked up _java_options"):
            parsed = _parse_filer_cli_json(line)
            if isinstance(parsed, dict) and "value" in parsed and len(parsed) == 1:
                return str(parsed["value"]).strip() or default
            if not line.startswith("{"):
                return line
    return text


def _collect_ransom_av_metrics(cli_safe_fn, filer, budget_ok):
    na = "N/A"
    out = {
        "ransom": {k: na for k in (
            "ongoingIncidents", "excludedUsersCount", "blockedUsersCount",
            "enabledState", "activeState", "errorState",
        )},
        "av": {k: na for k in (
            "config_mode", "runtime_isAVEnabled", "enabledState", "activeState",
            "errorState", "warningState", "DATVersion", "DATDate",
        )},
    }
    if not budget_ok():
        return out
    ransom_obj = _parse_filer_cli_json(
        cli_safe_fn(filer, "show /status/dashboardServices/ransomProtect/")
    )
    if isinstance(ransom_obj, dict):
        for key in out["ransom"]:
            out["ransom"][key] = _cli_json_field(ransom_obj, key, na)
    if not budget_ok():
        return out
    av_obj = _parse_filer_cli_json(
        cli_safe_fn(filer, "show /status/dashboardServices/avService")
    )
    if isinstance(av_obj, dict):
        for key in ("enabledState", "activeState", "errorState", "warningState", "DATVersion", "DATDate"):
            out["av"][key] = _cli_json_field(av_obj, key, na)
    if budget_ok():
        out["av"]["config_mode"] = _cli_show_scalar(
            cli_safe_fn, filer, "/config/av/realtime/mode", na
        )
    if budget_ok():
        out["av"]["runtime_isAVEnabled"] = _cli_show_scalar(
            cli_safe_fn, filer, "/status/av/realtime/isAVEnabled", na
        )
    return out


def _append_filer_row(p_filename, row):
    with open(p_filename, mode='a', newline='', encoding="utf-8-sig") as f:
        w = csv.writer(f, dialect='excel', delimiter=',', quotechar='"', quoting=csv.QUOTE_MINIMAL)
        w.writerow(row)


def write_status(self, p_filename, all_tenants):
    get_list = ['config', 'status', 'proc/cloudsync', 'proc/time/', 'proc/storage/summary', 'proc/perfMonitor']
    logging.info("Gathering status for all filers...")
    if not _ensure_jsonext_admin_session(self):
        logging.warning(
            "x-ctera-token was not primed; React admin portals often return HTTP 500 on devicecmd without it."
        )

    # Soft budgets only (module-level _with_timeout runs on this thread / event loop).
    # Do not use worker threads (different-loop errors) or SIGALRM (wedges asyncio).
    # Hard hangs are killed by filer_jobs.sh process timeout + stale-job recovery.
    TIMEOUT_API   = 12
    TIMEOUT_CLI   = 8
    TIMEOUT_STATS = 14
    BUDGET_PER_FILER = 30  # hard ceiling per filer
    skip_privileged = {"cli": False, "sso": False}

    def api_get_multi_safe(self, filer, path, lst, label="get_multi"):
        return _with_timeout(
            TIMEOUT_API, label,
            lambda: _with_reauth(self, lambda: filer.api.get_multi(path, lst), retries=4, label=label)
        )

    def cli_safe(self, filer, cmd):
        lab = f"cli:{cmd}"
        if skip_privileged["cli"]:
            return "Not Applicable"
        try:
            result = _with_timeout(
                TIMEOUT_CLI, lab,
                lambda: filer.cli.run_command(cmd)
            )
            if isinstance(result, str):
                return result
            if hasattr(result, "value"):
                return str(result.value)
            if hasattr(result, "text"):
                return str(result.text)
            return str(result) if result is not None else "Not Applicable"
        except AttributeError:
            return "Not Applicable"
        except Exception as e:
            if _is_device_command_error(e):
                err = _format_collect_error(e).lower()
                # HTTP 500 / session churn is per-device or transient — do not kill CLI for every filer.
                transient = any(
                    tok in err
                    for tok in (
                        "session expired",
                        "internalservererror",
                        "code=500",
                        "code=401",
                        "code=504",
                        "unauthorized",
                    )
                )
                if transient:
                    logging.warning(
                        "CLI failed for %s (%s); continuing other filers",
                        getattr(filer, "name", "?"),
                        _format_collect_error(e),
                    )
                else:
                    skip_privileged["cli"] = True
                    logging.info(
                        "CLI/device-cmd unavailable for this account (%s); skipping remaining CLI commands this run",
                        _format_collect_error(e),
                    )
            else:
                logging.debug("CLI command failed for %s: %s, error: %s", getattr(filer, "name", "?"), cmd, e)
            return "Not Applicable"


    def ensure_admin_remote_access_sso(self, filer, name):
        """Portal device-cmd needs /config/gui/adminRemoteAccessSSO true; enable if false."""
        if skip_privileged["sso"] or skip_privileged["cli"]:
            return False
        try:
            enabled = _with_timeout(
                TIMEOUT_API,
                "sso_enabled",
                lambda: filer.services.sso_enabled(),
            )
            if _config_is_true(enabled):
                logging.debug("adminRemoteAccessSSO already true on %s", name)
                return True
            logging.info(
                "adminRemoteAccessSSO is false on %s; setting true for portal metrics access",
                name,
            )
            _with_timeout(
                TIMEOUT_API,
                "enable_sso",
                lambda: filer.services.enable_sso(),
            )
            return True
        except Exception as e:
            if _is_device_command_error(e):
                logging.info(
                    "Cannot read/set adminRemoteAccessSSO on %s (%s); continuing other filers",
                    name,
                    _format_collect_error(e),
                )
                return False
            logging.warning(
                "Could not read/enable adminRemoteAccessSSO on %s via API (%s); trying CLI",
                name,
                _format_collect_error(e),
            )
            result = cli_safe(self, filer, "set /config/gui/adminRemoteAccessSSO true")
            if result == "Not Applicable":
                logging.warning(
                    "CLI could not set adminRemoteAccessSSO on %s; "
                    "enable manually: set /config/gui/adminRemoteAccessSSO true",
                    name,
                )
                return False
            logging.info("Set adminRemoteAccessSSO true via CLI on %s (%s)", name, result)
            return True

    # ---------- filer loop (same-thread SDK calls + soft budgets) ----------
    discovered = _discover_filers_with_retry(self, all_tenants)
    if discovered is None:
        raise RuntimeError("Filer discovery failed; not replacing filer.csv")
    filer_queue = [(filer, 0) for filer in discovered]
    while filer_queue:
        filer, attempt = filer_queue.pop(0)
        filer = _resolve_filer_sdk_handle(self, filer)
        name = getattr(filer, "name", "?")
        connected = bool(getattr(filer, "_md_connected", _filer_is_connected(filer)))
        try:
            tenant = getattr(filer, "portal", None) or "Unknown"
        except Exception:
            tenant = "Unknown"
        if not isinstance(tenant, str):
            tenant = _parse_portal_name(tenant) or getattr(tenant, "name", "Unknown")

        # Offline on portal: keep row, do not call live APIs (they fail offline).
        if not connected:
            logging.info("Filer %s is offline on portal; writing Connected=false stub row", name)
            try:
                _append_filer_row(p_filename, _filer_stub_row(tenant, name, False))
            except Exception as e:
                logging.warning("Failed writing offline stub for %s: %s", name, e)
            continue

        try:
            start = time.monotonic()
            _ensure_session_alive(self)

            logging.info("Gathering status for %s (connected)%s...", name, f" retry={attempt}" if attempt else "")

            def _budget_ok():
                return (time.monotonic() - start) < BUDGET_PER_FILER

            # Portal remote metrics need SSO remote access enabled on the filer.
            ensure_admin_remote_access_sso(self, filer, name)

            info = api_get_multi_safe(self, filer, '/', get_list, label="get_multi")

            current_perf = "CPU: N/A Mem: N/A"
            max_cpu_value = "N/A"
            max_mem_value = "N/A"
            if _budget_ok():
                _ensure_session_alive(self)
                current_perf, max_cpu_value, max_mem_value = _collect_filer_cpu_memory_metrics(
                    self,
                    filer,
                    info,
                    timeout_stats=TIMEOUT_STATS,
                    name=name,
                )

            # tenant label (timed)
            try:
                tenant = getattr(filer, 'portal', None) or _with_timeout(
                    4, "current_tenant",
                    lambda: _with_reauth(self, lambda: self.users.session().current_tenant(), label="current_tenant")
                )
            except Exception:
                tenant = 'Unknown'

            sync_id = safe_attr(info, 'proc.cloudsync.serviceStatus.id')
            selfScanIntervalInHours = safe_attr(
                info,
                'config.cloudsync.selfScanVerificationIntervalInHours',
                default='Not Applicable',
            )
            uploadingFiles = safe_attr(info, 'proc.cloudsync.serviceStatus.uploadingFiles')
            scanningFiles = safe_attr(info, 'proc.cloudsync.serviceStatus.scanningFiles')
            selfVerificationscanningFiles = safe_attr(
                info,
                'proc.cloudsync.serviceStatus.selfVerificationScanningFiles',
                default='Not Applicable',
            )
            CurrentFirmware = safe_attr(info, 'status.device.runningFirmware')
            MetaLogMaxSize = safe_attr(info, 'config.logging.metalog.maxFileSizeMB', default=None)
            if MetaLogMaxSize in (None, 'N/A'):
                MetaLogMaxSize = safe_attr(
                    info,
                    'config.logging.log2File.maxFileSizeMB',
                    default='Not Applicable',
                )
            MetaLogMaxFiles = safe_attr(info, 'config.logging.metalog.maxfiles', default=None)
            if MetaLogMaxFiles in (None, 'N/A'):
                MetaLogMaxFiles = safe_attr(
                    info,
                    'config.logging.log2File.maxfiles',
                    default='Not Applicable',
                )
            try:
                AuditLogsStatus = cli_safe(self, filer, 'show /config/logging/files/mode')
            except AttributeError:
                AuditLogsStatus = 'Not Applicable'
            try:
                DeviceLocation = cli_safe(self, filer, 'show /config/device/location')
            except AttributeError:
                DeviceLocation = 'Not Applicable'
            try:
                AuditLogsPath = cli_safe(self, filer, 'show /config/logging/files/path')
            except AttributeError:
                AuditLogsPath = 'Not Applicable'
            try:
                MetaLogs = cli_safe(self, filer, 'dbg level')
                MetaLogs1 = MetaLogs[-28:-18]
            except AttributeError:
                MetaLogs1 = 'Not Applicable'
            try:
                ad_mapping = cli_safe(self, filer, 'show /config/fileservices/cifs/idMapping/map')
            except AttributeError:
                ad_mapping = 'Not Applicable'
            License = safe_attr(info, 'config.license', default='Not Applicable')
            SN = safe_attr(info, 'status.device.SerialNumber')
            MAC = first_scalar(safe_attr(info, 'status.device.MacAddress'))
            try:
                IP1 = info.status.network.ports[0].ip.address
                DNS1 = info.status.network.ports[0].ip.DNSServer1
                DNS2 = info.status.network.ports[0].ip.DNSServer2
            except (AttributeError, IndexError, TypeError):
                IP1 = DNS1 = DNS2 = 'N/A'
            storageThresholdPercentTrigger = safe_attr(
                info,
                'config.cloudsync.cloudExtender.storageThresholdPercentTrigger',
                default='Not Applicable',
            )
            uptime = safe_attr(info, 'proc.time.uptime')
            _total = safe_attr(info, 'proc.storage.summary.totalVolumeSpace')
            _used = safe_attr(info, 'proc.storage.summary.usedVolumeSpace')
            _free = safe_attr(info, 'proc.storage.summary.freeVolumeSpace')
            volume = (f"Total: {_total} Used: {_used} Free: {_free}")
            Alerts = safe_attr(info, 'config.logging.alert')
            TimeServer = safe_attr(info, 'config.time', default=None)
            _mode = safe_attr(TimeServer, 'NTPMode')
            _zone = safe_attr(TimeServer, 'TimeZone')
            _servers = safe_attr(TimeServer, 'NTPServer')
            time_s = (f"Mode: {_mode} Zone: {_zone} Servers: {_servers}")

            def get_ad_status(result=None):
                if result is None:
                    result = safe_attr(info, 'status.fileservices.cifs.joinStatus')
                if result == 0:
                    return 'Ok'
                if result == -1:
                    return 'Workgroup'
                if result == 2:
                    return 'Failed'
                return result

            if not _budget_ok():
                logging.warning(
                    "Per-filer budget %ss exceeded for %s after API collect; keeping API metrics and skipping remaining privileged calls",
                    BUDGET_PER_FILER,
                    name,
                )

            security = _collect_ransom_av_metrics(
                lambda f, cmd: cli_safe(self, f, cmd),
                filer,
                _budget_ok,
            )
            ransom = security["ransom"]
            av = security["av"]

            _append_filer_row(
                p_filename,
                [
                    tenant,
                    name,
                    _filer_connected_csv(True),
                    sync_id,
                    selfScanIntervalInHours,
                    uploadingFiles,
                    scanningFiles,
                    selfVerificationscanningFiles,
                    MetaLogs1,
                    AuditLogsStatus,
                    DeviceLocation,
                    AuditLogsPath,
                    MetaLogMaxSize,
                    MetaLogMaxFiles,
                    CurrentFirmware,
                    License,
                    storageThresholdPercentTrigger,
                    volume,
                    SN,
                    MAC,
                    IP1,
                    DNS1,
                    DNS2,
                    get_ad_status(),
                    ad_mapping,
                    Alerts,
                    time_s,
                    uptime,
                    current_perf,
                    max_cpu_value,
                    max_mem_value,
                    ransom["ongoingIncidents"],
                    ransom["excludedUsersCount"],
                    ransom["blockedUsersCount"],
                    ransom["enabledState"],
                    ransom["activeState"],
                    ransom["errorState"],
                    av["config_mode"],
                    av["runtime_isAVEnabled"],
                    av["enabledState"],
                    av["activeState"],
                    av["errorState"],
                    av["warningState"],
                    av["DATVersion"],
                    av["DATDate"],
                ],
            )

        except Exception as e:
            logging.warning(
                "Metrics collection failed for %s (portal connected=%s): %s",
                name,
                connected,
                _format_collect_error(e),
            )
            # Requeue once for transient portal/device-command failures so we still
            # try for *current* metrics (do not reuse stale rows).
            if attempt < 1 and _is_retriable_filer_error(e) and not _is_device_command_error(e):
                logging.info("Re-auth and requeue %s for a live metrics retry", name)
                _ensure_session_alive(self)
                time.sleep(2.0)
                filer_queue.append((filer, attempt + 1))
                continue
            logging.warning("Writing stub row for %s after live collect failure", name)
            try:
                _append_filer_row(p_filename, _filer_stub_row(tenant, name, connected))
            except Exception as write_err:
                logging.warning("Failed writing fallback row for %s: %s", name, write_err)
            _ensure_session_alive(self)
            continue


def write_filers_header(p_filename):
    try:
        with open(p_filename, mode='a', newline='', encoding="utf-8-sig") as f:
            w = csv.writer(f, dialect='excel', delimiter=',', quotechar='"', quoting=csv.QUOTE_MINIMAL)
            w.writerow(FILER_CSV_HEADER)
    except FileNotFoundError as error:
        logging.error(error)
        sys.exit("Make sure you entered a valid file name and it exists")


def run_filers(self, filename, all_tenants):
    logging.info('Starting filers task')
    with open(filename, 'w', newline='', encoding='utf-8-sig') as f:
        csv.writer(f, dialect='excel', delimiter=',', quotechar='"', quoting=csv.QUOTE_MINIMAL).writerow(
            FILER_CSV_HEADER
        )
    try:
        write_status(self, filename, all_tenants)
    except Exception as e:
        logging.error("Filers task failed: %s", _format_collect_error(e))
        raise
    finally:
        _release_stats_pool(self)
    logging.info('Finished filers task.')


# -------------------- Servers CSV --------------------
SERVER_FIELDS = ['name', 'connected', 'isApplicationServer', 'mainDB']


CERTIFICATE_HEADERS = ['Name', 'Host', 'Port', 'SubjectCN', 'IssuerCN', 'NotBefore', 'NotAfter', 'CertDaysLeft', 'Status', 'Error']


def _normalize_tls_target(host_value):
    raw = str(host_value or "").strip()
    if not raw:
        return "", 443
    parsed = urlparse(raw if "://" in raw else f"https://{raw}")
    host = parsed.hostname or raw.split("/")[0].split(":")[0].strip()
    port = parsed.port or 443
    return host, port


def _flatten_dn(parts):
    items = []
    for seq in parts or []:
        for key, value in seq:
            items.append((str(key or ""), str(value or "")))
    return items


def _find_dn_value(parts, wanted):
    wanted = str(wanted or "").strip().lower()
    for key, value in _flatten_dn(parts):
        if key.strip().lower() == wanted:
            return value
    return ""


def _fetch_certificate_details(host_value):
    host, port = _normalize_tls_target(host_value)
    if not host:
        return {
            "Name": "Portal Endpoint",
            "Host": "",
            "Port": "",
            "SubjectCN": "",
            "IssuerCN": "",
            "NotBefore": "",
            "NotAfter": "",
            "CertDaysLeft": "",
            "Status": "Error",
            "Error": "Missing portal host",
        }

    sock = None
    wrapped = None
    try:
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        sock = socket.create_connection((host, port), timeout=10)
        wrapped = context.wrap_socket(sock, server_hostname=host)
        cert_der = wrapped.getpeercert(binary_form=True)
        if not cert_der:
            raise RuntimeError("No certificate returned")
        cert = x509.load_der_x509_certificate(cert_der)

        nb_dt = cert.not_valid_before_utc
        na_dt = cert.not_valid_after_utc
        now = datetime.now(timezone.utc)
        days_left = ""
        status = "OK"
        if na_dt is not None:
            days_left = str((na_dt - now).days)
            if (na_dt - now).days < 0:
                status = "Expired"
            elif (na_dt - now).days <= 30:
                status = "ExpiringSoon"

        return {
            "Name": "Portal Endpoint",
            "Host": host,
            "Port": str(port),
            "SubjectCN": cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value if cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME) else "",
            "IssuerCN": cert.issuer.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value if cert.issuer.get_attributes_for_oid(NameOID.COMMON_NAME) else "",
            "NotBefore": nb_dt.isoformat() if nb_dt else "",
            "NotAfter": na_dt.isoformat() if na_dt else "",
            "CertDaysLeft": days_left,
            "Status": status,
            "Error": "",
        }
    except Exception as exc:
        return {
            "Name": "Portal Endpoint",
            "Host": host,
            "Port": str(port or 443),
            "SubjectCN": "",
            "IssuerCN": "",
            "NotBefore": "",
            "NotAfter": "",
            "CertDaysLeft": "",
            "Status": "Error",
            "Error": str(exc),
        }
    finally:
        try:
            if wrapped is not None:
                wrapped.close()
        except Exception:
            pass
        try:
            if sock is not None:
                sock.close()
        except Exception:
            pass


def write_certificate_header(filename):
    with open(filename, mode='a', newline='', encoding='utf-8-sig') as f:
        w = csv.writer(f, dialect='excel', delimiter=',', quotechar='"', quoting=csv.QUOTE_MINIMAL)
        w.writerow(CERTIFICATE_HEADERS)


def write_certificate(self, filename):
    details = _fetch_certificate_details(getattr(self, "_featherdash_tls_host", "") or getattr(self, "_baseurl", "") or "")
    with open(filename, mode='a', newline='', encoding='utf-8-sig') as f:
        w = csv.writer(f, dialect='excel', delimiter=',', quotechar='"', quoting=csv.QUOTE_MINIMAL)
        w.writerow([details.get(h, "") for h in CERTIFICATE_HEADERS])
    logging.info("Wrote portal certificate CSV to %s", filename)


def run_certificate(self, filename):
    logging.info('Starting portal certificate task')
    if os.path.exists(filename):
        logging.info('Appending to existing file.')
    else:
        write_certificate_header(filename)
    try:
        write_certificate(self, filename)
    except Exception as e:
        logging.warning("An error occurred: " + str(e))
    logging.info('Finished portal certificate task.')


GLOBAL_ADMINS_HEADERS = ['Name', 'FirstName', 'LastName', 'Email', 'Role', 'Access', 'Disabled']
GLOBAL_ADMINS_INCLUDE = ['name', 'role', 'email', 'firstName', 'lastName', 'disabled']


def _portal_object_field(obj, key, default=''):
    if obj is None:
        return default
    if isinstance(obj, dict):
        val = obj.get(key, default)
        if isinstance(val, dict):
            for nest in ('val', 'value', '_value'):
                if nest in val:
                    val = val[nest]
                    break
        if val is None:
            return default
        return str(val).strip()
    val = getattr(obj, key, default)
    if val is None:
        return default
    return str(val).strip()


def _global_admin_role_labels(role_raw):
    text = str(role_raw or "").strip()
    norm = re.sub(r'[^a-z0-9]', '', text.lower())
    if norm in {'readwriteadmin', 'readwriteadministrator'} or 'readwrite' in norm:
        code = text or 'ReadWriteAdmin'
        return code, 'Read/Write Administrator', 'read/write'
    if norm in {'readonlyadmin', 'readonlyadministrator'} or ('readonly' in norm and 'admin' in norm):
        code = text or 'ReadOnlyAdmin'
        return code, 'Read Only Administrator', 'read-only'
    if norm == 'support' or 'supportadmin' in norm:
        code = text or 'Support'
        return code, 'Support Administrator', 'support'
    if 'compliance' in norm:
        code = text or 'ComplianceOfficer'
        return code, 'Compliance Officer', 'compliance'
    if norm == 'disabled':
        return text or 'Disabled', 'Disabled', 'disabled'
    if text:
        return text, text, text
    return '', '', 'unknown'


def _global_admin_record_to_row(rec):
    name = _portal_object_field(rec, 'name')
    if not name:
        return None
    role_raw = _portal_object_field(rec, 'role')
    role_code, access, _ = _global_admin_role_labels(role_raw)
    email = _portal_object_field(rec, 'email') or name
    return {
        'Name': name,
        'FirstName': _portal_object_field(rec, 'firstName'),
        'LastName': _portal_object_field(rec, 'lastName'),
        'Email': email,
        'Role': role_code,
        'Access': access,
        'Disabled': _portal_object_field(rec, 'disabled'),
    }


def _normalize_global_admin_rows(objs):
    rows = []
    for rec in objs or []:
        row = _global_admin_record_to_row(rec)
        if row:
            rows.append(row)
    rows.sort(key=lambda r: (str(r.get('Name') or '').lower()))
    return rows


def _get_global_administrators(admin):
    try:
        listed = _with_reauth(
            admin,
            lambda: list(admin.admins.list_admins(include=GLOBAL_ADMINS_INCLUDE)),
            retries=1,
            label="list_global_admins",
        )
        if listed:
            rows = _normalize_global_admin_rows(listed)
            if rows:
                logging.info("Global administrators: %s row(s) from SDK list_admins", len(rows))
                return rows
    except Exception as exc:
        logging.warning("Global administrators list_admins failed: %s", exc)

    for attempt in range(2):
        api_candidates = []
        core = getattr(admin, "_core", None)
        direct_api = getattr(admin, "api", None)
        if direct_api is not None:
            api_candidates.append(direct_api)
        if core is not None and getattr(core, "api", None) is not None:
            api_candidates.append(core.api)

        for api in api_candidates:
            raw_wrapper = getattr(api, "_session", None)
            raw_session = getattr(raw_wrapper, "session", None)
            raw_loop = getattr(raw_session, "_loop", None)
            baseurl = getattr(api, "baseurl", "").rstrip("/")
            if raw_session is not None and raw_loop is not None and baseurl:
                async def _fetch_admins_text():
                    async with raw_session.get(f"{baseurl}/administrators?format=jsonext", ssl=False) as response:
                        return await response.text()

                try:
                    payload = json.loads(raw_loop.run_until_complete(_fetch_admins_text()))
                    objs = _extract_query_objects(payload)
                    rows = _normalize_global_admin_rows(objs)
                    if rows:
                        logging.info("Global administrators: %s row(s) from raw API", len(rows))
                        return rows
                except Exception as exc:
                    logging.debug("Global administrators raw fetch failed: %s", exc)
                    if "Session expired" in str(exc) and attempt == 0 and _reauth(admin):
                        break

            for method_name in ("get", "raw_get"):
                method = getattr(api, method_name, None)
                if not callable(method):
                    continue
                try:
                    payload = method('/administrators?format=jsonext')
                    objs = _extract_query_objects(payload)
                    rows = _normalize_global_admin_rows(objs)
                    if rows:
                        logging.info("Global administrators: %s row(s) via %s", len(rows), method_name)
                        return rows
                except Exception as exc:
                    logging.debug("Global administrators fetch via %s failed: %s", method_name, exc)
                    if "Session expired" in str(exc) and attempt == 0 and _reauth(admin):
                        break

    logging.warning("Global administrators: no rows collected")
    return []


def write_global_admins_header(filename):
    with open(filename, mode='a', newline='', encoding='utf-8-sig') as f:
        w = csv.writer(f, dialect='excel', delimiter=',', quotechar='"', quoting=csv.QUOTE_MINIMAL)
        w.writerow(GLOBAL_ADMINS_HEADERS)


def write_global_admins(admin, filename):
    rows = _get_global_administrators(admin)
    with open(filename, mode='a', newline='', encoding='utf-8-sig') as f:
        w = csv.writer(f, dialect='excel', delimiter=',', quotechar='"', quoting=csv.QUOTE_MINIMAL)
        for row in rows:
            w.writerow([row.get(h, '') for h in GLOBAL_ADMINS_HEADERS])
    logging.info("Wrote global administrators CSV to %s (%s rows)", filename, len(rows))


def run_global_admins(admin, filename):
    logging.info('Starting global administrators task')
    if os.path.exists(filename):
        logging.info('Appending to existing file.')
    else:
        write_global_admins_header(filename)
    try:
        write_global_admins(admin, filename)
    except Exception as e:
        logging.warning("An error occurred: " + str(e))
    logging.info('Finished global administrators task.')


def write_servers_header(filename):
    with open(filename, mode='a', newline='', encoding='utf-8-sig') as f:
        w = csv.writer(f, dialect='excel', delimiter=',', quotechar='"', quoting=csv.QUOTE_MINIMAL)
        w.writerow(['Name', 'Connected', 'IsApplicationServer', 'IsMainDB'])


_SERVERS_PG_SQL = [
    (
        "application_server",
        """
                select
                  bo.name as name,
                  s.connected as connected,
                  coalesce(s.application_server, false) as is_application,
                  coalesce(s.main_db, false) as main_db
                from servers s
                join base_objects bo on bo.uid = s.uid
                where coalesce(bo.is_deleted, false) = false
                order by bo.name
                """,
    ),
    (
        "compact",
        """
                select
                  bo.name as name,
                  s.connected as connected,
                  coalesce(s.main_db, false) as main_db
                from servers s
                join base_objects bo on bo.uid = s.uid
                where coalesce(bo.is_deleted, false) = false
                order by bo.name
                """,
    ),
]


def _get_servers_from_postgres():
    pg_host = str(os.environ.get("LOCAL_PGHOST") or os.environ.get("PGHOST") or "").strip()
    pg_port = str(os.environ.get("LOCAL_PGPORT") or os.environ.get("PGPORT") or "5432").strip() or "5432"
    pg_database = str(os.environ.get("PGDATABASE") or "postgres").strip() or "postgres"
    pg_user = str(os.environ.get("PGUSER") or "postgres").strip() or "postgres"
    pg_password = str(os.environ.get("PGPASSWORD") or "").strip()
    if not pg_host or not pg_password:
        return []

    conn = None
    last_error = None
    try:
        conn = psycopg2.connect(
            host=pg_host,
            port=pg_port,
            dbname=pg_database,
            user=pg_user,
            password=pg_password,
            sslmode=os.environ.get("PG_SSLMODE") or os.environ.get("PGSSLMODE") or "disable",
            connect_timeout=10,
        )
        for label, sql in _SERVERS_PG_SQL:
            try:
                with conn.cursor() as cur:
                    cur.execute(sql)
                    rows = cur.fetchall()
                if not rows:
                    if label == "application_server":
                        continue
                    logging.info("Portal servers: Postgres (%s) returned 0 rows", label)
                    return []
                out = []
                for row in rows:
                    if len(row) >= 4:
                        out.append((row[0], row[1], row[2], row[3]))
                    else:
                        out.append((row[0], row[1], "", row[2]))
                logging.info(
                    "Portal servers: %s row(s) from Postgres (%s on %s:%s)",
                    len(out),
                    label,
                    pg_host,
                    pg_port,
                )
                return out
            except Exception as exc:
                last_error = exc
                logging.warning("Portal servers Postgres query %s failed: %s", label, exc)
                try:
                    conn.rollback()
                except Exception:
                    pass
        if last_error is not None:
            logging.warning("Portal servers Postgres: all queries failed; last error: %s", last_error)
        return []
    except Exception as exc:
        logging.warning("Portal servers Postgres connect failed (%s:%s): %s", pg_host, pg_port, exc)
        return []
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass


def write_servers(self, filename):
    logging.info("Collecting Portal servers...")
    pg_rows = _get_servers_from_postgres()
    with open(filename, mode='a', newline='', encoding='utf-8-sig') as f:
        w = csv.writer(f, dialect='excel', delimiter=',', quotechar='"', quoting=csv.QUOTE_MINIMAL)
        if pg_rows:
            for name, connected, is_app, main_db in pg_rows:
                w.writerow([name, connected, is_app, main_db])
            logging.info("Wrote servers CSV to %s (%s rows from Postgres)", filename, len(pg_rows))
            return

        logging.info("Portal servers catalog empty/unavailable; trying Global Admin API...")
        _browse_global_admin_safe(self)
        servers = self.servers.list_servers(include=SERVER_FIELDS)
        for s in servers:
            w.writerow([
                getattr(s, 'name', ''),
                getattr(s, 'connected', ''),
                getattr(s, 'isApplicationServer', ''),
                getattr(s, 'mainDB', ''),
            ])
    logging.info("Wrote servers CSV to %s", filename)


def run_servers(self, filename):
    logging.info('Starting servers task')
    if os.path.exists(filename):
        logging.info('Appending to existing file.')
    else:
        write_servers_header(filename)
    try:
        write_servers(self, filename)
    except Exception as e:
        logging.warning("An error occurred: " + str(e))
    logging.info('Finished servers task.')


# -------------------- Storage Nodes (Buckets) CSV --------------------
BUCKET_FIELDS = ['name', 'bucket', 'readOnly', 'dedicatedTo']  # 'direct' is fetched per-bucket with get()

# Map SDK bucket classes to friendly provider names
BUCKET_CLASS_MAP = {
    'AmazonS3': 'Amazon S3',
    'AzureBlob': 'Azure Blob',
    'GenericS3': 'S3-Compatible',
    'Wasabi': 'Wasabi',
    'NetAppStorageGRID': 'StorageGRID',
    'Google': 'Google Cloud Storage',
    'ICOS': 'IBM COS',
    'HTTPBucket': 'HTTP',
    'FileSystem': 'Local Filesystem',
}

LOCATION_STORAGE_MAP = {
    'S3': 'Amazon S3',
    'AmazonS3': 'Amazon S3',
    'Azure': 'Azure Blob',
    'AzureBlob': 'Azure Blob',
    'FS': 'Local Filesystem',
    'WasabiS3': 'Wasabi',
    'ScalityS3': 'Scality S3',
    'Scality': 'Scality S3',
    'Wasabi': 'Wasabi',
    'Google': 'Google Cloud Storage',
    'ICOS': 'IBM COS',
    'HTTP': 'HTTP',
    'FileSystem': 'Local Filesystem',
    'LocalFilesystem': 'Local Filesystem',
}

def _obj_get(obj, name, default=""):
    if isinstance(obj, dict):
        value = obj.get(name, default)
    else:
        value = getattr(obj, name, default)
    return default if value is None else value

def _extract_query_objects(payload):
    if payload is None:
        return []
    if isinstance(payload, str):
        try:
            payload = json.loads(payload)
        except Exception:
            return []
    if isinstance(payload, dict):
        qr = payload.get("queryResult")
        if isinstance(qr, dict):
            objs = qr.get("objects")
            if isinstance(objs, list):
                return objs
        objs = payload.get("objects")
        return objs if isinstance(objs, list) else []
    objs = getattr(payload, "objects", None)
    if isinstance(objs, list):
        return objs
    if hasattr(objs, "__iter__") and not isinstance(objs, (str, bytes)):
        return list(objs)
    if isinstance(payload, list):
        return payload
    return []

def _parse_portal_name(ref):
    ref = str(ref or "").strip()
    if not ref:
        return ""
    return ref.rstrip("/").split("/")[-1]

def _resolve_location_driver(location):
    storage = str(_obj_get(location, "storage", "") or "")
    if storage:
        return LOCATION_STORAGE_MAP.get(storage, storage)
    clsname = type(location).__name__
    if clsname and clsname not in ("dict",):
        return LOCATION_STORAGE_MAP.get(clsname, clsname)
    return ""

def _storage_locations_rows_to_dicts(rows):
    return [
        {
            "name": row[0],
            "storage": row[1],
            "bucket": row[2],
            "readOnly": row[3],
            "directUpload": row[4],
            "dedicatedPortal": row[5],
        }
        for row in rows
    ]


_STORAGE_LOCATIONS_PG_SQL = [
    (
        "full",
        """
                select
                  bo_loc.name as name,
                  l.storage as storage,
                  l.bucket as bucket,
                  l.readonly as "readOnly",
                  l.is_direct_upload as "directUpload",
                  coalesce(bo_portal.name, '') as dedicated_portal_name
                from locations l
                join base_objects bo_loc
                  on bo_loc.uid = l.uid
                left join base_objects bo_portal
                  on bo_portal.uid = l.dedicated_portal_id
                where coalesce(bo_loc.is_deleted, false) = false
                order by bo_loc.name
                """,
    ),
    (
        "compact",
        """
                select
                  bo_loc.name as name,
                  l.storage as storage,
                  l.bucket as bucket,
                  l.readonly as "readOnly",
                  false as "directUpload",
                  '' as dedicated_portal_name
                from locations l
                join base_objects bo_loc
                  on bo_loc.uid = l.uid
                where coalesce(bo_loc.is_deleted, false) = false
                order by bo_loc.name
                """,
    ),
]


def _get_storage_locations_from_postgres():
    pg_host = str(os.environ.get("LOCAL_PGHOST") or os.environ.get("PGHOST") or "").strip()
    pg_port = str(os.environ.get("LOCAL_PGPORT") or os.environ.get("PGPORT") or "5432").strip() or "5432"
    pg_database = str(os.environ.get("PGDATABASE") or "postgres").strip() or "postgres"
    pg_user = str(os.environ.get("PGUSER") or "postgres").strip() or "postgres"
    pg_password = str(os.environ.get("PGPASSWORD") or "").strip()

    if not pg_host or not pg_password:
        logging.warning(
            "Storage locations Postgres skipped (host=%s, password set=%s)",
            pg_host or "(empty)",
            bool(pg_password),
        )
        return []

    conn = None
    last_error = None
    try:
        conn = psycopg2.connect(
            host=pg_host,
            port=pg_port,
            dbname=pg_database,
            user=pg_user,
            password=pg_password,
            sslmode=os.environ.get("PG_SSLMODE") or os.environ.get("PGSSLMODE") or "disable",
            connect_timeout=10,
        )
        for label, sql in _STORAGE_LOCATIONS_PG_SQL:
            try:
                with conn.cursor() as cur:
                    cur.execute(sql)
                    rows = cur.fetchall()
                if rows:
                    logging.info(
                        "Storage locations: %s row(s) from Postgres (%s on %s:%s)",
                        len(rows),
                        label,
                        pg_host,
                        pg_port,
                    )
                    return _storage_locations_rows_to_dicts(rows)
                if label == "full":
                    logging.info("Storage locations: Postgres (%s) returned 0 rows", label)
                    return []
            except Exception as exc:
                last_error = exc
                logging.warning("Storage locations Postgres query %s failed: %s", label, exc)
                try:
                    conn.rollback()
                except Exception:
                    pass
        if last_error is not None:
            logging.warning("Storage locations Postgres: all queries failed; last error: %s", last_error)
        return []
    except Exception as exc:
        logging.warning("Storage locations Postgres connect failed (%s:%s): %s", pg_host, pg_port, exc)
        return []
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass

def _get_storage_locations(admin):
    pg_locations = _get_storage_locations_from_postgres()
    if pg_locations:
        return pg_locations

    for attempt in range(2):
        api_candidates = []
        core = getattr(admin, "_core", None)
        direct_api = getattr(admin, "api", None)
        if direct_api is not None:
            api_candidates.append(direct_api)
        if core is not None and getattr(core, "api", None) is not None:
            api_candidates.append(core.api)

        for api in api_candidates:
            raw_wrapper = getattr(api, "_session", None)
            raw_session = getattr(raw_wrapper, "session", None)
            raw_loop = getattr(raw_session, "_loop", None)
            baseurl = getattr(api, "baseurl", "").rstrip("/")
            if raw_session is not None and raw_loop is not None and baseurl:
                async def _fetch_locations_text():
                    async with raw_session.get(f"{baseurl}/locations?format=jsonext", ssl=False) as response:
                        return await response.text()

                try:
                    payload = json.loads(raw_loop.run_until_complete(_fetch_locations_text()))
                    objs = _extract_query_objects(payload)
                    if objs:
                        return objs
                except Exception as exc:
                    logging.debug("Storage locations fetch via raw session failed: %s", exc)
                    if "Session expired" in str(exc) and attempt == 0 and _reauth(admin):
                        try:
                            admin.portals.browse_global_admin()
                        except Exception:
                            pass
                        break

            for method_name in ("get", "raw_get"):
                method = getattr(api, method_name, None)
                if not callable(method):
                    continue
                try:
                    payload = method('/locations?format=jsonext')
                    objs = _extract_query_objects(payload)
                    if objs:
                        return objs
                except Exception as exc:
                    logging.debug("Storage locations fetch via %s.%s failed: %s", type(api).__name__, method_name, exc)
                    if "Session expired" in str(exc) and attempt == 0 and _reauth(admin):
                        try:
                            admin.portals.browse_global_admin()
                        except Exception:
                            pass
                        break
    return []

def resolve_bucket_driver(admin, name, bucket_value):
    """
    Return a human-friendly driver/vendor for a storage node.
    - If SDK returns a typed object for bucket → map its class name.
    - If SDK returns a plain str → classify by value:
        * startswith('/') → Local Filesystem
        * otherwise → Amazon S3 (default for your setup)
    """
    try:
        full = _with_reauth(admin, lambda: admin.buckets.get(name, include=['bucket']), retries=1, label=f"bucket_get_driver:{name}")
        clsname = type(getattr(full, 'bucket', None)).__name__
    except Exception:
        clsname = None

    if clsname and clsname not in ('NoneType', 'str'):
        return BUCKET_CLASS_MAP.get(clsname, clsname)

    b = (bucket_value or '')
    if isinstance(b, str) and b.startswith('/'):
        return 'Local Filesystem'
    return 'Amazon S3'

def _collect_bucket_rows(admin):
    rows = []
    try:
        buckets = _with_reauth(admin, lambda: list(admin.buckets.list_buckets(include=BUCKET_FIELDS)), retries=1, label="list_buckets")
    except Exception as exc:
        logging.warning("Bucket fallback list failed: %s", exc)
        return rows

    for b in buckets:
        name = getattr(b, 'name', '')
        bucket_value = getattr(b, 'bucket', '')
        read_only = getattr(b, 'readOnly', '')
        dedicated_to = getattr(b, 'dedicatedTo', '')
        driver = resolve_bucket_driver(admin, name, bucket_value)
        direct = ''
        try:
            full = _with_reauth(admin, lambda: admin.buckets.get(name, include=['bucket', 'direct']), retries=1, label=f"bucket_get_detail:{name}")
            direct = getattr(full, 'direct', '')
        except Exception as exc:
            logging.warning("Bucket detail lookup failed for %s: %s", name or '?', exc)
        rows.append([
            name,
            driver,
            bucket_value,
            read_only,
            dedicated_to,
            direct,
        ])
    return rows


def write_buckets_header(filename):
    with open(filename, mode='a', newline='', encoding='utf-8-sig') as f:
        w = csv.writer(f, dialect='excel', delimiter=',', quotechar='"', quoting=csv.QUOTE_MINIMAL)
        w.writerow(['Name', 'Driver', 'Bucket', 'ReadOnly', 'DedicatedTo', 'DirectIO'])


def write_buckets(self, filename):
    logging.info("Collecting Storage Nodes (Buckets)...")
    locations = _get_storage_locations(self)
    if not locations:
        _with_reauth(self, lambda: self.portals.browse_global_admin(), retries=1, label="browse_global_admin_storage")
        locations = _get_storage_locations(self)

    with open(filename, mode='a', newline='', encoding='utf-8-sig') as f:
        w = csv.writer(f, dialect='excel', delimiter=',', quotechar='"', quoting=csv.QUOTE_MINIMAL)
        if locations:
            for loc in locations:
                w.writerow([
                    _obj_get(loc, 'name', ''),
                    _resolve_location_driver(loc),
                    _obj_get(loc, 'bucket', ''),
                    _obj_get(loc, 'readOnly', ''),
                    _parse_portal_name(_obj_get(loc, 'dedicatedPortal', '')),
                    _obj_get(loc, 'directUpload', ''),
                ])
        else:
            # Fallback for environments where the richer locations endpoint is unavailable.
            for row in _collect_bucket_rows(self):
                w.writerow(row)
    logging.info("Wrote storage nodes CSV to %s", filename)


def run_buckets(self, filename):
    logging.info('Starting storage nodes (buckets) task')
    if os.path.exists(filename):
        logging.info('Appending to existing file.')
    else:
        write_buckets_header(filename)
    try:
        write_buckets(self, filename)
    except Exception as e:
        logging.warning("An error occurred: " + str(e))
    logging.info('Finished storage nodes task.')


# -------------------- Unified "infra" CSV (servers + buckets) --------------------
INFRA_HEADER = ['Type', 'Name', 'Connected', 'IsApplicationServer', 'IsMainDB', 'Driver', 'Bucket', 'ReadOnly', 'DedicatedTo', 'DirectIO']


def write_infra_header(filename):
    with open(filename, mode='a', newline='', encoding='utf-8-sig') as f:
        w = csv.writer(f, dialect='excel', delimiter=',', quotechar='"', quoting=csv.QUOTE_MINIMAL)
        w.writerow(INFRA_HEADER)


def append_servers_to_infra(self, filename):
    self.portals.browse_global_admin()
    servers = self.servers.list_servers(include=SERVER_FIELDS)
    with open(filename, mode='a', newline='', encoding='utf-8-sig') as f:
        w = csv.writer(f, dialect='excel', delimiter=',', quotechar='"', quoting=csv.QUOTE_MINIMAL)
        for s in servers:
            w.writerow([
                'Server',
                getattr(s, 'name', ''),
                getattr(s, 'connected', ''),
                getattr(s, 'isApplicationServer', ''),
                getattr(s, 'mainDB', ''),
                '', '', '', '', ''  # bucket fields empty
            ])


def append_buckets_to_infra(self, filename):
    _with_reauth(self, lambda: self.portals.browse_global_admin(), retries=1, label="browse_global_admin_infra_storage")
    with open(filename, mode='a', newline='', encoding='utf-8-sig') as f:
        w = csv.writer(f, dialect='excel', delimiter=',', quotechar='"', quoting=csv.QUOTE_MINIMAL)
        locations = _get_storage_locations(self)
        if locations:
            for loc in locations:
                w.writerow([
                    'StorageNode',
                    _obj_get(loc, 'name', ''),
                    '', '', '',  # server columns empty
                    _resolve_location_driver(loc),
                    _obj_get(loc, 'bucket', ''),
                    _obj_get(loc, 'readOnly', ''),
                    _parse_portal_name(_obj_get(loc, 'dedicatedPortal', '')),
                    _obj_get(loc, 'directUpload', ''),
                ])
        else:
            for row in _collect_bucket_rows(self):
                w.writerow([
                    'StorageNode',
                    row[0],
                    '', '', '',  # server columns empty
                    row[1],
                    row[2],
                    row[3],
                    row[4],
                    row[5],
                ])


def run_infra(self, filename):
    logging.info('Starting infra task (servers + storage nodes)')
    if os.path.exists(filename):
        logging.info('Appending to existing file.')
    else:
        write_infra_header(filename)
    try:
        append_servers_to_infra(self, filename)
        append_buckets_to_infra(self, filename)
    except Exception as e:
        logging.warning("An error occurred: " + str(e))
    logging.info('Finished infra task.')


# -------------------- Server Tasks CSV --------------------
# Exports background tasks per server using admin.servers.tasks.background(<server_name>)
TASKS_HEADER = ['ServerName', 'TaskName', 'Enabled', 'State', 'LastRun', 'NextRun']

def write_tasks_header(filename):
    with open(filename, mode='a', newline='', encoding='utf-8-sig') as f:
        w = csv.writer(f, dialect='excel', delimiter=',', quotechar='"', quoting=csv.QUOTE_MINIMAL)
        w.writerow(TASKS_HEADER)


def write_server_tasks(self, filename, servers_filter=None):
    """
    Collect background tasks for each server and write ONLY 'running' tasks to CSV.

    Columns:
      ServerName, TaskName, Enabled, State, StartTime, EndTime, ElapsedSeconds, Message, TaskID
    """
    import csv
    import logging
    from datetime import datetime, timezone

    # --- tiny helpers (local so this is fully drop-in) ---
    def _g(obj, *names, default=""):
        """Return the first existing non-None attribute from names."""
        for n in names:
            if hasattr(obj, n):
                v = getattr(obj, n)
                if v is not None:
                    return v
        return default

    def _to_iso(v):
        """Normalize timestamps to ISO8601 string when possible."""
        if not v:
            return ""
        if isinstance(v, str):
            return v
        if isinstance(v, datetime):
            if v.tzinfo is None:
                v = v.replace(tzinfo=timezone.utc)
            return v.isoformat()
        try:
            return str(v)
        except Exception:
            return ""
    # -----------------------------------------------------

    logging.info("Collecting background tasks for each server (ONLY running)...")

    # Ensure we're in GA context if applicable
    try:
        self.portals.browse_global_admin()
    except Exception as e:
        logging.warning("browse_global_admin failed (continuing): %s", e)

    # Header (overwrite file)
    with open(filename, mode='w', newline='', encoding='utf-8-sig') as f:
        csv.writer(f, dialect='excel', delimiter=',', quotechar='"', quoting=csv.QUOTE_MINIMAL).writerow([
            'ServerName', 'TaskName', 'Enabled', 'State',
            'StartTime', 'EndTime', 'ElapsedSeconds', 'Message', 'TaskID'
        ])

    # Which servers to include
    try:
        servers = self.servers.list_servers(include=['name'])
    except Exception as e:
        logging.error("Could not list servers: %s", e)
        return

    if servers_filter:
        wanted = set(servers_filter)
        servers = [s for s in servers if getattr(s, 'name', None) in wanted]

    # Append rows
    with open(filename, mode='a', newline='', encoding='utf-8-sig') as f:
        w = csv.writer(f, dialect='excel', delimiter=',', quotechar='"', quoting=csv.QUOTE_MINIMAL)

        for s in servers:
            server_name = getattr(s, 'name', '') or ''
            if not server_name:
                continue

            try:
                tasks = self.servers.tasks.background(server_name)
            except Exception as e:
                logging.warning("Could not fetch tasks for server %s: %s", server_name, e)
                continue

            for t in tasks or []:
                # Map real attributes the SDK exposes (snake_case)
                name      = _g(t, 'name', 'taskName')
                enabled   = _g(t, 'enabled', 'isEnabled', 'active')
                state_raw = _g(t, 'status', 'state')  # UI label "State"; SDK returns 'status'
                state     = (str(state_raw) or "").strip().lower()

                # === OPTION A: keep ONLY running tasks ===
                # Add more active labels if you ever observe them (e.g., 'in_progress')
                if state != 'running':
                    continue

                start     = _g(t, 'start_time', 'startedAt')
                end       = _g(t, 'end_time', 'finishedAt')
                elapsed   = _g(t, 'elapsed_time', 'elapsed', 'duration', default="")
                message   = _g(t, 'message')
                task_id   = _g(t, 'id')

                start_iso = _to_iso(start)
                end_iso   = _to_iso(end)
                if isinstance(elapsed, (int, float)):
                    elapsed_s = str(int(elapsed))
                else:
                    elapsed_s = str(elapsed) if elapsed not in (None, "") else ""

                w.writerow([
                    server_name,
                    name,
                    enabled,
                    state_raw,
                    start_iso,
                    end_iso,
                    elapsed_s,
                    message,
                    task_id,
                ])

    logging.info("Wrote server tasks CSV to %s", filename)



def run_server_tasks(self, filename):
    logging.info('Starting server tasks collection')
    if os.path.exists(filename):
        logging.info('Appending to existing file.')
    else:
        write_tasks_header(filename)
    try:
        write_server_tasks(self, filename)
    except Exception as e:
        logging.warning("An error occurred: " + str(e))
    logging.info('Finished server tasks collection.')


# -------------------- Runner --------------------
def env_bool(name, default=False):
    value = os.environ.get(name)
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "y", "on"}


def configure_ctera_tls(verify_ssl):
    if verify_ssl:
        return
    cterasdk.settings.core.syn.settings.connector.ssl = False
    try:
        cterasdk.settings.edge.syn.settings.connector.ssl = False
    except AttributeError:
        pass


def _portal_prelogin_opener(verify_ssl=False):
    import http.cookiejar
    import ssl
    import urllib.request

    jar = http.cookiejar.CookieJar()
    handlers = [urllib.request.HTTPCookieProcessor(jar)]
    if not verify_ssl:
        handlers.insert(0, urllib.request.HTTPSHandler(context=ssl._create_unverified_context()))
    return urllib.request.build_opener(*handlers), jar


def _logout_urllib_session(opener, base):
    """Close a form-login session that will not be kept."""
    if opener is None or not base:
        return
    _final, code, _headers = _portal_http_get(opener, f"{base}logout")
    logging.info("Logged out abandoned portal form session (HTTP %s).", code)


def _portal_http_get(opener, url):
    import urllib.error

    try:
        with opener.open(url, timeout=30) as resp:
            return getattr(resp, "geturl", lambda: url)(), getattr(resp, "status", 200), resp.headers
    except urllib.error.HTTPError as e:
        return getattr(e, "url", url), e.code, e.headers
    except Exception as e:
        logging.debug("Pre-login GET %s failed: %s", url, e)
        return None, None, None


def _portal_post_consent(opener, consent_url):
    import urllib.error
    import urllib.request

    req = urllib.request.Request(
        consent_url,
        data=b"",
        method="POST",
        headers={
            "Accept": "application/json, text/plain, */*",
            "Content-Type": "text/xml; charset=UTF-8",
        },
    )
    try:
        with opener.open(req, timeout=30) as resp:
            return getattr(resp, "status", 200), resp.headers
    except urllib.error.HTTPError as e:
        return e.code, e.headers
    except Exception as e:
        logging.debug("Consent POST failed: %s", e)
        return None, None


def accept_portal_consent(sess, verify_ssl=False, opener=None, jar=None):
    """Reach local-login mode: /admin/bypass + ACCEPT until login.html?bypass=true.

    Returns (opener, jar, base_url) for a follow-on j_security_check login.
    """
    context_name = getattr(sess, "context", None) or "admin"
    host = sess.host()
    base = f"https://{host}/{context_name.strip('/')}/"
    consent_url = f"{base}public/consent?format=jsonext"
    entry_url = f"{base}bypass" if context_name == "admin" else f"{base}login.html"

    if opener is None or jar is None:
        opener, jar = _portal_prelogin_opener(verify_ssl=verify_ssl)

    logging.info("Opening local-login entry page %s ...", entry_url)
    _portal_http_get(opener, entry_url)

    for attempt in range(1, 6):
        logging.info("Accepting portal consent (attempt %s/5) ...", attempt)
        code, _headers = _portal_post_consent(opener, consent_url)
        if code in (404, 405, 501):
            logging.debug("Consent endpoint not present (HTTP %s); continuing without it.", code)
            break
        if code is not None and code < 400:
            logging.info("Consent ACCEPT returned HTTP %s.", code)
        elif code is not None:
            logging.info("Consent ACCEPT returned HTTP %s; retrying.", code)
        final_url, _status, _ = _portal_http_get(opener, entry_url)
        if final_url and "bypass=true" in final_url:
            logging.info("Local login page ready: %s", final_url)
            break
        if final_url and "consent=true" in final_url:
            logging.info("Still on consent page; accepting again.")

    try:
        cookies = {c.name: c.value for c in jar}
        if cookies:
            sess.default.cookie_jar.update_cookies(cookies, sess.default.baseurl)
    except Exception as e:
        logging.debug("Could not copy pre-login cookies into SDK session: %s", e)

    return opener, jar, base


def _local_security_check_login(opener, jar, base, username, password):
    """Browser admin form posts to action=\"j_security_check\" (not j_spring / api/login)."""
    import urllib.error
    import urllib.parse
    import urllib.request

    url = f"{base}j_security_check"
    body = urllib.parse.urlencode({"j_username": username, "j_password": password}).encode()
    req = urllib.request.Request(
        url,
        data=body,
        method="POST",
        headers={
            "Content-Type": "application/x-www-form-urlencoded",
            "Referer": f"{base}login.html?bypass=true",
        },
    )
    try:
        with opener.open(req, timeout=30) as resp:
            return getattr(resp, "geturl", lambda: url)(), getattr(resp, "status", 200), resp.headers
    except urllib.error.HTTPError as e:
        return getattr(e, "url", url), e.code, e.headers
    except Exception as e:
        logging.warning("j_security_check failed: %s", e)
        return None, None, None


def _drop_sdk_jsession(sess):
    """Remove a dead JSESSIONID left by a failed set_session_id before SDK login."""
    jar = getattr(getattr(sess, "default", None), "cookie_jar", None)
    cookies = getattr(jar, "_cookies", None)
    if not isinstance(cookies, dict):
        return
    for domain_cookies in cookies.values():
        if isinstance(domain_cookies, dict):
            domain_cookies.pop("JSESSIONID", None)


def _sdk_login_fresh(sess, username, password):
    """Log in with the SDK only and prime x-ctera-token from that same session."""
    _drop_sdk_jsession(sess)
    sess._featherdash_ctera_token = None
    sess._featherdash_opener = None
    sess._featherdash_skip_urllib_token = True
    sess._featherdash_sdk_login_only = True
    sess.login(username, password)
    if _ensure_ctera_admin_token(sess):
        _patch_sdk_http_token(sess)
        logging.info("Primed x-ctera-token from the SDK login session.")
    else:
        logging.warning("SDK login succeeded but x-ctera-token was not primed from that session.")


def _apply_jar_session_to_sdk(sess, jar):
    """Attach urllib JSESSIONID to the SDK and start the CTERA session (skips /api/login)."""
    cookies = {c.name: c.value for c in jar}
    jsession = cookies.get("JSESSIONID")
    if not jsession:
        raise RuntimeError("No JSESSIONID after local form login")
    sess.default.cookie_jar.update_cookies(cookies, sess.default.baseurl)
    # Prefer SDK helper when present; it also starts the session object.
    if hasattr(sess, "set_session_id"):
        sess.set_session_id(jsession)
        logging.info("Authenticated via j_security_check (set_session_id).")
        return
    try:
        sess.session().start_session(sess)
    except (AttributeError, TypeError) as exc:
        # Some SDK builds fail here with "'NoneType' object has no attribute 'role'" even when
        # JSESSIONID is valid after j_security_check; cookie session is enough for API calls.
        if "role" not in str(exc).lower():
            raise
        logging.info("SDK start_session skipped (%s); continuing with JSESSIONID cookies.", exc)
    logging.info("Authenticated via j_security_check (JSESSIONID applied to SDK).")


def portal_login(sess, username, password, verify_ssl=False):
    """SAML bypass + consent + local j_security_check, then bind session into cterasdk.

    On SAML portals, /admin/api/login (SDK default) often returns 403 even with a valid
    local GA password. The admin UI posts to j_security_check after /admin/bypass.
    """
    if getattr(sess, "_featherdash_sdk_login_only", False) and not _filer_jsonext_force_enabled():
        logging.info("SDK-only re-login; not opening another j_security_check session.")
        _sdk_login_fresh(sess, username, password)
        return

    opener, jar, base = accept_portal_consent(sess, verify_ssl=verify_ssl)
    sess._featherdash_opener = opener
    sess._featherdash_jar = jar
    sess._featherdash_base = base
    sess._featherdash_ctera_token = None

    final_url, code, headers = _local_security_check_login(opener, jar, base, username, password)
    logging.info("j_security_check -> HTTP %s final=%s", code, final_url)

    # Some portals bounce once more through consent after credentials.
    loc = ""
    if headers:
        try:
            loc = headers.get("Location") or headers.get("location") or ""
        except Exception:
            loc = ""
    if (final_url and "consent=true" in str(final_url)) or ("consent=true" in str(loc)):
        logging.info("Post-login consent gate; accepting again ...")
        _portal_post_consent(opener, f"{base}public/consent?format=jsonext")
        _portal_http_get(opener, f"{base}bypass")
        final_url, code, headers = _local_security_check_login(opener, jar, base, username, password)
        logging.info("j_security_check retry -> HTTP %s final=%s", code, final_url)

    _abort_if_max_sessions(final_url)

    try:
        _apply_jar_session_to_sdk(sess, jar)
        # React admin (global.use.*, etc.) requires x-ctera-token on devicecmd/CLI — same as the UI.
        _ensure_jsonext_admin_session(sess)
        return
    except Exception as bind_exc:
        # Lab/React-admin only: token+jsonext without SDK bind. Production portals (KBRA, Eaton, …)
        # need a full SDK session for devicecmd/CLI — always fall through to sess.login() below.
        if _filer_jsonext_force_enabled():
            cookies = {c.name: c.value for c in jar}
            if cookies.get("JSESSIONID"):
                logging.info(
                    "Continuing jsonext login with JSESSIONID after bind issue (%s).",
                    bind_exc,
                )
                try:
                    sess.default.cookie_jar.update_cookies(cookies, sess.default.baseurl)
                except Exception:
                    pass
                if hasattr(sess, "set_session_id"):
                    try:
                        sess.set_session_id(cookies["JSESSIONID"])
                    except Exception:
                        pass
                _ensure_jsonext_admin_session(sess)
                if getattr(sess, "_featherdash_ctera_token", None):
                    return
        logging.info(
            "Could not bind j_security_check session (%s); logging that session out and using SDK login only.",
            bind_exc,
        )
        _logout_urllib_session(opener, base)
        try:
            _sdk_login_fresh(sess, username, password)
        except Exception as first_exc:
            _abort_if_max_sessions(first_exc)
            logging.info("SDK login failed (%s); re-accepting consent and retrying once.", first_exc)
            accept_portal_consent(sess, verify_ssl=verify_ssl, opener=opener, jar=jar)
            try:
                _sdk_login_fresh(sess, username, password)
            except Exception as second_exc:
                _abort_if_max_sessions(second_exc)
                raise
        return


def safe_attr(obj, path, default='N/A'):
    current = obj
    for part in path.split('.'):
        try:
            current = getattr(current, part)
        except (AttributeError, TypeError):
            return default
        if current is None:
            return default
    return current


def first_scalar(value, default=''):
    if value is None:
        return default
    if isinstance(value, (list, tuple)):
        return str(value[0]) if value else default
    text = str(value).strip()
    if text.startswith("[") and text.endswith("]"):
        try:
            parsed = ast.literal_eval(text)
            if isinstance(parsed, (list, tuple)):
                return str(parsed[0]) if parsed else default
        except Exception:
            pass
    return text


def main():
    ap = argparse.ArgumentParser(description="Collect CTERA portal data into CTERA Monitoring Dashboard CSV files")
    ap.add_argument("-H", "--host", required=True, help="Portal hostname (you can include :port, e.g. myportal8a.ctera.me:8443)")
    ap.add_argument("-u", "--user", required=True, help="Username")
    ap.add_argument("-p", "--password", required=True, help="Password")
    ap.add_argument("-t", "--tenant", help="Tenant name (required when using --global-admin if you want a single tenant)")
    ap.add_argument("--global-admin", action="store_true", help="Use GlobalAdmin session (default is tenant user via ServicesPortal)")
    ap.add_argument("--all-tenants", action="store_true", help="Scan across all tenants (Global Admin only; filers mode)")
    ap.add_argument("-o", "--outfile", default="output.csv", help="Output CSV file")
    ap.add_argument("--mode", choices=["filers", "servers", "storage", "infra", "tasks", "certificate", "global_admins"], default="filers", help="What to export to CSV")
    ap.add_argument("--ensure-remote", action="store_true", help="Open remote access for each filer before collection (filers mode)")
    ap.add_argument("--verify-ssl", action="store_true", default=env_bool("CTERA_VERIFY_SSL", False), help="Verify CTERA portal TLS certificates. Default is disabled for internal/self-signed portals.")
    ap.add_argument("-v", "--verbose", action="store_true", help="Verbose logging")
    args = ap.parse_args()

    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO, format="%(levelname)s %(message)s")
    configure_ctera_tls(args.verify_ssl)

    # If user didn't customize outfile and selected tasks, default to tasks.csv for convenience
    if args.mode == "tasks" and args.outfile == "output.csv":
        args.outfile = "tasks.csv"

    if args.mode == "certificate":
        class _TlsOnly:
            pass

        probe = _TlsOnly()
        probe._featherdash_tls_host = args.host
        run_certificate(probe, args.outfile)
        return

    Session = GlobalAdmin if args.global_admin else ServicesPortal
    sess = Session(args.host)
    try:
        _ensure_asyncio_event_loop()
        portal_login(sess, args.user, args.password, verify_ssl=args.verify_ssl)
        sess._featherdash_user = args.user
        sess._featherdash_password = args.password
        sess._featherdash_global_admin = args.global_admin
        sess._featherdash_tls_host = args.host
        sess._featherdash_verify_ssl = bool(args.verify_ssl)

        if args.mode == "filers":
            if (
                args.global_admin
                and args.all_tenants
                and not _filer_jsonext_force_enabled()
            ):
                _browse_global_admin_safe(sess)
            elif args.global_admin and args.tenant and not args.all_tenants:
                sess.portals.browse(args.tenant)
            if args.ensure_remote:
                flist = get_filers(sess, all_tenants=args.all_tenants, tenant=args.tenant)
                for f in (flist or []):
                    try:
                        f.remote_access()
                    except Exception as e:
                        logging.warning("Remote access failed for a filer: %s", e)
            run_filers(sess, args.outfile, args.all_tenants)

        elif args.mode == "servers":
            _browse_global_admin_safe(sess)
            run_servers(sess, args.outfile)

        elif args.mode == "storage":
            _browse_global_admin_safe(sess)
            run_buckets(sess, args.outfile)

        elif args.mode == "certificate":
            run_certificate(sess, args.outfile)

        elif args.mode == "global_admins":
            _browse_global_admin_safe(sess)
            run_global_admins(sess, args.outfile)

        elif args.mode == "infra":
            _browse_global_admin_safe(sess)
            run_infra(sess, args.outfile)

        else:  # tasks
            _browse_global_admin_safe(sess)
            run_server_tasks(sess, args.outfile)

    finally:
        try:
            sess.logout()
        except Exception:
            pass


if __name__ == "__main__":
    main()

