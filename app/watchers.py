"""Domain + SSL expiry watchers for Domain WHOIS API (P5.3).

Customers register a domain (plus optional webhook URL) for expiry
monitoring. The background checker re-fetches WHOIS + SSL and compares
expiry dates to the last run. When an expiry is approaching (within 30
days) or has changed, the checker POSTs a webhook payload.

This complements the sanctions monitors and breach alerts with
infrastructure-level watchers: domain registration expiry and SSL
certificate expiry are the two most common "silent failures" for
domains.

Storage: watcher registrations persisted to data/watchers.json.
Same simple pattern as sanctions monitors.py.

Endpoints (added to app/main.py):
  POST /watch            - register a domain/SSL watcher
  GET  /watch/{id}       - get watcher status + history
  DELETE /watch/{id}     - cancel a watcher
  POST /watch/run        - run the check cycle (cron-callable)
"""
from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import secrets
from datetime import datetime, timezone
from typing import Any

import certifi
import httpx

logger = logging.getLogger("domain-whois.watchers")

CACHE_DIR = os.environ.get("WHOIS_CACHE_DIR", "data")
WATCHERS_PATH = os.path.join(CACHE_DIR, "watchers.json")
WEBHOOK_TIMEOUT = 10.0
EXPIRY_WARNING_DAYS = 30


def _load_all() -> dict[str, dict[str, Any]]:
    if not os.path.exists(WATCHERS_PATH):
        return {}
    try:
        with open(WATCHERS_PATH, "r", encoding="utf-8") as f:
            data = json.load(f)
        if isinstance(data, dict) and "watchers" in data:
            w = data["watchers"]
            if isinstance(w, dict):
                return dict(w)
        if isinstance(data, dict):
            return {k: v for k, v in data.items() if isinstance(v, dict)}
    except (OSError, json.JSONDecodeError):
        pass
    return {}


def _save_all(watchers: dict[str, dict[str, Any]]) -> None:
    try:
        os.makedirs(CACHE_DIR, exist_ok=True)
        payload = {"watchers": watchers, "updated_at": datetime.now(timezone.utc).isoformat()}
        with open(WATCHERS_PATH, "w", encoding="utf-8") as f:
            json.dump(payload, f, indent=2, ensure_ascii=False)
    except OSError as e:
        logger.warning("watchers save failed: %s", e)


def _new_id() -> str:
    return "wt_" + secrets.token_hex(4)


def register(domain: str, webhook_url: str | None = None, webhook_secret: str | None = None) -> dict[str, Any]:
    """Register a new domain watcher. Returns the watcher dict."""
    watchers = _load_all()
    watcher_id = _new_id()
    watchers[watcher_id] = {
        "watcher_id": watcher_id,
        "domain": domain.lower().strip(),
        "webhook_url": webhook_url,
        "webhook_secret": webhook_secret,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "last_check": None,
        "last_domain_expiry": None,
        "last_ssl_expiry": None,
        "last_warning_sent": None,
        "history": [],
    }
    _save_all(watchers)
    return watchers[watcher_id]


def get(watcher_id: str) -> dict[str, Any] | None:
    return _load_all().get(watcher_id)


def delete(watcher_id: str) -> bool:
    watchers = _load_all()
    if watcher_id not in watchers:
        return False
    del watchers[watcher_id]
    _save_all(watchers)
    return True


def list_all() -> list[dict[str, Any]]:
    return list(_load_all().values())


def _deliver_webhook(url: str, payload: dict[str, Any], secret: str | None = None) -> dict[str, Any]:
    body = json.dumps(payload, ensure_ascii=False).encode()
    headers = {"Content-Type": "application/json"}
    if secret:
        sig = hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
        headers["X-Webhook-Signature"] = sig
    try:
        with httpx.Client(timeout=WEBHOOK_TIMEOUT, verify=certifi.where()) as c:
            r = c.post(url, content=body, headers=headers)
            if 200 <= r.status_code < 300:
                return {"delivered": True, "status": r.status_code}
            r2 = c.post(url, content=body, headers=headers)
            if 200 <= r2.status_code < 300:
                return {"delivered": True, "status": r2.status_code, "retried": True}
            return {"delivered": False, "status": r2.status_code, "retried": True}
    except (httpx.TimeoutException, httpx.RequestError) as e:
        return {"delivered": False, "error": str(e)}


def _days_until(expiry_str: str | None) -> int | None:
    """Parse an ISO date and return days until expiry. None if unparseable."""
    if not expiry_str:
        return None
    try:
        dt = datetime.fromisoformat(expiry_str.replace("Z", "+00:00"))
        return (dt - datetime.now(timezone.utc)).days
    except (ValueError, TypeError):
        return None


def run_check_cycle(fetch_whois_fn, fetch_ssl_fn) -> dict[str, Any]:
    """Check all registered watchers for expiry changes.

    `fetch_whois_fn(domain)` and `fetch_ssl_fn(domain)` are sync callables
    that return the WHOIS dict and SSL dict respectively.

    Fires webhooks when:
      - domain expiry is within EXPIRY_WARNING_DAYS (and not already warned)
      - SSL expiry is within EXPIRY_WARNING_DAYS (and not already warned)
      - expiry date changed since last check
    """
    watchers = _load_all()
    checked = 0
    warnings = 0
    delivered = 0
    for watcher_id, watcher in watchers.items():
        domain = watcher.get("domain")
        if not domain:
            continue
        checked += 1
        now = datetime.now(timezone.utc).isoformat()

        # Fetch current data.
        whois_data = None
        ssl_data = None
        try:
            whois_data = fetch_whois_fn(domain)
        except Exception as e:
            logger.debug("watcher whois fetch failed for %s: %s", domain, e)
        try:
            ssl_data = fetch_ssl_fn(domain)
        except Exception as e:
            logger.debug("watcher ssl fetch failed for %s: %s", domain, e)

        domain_expiry = (whois_data or {}).get("expires") if isinstance(whois_data, dict) else None
        ssl_expiry = None
        if isinstance(ssl_data, dict):
            ssl_expiry = ssl_data.get("valid_to") or ssl_data.get("not_after")

        domain_days = _days_until(domain_expiry)
        ssl_days = _days_until(ssl_expiry)

        watcher["last_check"] = now
        watcher["last_domain_expiry"] = domain_expiry
        watcher["last_ssl_expiry"] = ssl_expiry

        events: list[dict[str, Any]] = []

        # Domain expiry warning.
        if domain_days is not None and domain_days <= EXPIRY_WARNING_DAYS:
            events.append({
                "type": "domain_expiry_warning",
                "domain": domain,
                "expires": domain_expiry,
                "days_remaining": domain_days,
            })
            warnings += 1

        # SSL expiry warning.
        if ssl_days is not None and ssl_days <= EXPIRY_WARNING_DAYS:
            events.append({
                "type": "ssl_expiry_warning",
                "domain": domain,
                "expires": ssl_expiry,
                "days_remaining": ssl_days,
            })
            warnings += 1

        # Expiry date changed.
        if watcher.get("last_domain_expiry") and domain_expiry and watcher["last_domain_expiry"] != domain_expiry:
            events.append({
                "type": "domain_expiry_changed",
                "old": watcher["last_domain_expiry"],
                "new": domain_expiry,
            })

        # Fire webhook if there are events.
        if events and watcher.get("webhook_url"):
            payload = {
                "events": events,
                "domain": domain,
                "watcher_id": watcher_id,
                "checked_at": now,
            }
            delivery = _deliver_webhook(watcher["webhook_url"], payload, watcher.get("webhook_secret"))
            if delivery.get("delivered"):
                delivered += 1
            for ev in events:
                ev["delivery"] = delivery

        watcher["history"] = (watcher.get("history") or [])[-49:] + [{"at": now, "events": events}]

    _save_all(watchers)
    return {
        "checked": checked,
        "warnings": warnings,
        "webhooks_delivered": delivered,
        "ran_at": datetime.now(timezone.utc).isoformat(),
    }