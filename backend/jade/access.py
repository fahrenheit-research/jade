"""Early access requests from the landing page.

A visitor gives a name and a work email address. The request is emailed to the research team
through Resend (https://resend.com). Configure with environment variables:

  RESEND_API_KEY    required; requests are refused with a clear message until it is set
  JADE_ACCESS_FROM  sender on a domain verified in Resend (default: Jade <jade@fahrenheitresearch.si>)
  JADE_ACCESS_TO    recipient (default: research@fahrenheitresearch.si)
"""
from __future__ import annotations

import os
import re
from datetime import datetime, timezone

import httpx
from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field

from . import hosted

router = APIRouter()

ACCESS_TO = "research@fahrenheitresearch.si"
ACCESS_FROM = "Jade early access <jade@fahrenheitresearch.si>"
RESEND_URL = "https://api.resend.com/emails"
EMAIL_RE = re.compile(r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@([A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+)$")

# Free and personal mailbox providers. Requests must come from a work domain.
FREE_DOMAINS = frozenset("""
gmail.com googlemail.com yahoo.com yahoo.co.uk yahoo.co.in yahoo.fr yahoo.de yahoo.es yahoo.it yahoo.ca yahoo.com.au
ymail.com rocketmail.com outlook.com outlook.co.uk hotmail.com hotmail.co.uk hotmail.fr hotmail.de hotmail.it hotmail.es
live.com live.co.uk live.fr msn.com passport.com icloud.com me.com mac.com aol.com aim.com proton.me protonmail.com
protonmail.ch pm.me tutanota.com tutanota.de tuta.io tutamail.com zoho.com zohomail.com yandex.com yandex.ru ya.ru
mail.com email.com gmx.com gmx.de gmx.net gmx.at gmx.ch web.de t-online.de freenet.de mail.ru inbox.ru list.ru bk.ru
rediffmail.com qq.com 163.com 126.com yeah.net sina.com sohu.com naver.com daum.net hanmail.net fastmail.com fastmail.fm
hey.com hushmail.com mailfence.com posteo.de posteo.net disroot.org riseup.net laposte.net orange.fr free.fr sfr.fr wanadoo.fr
libero.it virgilio.it tiscali.it btinternet.com sky.com virginmedia.com talktalk.net bigpond.com optusnet.com.au
comcast.net verizon.net att.net sbcglobal.net cox.net charter.net earthlink.net juno.com seznam.cz wp.pl o2.pl onet.pl
interia.pl abv.bg rambler.ru ukr.net siol.net gmail.si amis.net t-2.net
mailinator.com guerrillamail.com 10minutemail.com temp-mail.org tempmail.com yopmail.com sharklasers.com trashmail.com
dispostable.com getnada.com maildrop.cc
""".split())


class AccessIn(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    email: str = Field(min_length=3, max_length=254)
    website: str = Field(default="", max_length=200)  # honeypot: real visitors leave it empty


def work_email_problem(email: str) -> str | None:
    """Return why the address is not acceptable, or None when it is a valid work address."""
    m = EMAIL_RE.match(email)
    if not m:
        return "Enter a valid email address."
    domain = m.group(1).lower()
    if domain in FREE_DOMAINS or domain.split(".")[0] in {"gmail", "yahoo", "hotmail", "outlook", "live", "aol", "proton", "protonmail", "icloud", "yandex", "gmx", "zoho"}:
        return "Use your work email address. Personal email providers are not accepted."
    return None


def _clean(text: str) -> str:
    return " ".join(text.split())


def sender_configured() -> bool:
    return bool(os.environ.get("RESEND_API_KEY"))


def send_request(name: str, email: str, request: Request) -> None:
    when = datetime.now(timezone.utc).strftime("%d %B %Y, %H:%M UTC")
    text = (
        "A new early access request arrived from the Jade landing page.\n\n"
        f"Name: {name}\n"
        f"Work email: {email}\n"
        f"Company domain: {email.split('@', 1)[1].lower()}\n"
        f"Received: {when}\n"
        f"Page: {request.headers.get('referer') or 'not given'}\n\n"
        "Reply to this email to contact them directly.\n"
    )
    payload = {
        "from": os.environ.get("JADE_ACCESS_FROM") or ACCESS_FROM,
        "to": [os.environ.get("JADE_ACCESS_TO") or ACCESS_TO],
        "reply_to": email,
        "subject": f"Jade early access request: {name}",
        "text": text,
    }
    r = httpx.post(RESEND_URL, json=payload, timeout=15,
                   headers={"Authorization": f"Bearer {os.environ['RESEND_API_KEY']}"})
    r.raise_for_status()


@router.post("/api/early-access")
def early_access(body: AccessIn, request: Request):
    hosted.check_limit(request, "access")
    if body.website.strip():
        return {"ok": True}  # quietly drop bots that fill the hidden field
    name = _clean(body.name)
    email = body.email.strip()
    if not name:
        raise HTTPException(422, "Enter your name.")
    problem = work_email_problem(email)
    if problem:
        raise HTTPException(422, problem)
    if not sender_configured():
        raise HTTPException(503, "Requests are not being accepted online yet. Email research@fahrenheitresearch.si instead.")
    try:
        send_request(name, email, request)
    except httpx.HTTPError:
        raise HTTPException(502, "We could not send your request just now. Try again, or email research@fahrenheitresearch.si.")
    return {"ok": True}
