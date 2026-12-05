"""Early access requests from the landing page.

A visitor gives a name and a work email address. The request is emailed to the research team
over SMTP. Google Workspace works well here because the domain's SPF and DKIM are already set
up for it, so no extra DNS records are needed. Configure with environment variables:

  JADE_SMTP_HOST      required; e.g. smtp.gmail.com
  JADE_SMTP_USER      required; the mailbox that authenticates and sends
  JADE_SMTP_PASSWORD  required; an app password, not the account password
  JADE_SMTP_PORT      optional; 587 (STARTTLS, the default) or 465 (implicit TLS)
  JADE_ACCESS_FROM    optional; defaults to the SMTP user, which is what Workspace requires
  JADE_ACCESS_TO      optional; recipient (default: research@fahrenheitresearch.si)

Requests are refused with a clear message until the required three are set.
"""
from __future__ import annotations

import contextlib
import os
import re
import smtplib
import socket
import ssl
from datetime import datetime, timezone
from email.message import EmailMessage
from email.utils import formataddr

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field

from . import hosted, netguard

router = APIRouter()

ACCESS_TO = "research@fahrenheitresearch.si"
FROM_NAME = "Jade early access"
SMTP_TIMEOUT = 20.0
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


def _smtp_settings() -> tuple[str, int, str, str] | None:
    host = (os.environ.get("JADE_SMTP_HOST") or "").strip()
    user = (os.environ.get("JADE_SMTP_USER") or "").strip()
    password = os.environ.get("JADE_SMTP_PASSWORD") or ""
    if not (host and user and password):
        return None
    try:
        port = int(os.environ.get("JADE_SMTP_PORT") or 587)
    except ValueError:
        port = 587
    return host, port, user, password


def sender_configured() -> bool:
    return _smtp_settings() is not None


def _build(name: str, email: str, request: Request, sender: str) -> EmailMessage:
    when = datetime.now(timezone.utc).strftime("%d %B %Y, %H:%M UTC")
    msg = EmailMessage()
    msg["From"] = os.environ.get("JADE_ACCESS_FROM") or formataddr((FROM_NAME, sender))
    msg["To"] = os.environ.get("JADE_ACCESS_TO") or ACCESS_TO
    msg["Reply-To"] = email
    msg["Subject"] = f"Jade early access request: {name}"
    msg.set_content(
        "A new early access request arrived from the Jade landing page.\n\n"
        f"Name: {name}\n"
        f"Work email: {email}\n"
        f"Company domain: {email.split('@', 1)[1].lower()}\n"
        f"Received: {when}\n"
        f"Page: {request.headers.get('referer') or 'not given'}\n\n"
        "Reply to this email to contact them directly.\n"
    )
    return msg


def _allow_smtp(stack: contextlib.ExitStack, host: str, port: int) -> None:
    """Open the offline guard for this one SMTP destination, for the duration of the send.

    Jade blocks every outbound connection except the model endpoint, so the mail server has to be
    allowed explicitly. This uses the same narrow, scoped mechanism a website scan uses for its one
    validated target: only the addresses this host resolves to, only on this port, and the hole
    closes as soon as the ExitStack unwinds. Scan data still has nowhere to go.
    """
    try:
        infos = netguard.raw_getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError:
        return  # let the connection attempt fail normally and be reported as a send failure
    for ip in {info[4][0] for info in infos}:
        stack.enter_context(netguard.allow_target(ip, port))


def send_request(name: str, email: str, request: Request) -> None:
    settings = _smtp_settings()
    if settings is None:
        raise RuntimeError("SMTP is not configured")
    host, port, user, password = settings
    msg = _build(name, email, request, user)
    context = ssl.create_default_context()
    with contextlib.ExitStack() as stack:
        _allow_smtp(stack, host, port)
        _send(host, port, user, password, msg, context)


def _send(host, port, user, password, msg, context) -> None:
    if port == 465:
        with smtplib.SMTP_SSL(host, port, timeout=SMTP_TIMEOUT, context=context) as s:
            s.login(user, password)
            s.send_message(msg)
    else:
        with smtplib.SMTP(host, port, timeout=SMTP_TIMEOUT) as s:
            s.ehlo()
            s.starttls(context=context)
            s.ehlo()
            s.login(user, password)
            s.send_message(msg)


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
    except (smtplib.SMTPException, OSError):
        raise HTTPException(502, "We could not send your request just now. Try again, or email research@fahrenheitresearch.si.")
    return {"ok": True}
