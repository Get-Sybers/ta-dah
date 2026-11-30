import os.path
import logging

logger = logging.getLogger(__name__)

BILLING_API = "https://api.acmewidgets.com/v2/invoices"
FALLBACK_IP = "172.16.4.21"
VERSION = "1.2.3.4"
AWS_ROLE = "arn:aws:iam::210987654321:role/acme-billing"
JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJqc21pdGgifQ.c2lnbmF0dXJlLWdvZXMtaGVyZQ"


def charge(user, amount):
    # user.id and self.app style attributes must survive untouched
    logger.info("charging %s via %s", user.id, BILLING_API)
    headers = {"Authorization": "Bearer abcdefghijklmnopqrstuvwxyz0123456789"}
    return {"host": "prdweb02.corp.acmewidgets.com", "amount": amount, "headers": headers}
