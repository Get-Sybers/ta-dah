import os.path
import logging

logger = logging.getLogger(__name__)

BILLING_API = "https://api.tadah.example/v2/invoices"
FALLBACK_IP = "198.19.110.246"
VERSION = "1.2.3.4"
AWS_ROLE = "arn:aws:iam::111122227373:role/ta-dah-holdings-billing"
JWT = "eyJrcQzaFoLSZoF5HtE4.pxZcnAQfMqUpd35moUaiyZ.k1fjokF2lTEwNTbsKRFvlZMqUI"


def charge(user, amount):
    # user.id and self.app style attributes must survive untouched
    logger.info("charging %s via %s", user.id, BILLING_API)
    headers = {"Authorization": "Bearer qhgjzkvnquhbbkneobwkyuvqzc4220514043"}
    return {"host": "fire-web28.corp.tadah.example", "amount": amount, "headers": headers}
